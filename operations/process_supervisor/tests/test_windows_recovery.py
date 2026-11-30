"""Actual isolated Windows subprocess recovery tests."""

import subprocess
import sys
import tempfile
import threading
import time
import unittest

from pathlib import Path

from operations.process_supervisor.restart_policy import (
    ProcessRestartPolicy,
)
from operations.process_supervisor.runner import (
    SupervisorRunner,
)
from operations.process_supervisor.singleton import (
    SupervisorAlreadyRunning,
    SupervisorLock,
)
from operations.process_supervisor.windows_adapter import (
    WindowsProcessAdapter,
)


GRACEFUL_FIXTURE = """
import signal
import sys
import time

from pathlib import Path

ready = Path(sys.argv[1])
stopped = Path(sys.argv[2])

def shutdown(signum, frame):
    stopped.write_text("graceful", encoding="utf-8")
    sys.exit(0)

signal.signal(signal.SIGBREAK, shutdown)
ready.write_text("ready", encoding="utf-8")

deadline = time.monotonic() + 15

while time.monotonic() < deadline:
    time.sleep(0.05)

sys.exit(91)
"""


class WindowsRecoveryTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)
        self.cwd = str(Path.cwd())

        self.ready = self.root / "ready.txt"
        self.stopped = self.root / "stopped.txt"

    def wait_until(self, condition, timeout=8):
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            if condition():
                return

            time.sleep(0.02)

        self.fail("Fixture condition timed out")

    def graceful_command(self):
        return [
            sys.executable,
            "-c",
            GRACEFUL_FIXTURE,
            str(self.ready),
            str(self.stopped),
        ]

    def make_runner(self, command, health=None):
        return SupervisorRunner(
            component="fixture",
            lock_directory=str(self.root),
            command=command,
            cwd=self.cwd,
            check_health=health or (
                lambda process: False
            ),
            policy=ProcessRestartPolicy(
                initial_delay=0.05,
                max_delay=0.1,
                shutdown_warning_seconds=1,
            ),
            poll_interval=0.05,
        )

    def test_actual_process_exit(self):
        adapter = WindowsProcessAdapter(
            [sys.executable, "-c", "raise SystemExit(7)"],
            self.cwd,
        )

        child = adapter.spawn()

        self.assertEqual(child.wait(timeout=10), 7)

    def test_actual_graceful_ctrl_break(self):
        adapter = WindowsProcessAdapter(
            self.graceful_command(),
            self.cwd,
        )

        child = adapter.spawn()

        try:
            self.wait_until(self.ready.exists)

            adapter.request_stop(child)

            self.assertEqual(
                child.wait(timeout=8),
                0,
            )

            self.assertEqual(
                self.stopped.read_text(
                    encoding="utf-8"
                ),
                "graceful",
            )
        finally:
            # Only wait for this self-expiring fixture.
            child.wait(timeout=20)

    def test_actual_restart_after_failure(self):
        marker = self.root / "first-exit.txt"

        command = [
            sys.executable,
            "-c",
            """
import sys
from pathlib import Path

marker = Path(sys.argv[1])

if not marker.exists():
    marker.write_text("failed", encoding="utf-8")
    sys.exit(7)

exec(sys.argv[2])
""",
            str(marker),
            GRACEFUL_FIXTURE,
        ]

        # Adjust the fixture argument positions.
        command[2] = command[2].replace(
            "exec(sys.argv[2])",
            "code = sys.argv[2]\n"
            "sys.argv = [sys.argv[0], *sys.argv[3:]]\n"
            "exec(code)",
        )

        command.extend([
            str(self.ready),
            str(self.stopped),
        ])

        runner = None

        def health(process):
            if self.ready.exists():
                runner.request_shutdown()
                return True

            return False

        runner = self.make_runner(command, health)

        timer = threading.Timer(
            12,
            runner.request_shutdown,
        )

        timer.start()

        try:
            self.assertEqual(
                runner.run(),
                "stopped",
            )
        finally:
            timer.cancel()
            timer.join()

        self.assertTrue(marker.exists())
        self.assertTrue(self.stopped.exists())

        self.assertEqual(
            runner.controller.budget.restart_count,
            1,
        )

        self.assertEqual(
            runner.controller.last_exit_code,
            0,
        )

        self.assertIsNone(
            runner.controller.process
        )

        self.assertFalse(runner.lock.acquired)

    def test_actual_restart_budget_exhaustion(self):
        counter = self.root / "launches.txt"

        command = [
            sys.executable,
            "-c",
            """
import sys
from pathlib import Path

with Path(sys.argv[1]).open(
    "a", encoding="utf-8"
) as output:
    output.write("launch\\n")

sys.exit(9)
""",
            str(counter),
        ]

        runner = self.make_runner(command)

        self.assertEqual(
            runner.run(),
            "exhausted",
        )

        self.assertEqual(
            counter.read_text(
                encoding="utf-8"
            ).splitlines(),
            ["launch"] * 6,
        )

        self.assertEqual(
            runner.controller.budget.restart_count,
            5,
        )

        self.assertFalse(runner.lock.acquired)

    def test_runner_rejects_duplicate_owner(self):
        runner = self.make_runner(
            self.graceful_command()
        )

        with SupervisorLock(
            str(self.root),
            "fixture",
        ):
            with self.assertRaises(
                SupervisorAlreadyRunning
            ):
                runner.run()

        self.assertFalse(self.ready.exists())
        self.assertIsNone(
            runner.controller.process
        )

    def test_shutdown_before_launch(self):
        runner = self.make_runner(
            self.graceful_command()
        )

        runner.request_shutdown()

        self.assertEqual(
            runner.run(),
            "stopped",
        )

        self.assertFalse(self.ready.exists())
        self.assertFalse(runner.lock.acquired)

    def test_runner_is_single_use(self):
        runner = self.make_runner(
            self.graceful_command()
        )

        runner.request_shutdown()
        runner.run()

        with self.assertRaises(RuntimeError):
            runner.run()


if __name__ == "__main__":
    unittest.main(verbosity=2)
