"""Actual isolated Windows subprocess recovery tests."""

import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
import unittest
import socket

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
from operations.process_supervisor.secret_transfer import write_password
from operations.process_supervisor.health_probe import HttpReadinessProbe
from operations.process_supervisor.listener_ownership import owned_listener_ready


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

    def test_actual_private_pipe_transfer(self):
        marker = self.root / "pipe-result.txt"
        child = (
            "import sys; from pathlib import Path; "
            "from operations.process_supervisor.secret_transfer import read_password; "
            "value=read_password(sys.stdin.buffer); "
            "Path(sys.argv[1]).write_text('ok' if value=='synthetic-only' else 'bad')"
        )
        adapter = WindowsProcessAdapter(
            [sys.executable, "-c", child, str(marker)], self.cwd,
            stdin_writer=lambda stream: write_password(stream, "synthetic-only"),
        )
        process = adapter.spawn()
        self.assertEqual(process.wait(timeout=10), 0)
        self.assertEqual(marker.read_text(), "ok")
        self.assertTrue(adapter.owned_process_exited())

    def test_supervised_pipe_listener_readiness_and_shutdown(self):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        code = r'''
import os, signal, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from operations.process_supervisor.secret_transfer import read_password
assert read_password(sys.stdin.buffer) == "synthetic-only"
marker=Path(sys.argv[2])
if not marker.exists():
    marker.write_text("first attempt")
    os._exit(19)
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body=b'{"status":"ready"}'
        self.send_response(200); self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self,*args): pass
server=HTTPServer(("127.0.0.1",int(sys.argv[1])),Handler)
signal.signal(signal.SIGBREAK, lambda *_: threading.Thread(target=server.shutdown).start())
server.serve_forever(poll_interval=0.05)
server.server_close()
'''
        probe = HttpReadinessProbe("127.0.0.1", port)
        runner = SupervisorRunner(
            component="pipe-fixture", lock_directory=str(self.root),
            command=[getattr(sys, "_base_executable", sys.executable), "-c",
                     "import site,sys; p=sys.argv.pop(1); site.addsitedir(p); "
                     "sys.path.remove(p); sys.path.insert(0,p); exec(sys.argv.pop(1))",
                     sysconfig.get_paths()["purelib"], code, str(port),
                     str(self.root / "restart-marker.txt")], cwd=self.cwd,
            stdin_writer=lambda stream: write_password(stream, "synthetic-only"),
            check_health=lambda process: owned_listener_ready(process, probe, port=port),
            policy=ProcessRestartPolicy(initial_delay=0.05, max_delay=0.1),
            poll_interval=0.05,
        )
        outcome = []
        thread = threading.Thread(target=lambda: outcome.append(runner.run()))
        thread.start()
        try:
            self.wait_until(lambda: runner.controller.state == "healthy")
        finally:
            runner.request_shutdown()
            thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(outcome, ["stopped"])
        self.assertEqual(runner.controller.budget.restart_count, 1)
        self.assertTrue(runner.adapter.owned_process_exited())
        self.assertFalse((self.root / "pipe-fixture.recovery").exists())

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
