"""Live Windows supervisor crash and shutdown verification.

All processes are synthetic, isolated, and self-expiring.
No existing PersistGuard services are accessed.
"""

import json
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from pathlib import Path

from operations.process_supervisor.singleton import (
    SupervisorLock,
)


CHILD_FIXTURE = r"""
import os
import signal
import sys
import time

from pathlib import Path

root = Path(sys.argv[1])

ready = root / "child.ready"
heartbeat = root / "child.heartbeat"
release = root / "child.release"
exited = root / "child.exited"

def graceful_stop(signum, frame):
    exited.write_text("graceful", encoding="utf-8")
    sys.exit(0)

signal.signal(signal.SIGBREAK, graceful_stop)

ready.write_text(str(os.getpid()), encoding="utf-8")

deadline = time.monotonic() + 20
sequence = 0

while time.monotonic() < deadline:
    if release.exists():
        exited.write_text("released", encoding="utf-8")
        sys.exit(0)

    sequence += 1

    heartbeat.write_text(
        str(sequence),
        encoding="utf-8",
    )

    time.sleep(0.1)

exited.write_text("deadline", encoding="utf-8")
sys.exit(0)
"""


CRASH_SUPERVISOR = r"""
import os
import sys

from pathlib import Path

from operations.process_supervisor.runner import (
    SupervisorRunner,
)

root = Path(sys.argv[1])
fixture = sys.argv[2]

def health(process):
    if (
        (root / "child.ready").exists()
        and (root / "child.heartbeat").exists()
        and process.poll() is None
    ):
        os._exit(17)

    return False

runner = SupervisorRunner(
    component="fixture",
    lock_directory=str(root),
    command=[
        sys.executable,
        "-c",
        fixture,
        str(root),
    ],
    cwd=str(Path.cwd()),
    check_health=health,
    poll_interval=0.05,
)

runner.run()
"""


class LiveRecoveryTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        self.addCleanup(self.temp.cleanup)

        self.ready = self.root / "child.ready"
        self.heartbeat = self.root / "child.heartbeat"
        self.release = self.root / "child.release"
        self.exited = self.root / "child.exited"
        self.marker = self.root / "fixture.recovery"

    def wait_until(self, condition, timeout=8):
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            try:
                if condition():
                    return
            except OSError:
                pass

            time.sleep(0.05)

        self.fail("Synthetic fixture condition timed out")

    def heartbeat_value(self):
        try:
            return int(
                self.heartbeat.read_text(
                    encoding="utf-8"
                )
            )
        except (OSError, ValueError):
            return -1

    def cli_command(self, child_code=None):
        if child_code is None:
            child_code = CHILD_FIXTURE

        return [
            sys.executable,
            "-m",
            "operations.process_supervisor",
            "run",
            "--candidate-only",
            "--component", "fixture",
            "--lock-directory", str(self.root),
            "--cwd", str(Path.cwd()),
            "--health-port", "1",
            "--health-timeout", "0.1",
            "--",
            sys.executable,
            "-c",
            child_code,
            str(self.root),
        ]

    def release_fixture(self):
        self.release.touch()

        if self.ready.exists():
            self.wait_until(
                self.exited.exists,
                timeout=25,
            )

            # Allow the synthetic process to finish
            # after writing its final exit marker.
            time.sleep(0.2)

    def test_live_orphan_blocks_replacement(self):
        try:
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    CRASH_SUPERVISOR,
                    str(self.root),
                    CHILD_FIXTURE,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=12,
            )

            self.assertEqual(
                result.returncode, 17
            )

            self.assertTrue(self.ready.exists())
            self.assertTrue(self.marker.exists())

            previous = self.heartbeat_value()

            self.wait_until(
                lambda: (
                    self.heartbeat_value() > previous
                )
            )

            # The crashed supervisor no longer owns
            # the OS lock, but its marker remains.
            with SupervisorLock(
                str(self.root), "fixture"
            ):
                self.assertTrue(
                    self.marker.exists()
                )

            replacement = self.root / "replacement.started"

            replacement_code = (
                "import sys\n"
                "from pathlib import Path\n"
                "Path(sys.argv[1], "
                "'replacement.started').touch()\n"
            )

            result = subprocess.run(
                self.cli_command(replacement_code),
                capture_output=True,
                text=True,
                timeout=12,
            )

            self.assertEqual(
                result.returncode, 12
            )

            self.assertFalse(
                replacement.exists()
            )

            self.assertTrue(
                self.marker.exists()
            )

            self.assertIn(
                "Operator recovery required.",
                result.stderr,
            )

            self.release_fixture()

            # A child exit must not automatically
            # authorize unresolved recovery.
            self.assertTrue(
                self.marker.exists()
            )

            result = subprocess.run(
                self.cli_command(replacement_code),
                capture_output=True,
                text=True,
                timeout=12,
            )

            self.assertEqual(
                result.returncode, 12
            )

            self.assertFalse(
                replacement.exists()
            )

        finally:
            self.release_fixture()

    def test_actual_cli_graceful_shutdown(self):
        supervisor = subprocess.Popen(
            self.cli_command(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=(
                subprocess.CREATE_NEW_PROCESS_GROUP
            ),
        )

        try:
            self.wait_until(self.ready.exists)

            self.assertTrue(
                self.marker.exists()
            )

            self.assertIsNone(
                supervisor.poll()
            )

            supervisor.send_signal(
                signal.CTRL_BREAK_EVENT
            )

            self.assertEqual(
                supervisor.wait(timeout=12),
                0,
            )

            self.assertEqual(
                self.exited.read_text(
                    encoding="utf-8"
                ),
                "graceful",
            )

            self.assertFalse(
                self.marker.exists()
            )

            with SupervisorLock(
                str(self.root), "fixture"
            ):
                pass

        finally:
            if supervisor.poll() is None:
                self.release.touch()

                # Cleanup is limited to the exact
                # synthetic supervisor we created.
                supervisor.send_signal(
                    signal.CTRL_BREAK_EVENT
                )

                supervisor.wait(timeout=30)

            self.release_fixture()

    def test_live_cli_duplicate_rejected(self):
        supervisor = subprocess.Popen(
            self.cli_command(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=(
                subprocess.CREATE_NEW_PROCESS_GROUP
            ),
        )

        try:
            self.wait_until(self.ready.exists)

            duplicate = subprocess.run(
                self.cli_command(),
                capture_output=True,
                text=True,
                timeout=12,
            )

            self.assertEqual(
                duplicate.returncode, 11
            )

            self.assertTrue(
                self.marker.exists()
            )

            self.assertIsNone(
                supervisor.poll()
            )

            status = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "operations.process_supervisor",
                    "status",
                    "--component", "fixture",
                    "--lock-directory", str(self.root),
                ],
                capture_output=True,
                text=True,
                timeout=12,
            )

            self.assertEqual(
                status.returncode, 0
            )

            data = json.loads(status.stdout)

            self.assertTrue(
                data["recovery_marker_exists"]
            )

            self.assertFalse(
                data["launch_authorized"]
            )

            supervisor.send_signal(
                signal.CTRL_BREAK_EVENT
            )

            self.assertEqual(
                supervisor.wait(timeout=12),
                0,
            )

            self.assertFalse(
                self.marker.exists()
            )

        finally:
            if supervisor.poll() is None:
                self.release.touch()

                supervisor.send_signal(
                    signal.CTRL_BREAK_EVENT
                )

                supervisor.wait(timeout=30)

            self.release_fixture()


if __name__ == "__main__":
    unittest.main(verbosity=2)
