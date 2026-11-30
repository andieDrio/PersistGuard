"""Recovery marker and fail-closed ownership regression."""

import json
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from operations.process_supervisor.recovery_guard import (
    RecoveryGuard,
    RecoveryRequired,
)
from operations.process_supervisor.runner import (
    SupervisorRunner,
)


class RecoveryGuardTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def guard(self, component="fixture"):
        return RecoveryGuard(
            str(self.root), component
        )

    def runner(self):
        return SupervisorRunner(
            component="fixture",
            lock_directory=str(self.root),
            command=[
                sys.executable,
                "-c",
                "pass",
            ],
            cwd=str(Path.cwd()),
            check_health=lambda process: False,
        )

    def test_marker_created(self):
        guard = self.guard()
        guard.begin()

        self.assertTrue(guard.path.exists())

        data = json.loads(
            guard.path.read_text(encoding="utf-8")
        )

        self.assertEqual(data["version"], 1)
        self.assertGreater(data["supervisor_pid"], 0)

        guard.complete(process_exited=True)

    def test_clean_exit_removes_marker(self):
        guard = self.guard()
        guard.begin()
        guard.complete(process_exited=True)

        self.assertFalse(guard.path.exists())

    def test_unconfirmed_exit_retains_marker(self):
        guard = self.guard()
        guard.begin()

        with self.assertRaises(RecoveryRequired):
            guard.complete(process_exited=False)

        self.assertTrue(guard.path.exists())

    def test_existing_marker_blocks_new_owner(self):
        first = self.guard()
        first.begin()

        with self.assertRaises(RecoveryRequired):
            self.guard().begin()

    def test_corrupt_marker_blocks_launch(self):
        guard = self.guard()
        guard.path.write_text(
            "invalid fixture marker",
            encoding="utf-8",
        )

        with self.assertRaises(RecoveryRequired):
            guard.begin()

    def test_empty_marker_blocks_launch(self):
        guard = self.guard()
        guard.path.touch()

        with self.assertRaises(RecoveryRequired):
            guard.begin()

    def test_foreign_marker_cannot_be_removed(self):
        first = self.guard()
        first.begin()

        second = self.guard()

        with self.assertRaises(RecoveryRequired):
            second.complete(process_exited=True)

        self.assertTrue(first.path.exists())

    def test_independent_components(self):
        api = self.guard("api")
        gateway = self.guard("gateway")

        api.begin()
        gateway.begin()

        self.assertTrue(api.path.exists())
        self.assertTrue(gateway.path.exists())

        api.complete(process_exited=True)
        gateway.complete(process_exited=True)

    def test_abrupt_process_exit_retains_marker(self):
        code = """
import os
import sys

from operations.process_supervisor.recovery_guard import (
    RecoveryGuard,
)

guard = RecoveryGuard(sys.argv[1], "fixture")
guard.begin()
os._exit(17)
"""

        result = subprocess.run(
            [
                sys.executable,
                "-c",
                code,
                str(self.root),
            ],
            capture_output=True,
            timeout=15,
        )

        self.assertEqual(result.returncode, 17)

        with self.assertRaises(RecoveryRequired):
            self.guard().begin()

    def test_runner_blocks_unresolved_recovery(self):
        self.guard().begin()
        runner = self.runner()

        with patch.object(
            runner.controller, "run"
        ) as run:
            with self.assertRaises(RecoveryRequired):
                runner.run()

            run.assert_not_called()

        self.assertFalse(runner.lock.acquired)

    def test_runner_clean_shutdown_clears_marker(self):
        runner = self.runner()
        runner.request_shutdown()

        self.assertEqual(runner.run(), "stopped")

        self.assertFalse(
            runner.recovery.path.exists()
        )

    def test_runner_exception_retains_marker(self):
        runner = self.runner()

        with patch.object(
            runner.controller,
            "run",
            side_effect=RuntimeError(
                "Synthetic controller failure"
            ),
        ):
            with self.assertRaises(RuntimeError):
                runner.run()

        self.assertTrue(
            runner.recovery.path.exists()
        )

        self.assertFalse(runner.lock.acquired)

        with self.assertRaises(RecoveryRequired):
            self.runner().run()


if __name__ == "__main__":
    unittest.main(verbosity=2)
