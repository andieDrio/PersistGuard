"""Permanent cross-process singleton regression."""

import subprocess
import sys
import tempfile
import unittest

from pathlib import Path

from operations.process_supervisor.singleton import (
    SupervisorAlreadyRunning,
    SupervisorLock,
)


CHILD_PROBE = """
import sys

from operations.process_supervisor.singleton import (
    SupervisorAlreadyRunning,
    SupervisorLock,
)

try:
    with SupervisorLock(sys.argv[1], sys.argv[2]):
        pass
except SupervisorAlreadyRunning:
    sys.exit(23)
"""


class SingletonTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def lock(self, component="fixture"):
        return SupervisorLock(
            str(self.root), component
        )

    def probe(self, component="fixture"):
        return subprocess.run(
            [
                sys.executable,
                "-c",
                CHILD_PROBE,
                str(self.root),
                component,
            ],
            capture_output=True,
            timeout=15,
        ).returncode

    def test_acquire_and_release(self):
        lock = self.lock()
        lock.acquire()

        try:
            self.assertTrue(lock.acquired)
        finally:
            lock.release()

        self.assertFalse(lock.acquired)

    def test_context_manager(self):
        lock = self.lock()

        with lock:
            self.assertTrue(lock.acquired)

        self.assertFalse(lock.acquired)

    def test_duplicate_same_object(self):
        lock = self.lock()

        with lock:
            with self.assertRaises(
                SupervisorAlreadyRunning
            ):
                lock.acquire()

    def test_duplicate_independent_object(self):
        with self.lock():
            with self.assertRaises(
                SupervisorAlreadyRunning
            ):
                self.lock().acquire()

    def test_actual_cross_process_rejection(self):
        with self.lock():
            self.assertEqual(self.probe(), 23)

    def test_actual_cross_process_release(self):
        with self.lock():
            self.assertEqual(self.probe(), 23)

        self.assertEqual(self.probe(), 0)

    def test_independent_components(self):
        with self.lock("api"):
            with self.lock("gateway"):
                self.assertEqual(
                    self.probe("other"), 0
                )

    def test_stale_lock_file_reusable(self):
        lock = self.lock()
        lock.path.write_bytes(b"old fixture")

        with lock:
            self.assertTrue(lock.acquired)

    def test_exception_releases_lock(self):
        with self.assertRaises(RuntimeError):
            with self.lock():
                raise RuntimeError("Synthetic failure")

        with self.lock():
            pass

    def test_release_is_idempotent(self):
        lock = self.lock()

        lock.release()
        lock.acquire()
        lock.release()
        lock.release()

        self.assertFalse(lock.acquired)

    def test_invalid_component_rejected(self):
        for component in (
            "", "../fixture", "UPPER",
            "a/b", "a b", None,
        ):
            with self.subTest(component=component):
                with self.assertRaises(ValueError):
                    self.lock(component)

    def test_invalid_directory_rejected(self):
        for directory in (
            ".",
            str(self.root / "missing"),
        ):
            with self.subTest(directory=directory):
                with self.assertRaises(ValueError):
                    SupervisorLock(
                        directory, "fixture"
                    )

    def test_abrupt_fixture_exit_releases_lock(self):
        code = """
import os
import sys

from operations.process_supervisor.singleton import (
    SupervisorLock,
)

lock = SupervisorLock(sys.argv[1], "fixture")
lock.acquire()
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
        self.assertEqual(self.probe(), 0)

    def test_empty_lock_file_requires_no_write(self):
        lock = self.lock()
        lock.path.touch()

        with lock:
            self.assertEqual(
                lock.path.stat().st_size, 0
            )

            self.assertEqual(self.probe(), 23)

        self.assertEqual(self.probe(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
