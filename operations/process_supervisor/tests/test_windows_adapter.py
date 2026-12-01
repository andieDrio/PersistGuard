"""Permanent Windows process adapter regression."""

import signal
import subprocess
import sys
import io
import threading
import unittest

from pathlib import Path
from unittest.mock import Mock, patch

from operations.process_supervisor.windows_adapter import (
    OwnedProcessStartError,
    WindowsProcessAdapter,
)
from operations.process_supervisor.controller import ProcessController


class WindowsAdapterTests(unittest.TestCase):

    def setUp(self):
        self.command = [sys.executable, "-c", "pass"]
        self.cwd = str(Path.cwd())
        self.child = Mock()
        self.child.poll.return_value = None

        patcher = patch(
            "operations.process_supervisor."
            "windows_adapter.subprocess.Popen",
            return_value=self.child,
        )

        self.popen = patcher.start()
        self.addCleanup(patcher.stop)

    def adapter(self, **kwargs):
        return WindowsProcessAdapter(
            self.command, self.cwd, **kwargs
        )

    def test_explicit_process_group(self):
        adapter = self.adapter()
        adapter.spawn()

        self.popen.assert_called_once()
        options = self.popen.call_args.kwargs

        self.assertFalse(options["shell"])
        self.assertEqual(
            options["stdin"], subprocess.DEVNULL
        )
        self.assertEqual(
            options["creationflags"],
            subprocess.CREATE_NEW_PROCESS_GROUP,
        )

    def test_private_pipe_writer_is_closed(self):
        stream = io.BytesIO()
        self.child.stdin = stream
        calls = []
        adapter = self.adapter(stdin_writer=lambda pipe: calls.append(pipe))
        adapter.spawn()
        self.assertEqual(calls, [stream])
        self.assertTrue(stream.closed)
        self.assertEqual(self.popen.call_args.kwargs["stdin"], subprocess.PIPE)

    def test_failed_transfer_keeps_child_ownership(self):
        self.child.stdin = io.BytesIO()
        def fail(_stream):
            raise OSError("synthetic transfer failure")
        adapter = self.adapter(stdin_writer=fail)
        with self.assertRaises(OwnedProcessStartError):
            adapter.spawn()
        self.assertFalse(adapter.owned_process_exited())
        with self.assertRaises(RuntimeError):
            adapter.spawn()
        self.assertTrue(self.child.stdin.closed)

    def test_controller_drains_owned_child_after_password_transfer_failure(self):
        self.child.stdin = io.BytesIO()
        self.child.poll.side_effect = [None, None, 0, 0, 0]
        def fail(_stream):
            raise OSError("synthetic transfer failure")
        adapter = self.adapter(stdin_writer=fail)
        controller = ProcessController(
            spawn=adapter.spawn,
            check_health=lambda _process: False,
            request_stop=adapter.request_stop,
            stop=threading.Event(),
            poll_interval=0.01,
        )
        controller.run()
        self.assertEqual(controller.state, "stopped")
        self.child.send_signal.assert_called_once_with(signal.CTRL_BREAK_EVENT)
        self.child.kill.assert_not_called()
        self.child.terminate.assert_not_called()
        self.assertTrue(adapter.owned_process_exited())

    def test_duplicate_spawn_rejected(self):
        adapter = self.adapter()
        adapter.spawn()

        with self.assertRaises(RuntimeError):
            adapter.spawn()

        self.popen.assert_called_once()

    def test_restart_after_exit(self):
        adapter = self.adapter()
        adapter.spawn()
        self.child.poll.return_value = 7
        adapter.spawn()

        self.assertEqual(self.popen.call_count, 2)

    def test_graceful_signal_only(self):
        adapter = self.adapter()
        adapter.spawn()
        adapter.request_stop(self.child)

        self.child.send_signal.assert_called_once_with(
            signal.CTRL_BREAK_EVENT
        )

        self.child.kill.assert_not_called()
        self.child.terminate.assert_not_called()

    def test_foreign_process_rejected(self):
        adapter = self.adapter()
        adapter.spawn()
        foreign = Mock()

        with self.assertRaises(RuntimeError):
            adapter.request_stop(foreign)

        foreign.send_signal.assert_not_called()

    def test_exited_process_not_signaled(self):
        adapter = self.adapter()
        adapter.spawn()
        self.child.poll.return_value = 0
        adapter.request_stop(self.child)

        self.child.send_signal.assert_not_called()

    def test_no_owned_process_rejected(self):
        adapter = self.adapter()

        with self.assertRaises(RuntimeError):
            adapter.request_stop(self.child)

    def test_shell_string_rejected(self):
        with self.assertRaises(ValueError):
            WindowsProcessAdapter(
                "python -c pass", self.cwd
            )

    def test_relative_executable_rejected(self):
        with self.assertRaises(ValueError):
            WindowsProcessAdapter(
                ["python.exe"], self.cwd
            )

    def test_invalid_working_directory(self):
        with self.assertRaises(ValueError):
            WindowsProcessAdapter(self.command, ".")

    def test_invalid_arguments(self):
        for command in (
            [],
            [sys.executable, ""],
            [sys.executable, "\x00"],
            [sys.executable, 7],
        ):
            with self.subTest(command=command):
                with self.assertRaises(ValueError):
                    WindowsProcessAdapter(
                        command, self.cwd
                    )

    def test_environment_copied(self):
        env = {"FIXTURE": "original"}
        adapter = self.adapter(env=env)

        env["FIXTURE"] = "changed"
        adapter.spawn()

        self.assertEqual(
            self.popen.call_args.kwargs["env"],
            {"FIXTURE": "original"},
        )

    def test_startup_failure_can_recover(self):
        adapter = self.adapter()

        self.popen.side_effect = [
            OSError("Synthetic failure"),
            self.child,
        ]

        with self.assertRaises(OSError):
            adapter.spawn()

        self.assertIs(adapter.spawn(), self.child)

    def test_signal_failure_preserves_ownership(self):
        adapter = self.adapter()
        adapter.spawn()

        self.child.send_signal.side_effect = OSError(
            "Synthetic signal failure"
        )

        with self.assertRaises(OSError):
            adapter.request_stop(self.child)

        with self.assertRaises(RuntimeError):
            adapter.spawn()

    def test_explicit_ownership_interface(self):
        adapter = self.adapter()

        self.assertTrue(
            adapter.owned_process_exited()
        )

        adapter.spawn()

        self.assertFalse(
            adapter.owned_process_exited()
        )

        self.child.poll.return_value = 0

        self.assertTrue(
            adapter.owned_process_exited()
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
