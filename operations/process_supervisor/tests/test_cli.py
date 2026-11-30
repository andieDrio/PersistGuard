"""Operational supervisor CLI regression."""

import contextlib
import io
import json
import os
import signal
import socket
import threading
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path
from unittest.mock import Mock, patch

from operations.process_supervisor import cli
from operations.process_supervisor.recovery_guard import (
    RecoveryRequired,
)
from operations.process_supervisor.singleton import (
    SupervisorAlreadyRunning,
)


class SupervisorCliTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def status_args(self):
        return [
            "status",
            "--component", "fixture",
            "--lock-directory", str(self.root),
        ]

    def run_args(self):
        return [
            "run",
            "--candidate-only",
            "--component", "fixture",
            "--lock-directory", str(self.root),
            "--cwd", str(Path.cwd()),
            "--health-port", "54321",
            "--",
            sys.executable,
            "-c", "pass",
        ]

    def invoke(self, args):
        output = io.StringIO()
        errors = io.StringIO()

        with contextlib.redirect_stdout(output):
            with contextlib.redirect_stderr(errors):
                code = cli.main(args)

        return code, output.getvalue(), errors.getvalue()

    def test_status_is_read_only(self):
        code, output, errors = self.invoke(
            self.status_args()
        )

        self.assertEqual(code, 0)
        self.assertEqual(errors, "")

        data = json.loads(output)

        self.assertFalse(
            data["lock_file_exists"]
        )

        self.assertFalse(
            data["recovery_marker_exists"]
        )

        self.assertEqual(
            data["ownership"],
            "not_verified",
        )

        self.assertFalse(
            data["launch_authorized"]
        )

        self.assertEqual(
            list(self.root.iterdir()),
            [],
        )

    def test_status_preserves_recovery_marker(self):
        marker = self.root / "fixture.recovery"

        marker.write_text(
            "synthetic marker",
            encoding="utf-8",
        )

        code, output, _ = self.invoke(
            self.status_args()
        )

        self.assertEqual(code, 0)

        self.assertTrue(
            json.loads(output)[
                "recovery_marker_exists"
            ]
        )

        self.assertEqual(
            marker.read_text(encoding="utf-8"),
            "synthetic marker",
        )

    def test_candidate_flag_required(self):
        args = self.run_args()
        args.remove("--candidate-only")

        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                cli.main(args)

        self.assertEqual(
            result.exception.code, 2
        )

    def test_missing_command_rejected(self):
        args = self.run_args()[:-4]

        code, _, _ = self.invoke(args)

        self.assertEqual(
            code, cli.EXIT_CONFIGURATION
        )

    def test_non_loopback_rejected(self):
        args = self.run_args()

        index = args.index("--")

        args[index:index] = [
            "--health-host", "192.168.1.10"
        ]

        with patch.object(
            cli, "SupervisorRunner"
        ) as runner:
            code, _, _ = self.invoke(args)

            runner.assert_not_called()

        self.assertEqual(
            code, cli.EXIT_CONFIGURATION
        )

    def test_ipv6_loopback_rejected_when_ownership_is_ipv4_only(self):
        args = self.run_args()
        index = args.index("--")
        args[index:index] = ["--health-host", "::1"]
        with patch.object(cli, "SupervisorRunner") as runner:
            code, _, _ = self.invoke(args)
            runner.assert_not_called()
        self.assertEqual(code, cli.EXIT_CONFIGURATION)

    def test_health_requires_listener_owned_by_child(self):
        runner = Mock()
        runner.run.return_value = "stopped"
        process = Mock()
        with patch.object(cli, "SupervisorRunner", return_value=runner) as factory, \
             patch.object(cli, "owned_listener_ready", return_value=False) as ownership:
            code, _, _ = self.invoke(self.run_args())
            self.assertEqual(code, cli.EXIT_OK)
            check = factory.call_args.kwargs["check_health"]
            self.assertFalse(check(process))
            self.assertIs(ownership.call_args.args[0], process)
            self.assertEqual(ownership.call_args.kwargs["port"], 54321)
            self.assertIsInstance(ownership.call_args.args[1], cli.HttpReadinessProbe)

    def test_foreign_live_listener_is_not_healthy(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            args = self.run_args()
            args[args.index("--health-port") + 1] = str(listener.getsockname()[1])
            runner = Mock()
            runner.run.return_value = "stopped"
            with patch.object(cli, "SupervisorRunner", return_value=runner) as factory:
                code, _, _ = self.invoke(args)
                self.assertEqual(code, cli.EXIT_OK)
                process = Mock(pid=os.getpid() + 1)
                process.poll.return_value = None
                self.assertFalse(factory.call_args.kwargs["check_health"](process))

    def test_successful_shutdown_exit_code(self):
        runner = Mock()
        runner.run.return_value = "stopped"

        with patch.object(
            cli, "SupervisorRunner",
            return_value=runner,
        ):
            code, _, _ = self.invoke(
                self.run_args()
            )

        self.assertEqual(code, cli.EXIT_OK)

    def test_restart_exhaustion_exit_code(self):
        runner = Mock()
        runner.run.return_value = "exhausted"

        with patch.object(
            cli, "SupervisorRunner",
            return_value=runner,
        ):
            code, _, _ = self.invoke(
                self.run_args()
            )

        self.assertEqual(
            code, cli.EXIT_EXHAUSTED
        )

    def test_duplicate_exit_code(self):
        runner = Mock()

        runner.run.side_effect = (
            SupervisorAlreadyRunning(
                "synthetic private information"
            )
        )

        with patch.object(
            cli, "SupervisorRunner",
            return_value=runner,
        ):
            code, _, errors = self.invoke(
                self.run_args()
            )

        self.assertEqual(
            code, cli.EXIT_DUPLICATE
        )

        self.assertNotIn(
            "synthetic private information",
            errors,
        )

    def test_recovery_required_exit_code(self):
        runner = Mock()

        runner.run.side_effect = (
            RecoveryRequired("private fixture")
        )

        with patch.object(
            cli, "SupervisorRunner",
            return_value=runner,
        ):
            code, _, errors = self.invoke(
                self.run_args()
            )

        self.assertEqual(
            code, cli.EXIT_RECOVERY_REQUIRED
        )

        self.assertNotIn(
            "private fixture", errors
        )

    def test_runtime_exception_sanitized(self):
        runner = Mock()

        runner.run.side_effect = RuntimeError(
            "SYNTHETIC_SECRET_SENTINEL"
        )

        with patch.object(
            cli, "SupervisorRunner",
            return_value=runner,
        ):
            code, output, errors = self.invoke(
                self.run_args()
            )

        self.assertEqual(
            code, cli.EXIT_RUNTIME_FAILURE
        )

        self.assertNotIn(
            "SYNTHETIC_SECRET_SENTINEL",
            output + errors,
        )

    def test_argument_error_sanitized(self):
        errors = io.StringIO()

        with contextlib.redirect_stderr(errors):
            with self.assertRaises(SystemExit):
                cli.main([
                    "SYNTHETIC_SECRET_SENTINEL"
                ])

        self.assertNotIn(
            "SYNTHETIC_SECRET_SENTINEL",
            errors.getvalue(),
        )

    def test_signal_requests_graceful_shutdown(self):
        runner = Mock()
        handlers = {}
        shutdown_seen = threading.Event()
        runner.request_shutdown.side_effect = (
            shutdown_seen.set
        )

        def register(signum, handler):
            handlers[signum] = handler
            return signal.SIG_DFL

        def run():
            handlers[signal.SIGINT](
                signal.SIGINT, None
            )

            if hasattr(signal, "SIGBREAK"):
                handlers[signal.SIGBREAK](
                    signal.SIGBREAK, None
                )

            self.assertTrue(
                shutdown_seen.wait(2)
            )
            return "stopped"

        runner.run.side_effect = run

        with patch.object(
            cli, "SupervisorRunner",
            return_value=runner,
        ):
            with patch.object(
                cli.signal, "signal",
                side_effect=register,
            ):
                code, _, _ = self.invoke(
                    self.run_args()
                )

        self.assertEqual(code, 0)

        runner.request_shutdown.assert_called_once()

        self.assertEqual(
            handlers[signal.SIGINT],
            signal.SIG_DFL,
        )

    def test_signal_restored_after_exception(self):
        runner = Mock()

        runner.run.side_effect = RuntimeError(
            "synthetic failure"
        )

        original = signal.getsignal(
            signal.SIGINT
        )

        with patch.object(
            cli, "SupervisorRunner",
            return_value=runner,
        ):
            code, _, _ = self.invoke(
                self.run_args()
            )

        self.assertEqual(
            code, cli.EXIT_RUNTIME_FAILURE
        )

        self.assertEqual(
            signal.getsignal(signal.SIGINT),
            original,
        )

    def test_actual_module_help(self):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "operations.process_supervisor",
                "--help",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )

        self.assertEqual(
            result.returncode, 0
        )

        self.assertIn(
            "candidate-only",
            result.stdout,
        )

    def test_actual_module_status(self):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "operations.process_supervisor",
                *self.status_args(),
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )

        self.assertEqual(
            result.returncode, 0
        )

        self.assertFalse(
            json.loads(result.stdout)[
                "recovery_marker_exists"
            ]
        )

        self.assertEqual(
            list(self.root.iterdir()),
            [],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
