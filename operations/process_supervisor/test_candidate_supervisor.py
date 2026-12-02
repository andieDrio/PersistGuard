"""Candidate supervisor wiring without a live database or API."""
import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

from operations.process_supervisor import candidate_supervisor, candidate_launcher
from operations.process_supervisor.secret_transfer import encode_password, read_password


class CandidateSupervisorTests(unittest.TestCase):
    def test_supervisor_wires_private_pipe_and_owned_readiness(self):
        runner = Mock()
        secret = "synthetic-password-value"
        observed = {}
        def supervise(_runner):
            kwargs = factory.call_args.kwargs
            pipe = io.BytesIO()
            kwargs["stdin_writer"](pipe)
            pipe.seek(0)
            observed["password"] = read_password(pipe)
            return 0
        with patch.object(candidate_supervisor, "candidate_root", return_value=Path.cwd()), \
             patch.object(candidate_supervisor, "build_child_environment", return_value={"SYSTEMROOT": "fixture"}), \
             patch.object(candidate_supervisor, "read_candidate_database_password", return_value=secret), \
             patch.object(candidate_supervisor, "build_candidate_environment"), \
             patch.object(candidate_supervisor, "verify_storage_permissions"), \
             patch.object(candidate_supervisor, "SupervisorRunner", return_value=runner) as factory, \
             patch.object(candidate_supervisor, "supervise_runner", side_effect=supervise), \
             patch.object(candidate_supervisor, "owned_listener_ready", return_value=False) as owned:
            self.assertEqual(candidate_supervisor.main(["--candidate-only"]), 0)
            kwargs = factory.call_args.kwargs
            self.assertNotIn(secret, str(kwargs["command"]))
            self.assertNotIn(secret, str(kwargs["env"]))
            self.assertEqual(observed["password"], secret)
            process = Mock()
            self.assertFalse(kwargs["check_health"](process))
            self.assertIs(owned.call_args.args[0], process)

    def test_insecure_storage_never_starts_supervisor(self):
        with patch.object(candidate_supervisor, "candidate_root", return_value=Path.cwd()), \
             patch.object(candidate_supervisor, "build_child_environment", return_value={}), \
             patch.object(candidate_supervisor, "read_candidate_database_password", return_value="synthetic-password-value"), \
             patch.object(candidate_supervisor, "build_candidate_environment"), \
             patch.object(candidate_supervisor, "verify_storage_permissions", side_effect=ValueError("private detail")), \
             patch.object(candidate_supervisor, "SupervisorRunner") as factory:
            self.assertEqual(candidate_supervisor.main(["--candidate-only"]), 1)
            factory.assert_not_called()

    def test_launcher_accepts_framed_stdin_without_prompt(self):
        stream = Mock()
        stream.buffer = io.BytesIO(encode_password("synthetic-password-value"))
        with patch.object(candidate_launcher.sys, "stdin", stream), \
             patch.object(candidate_launcher.getpass, "getpass") as prompt, \
             patch.object(candidate_launcher, "run_candidate") as run:
            self.assertEqual(candidate_launcher.main(["--candidate-only", "--run", "--supervisor-stdin"]), 0)
            prompt.assert_not_called()
            run.assert_called_once_with(candidate_only=True, database_password="synthetic-password-value")

    def test_bad_payload_is_rejected_before_launch(self):
        stream = Mock()
        stream.buffer = io.BytesIO(b"\x00\x00\x00\x10short")
        with patch.object(candidate_launcher.sys, "stdin", stream), \
             patch.object(candidate_launcher, "run_candidate") as run:
            self.assertEqual(candidate_launcher.main(["--candidate-only", "--run", "--supervisor-stdin"]), 1)
            run.assert_not_called()

    def test_direct_interpreter_bootstrap_rejects_invalid_frame(self):
        result = subprocess.run(
            candidate_supervisor.candidate_command(),
            cwd=str(Path(__file__).resolve().parents[2]),
            input=b"\x00\x00\x00\x00",
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"Candidate launcher stopped", result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)
