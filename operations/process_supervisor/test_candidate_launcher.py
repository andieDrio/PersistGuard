"""Permanent guarded candidate launcher tests.

No actual candidate database connection or API startup is used.
"""

import hashlib
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from operations.process_supervisor import candidate_launcher as launcher


class CandidateHbaTests(unittest.TestCase):

    def test_hba_integrity_uses_candidate_cluster_file(self):
        root = Path("candidate-root")
        payload = b"candidate hba fixture"
        expected = hashlib.sha256(payload).hexdigest()
        path = root / "database" / "cluster" / "pg_hba.conf"

        with patch.object(Path, "read_bytes", autospec=True, return_value=payload) as read_bytes:
            with patch.object(launcher, "EXPECTED_HBA_HASH", expected):
                launcher.verify_hba(root)

        read_bytes.assert_called_once_with(path)

    def test_hba_integrity_rejects_changed_candidate_file(self):
        root = Path("candidate-root")
        with patch.object(Path, "read_bytes", return_value=b"tampered"):
            with self.assertRaises(launcher.LaunchRejected):
                launcher.verify_hba(root)


class CandidateLauncherTests(unittest.TestCase):

    def test_launch00_expected_schema_revision_matches_stage_b_migration_head(self):
        self.assertEqual(
            launcher.EXPECTED_REVISION,
            "0029_alert_assignment_evidence",
        )


    def test_launch01_authorization_required(self):
        with self.assertRaises(launcher.LaunchRejected):
            launcher.run_candidate(
                database_password="synthetic"
            )

    def test_launch02_non_boolean_authorization(self):
        with self.assertRaises(launcher.LaunchRejected):
            launcher.run_candidate(
                candidate_only=1,
                database_password="synthetic",
            )

    def test_launch03_windows_required(self):
        with patch.object(launcher.os, "name", "posix"):
            with self.assertRaises(launcher.LaunchRejected):
                launcher.run_candidate(
                    candidate_only=True,
                    database_password="synthetic",
                )

    def test_launch04_database_override_removed(self):
        clean = launcher.sanitized_environment({
            "PERSISTGUARD_DATABASE_URL": "synthetic",
            "DATABASE_URL": "synthetic",
            "SystemRoot": "preserved",
        })

        self.assertEqual(
            clean,
            {"SystemRoot": "preserved"},
        )

    def test_launch05_pg_overrides_removed(self):
        clean = launcher.sanitized_environment({
            "PGHOST": "synthetic",
            "PGUSER": "synthetic",
            "PGOPTIONS": "synthetic",
            "PGSERVICE": "synthetic",
            "PGPASSFILE": "synthetic",
        })

        self.assertEqual(clean, {})

    def test_launch06_case_insensitive_filter(self):
        self.assertEqual(
            launcher.sanitized_environment({
                "pgHost": "synthetic",
                "persistguard_auth_directory": "synthetic",
                "database_url": "synthetic",
            }),
            {},
        )

    def test_launch07_python_uvicorn_overrides_removed(self):
        self.assertEqual(
            launcher.sanitized_environment({
                "PYTHONPATH": "synthetic",
                "PYTHONHOME": "synthetic",
                "UVICORN_HOST": "synthetic",
                "UVICORN_PORT": "synthetic",
            }),
            {},
        )

    def test_launch08_environment_restored(self):
        original = dict(os.environ)

        with launcher.isolated_environment({
            "PERSISTGUARD_DATABASE_URL": "synthetic"
        }):
            self.assertEqual(
                os.environ["PERSISTGUARD_DATABASE_URL"],
                "synthetic",
            )

        self.assertTrue(dict(os.environ) == original)

    def test_launch09_environment_restored_on_error(self):
        original = dict(os.environ)

        with self.assertRaises(RuntimeError):
            with launcher.isolated_environment({
                "PERSISTGUARD_DATABASE_URL": "synthetic"
            }):
                raise RuntimeError("fixture")

        self.assertTrue(dict(os.environ) == original)

    def test_launch10_arbitrary_database_rejected(self):
        with patch.object(launcher.psycopg, "connect") as connect:
            with self.assertRaises(launcher.LaunchRejected):
                launcher.verify_database({
                    "PERSISTGUARD_DATABASE_URL":
                        "postgresql+psycopg://other:synthetic@127.0.0.1:5432/other"
                })

            connect.assert_not_called()

    def test_launch11_remote_database_rejected(self):
        with patch.object(launcher.psycopg, "connect") as connect:
            with self.assertRaises(launcher.LaunchRejected):
                launcher.verify_database({
                    "PERSISTGUARD_DATABASE_URL":
                        "postgresql+psycopg://persistguard_stageb_candidate:synthetic@192.0.2.1:5432/persistguard_stageb_candidate"
                })

            connect.assert_not_called()

    def database_fixture(self):
        database = launcher.CANDIDATE_DATABASE
        user = launcher.CANDIDATE_DB_USER
        settings = {
            "PERSISTGUARD_DATABASE_URL":
                f"postgresql+psycopg://{user}:synthetic@127.0.0.1:{launcher.CANDIDATE_DB_PORT}/{database}"
        }

        connect = MagicMock()
        connection = connect.return_value.__enter__.return_value
        cursor = connection.cursor.return_value.__enter__.return_value

        cursor.fetchone.side_effect = [
            (database, user, user, "on", "127.0.0.1", launcher.CANDIDATE_DB_PORT),
            (False, False, False, False, False),
            (user,),
        ]

        cursor.fetchall.side_effect = [
            [],
            [(launcher.EXPECTED_REVISION,)],
        ]

        return settings, connect, connection, cursor

    def test_launch12_database_preflight_read_only(self):
        settings, connect, connection, _ = self.database_fixture()

        with patch.object(launcher.psycopg, "connect", connect):
            launcher.verify_database(settings)

        self.assertIn(
            "default_transaction_read_only=on",
            connect.call_args.kwargs["options"],
        )

        connection.rollback.assert_called_once()

    def test_launch13_wrong_schema_rejected(self):
        settings, connect, _, cursor = self.database_fixture()

        cursor.fetchall.side_effect = [[], [("wrong",)]]

        with patch.object(launcher.psycopg, "connect", connect):
            with self.assertRaises(launcher.LaunchRejected):
                launcher.verify_database(settings)

    def test_launch14_privileged_role_rejected(self):
        settings, connect, _, cursor = self.database_fixture()

        name = launcher.CANDIDATE_DATABASE

        cursor.fetchone.side_effect = [
            (name, name, name, "on", "127.0.0.1", 5432),
            (True, False, False, False, False, False),
        ]

        with patch.object(launcher.psycopg, "connect", connect):
            with self.assertRaises(launcher.LaunchRejected):
                launcher.verify_database(settings)

    def test_launch15_default_inherit_role_without_memberships_is_accepted(self):
        settings, connect, _, cursor = self.database_fixture()
        cursor.fetchone.side_effect = [
            (launcher.CANDIDATE_DATABASE, launcher.CANDIDATE_DB_USER,
             launcher.CANDIDATE_DB_USER, "on", "127.0.0.1",
             launcher.CANDIDATE_DB_PORT),
            (False, False, False, False, False),
            (launcher.CANDIDATE_DB_USER,),
        ]
        cursor.fetchall.side_effect = [
            [],
            [(launcher.EXPECTED_REVISION,)],
        ]

        with patch.object(launcher.psycopg, "connect", connect):
            launcher.verify_database(settings)

    def test_launch16_role_with_membership_is_rejected(self):
        settings, connect, _, cursor = self.database_fixture()
        cursor.fetchone.side_effect = [
            (launcher.CANDIDATE_DATABASE, launcher.CANDIDATE_DB_USER,
             launcher.CANDIDATE_DB_USER, "on", "127.0.0.1",
             launcher.CANDIDATE_DB_PORT),
            (False, False, False, False, False),
            (launcher.CANDIDATE_DB_USER,),
        ]
        cursor.fetchall.side_effect = [
            [("unexpected-role-membership",)],
        ]

        with patch.object(launcher.psycopg, "connect", connect):
            with self.assertRaises(launcher.LaunchRejected):
                launcher.verify_database(settings)

    def test_launch17_exclusive_listener_configuration(self):
        listener = MagicMock()

        with patch.object(
            launcher.socket,
            "socket",
            return_value=listener,
        ):
            result = launcher.reserve_listener()

        self.assertIs(result, listener)

        listener.setsockopt.assert_called_once_with(
            socket.SOL_SOCKET,
            socket.SO_EXCLUSIVEADDRUSE,
            1,
        )

        listener.bind.assert_called_once_with(
            ("127.0.0.1", 18000)
        )

    def test_launch16_listener_failure_closes_socket(self):
        listener = MagicMock()
        listener.bind.side_effect = OSError("fixture")

        with patch.object(
            launcher.socket,
            "socket",
            return_value=listener,
        ):
            with self.assertRaises(OSError):
                launcher.reserve_listener()

        listener.close.assert_called_once()

    def test_launch17_cli_requires_candidate_flag(self):
        with patch.object(launcher.getpass, "getpass") as prompt:
            with self.assertRaises(SystemExit) as error:
                launcher.main(["--run"])

        self.assertEqual(error.exception.code, 2)
        prompt.assert_not_called()

    def test_launch18_cli_requires_run_flag(self):
        with patch.object(launcher.getpass, "getpass") as prompt:
            with self.assertRaises(SystemExit) as error:
                launcher.main(["--candidate-only"])

        self.assertEqual(error.exception.code, 2)
        prompt.assert_not_called()

    def test_launch19_cli_rejects_password_argument(self):
        with patch.object(launcher.getpass, "getpass") as prompt:
            with self.assertRaises(SystemExit) as error:
                launcher.main([
                    "--candidate-only",
                    "--run",
                    "--password",
                    "synthetic",
                ])

        self.assertEqual(error.exception.code, 2)
        prompt.assert_not_called()

    def test_launch20_api_not_imported(self):
        self.assertNotIn("persistguard.api", sys.modules)



    def test_launch21_failure_diagnostic_reports_stage_without_exception_text(self):
        error = launcher.LaunchRejected(
            "Candidate storage permissions rejected",
            diagnostic="ACE mismatch: path=locks; identity=S-1-5-18",
        )
        diagnostic = launcher.failure_diagnostic("verify_storage_permissions", error)
        self.assertEqual(
            diagnostic,
            '{"component":"candidate_launcher","event":"launch_failed","stage":"verify_storage_permissions","error_type":"LaunchRejected","detail":"ACE mismatch: path=locks; identity=S-1-5-18"}',
        )
        self.assertNotIn("password", diagnostic)
        self.assertNotIn("secret", diagnostic)


class CandidateAclRuntimeTests(unittest.TestCase):

    def test_acl21_explicit_powershell7_executable(self):
        result = MagicMock(returncode=0)

        with patch.object(
            launcher.Path,
            "is_file",
            return_value=True,
        ):
            with patch.object(
                launcher.subprocess,
                "run",
                return_value=result,
            ) as run:
                launcher.verify_storage_permissions(
                    launcher.Path(r"C:\\synthetic")
                )

        command = run.call_args.args[0]

        self.assertEqual(
            command[0],
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        )

        self.assertIn("-NoProfile", command)
        self.assertIn("-NonInteractive", command)

        self.assertFalse(run.call_args.kwargs["shell"])

    def test_acl22_missing_executable_rejected(self):
        with patch.object(
            launcher.Path,
            "is_file",
            return_value=False,
        ):
            with patch.object(
                launcher.subprocess,
                "run",
            ) as run:
                with self.assertRaises(launcher.LaunchRejected):
                    launcher.verify_storage_permissions(
                        launcher.Path(r"C:\\synthetic")
                    )

        run.assert_not_called()

    def test_acl23_native_rejection_remains_fail_closed(self):
        with patch.object(
            launcher.Path,
            "is_file",
            return_value=True,
        ):
            with patch.object(
                launcher.subprocess,
                "run",
                return_value=MagicMock(returncode=1),
            ):
                with self.assertRaises(launcher.LaunchRejected):
                    launcher.verify_storage_permissions(
                        launcher.Path(r"C:\\synthetic")
                    )

    def test_acl24_subprocess_environment_allowlist(self):
        poisoned = {
            "SystemRoot": r"C:\\Windows",
            "LOCALAPPDATA": r"C:\\synthetic",
            "PERSISTGUARD_DATABASE_URL": "synthetic-secret",
            "PGPASSWORD": "synthetic-secret",
            "DATABASE_URL": "synthetic-secret",
            "UNRELATED_API_TOKEN": "synthetic-secret",
            "PSModulePath": "synthetic-untrusted-module",
            "PATH": "synthetic-untrusted-path",
        }

        with patch.dict(os.environ, poisoned, clear=True):
            with patch.object(
                launcher.Path,
                "is_file",
                return_value=True,
            ):
                with patch.object(
                    launcher.subprocess,
                    "run",
                    return_value=MagicMock(returncode=0),
                ) as run:
                    launcher.verify_storage_permissions(
                        launcher.Path(r"C:\\synthetic")
                    )

        child = run.call_args.kwargs["env"]

        self.assertEqual(
            {name.upper() for name in child},
            {
                "SYSTEMROOT",
                "LOCALAPPDATA",
                "PG_CANDIDATE_ACL_ROOT",
            },
        )

        self.assertNotIn(
            "synthetic-secret",
            child.values(),
        )

    def test_acl25_only_runtime_sensitive_directories_are_scoped(self):
        self.assertIn("$protectedRoots = @('auth', 'keys', 'locks', 'evidence')", launcher.ACL_SCRIPT)
        self.assertIn("foreach ($relative in $protectedRoots)", launcher.ACL_SCRIPT)

    def test_acl26_explicit_security_module_loading(self):
        self.assertIn(
            "Import-Module Microsoft.PowerShell.Security -ErrorAction Stop",
            launcher.ACL_SCRIPT,
        )

        self.assertIn(
            "$PSVersionTable.PSVersion.Major -ne 7",
            launcher.ACL_SCRIPT,
        )

    def test_acl27_elevated_supervisor_file_owners_are_narrowly_accepted(self):
        self.assertIn(
            "$isSupervisorFile = $path -in @((Join-Path $root 'locks\\candidate-api.lock'), (Join-Path $root 'locks\\candidate-api.recovery'))",
            launcher.ACL_SCRIPT,
        )
        self.assertIn(
            "$ownerAllowed = $owner -eq $sid -or ($isSupervisorFile -and $owner -eq 'S-1-5-32-544')",
            launcher.ACL_SCRIPT,
        )
        self.assertIn("-not $ownerAllowed", launcher.ACL_SCRIPT)

    def test_acl26_bounded_subprocess_timeout(self):
        with patch.object(
            launcher.Path,
            "is_file",
            return_value=True,
        ):
            with patch.object(
                launcher.subprocess,
                "run",
                side_effect=launcher.subprocess.TimeoutExpired(
                    cmd="synthetic",
                    timeout=30,
                ),
            ) as run:
                with self.assertRaises(
                    launcher.subprocess.TimeoutExpired
                ):
                    launcher.verify_storage_permissions(
                        launcher.Path(r"C:\\synthetic")
                    )

        self.assertEqual(
            run.call_args.kwargs["timeout"],
            30,
        )


class CandidateDatabaseAddressTests(unittest.TestCase):

    def test_db27_server_address_uses_host_function(self):
        import inspect

        source = inspect.getsource(
            launcher.verify_database
        )

        self.assertIn(
            "host(inet_server_addr())",
            source,
        )

    def test_db28_legacy_cidr_cast_removed(self):
        import inspect

        source = inspect.getsource(
            launcher.verify_database
        )

        self.assertNotIn(
            "inet_server_addr()::text",
            source,
        )

if __name__ == "__main__":
    unittest.main()
