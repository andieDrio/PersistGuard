"""Permanent tests for the isolated candidate environment builder."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy.engine import make_url

from operations.process_supervisor import candidate_environment as env
from operations.process_supervisor import candidate_launcher


class CandidateEnvironmentTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.base = Path(self.temp.name)

        self.root = (
            self.base / "PersistGuard" / "StageB-Candidate-20261201-0922"
        )

        for name in (
            "auth/credentials",
            "auth/sessions",
            "keys",
            "locks",
            "logs",
            "evidence",
        ):
            (self.root / name).mkdir(
                parents=True,
                exist_ok=True,
            )

        for name in (
            "session.key",
            "jwt-signing-public.pem",
            "jwt-signing-private.pem",
        ):
            (self.root / "keys" / name).write_bytes(
                b"synthetic-test-fixture"
            )

        self.environment = patch.dict(
            os.environ,
            {"LOCALAPPDATA": str(self.base)},
        )

        self.environment.start()
        self.addCleanup(self.environment.stop)

        self.password = "Synthetic-Test-Password-Only"

    def build(self, password=None):
        return env.build_candidate_environment(
            database_password=(
                self.password
                if password is None
                else password
            ),
            candidate_only=True,
        )

    def test_env01_explicit_authorization_required(self):
        with self.assertRaises(env.CandidateConfigurationError):
            env.build_candidate_environment(
                database_password=self.password
            )

    def test_env02_non_boolean_authorization_rejected(self):
        for value in (1, "true", "yes", None, False):
            with self.subTest(value=value):
                with self.assertRaises(
                    env.CandidateConfigurationError
                ):
                    env.build_candidate_environment(
                        database_password=self.password,
                        candidate_only=value,
                    )

    def test_env03_empty_password_rejected(self):
        with self.assertRaises(env.CandidateConfigurationError):
            self.build("")

    def test_env04_invalid_password_type_rejected(self):
        for value in (123, True, b"password", [], None):
            with self.subTest(value_type=type(value)):
                with self.assertRaises(
                    env.CandidateConfigurationError
                ):
                    env.build_candidate_environment(
                        database_password=value,
                        candidate_only=True,
                    )

    def test_env05_null_character_rejected(self):
        with self.assertRaises(env.CandidateConfigurationError):
            self.build("invalid\x00password")

    def test_env06_oversized_password_rejected(self):
        with self.assertRaises(env.CandidateConfigurationError):
            self.build("x" * 4097)

    def test_env07_pgpass_reader_selects_only_the_fixed_candidate_identity(self):
        private = self.root / "database" / "private"
        private.mkdir(parents=True, exist_ok=True)
        password = "SyntheticPassword-123"
        (private / "app.pgpass").write_text(
            f"127.0.0.1:55432:*:persistguard_stageb_app:{password}\n",
            encoding="utf-8",
        )
        self.assertEqual(
            env.read_candidate_database_password(self.root),
            password,
        )

    def test_env08_pgpass_reader_rejects_wrong_database_identity(self):
        private = self.root / "database" / "private"
        private.mkdir(parents=True, exist_ok=True)
        (private / "app.pgpass").write_text(
            "127.0.0.1:55432:*:wrong_role:synthetic\n",
            encoding="utf-8",
        )
        with self.assertRaises(env.CandidateConfigurationError):
            env.read_candidate_database_password(self.root)

    def test_env09_pgpass_reader_rejects_multiple_matching_entries(self):
        private = self.root / "database" / "private"
        private.mkdir(parents=True, exist_ok=True)
        content = (
            "127.0.0.1:55432:*:persistguard_stageb_app:first\n"
            "127.0.0.1:55432:*:persistguard_stageb_app:second\n"
        )
        (private / "app.pgpass").write_text(content, encoding="utf-8")
        with self.assertRaises(env.CandidateConfigurationError):
            env.read_candidate_database_password(self.root)

    def test_env10_pgpass_reader_rejects_null_character_password(self):
        private = self.root / "database" / "private"
        private.mkdir(parents=True, exist_ok=True)
        (private / "app.pgpass").write_text(
            "127.0.0.1:55432:*:persistguard_stageb_app:bad\x00password\n",
            encoding="utf-8",
        )
        with self.assertRaises(env.CandidateConfigurationError):
            env.read_candidate_database_password(self.root)

    def test_env11_fixed_candidate_database_identity(self):
        settings = self.build()

        url = make_url(
            settings["PERSISTGUARD_DATABASE_URL"]
        )

        self.assertEqual(url.drivername, "postgresql+psycopg")
        self.assertEqual(url.host, "127.0.0.1")
        self.assertEqual(url.port, 55432)
        self.assertEqual(
            url.database,
            "persistguard_stageb_20261201",
        )
        self.assertEqual(
            url.username,
            "persistguard_stageb_app",
        )

        self.assertEqual(
            dict(url.query),
            {
                "sslmode": "disable",
                "gssencmode": "disable",
                "connect_timeout": "5",
            },
        )

        self.assertNotIn(
            "PERSISTGUARD_TEST_DATABASE_URL",
            settings,
        )

    def test_env08_special_character_password_encoding(self):
        password = "Synthetic:@/%?# +&=Password"

        settings = self.build(password)

        url = make_url(
            settings["PERSISTGUARD_DATABASE_URL"]
        )

        self.assertTrue(
            url.password == password,
            "Password URL round-trip failed",
        )

        self.assertEqual(url.host, "127.0.0.1")

        self.assertEqual(
            url.database,
            "persistguard_stageb_20261201",
        )

    def test_env09_dedicated_authentication_paths(self):
        settings = self.build()

        self.assertEqual(
            settings["PERSISTGUARD_AUTH_DIRECTORY"],
            str(self.root / "auth"),
        )

        self.assertEqual(
            settings["PERSISTGUARD_SESSION_KEY_FILE"],
            str(self.root / "keys" / "session.key"),
        )

        self.assertEqual(
            settings["PERSISTGUARD_SESSION_COOKIE_NAME"],
            "pg_browser_session_candidate",
        )

        self.assertEqual(
            settings["PERSISTGUARD_AUTH_PUBLIC_KEY_FILE"],
            str(
                self.root / "keys"
                / "jwt-signing-public.pem"
            ),
        )

        self.assertFalse(
            any(
                "jwt-signing-private.pem" in value
                for value in settings.values()
            )
        )

    def test_env10_fixed_jwt_identity(self):
        settings = self.build()

        self.assertEqual(
            settings["PERSISTGUARD_AUTH_ISSUER"],
            "urn:persistguard:stageb:candidate",
        )

        self.assertEqual(
            settings["PERSISTGUARD_AUTH_AUDIENCE"],
            "persistguard-stageb-candidate",
        )

    def test_env11_loopback_only_origin(self):
        settings = self.build()

        self.assertEqual(
            settings["PERSISTGUARD_DASHBOARD_ORIGINS"],
            "http://127.0.0.1:3432",
        )

        self.assertEqual(
            settings["PERSISTGUARD_SESSION_INSECURE_LOOPBACK"],
            "true",
        )

        self.assertEqual(env.CANDIDATE_API_HOST, "127.0.0.1")
        self.assertEqual(env.CANDIDATE_API_PORT, 18000)

    def test_env12_database_timeout_configuration(self):
        settings = self.build()

        expected = {
            "PERSISTGUARD_DB_CONNECT_SECONDS": "5",
            "PERSISTGUARD_DB_POOL_SECONDS": "5",
            "PERSISTGUARD_DB_LOCK_MS": "5000",
            "PERSISTGUARD_DB_STATEMENT_MS": "15000",
        }

        for name, value in expected.items():
            self.assertEqual(settings[name], value)

    def test_env13_readiness_and_shutdown_configuration(self):
        settings = self.build()

        expected = {
            "PERSISTGUARD_READY_MS": "5000",
            "PERSISTGUARD_READY_CACHE_SECONDS": "2",
            "PERSISTGUARD_WORKER_STALE_SECONDS": "600",
            "PERSISTGUARD_SHUTDOWN_WARNING_SECONDS": "30",
        }

        for name, value in expected.items():
            self.assertEqual(settings[name], value)

    def test_env14_missing_directory_rejected(self):
        (self.root / "evidence").rmdir()

        with self.assertRaises(env.CandidateConfigurationError):
            self.build()

    def test_env15_missing_key_rejected(self):
        (self.root / "keys" / "session.key").unlink()

        with self.assertRaises(env.CandidateConfigurationError):
            self.build()

    def test_env16_empty_key_rejected(self):
        (self.root / "keys" / "session.key").write_bytes(b"")

        with self.assertRaises(env.CandidateConfigurationError):
            self.build()

    def test_env17_oversized_key_rejected(self):
        (self.root / "keys" / "session.key").write_bytes(
            b"x" * 16385
        )

        with self.assertRaises(env.CandidateConfigurationError):
            self.build()

    def test_env18_incorrect_path_type_rejected(self):
        path = self.root / "keys" / "session.key"

        path.unlink()
        path.mkdir()

        with self.assertRaises(env.CandidateConfigurationError):
            self.build()

    def test_env19_process_environment_unchanged(self):
        before = dict(os.environ)

        settings = self.build()

        self.assertTrue(
            dict(os.environ) == before,
            "Process environment was modified",
        )

        self.assertEqual(len(settings), 17)

    def test_env20_non_windows_platform_rejected(self):
        with patch.object(env.os, "name", "posix"):
            with self.assertRaises(
                env.CandidateConfigurationError
            ):
                self.build()

    def test_env21_candidate_schema_revision_matches_repository_head(self):
        self.assertEqual(candidate_launcher.EXPECTED_REVISION, "0029_alert_assignment_evidence")


if __name__ == "__main__":
    unittest.main()
