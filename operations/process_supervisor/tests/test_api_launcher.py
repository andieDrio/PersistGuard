"""Permanent candidate API configuration regressions."""

import unittest

from unittest.mock import patch

from operations.process_supervisor.api_launcher import (
    build_api_config,
)


class ApiLauncherTests(unittest.TestCase):

    def config(self, port=18081):
        return build_api_config(
            port=port,
            candidate_only=True,
        )

    def test_explicit_candidate_authorization(self):
        for value in (False, None, 1, "true"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    build_api_config(
                        port=18081,
                        candidate_only=value,
                    )

    def test_windows_platform_required(self):
        with patch(
            "operations.process_supervisor.api_launcher.os.name",
            "posix",
        ):
            with self.assertRaises(RuntimeError):
                self.config()

    def test_invalid_ports_rejected(self):
        for port in (
            0, -1, 80, 1023, 65536,
            True, "18081", None, 18081.5,
        ):
            with self.subTest(port=port):
                with self.assertRaises(ValueError):
                    self.config(port)

    def test_application_entry_point(self):
        self.assertEqual(
            self.config().app,
            "persistguard.api:app",
        )

    def test_loopback_only(self):
        self.assertEqual(
            self.config().host,
            "127.0.0.1",
        )

    def test_candidate_port_preserved(self):
        self.assertEqual(
            self.config(18082).port,
            18082,
        )

    def test_single_worker(self):
        self.assertEqual(
            self.config().workers,
            1,
        )

    def test_reload_disabled(self):
        self.assertFalse(
            self.config().reload
        )

    def test_lifespan_enabled(self):
        self.assertEqual(
            self.config().lifespan,
            "on",
        )

    def test_no_forced_request_timeout(self):
        self.assertIsNone(
            self.config().timeout_graceful_shutdown
        )

    def test_proxy_headers_disabled(self):
        self.assertFalse(
            self.config().proxy_headers
        )

    def test_access_log_disabled(self):
        self.assertFalse(
            self.config().access_log
        )

    def test_configuration_does_not_load_app(self):
        self.assertFalse(
            self.config().loaded
        )


if __name__ == "__main__":
    unittest.main()
