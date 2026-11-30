"""Bounded loopback readiness probe regression."""

import threading
import time
import unittest

from http.server import (
    BaseHTTPRequestHandler,
    ThreadingHTTPServer,
)
from unittest.mock import Mock, patch

from operations.process_supervisor.health_probe import (
    HttpReadinessProbe,
)


class FixtureHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        self.server.requests.append(self.path)

        if self.server.delay:
            time.sleep(self.server.delay)

        try:
            self.send_response(self.server.status)

            if self.server.status == 302:
                self.send_header(
                    "Location", "/redirected"
                )

            self.send_header(
                "Content-Type", "application/json"
            )

            self.send_header(
                "Content-Length",
                str(len(self.server.body)),
            )

            self.end_headers()
            self.wfile.write(self.server.body)

        except OSError:
            pass

    def log_message(self, *args):
        pass


class HealthProbeTests(unittest.TestCase):

    def setUp(self):
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            FixtureHandler,
        )

        self.server.status = 200
        self.server.body = b'{"status":"ready"}'
        self.server.delay = 0
        self.server.requests = []

        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.01},
            daemon=True,
        )

        self.thread.start()

        self.addCleanup(self.cleanup_server)

        self.process = Mock()
        self.process.poll.return_value = None

        self.probe = HttpReadinessProbe(
            "127.0.0.1",
            self.server.server_port,
        )

    def cleanup_server(self):
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()

    def test_ready_response(self):
        self.assertTrue(
            self.probe(self.process)
        )

        self.assertEqual(
            self.server.requests,
            ["/readyz"],
        )

    def test_not_ready_response(self):
        self.server.status = 503
        self.server.body = (
            b'{"status":"not_ready"}'
        )

        self.assertFalse(
            self.probe(self.process)
        )

    def test_http_200_without_readiness(self):
        self.server.body = (
            b'{"status":"not_ready"}'
        )

        self.assertFalse(
            self.probe(self.process)
        )

    def test_invalid_json(self):
        self.server.body = b"invalid"

        self.assertFalse(
            self.probe(self.process)
        )

    def test_non_object_json(self):
        self.server.body = b'["ready"]'

        self.assertFalse(
            self.probe(self.process)
        )

    def test_oversized_response(self):
        self.server.body = b"x" * 4097

        self.assertFalse(
            self.probe(self.process)
        )

    def test_redirect_rejected(self):
        self.server.status = 302

        self.assertFalse(
            self.probe(self.process)
        )

        self.assertEqual(
            self.server.requests,
            ["/readyz"],
        )

    def test_exited_process_not_probed(self):
        self.process.poll.return_value = 7

        self.assertFalse(
            self.probe(self.process)
        )

        self.assertEqual(
            self.server.requests, []
        )

    def test_exit_during_probe(self):
        self.process.poll.side_effect = [
            None, 7
        ]

        self.assertFalse(
            self.probe(self.process)
        )

    def test_non_loopback_rejected(self):
        for host in (
            "8.8.8.8",
            "192.168.1.10",
            "localhost",
            "example.com",
            "0.0.0.0",
        ):
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    HttpReadinessProbe(host, 8000)

    def test_invalid_port_rejected(self):
        for port in (
            0, -1, 65536, True, "8000"
        ):
            with self.subTest(port=port):
                with self.assertRaises(ValueError):
                    HttpReadinessProbe(
                        "127.0.0.1", port
                    )

    def test_invalid_timeout_rejected(self):
        for timeout in (
            0, -1, 3, True, float("nan")
        ):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    HttpReadinessProbe(
                        "127.0.0.1",
                        8000,
                        timeout=timeout,
                    )

    def test_bounded_slow_response(self):
        self.server.delay = 0.8
        self.probe.timeout = 0.1

        started = time.monotonic()

        self.assertFalse(
            self.probe(self.process)
        )

        elapsed = time.monotonic() - started

        self.assertLess(elapsed, 0.6)

        self.probe._pending.join(timeout=3)

    def test_single_flight_during_timeout(self):
        entered = threading.Event()
        release = threading.Event()

        self.probe.timeout = 0.1

        def slow_request():
            entered.set()
            release.wait(timeout=5)
            return True

        with patch.object(
            self.probe,
            "_request",
            side_effect=slow_request,
        ) as request:
            try:
                self.assertFalse(
                    self.probe(self.process)
                )

                self.assertTrue(entered.is_set())

                for _ in range(10):
                    self.assertFalse(
                        self.probe(self.process)
                    )

                request.assert_called_once()

            finally:
                release.set()
                self.probe._pending.join(timeout=5)

    def test_recovery_after_failed_probe(self):
        self.server.status = 503

        self.assertFalse(
            self.probe(self.process)
        )

        self.probe._pending.join(timeout=3)

        self.server.status = 200

        self.assertTrue(
            self.probe(self.process)
        )

    def test_probe_exception_contained(self):
        with patch.object(
            self.probe,
            "_request",
            side_effect=RuntimeError(
                "Synthetic private failure"
            ),
        ):
            self.assertFalse(
                self.probe(self.process)
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
