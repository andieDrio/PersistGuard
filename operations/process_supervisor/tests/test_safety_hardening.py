"""Permanent supervisor safety hardening regressions."""

import ipaddress
import tempfile
import unittest
from pathlib import Path

from operations.process_supervisor.component import (
    validate_component,
)
from operations.process_supervisor.health_probe import (
    HttpReadinessProbe,
)
from operations.process_supervisor.recovery_guard import (
    RecoveryGuard,
)
from operations.process_supervisor.singleton import (
    SupervisorLock,
)


class SafetyHardeningTests(unittest.TestCase):

    def test_reserved_component_names_rejected(self):
        names = [
            "con", "prn", "aux", "nul",
            *(f"com{i}" for i in range(1, 10)),
            *(f"lpt{i}" for i in range(1, 10)),
        ]

        for name in names:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    validate_component(name)

    def test_valid_component_names_preserved(self):
        for name in (
            "api", "gateway", "candidate-api",
            "candidate_gateway", "com10", "lpt10",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    validate_component(name),
                    name,
                )

    def test_lock_rejects_reserved_component(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                SupervisorLock(directory, "nul")

            self.assertEqual(
                list(Path(directory).iterdir()), []
            )

    def test_recovery_rejects_reserved_component(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                RecoveryGuard(directory, "con")

            self.assertEqual(
                list(Path(directory).iterdir()), []
            )

    def test_nontextual_loopback_rejected(self):
        values = (
            2130706433,
            b"\x7f\x00\x00\x01",
            ipaddress.ip_address("127.0.0.1"),
            True,
            None,
        )

        for value in values:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    HttpReadinessProbe(value, 8000)

    def test_ipv4_loopback_remains_supported(self):
        probe = HttpReadinessProbe(
            "127.0.0.1", 8000
        )
        self.assertEqual(probe.host, "127.0.0.1")

    def test_ipv6_loopback_remains_supported(self):
        probe = HttpReadinessProbe("::1", 8000)
        self.assertEqual(probe.host, "::1")


if __name__ == "__main__":
    unittest.main()
