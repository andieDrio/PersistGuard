import unittest
from types import SimpleNamespace

from persistguard.management import can_manage_integrations


class IntegrationNavigationCapabilityTests(unittest.TestCase):
    def test_only_active_tenant_administrators_can_open_integration_settings(self):
        for role in ("analyst", "viewer"):
            with self.subTest(role=role):
                actor = SimpleNamespace(role=role, organization_active=True)
                self.assertFalse(can_manage_integrations(actor))

        self.assertTrue(can_manage_integrations(SimpleNamespace(role="admin", organization_active=True)))
        self.assertFalse(can_manage_integrations(SimpleNamespace(role="admin", organization_active=False)))
