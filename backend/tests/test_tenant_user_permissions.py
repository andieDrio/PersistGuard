import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from cryptography.fernet import Fernet
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from persistguard.auth import VerifiedIdentity, linked_account
from persistguard.browser_sessions import BrowserSessions
from persistguard.management import (
    UserCreate,
    UserUpdate,
    authorize_managed_user,
    authorize_user_management,
    create_managed_user,
    list_managed_users,
    manageable_user_roles,
    update_managed_user,
)
from persistguard.models import Organization, User


class TenantUserPermissionTests(unittest.TestCase):
    def setUp(self):
        self.tenant_a = uuid4()
        self.tenant_b = uuid4()
        self.tenant_admin = SimpleNamespace(
            user_id=uuid4(),
            organization_id=self.tenant_a,
            role="admin",
            organization_active=True,
            platform_admin=False,
        )
        self.platform_admin = SimpleNamespace(
            user_id=uuid4(),
            organization_id=self.tenant_a,
            role="admin",
            organization_active=True,
            platform_admin=True,
        )
        self.analyst = SimpleNamespace(
            organization_id=self.tenant_a, role="analyst", platform_admin=False
        )
        self.viewer = SimpleNamespace(
            organization_id=self.tenant_a, role="viewer", platform_admin=False
        )
        self.other_tenant_admin = SimpleNamespace(
            organization_id=self.tenant_a, role="admin", platform_admin=False
        )
        self.session = SimpleNamespace(
            get=lambda model, key: SimpleNamespace(id=key, status="active")
        )

    @patch("persistguard.management.platform_allowed", return_value=False)
    def test_tenant_admin_can_manage_only_own_tenant(self, _platform):
        self.assertFalse(
            authorize_user_management(self.tenant_admin, self.tenant_a, self.session)
        )
        with (
            patch("persistguard.management.commit_audit_event"),
            self.assertRaises(HTTPException) as caught,
        ):
            authorize_user_management(self.tenant_admin, self.tenant_b, self.session)
        self.assertEqual(caught.exception.status_code, 403)

    @patch("persistguard.management.platform_allowed", return_value=False)
    def test_tenant_admin_can_assign_only_analyst_and_viewer(self, _platform):
        self.assertEqual(
            manageable_user_roles(self.tenant_admin, object()), ("analyst", "viewer")
        )

    @patch("persistguard.management.platform_allowed", return_value=False)
    def test_tenant_admin_cannot_manage_tenant_admin_or_platform_admin_accounts(
        self, _platform
    ):
        self.assertFalse(
            authorize_managed_user(
                self.tenant_admin, self.analyst, self.tenant_a, self.session
            )
        )
        self.assertFalse(
            authorize_managed_user(
                self.tenant_admin, self.viewer, self.tenant_a, self.session
            )
        )
        for target in (
            self.other_tenant_admin,
            SimpleNamespace(
                organization_id=self.tenant_a, role="admin", platform_admin=True
            ),
        ):
            with (
                self.subTest(target=target.role),
                patch("persistguard.management.commit_audit_event"),
                self.assertRaises(HTTPException) as caught,
            ):
                authorize_managed_user(
                    self.tenant_admin, target, self.tenant_a, self.session
                )
            self.assertEqual(caught.exception.status_code, 403)

    @patch("persistguard.management.platform_allowed", return_value=True)
    def test_platform_admin_can_manage_any_tenant_but_cannot_grant_platform_role_through_tenant_user_api(
        self, _platform
    ):
        self.assertTrue(
            authorize_user_management(self.platform_admin, self.tenant_b, self.session)
        )
        self.assertEqual(
            manageable_user_roles(self.platform_admin, object()),
            ("admin", "analyst", "viewer"),
        )
        target = SimpleNamespace(
            organization_id=self.tenant_b, role="admin", platform_admin=True
        )
        with (
            patch("persistguard.management.commit_audit_event"),
            self.assertRaises(HTTPException) as caught,
        ):
            authorize_managed_user(
                self.platform_admin, target, self.tenant_b, self.session
            )
        self.assertEqual(caught.exception.status_code, 403)

    @patch("persistguard.management.platform_allowed", return_value=False)
    def test_tenant_admin_cannot_manage_a_user_from_another_tenant_even_if_id_is_supplied(
        self, _platform
    ):
        foreign = SimpleNamespace(
            organization_id=self.tenant_b, role="analyst", platform_admin=False
        )
        with (
            patch("persistguard.management.commit_audit_event"),
            self.assertRaises(HTTPException) as caught,
        ):
            authorize_managed_user(
                self.tenant_admin, foreign, self.tenant_b, self.session
            )
        self.assertEqual(caught.exception.status_code, 403)


class TenantAccountApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = self.root / "session.key"
        self.key.write_bytes(Fernet.generate_key())
        self.engine = create_engine("sqlite+pysqlite:///:memory:")
        event.listen(
            self.engine,
            "connect",
            lambda connection, record: connection.create_collation(
                "C", lambda left, right: (left > right) - (left < right)
            ),
        )
        self.addCleanup(self.engine.dispose)
        Organization.__table__.create(self.engine)
        User.__table__.create(self.engine)
        with Session(self.engine) as session:
            self.tenant_a = Organization(name="Tenant A", tenant_code="PG-000001")
            self.tenant_b = Organization(name="Tenant B", tenant_code="PG-000002")
            session.add_all([self.tenant_a, self.tenant_b])
            session.flush()
            self.analyst_row = User(organization_id=self.tenant_a.id, email="analyst-a@example.test", role="analyst", platform_admin=False,
                                    identity_issuer="urn:test:a", identity_subject="analyst-a")
            self.viewer_row = User(organization_id=self.tenant_a.id, email="viewer-a@example.test", role="viewer", platform_admin=False,
                                   identity_issuer="urn:test:a", identity_subject="viewer-a")
            self.tenant_admin_row = User(
                organization_id=self.tenant_a.id,
                email="admin-a@example.test",
                role="admin",
                platform_admin=False,
                identity_issuer="urn:test:a",
                identity_subject="tenant-admin-a",
            )
            self.platform_row = User(
                organization_id=self.tenant_a.id,
                email="platform@example.test",
                role="admin",
                platform_admin=True,
                identity_issuer="urn:test:platform",
                identity_subject="platform",
            )
            session.add_all([self.analyst_row, self.viewer_row, self.tenant_admin_row, self.platform_row])
            session.commit()
            self.tenant_a_id, self.tenant_b_id = self.tenant_a.id, self.tenant_b.id
            self.tenant_admin_id, self.platform_id = (
                self.tenant_admin_row.id,
                self.platform_row.id,
            )
            self.analyst_id = self.analyst_row.id
        self.tenant_actor = SimpleNamespace(
            user_id=self.tenant_admin_id,
            organization_id=self.tenant_a_id,
            home_organization_id=self.tenant_a_id,
            role="admin",
            organization_active=True,
            platform_admin=False,
        )
        self.platform_actor = SimpleNamespace(
            user_id=self.platform_id,
            organization_id=self.tenant_a_id,
            home_organization_id=self.tenant_a_id,
            role="admin",
            organization_active=True,
            platform_admin=True,
        )
        self.env = patch.dict(
            os.environ,
            {
                "PERSISTGUARD_AUTH_DIRECTORY": str(self.root / "auth"),
                "PERSISTGUARD_SESSION_KEY_FILE": str(self.key),
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_tenant_admin_can_create_and_update_only_analyst_viewer_in_own_tenant(self):
        payload = UserCreate(
            username="analyst.a",
            email="analyst-new@example.test",
            display_name="Analyst A",
            role="analyst",
            password="Correct-Horse-2026!",
        )
        with Session(self.engine) as session:
            with patch(
                "persistguard.management.commit_audit_event",
                side_effect=lambda *args, **kwargs: session.commit(),
            ):
                created = create_managed_user(payload, self.tenant_actor, session)
            self.assertEqual(created["tenant_id"], str(self.tenant_a_id))
            self.assertEqual(created["role"], "analyst")
            self.assertNotIn("Correct-Horse-2026!", str(created))
            store = BrowserSessions.configured()
            credential = store.credential("analyst.a")
            self.assertEqual(credential["user_id"], created["id"])
            self.assertEqual(
                credential["issuer"], f"urn:persistguard:local:{self.tenant_a_id}"
            )
            with patch(
                "persistguard.management.commit_audit_event",
                side_effect=lambda *args, **kwargs: session.commit(),
            ):
                updated = update_managed_user(
                    __import__("uuid").UUID(created["id"]),
                    UserUpdate(revision=1, role="viewer"),
                    self.tenant_actor,
                    session,
                )
            self.assertEqual(updated["role"], "viewer")
            self.assertEqual(
                len(list_managed_users(self.tenant_actor, session)["users"]), 3
            )

    def test_tenant_admin_cannot_create_admin_or_target_another_tenant(self):
        with Session(self.engine) as session:
            admin_payload = UserCreate(
                username="bad.admin",
                email="bad-admin@example.test",
                display_name="Bad Admin",
                role="admin",
                password="Correct-Horse-2026!",
            )
            with (
                patch("persistguard.management.commit_audit_event"),
                self.assertRaises(HTTPException) as caught,
            ):
                create_managed_user(admin_payload, self.tenant_actor, session)
            self.assertEqual(caught.exception.status_code, 403)
            foreign_payload = UserCreate(
                tenant_id=self.tenant_b_id,
                username="foreign.viewer",
                email="foreign@example.test",
                display_name="Foreign Viewer",
                role="viewer",
                password="Correct-Horse-2026!",
            )
            with (
                patch("persistguard.management.commit_audit_event"),
                self.assertRaises(HTTPException) as caught,
            ):
                create_managed_user(foreign_payload, self.tenant_actor, session)
            self.assertEqual(caught.exception.status_code, 403)

    def test_platform_admin_can_create_tenant_admin_but_cannot_grant_platform_flag(
        self,
    ):
        payload = UserCreate(
            tenant_id=self.tenant_b_id,
            username="tenant-b-admin",
            email="admin-b@example.test",
            display_name="Tenant B Admin",
            role="admin",
            password="Correct-Horse-2026!",
        )
        with Session(self.engine) as session:
            with patch(
                "persistguard.management.commit_audit_event",
                side_effect=lambda *args, **kwargs: session.commit(),
            ):
                created = create_managed_user(payload, self.platform_actor, session)
            self.assertEqual(created["role"], "admin")
            self.assertFalse(created["platform_admin"])
            self.assertEqual(created["tenant_id"], str(self.tenant_b_id))
            self.assertNotIn("Correct-Horse-2026!", str(created))
            all_accounts = list_managed_users(self.platform_actor, session)["users"]
            self.assertIn(str(self.tenant_a_id), {row["tenant_id"] for row in all_accounts})
            self.assertIn(str(self.tenant_b_id), {row["tenant_id"] for row in all_accounts})
            with self.assertRaises(ValidationError):
                UserCreate(
                    tenant_id=self.tenant_b_id,
                    username="bad.platform",
                    email="bad-platform@example.test",
                    display_name="Bad Platform",
                    role="admin",
                    password="Correct-Horse-2026!",
                    platform_admin=True,
                )

    def test_user_update_schema_accepts_account_activation_state(self):
        payload = UserUpdate(revision=1, role="analyst", is_active=False)
        self.assertFalse(payload.is_active)

    def test_deactivated_account_cannot_reuse_existing_authenticated_identity(self):
        with Session(self.engine) as session:
            account = session.get(User, self.tenant_admin_id)
            account.is_active = False
            session.commit()
            identity = VerifiedIdentity("urn:test:a", "tenant-admin-a", account.id, issued_at=1)
            with self.assertRaises(HTTPException) as caught:
                linked_account(identity, session, None)
            self.assertEqual(caught.exception.status_code, 403)

    def test_reactivated_account_does_not_restore_pre_deactivation_session(self):
        from datetime import UTC, datetime
        with Session(self.engine) as session:
            account = session.get(User, self.tenant_admin_id)
            account.is_active = True
            account.auth_changed_at = datetime.now(UTC)
            session.commit()
            identity = VerifiedIdentity("urn:test:a", "tenant-admin-a", account.id, issued_at=1)
            with self.assertRaises(HTTPException) as caught:
                linked_account(identity, session, None)
            self.assertEqual(caught.exception.status_code, 403)

    def test_user_listing_exposes_account_activation_state(self):
        with Session(self.engine) as session:
            result = list_managed_users(self.tenant_actor, session)
            self.assertIn("is_active", result["users"][0])
            self.assertTrue(result["users"][0]["is_active"])

    def test_tenant_admin_can_deactivate_and_reactivate_analyst_without_restoring_old_session(self):
        with Session(self.engine) as session:
            account = session.get(User, self.analyst_id)
            old_identity = VerifiedIdentity("urn:test:a", "analyst-a", account.id, issued_at=1)
            with patch("persistguard.management.commit_audit_event", side_effect=lambda *args, **kwargs: session.commit()):
                deactivated = update_managed_user(account.id, UserUpdate(revision=1, role="analyst", is_active=False), self.tenant_actor, session)
            self.assertFalse(deactivated["is_active"])
            with self.assertRaises(HTTPException):
                linked_account(old_identity, session, None)
            with patch("persistguard.management.commit_audit_event", side_effect=lambda *args, **kwargs: session.commit()):
                reactivated = update_managed_user(account.id, UserUpdate(revision=2, role="analyst", is_active=True), self.tenant_actor, session)
            self.assertTrue(reactivated["is_active"])
            with self.assertRaises(HTTPException):
                linked_account(old_identity, session, None)

    def test_user_cannot_deactivate_own_account(self):
        with Session(self.engine) as session, patch("persistguard.management.commit_audit_event"):
            with self.assertRaises(HTTPException) as caught:
                update_managed_user(self.tenant_admin_id, UserUpdate(revision=1, role="admin", is_active=False), self.tenant_actor, session)
            self.assertEqual(caught.exception.status_code, 409)

    def test_tenant_admin_user_listing_rejects_foreign_tenant_filter(self):
        with (
            Session(self.engine) as session,
            patch("persistguard.management.commit_audit_event"),
        ):
            with self.assertRaises(HTTPException) as caught:
                list_managed_users(self.tenant_actor, session, self.tenant_b_id)
            self.assertEqual(caught.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
