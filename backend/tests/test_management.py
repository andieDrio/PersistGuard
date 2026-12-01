import json
import os
import unittest
from datetime import datetime, timezone
from unittest.mock import patch
from uuid import UUID

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from persistguard.api import app
from persistguard.auth import VerifiedIdentity, database_session, verified_identity
from persistguard.models import (
    CaseRecord,
    CustomAPIIntegration,
    Endpoint,
    Indicator,
    Organization,
    ScanJob,
    User,
)
from persistguard.virustotal import master_key
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from test_startup_folders import SHORTCUT, entry, report
from test_virustotal import SecretFixture


@unittest.skipUnless(os.environ.get("PERSISTGUARD_TEST_DATABASE_URL"), "Requires migrated PostgreSQL")
class ManagementTests(SecretFixture):
    def test_endpoint_os_counts_are_tenant_scoped_and_server_is_distinct(self):
        with self.db() as session:
            endpoints = list(session.scalars(select(Endpoint).where(Endpoint.organization_id == self.orgs[1])))
            endpoints[0].os_family = "windows"
            session.add_all([
                Endpoint(organization_id=self.orgs[1], hostname="Mac", os_family="macos", status="approved"),
                Endpoint(organization_id=self.orgs[1], hostname="Linux", os_family="linux", status="approved"),
                Endpoint(organization_id=self.orgs[1], hostname="Windows Server", os_family="windows_server", status="approved"),
                Endpoint(organization_id=self.orgs[1], hostname="Android", os_family="android", status="approved"),
                Endpoint(organization_id=self.orgs[1], hostname="iOS", os_family="ios", status="approved"),
                Endpoint(organization_id=self.orgs[2], hostname="Foreign Linux", os_family="linux", status="approved"),
            ])
            session.flush()
            session.commit()
        self.subject = "admin-a"
        result = self.client.get("/api/workspace", params={"section": "endpoints"})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["os_counts"], {
            "windows": 1, "macos": 1, "linux": 1, "server": 1, "android": 1, "ios": 1
        })

    def test_tenant_category_and_server_created_metadata(self):
        created = self.client.post("/api/tenants", json={"name": "Public Agency", "category": "public"})
        self.assertEqual(created.status_code, 201, created.text)
        tenant = created.json()
        self.assertEqual(tenant["category"], "public")
        self.assertTrue(UUID(tenant["id"]))
        self.assertIsNotNone(tenant["created_at"])
        forged = self.client.post("/api/tenants", json={"id": str(UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")), "name": "Forged ID"})
        self.assertEqual(forged.status_code, 422)

    def test_tenant_groups_are_isolated_and_cannot_assign_foreign_endpoints(self):
        self.subject = "root"
        created = self.client.post(f"/api/tenants/{self.orgs[1]}/groups", json={"name": "Finance"})
        self.assertEqual(created.status_code, 201, created.text)
        group_id = created.json()["id"]
        self.assertEqual(self.client.get(f"/api/tenants/{self.orgs[2]}/groups").json()["groups"], [])
        foreign_endpoint = self.client.get("/api/workspace", params={"section": "endpoints", "tenant_id": str(self.orgs[2])}).json()["endpoints"][0]["id"]
        assigned = self.client.post(
            f"/api/tenants/{self.orgs[1]}/groups/{group_id}/endpoints",
            json={"endpoint_ids": [foreign_endpoint]},
        )
        self.assertEqual(assigned.status_code, 404)
        self.assertEqual(self.client.get(f"/api/tenants/{self.orgs[1]}/groups").json()["groups"][0]["endpoint_count"], 0)


    def test_endpoint_search_uses_reported_addresses_and_keeps_tenant_scope(self):
        with self.db() as session:
            endpoint = session.scalar(select(Endpoint).where(Endpoint.organization_id == self.orgs[1]))
            endpoint.ip_addresses = ["192.168.134.148", "2001:db8::148"]
            endpoint.mac_addresses = ["00:50:56:aa:bb:cc"]
            session.commit()
        self.subject = "admin-a"
        for term in ("Device 1", "192.168.134", "2001:db8", "00-50-56-AA-BB-CC", "005056aabbcc"):
            result = self.client.get("/api/workspace", params={"section":"endpoints", "endpoint_query":term})
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(len(result.json()["endpoints"]), 1, term)
        self.subject = "admin-b"
        self.assertEqual(self.client.get("/api/workspace?section=endpoints&endpoint_query=192.168.134.148").json()["endpoints"], [])
        self.subject = "root"
        self.assertEqual(len(self.client.get("/api/workspace?section=endpoints&all_tenants=true&endpoint_query=005056aabbcc").json()["endpoints"]), 1)

    def setUp(self):
        super().setUp()
        engine = create_engine(os.environ["PERSISTGUARD_TEST_DATABASE_URL"])
        self.addCleanup(engine.dispose)
        self.connection = engine.connect()
        self.addCleanup(self.connection.close)
        transaction = self.connection.begin()
        self.addCleanup(self.verify_fixture_rollback, transaction)
        self.subject = "root"
        with self.db() as session:
            self.baseline_org_ids = set(session.scalars(select(Organization.id)))
            self.baseline_endpoints = dict(session.execute(select(Endpoint.id, Organization.name).join(Organization, Organization.id == Endpoint.organization_id)).all())
            orgs = [Organization(name=name) for name in ("Operator", "Company A", "Company B")]
            users = [User(organization=orgs[org], email=f"{subject}@example.test", role=role,
                          platform_admin=subject == "root", identity_issuer="https://management.example.test", identity_subject=subject)
                     for org, subject, role in ((0,"root","admin"), (1,"admin-a","admin"), (1,"analyst-a","analyst"),
                                                (1,"viewer-a","viewer"), (2,"admin-b","admin"))]
            endpoints = [Endpoint(organization=orgs[index], hostname=f"Device {index}", os_family="windows", status="approved",
                                  last_seen=datetime.now(timezone.utc)) for index in (1, 2)]
            session.add_all(users + endpoints)
            session.flush()
            now = datetime.now(timezone.utc)
            job = ScanJob(organization_id=orgs[1].id, endpoint_id=endpoints[0].id, requested_by=users[1].id,
                          scan_type="persistence_full_scan", status="completed", finished_at=now,
                          result=report([entry(shortcut=SHORTCUT)]))
            session.add_all([job, CaseRecord(organization_id=orgs[1].id, title="Retained evidence")])
            session.flush()
            self.orgs, self.users = [org.id for org in orgs], {user.identity_subject: user.id for user in users}
            session.commit()
        def database():
            with self.db() as session:
                yield session
        previous = app.dependency_overrides.copy()
        self.addCleanup(lambda: (app.dependency_overrides.clear(), app.dependency_overrides.update(previous)))
        app.dependency_overrides.update({database_session: database,
            verified_identity: lambda: VerifiedIdentity("https://management.example.test", self.subject)})
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def verify_fixture_rollback(self, transaction):
        transaction.rollback()
        if hasattr(self, "baseline_org_ids"):
            with self.connection.begin():
                self.assertEqual(set(self.connection.scalars(select(Organization.id))), self.baseline_org_ids)
                self.assertEqual(dict(self.connection.execute(select(Endpoint.id, Organization.name).join(Organization, Organization.id == Endpoint.organization_id)).all()), self.baseline_endpoints)

    def db(self):
        return Session(self.connection, join_transaction_mode="create_savepoint")

    def test_platform_crud_and_forged_scope_read_write_boundaries(self):
        client = self.client
        expected_ids = {str(value) for value in self.baseline_org_ids.union(self.orgs)}
        listing = client.get("/api/tenants")
        self.assertEqual(listing.status_code, 200, listing.text)
        self.assertCountEqual([row["id"] for row in listing.json()["tenants"]], expected_ids)
        self.assertTrue(listing.json()["can_manage"])
        created = client.post("/api/tenants", json={"name": "New customer"})
        self.assertEqual(created.status_code, 201, created.text)
        tenant = created.json()
        path = f"/api/tenants/{tenant['id']}"
        renamed = client.patch(path, json={"name": "Renamed customer", "status": "active", "revision": 1})
        self.assertEqual(renamed.status_code, 200, renamed.text)
        self.assertEqual(client.patch(path, json={"name": "Stale", "status": "active", "revision": 1}).status_code, 409)
        self.assertEqual(client.request("DELETE", path, json={"revision": 2}).status_code, 200)
        self.assertEqual(client.request("DELETE", f"/api/tenants/{self.orgs[1]}", json={"revision": 1}).status_code, 409)
        self.assertEqual(client.patch(f"/api/tenants/{self.orgs[0]}", json={"name": "Operator", "status": "suspended", "revision": 1}).status_code, 409)
        self.subject = "admin-a"
        self.assertEqual([row["id"] for row in client.get("/api/tenants").json()["tenants"]], [str(self.orgs[1])])
        self.assertFalse(client.get("/api/tenants").json()["can_manage"])
        self.assertEqual(client.post("/api/tenants", json={"name": "Unauthorized"}).status_code, 403)
        foreign = {"X-PersistGuard-Tenant": str(self.orgs[2])}
        self.assertEqual(client.get("/api/workspace", headers=foreign).status_code, 403)
        self.assertEqual(client.post("/api/blocklist", headers=foreign, json={"kind":"domain","value":"foreign.example.test"}).status_code, 403)
        self.assertEqual(client.get("/api/workspace?section=endpoints&all_tenants=true").status_code, 403)
        self.subject = "root"
        response = client.post("/api/blocklist", headers=foreign, json={"kind":"domain","value":"foreign.example.test"})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(client.get("/api/blocklist").json()["total"], 0)
        self.assertEqual(client.get("/api/blocklist", headers=foreign).json()["total"], 1)
        selected = client.get("/api/session", headers=foreign).json()
        self.assertEqual(selected["tenant"]["id"], str(self.orgs[2]))
        self.assertEqual(selected["profile"]["id"], str(self.users["root"]))
        endpoint_page = client.get("/api/workspace?section=endpoints&all_tenants=true").json()
        with self.db() as session:
            fixture_endpoints = dict(session.execute(select(Endpoint.id, Organization.name).join(Organization, Organization.id == Endpoint.organization_id).where(Endpoint.organization_id.in_(self.orgs))).all())
        expected_endpoints = {str(key): value for key, value in (self.baseline_endpoints | fixture_endpoints).items()}
        self.assertEqual(len(fixture_endpoints), 2)
        self.assertEqual(endpoint_page["endpoint_counts"]["total"], len(expected_endpoints))
        self.assertEqual({row["id"]: row["tenant_name"] for row in endpoint_page["endpoints"]}, expected_endpoints)
        scoped = client.get(f"/api/workspace?section=endpoints&tenant_id={self.orgs[2]}").json()
        self.assertEqual(scoped["endpoint_counts"]["total"], 1)
        workspace = client.get("/api/workspace").json()
        self.assertEqual(workspace["tenant"]["count"], len(expected_ids))
        self.assertCountEqual([row["id"] for row in workspace["tenant_options"]], expected_ids)

    def test_archive_and_inactive_home_cannot_use_platform_grant(self):
        client = self.client
        path = f"/api/tenants/{self.orgs[2]}"
        self.assertEqual(client.patch(path, json={"name":"Company B", "status":"suspended", "revision":1}).status_code, 200)
        self.assertEqual(client.get("/api/workspace", headers={"X-PersistGuard-Tenant":str(self.orgs[2])}).status_code, 403)
        self.subject = "admin-b"
        self.assertEqual(client.get("/api/session").status_code, 403)
        self.subject = "root"
        self.assertEqual(client.patch(path, json={"name":"Company B", "status":"active", "revision":2}).status_code, 200)
        with self.db() as session:
            session.get(Organization, self.orgs[0]).status = "suspended"
            session.commit()
        self.assertEqual(client.get("/api/tenants").status_code, 403)
        self.assertEqual(client.get("/api/session", headers={"X-PersistGuard-Tenant":str(self.orgs[1])}).status_code, 403)

    def test_profile_is_self_only_and_blocklist_retains_ioc(self):
        client = self.client
        self.subject = "admin-a"
        data = {"revision":1, "display_name":"Company operator", "activity_timezone":"UTC", "notifications_enabled":False}
        changed = client.patch("/api/profile", json=data)
        self.assertEqual(changed.status_code, 200, changed.text)
        self.assertEqual(changed.json()["display_name"], "Company operator")
        self.assertEqual(client.patch("/api/profile", json=data).status_code, 409)
        self.assertEqual(client.patch("/api/profile", json=dict(data, revision=2, platform_admin=True)).status_code, 422)
        entry = client.post("/api/blocklist", json={"kind":"domain", "value":"HOST.EXAMPLE.TEST."}).json()
        self.assertEqual(entry["value"], "host.example.test")
        self.subject = "viewer-a"
        self.assertEqual(client.get("/api/blocklist").json()["total"], 1)
        self.assertEqual(client.post("/api/blocklist", json={"kind":"domain", "value":"another.test"}).status_code, 403)
        self.assertEqual(client.request("DELETE", f"/api/blocklist/{entry['id']}", json={"revision":entry["revision"]}).status_code, 403)
        self.subject = "admin-b"
        self.assertEqual(client.get("/api/blocklist").json()["total"], 0)
        self.subject = "analyst-a"
        response = client.request("DELETE", f"/api/blocklist/{entry['id']}", json={"revision":entry["revision"]})
        self.assertEqual(response.status_code, 200, response.text)
        with self.db() as session:
            indicator = session.get(Indicator, UUID(entry["id"]))
            self.assertIsNotNone(indicator)
            self.assertFalse(indicator.is_blocklisted)

    def test_custom_secrets_and_notifications_use_real_scoped_events(self):
        client = self.client
        self.subject = "admin-a"
        key = "synthetic-custom-provider-key-123456789"
        with patch("persistguard.virustotal.fetch_report") as outbound:
            response = client.post("/api/integrations/custom", json={"platform_name":"Example Platform", "api_key":key})
            self.assertEqual(response.status_code, 201, response.text)
            outbound.assert_not_called()
        self.assertNotIn(key, response.text)
        custom = response.json()
        self.assertFalse(custom["adapter_available"])
        with self.db() as session:
            row = session.get(CustomAPIIntegration, UUID(custom["id"]))
            self.assertNotIn(key.encode(), row.encrypted_key)
            payload = json.loads(Fernet(master_key()).decrypt(row.encrypted_key))
            self.assertEqual(payload["organization_id"], str(self.orgs[1]))
            self.assertEqual(payload["integration_id"], custom["id"])
        self.assertEqual(client.post("/api/integrations/custom", json={"platform_name":"example platform", "api_key":key}).status_code, 409)
        malformed = client.post("/api/integrations/custom", json={"api_key":key})
        self.assertEqual(malformed.status_code, 422)
        self.assertNotIn(key, malformed.text)
        from persistguard.alerts import process_alerts
        process_alerts(self.connection)
        feed = client.get("/api/notifications").json()
        self.assertEqual({item["tenant"] for item in feed["items"]}, {"Company A"})
        self.assertIn("alert", {item["kind"] for item in feed["items"]})
        self.assertGreater(feed["unread"], 0)
        self.assertEqual(client.post("/api/notifications/read", json={"as_of":feed["as_of"]}).status_code, 200)
        self.assertEqual(client.get("/api/notifications").json()["unread"], 0)
        self.subject = "viewer-a"
        self.assertNotIn("account", {item["kind"] for item in client.get("/api/notifications").json()["items"]})
        self.assertFalse(client.get("/api/integrations/custom").json()["can_manage"])
        self.assertEqual(client.post("/api/integrations/custom", json={"platform_name":"Denied", "api_key":key}).status_code, 403)
        self.subject = "admin-b"
        self.assertEqual(client.get("/api/integrations/custom").json()["integrations"], [])
        self.assertEqual(client.request("DELETE", f"/api/integrations/custom/{custom['id']}", json={"revision":1}).status_code, 404)
        self.subject = "root"
        self.assertEqual(client.get("/api/notifications").json()["scope"], "platform")
