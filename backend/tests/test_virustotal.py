import json
import os
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import httpx
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from persistguard import virustotal as vt
from persistguard.api import app
from persistguard.auth import AuthenticatedUser, database_session, linked_account
from persistguard.models import AuditEvent, Endpoint, Organization, ScanJob, User, VirusTotalCache, VirusTotalIntegration, VirusTotalQuota
from test_startup_folders import DIGEST, NETWORK, entry, report

KEY = "synthetic-provider-key-123456789"
REPORT = {"stats": {"malicious": 2, "suspicious": 1, "harmless": 10, "undetected": 50},
          "last_analysis_date": 1700000000, "reputation": -3}


class SecretFixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "master.key"
        path.write_bytes(Fernet.generate_key())
        env = patch.dict(os.environ, PERSISTGUARD_INTEGRATION_KEY_FILE=str(path))
        env.start()
        self.addCleanup(env.stop)


class VirusTotalClientTests(SecretFixture):
    def test_secret_is_encrypted_and_bound_to_organization(self):
        org = uuid4()
        ciphertext, digest = vt.encrypt_key(org, KEY)
        self.assertNotIn(KEY.encode(), ciphertext)
        self.assertEqual(vt.decrypt_key(org, ciphertext), KEY)
        self.assertEqual(vt.encrypt_key(uuid4(), KEY)[1], digest)
        with self.assertRaises(vt.ProviderError):
            vt.decrypt_key(uuid4(), ciphertext)
        with patch.dict(os.environ, PERSISTGUARD_INTEGRATION_KEY_FILE=""):
            self.assertFalse(vt.secret_storage_ready())
            with self.assertRaises(vt.ProviderError):
                vt.encrypt_key(org, KEY)

    def fetch(self, response):
        original = httpx.Client
        def client(**kwargs):
            self.assertFalse(kwargs["follow_redirects"])
            self.assertFalse(kwargs["trust_env"])
            def handler(request):
                self.assertEqual(str(request.url), f"https://www.virustotal.com/api/v3/files/{DIGEST}")
                self.assertEqual(request.method, "GET")
                self.assertEqual(request.headers["x-apikey"], KEY)
                self.assertEqual(request.content, b"")
                return response
            return original(**kwargs, transport=httpx.MockTransport(handler))
        with patch.object(vt.httpx, "Client", client):
            return vt.fetch_report(KEY, DIGEST)

    def test_metadata_only_report_is_sanitized(self):
        doc = {"data": {"type": "file", "id": DIGEST, "attributes": {
            "sha256": DIGEST, "last_analysis_stats": REPORT["stats"], "last_analysis_date": 1700000000,
            "reputation": -3, "names": ["private filename"], "download_url": "https://example.invalid"}}}
        self.assertEqual(self.fetch(httpx.Response(200, json=doc)), REPORT)
        doc["data"]["id"] = "0" * 64
        with self.assertRaises(vt.ProviderError):
            self.fetch(httpx.Response(200, json=doc))

    def test_not_found_auth_quota_redirect_and_provider_errors(self):
        self.assertIsNone(self.fetch(httpx.Response(404)))
        for code, status in ((401, "authentication_failed"), (403, "authentication_failed"),
                             (429, "quota_exceeded"), (302, "provider_unavailable"), (503, "provider_unavailable")):
            with self.subTest(code=code), self.assertRaises(vt.ProviderError) as caught:
                self.fetch(httpx.Response(code, headers={"Retry-After": "999999", "Location": "http://example.invalid"}))
            self.assertEqual(caught.exception.status, status)
            self.assertNotIn(KEY, str(caught.exception))
            if code == 429:
                self.assertEqual(caught.exception.retry_after, 3600)

    def test_oversized_invalid_and_arbitrary_hash_rejected(self):
        for content in (b"x" * (2 * 1024 * 1024 + 1), b"not json", b"[]"):
            with self.assertRaises(vt.ProviderError):
                self.fetch(httpx.Response(200, content=content))
        with patch.object(vt.httpx, "Client") as client, self.assertRaises(vt.ProviderError):
            vt.fetch_report(KEY, "../uploads")
        client.assert_not_called()

    def test_timeouts_and_transport_errors_do_not_expose_credentials(self):
        for error in (httpx.ReadTimeout(KEY), httpx.ConnectError(KEY)):
            with patch.object(vt.httpx, "Client", side_effect=error), self.assertRaises(vt.ProviderError) as caught:
                vt.fetch_report(KEY, DIGEST)
            self.assertNotIn(KEY, str(caught.exception))

    def test_malformed_form_errors_never_echo_a_secret(self):
        actor = AuthenticatedUser("fixture", uuid4(), uuid4(), "admin", True)
        before = app.dependency_overrides.copy()
        try:
            app.dependency_overrides.update({linked_account: lambda: actor, database_session: lambda: None})
            with TestClient(app) as client:
                for body in ({"revision": 0, "api_key": KEY}, {"revision": "bad", "enabled": True, "api_key": KEY}):
                    response = client.put("/api/integrations/virustotal", json=body)
                    self.assertEqual(response.status_code, 422, response.text)
                    self.assertNotIn(KEY, response.text)
                    self.assertEqual(response.headers["Cache-Control"], "no-store")
        finally:
            app.dependency_overrides.clear()
            app.dependency_overrides.update(before)


@unittest.skipUnless(os.environ.get("PERSISTGUARD_TEST_DATABASE_URL"), "Requires migrated PostgreSQL")
class VirusTotalIntegrationTests(SecretFixture):
    def setUp(self):
        super().setUp()
        engine = create_engine(os.environ["PERSISTGUARD_TEST_DATABASE_URL"])
        self.addCleanup(engine.dispose)
        self.connection = engine.connect()
        self.addCleanup(self.connection.close)
        self.connection.begin()
        def database():
            with self.session() as session:
                yield session
        with self.session() as session:
            organizations = [Organization(name="VT fixture"), Organization(name="Other VT tenant")]
            users = [User(organization=org, email="vt@example.test", role="admin") for org in organizations]
            endpoints = [Endpoint(organization=org, hostname="Fixture", os_family="windows") for org in organizations]
            session.add_all(users + endpoints)
            session.flush()
            jobs = [ScanJob(organization_id=org.id, endpoint_id=endpoint.id, requested_by=user.id,
                            scan_type="persistence_full_scan", status="completed",
                            result=report([dict(entry(name="agent.exe"), file_type=".exe", executable_sha256=DIGEST)]))
                    for org, endpoint, user in zip(organizations, endpoints, users)]
            session.add_all(jobs)
            session.flush()
            self.admin, self.other = [AuthenticatedUser("fixture", user.id, org.id, "admin", True)
                                      for org, user in zip(organizations, users)]
            self.job, self.other_job = [job.id for job in jobs]
            session.commit()
        self.actor = self.admin
        before = app.dependency_overrides.copy()
        self.addCleanup(lambda: (app.dependency_overrides.clear(), app.dependency_overrides.update(before)))
        app.dependency_overrides.update({database_session: database, linked_account: lambda: self.actor})
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        self.config = "/api/integrations/virustotal"
        self.url = f"/api/scan-jobs/{self.job}/virustotal"
        self.reference = {"source": "startup_folders", "artifact_index": 0, "sha256": DIGEST}

    def session(self):
        return Session(self.connection, join_transaction_mode="create_savepoint")

    def enable(self, revision=0):
        response = self.client.put(self.config, json={"revision": revision, "enabled": True, "api_key": KEY})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn(KEY, response.text)
        return response.json()

    def release_quota(self):
        with self.session() as session:
            for quota in session.scalars(select(VirusTotalQuota)):
                quota.next_request_at -= timedelta(hours=2)
            session.commit()

    def test_permissions_tenant_cache_and_audit(self):
        self.enable()
        with self.session() as session:
            stored = session.get(VirusTotalIntegration, self.admin.organization_id)
            self.assertNotIn(KEY.encode(), stored.encrypted_key)
        for role in ("viewer", "analyst"):
            self.actor = AuthenticatedUser("fixture", self.admin.user_id, self.admin.organization_id, role, True)
            self.assertFalse(self.client.get(self.config).json()["can_manage"])
            self.assertEqual(self.client.put(self.config, json={"revision": 1, "enabled": False}).status_code, 403)
            self.assertEqual(self.client.post(self.config + "/test", json={"revision": 1}).status_code, 403)
            self.assertEqual(self.client.request("DELETE", self.config, json={"revision": 1}).status_code, 403)
        self.actor = AuthenticatedUser("fixture", self.admin.user_id, self.admin.organization_id, "viewer", True)
        with patch.object(vt, "fetch_report", return_value=REPORT) as fetch:
            self.assertEqual(self.client.get(self.url, params=self.reference).json()["status"], "not_cached")
            self.assertEqual(self.client.post(self.url, json=self.reference).status_code, 403)
            fetch.assert_not_called()
            self.actor = self.admin
            for invalid in (dict(self.reference, sha256="not-a-hash"), dict(self.reference, artifact_index=-1)):
                self.assertEqual(self.client.get(self.url, params=invalid).status_code, 422)
            for invalid in (dict(self.reference, sha256="0" * 64), dict(self.reference, artifact_index=50)):
                self.assertEqual(self.client.post(self.url, json=invalid).status_code, 404)
            fetch.assert_not_called()
            self.actor = AuthenticatedUser("fixture", self.admin.user_id, self.admin.organization_id, "analyst", True)
            response = self.client.post(self.url, json=self.reference)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["report"], REPORT)
            self.assertEqual(self.client.post(self.url, json=self.reference).status_code, 200)
            self.assertEqual(fetch.call_count, 1)
            self.actor = AuthenticatedUser("fixture", self.admin.user_id, self.admin.organization_id, "viewer", True)
            self.assertEqual(self.client.get(self.url, params=self.reference).json()["report"], REPORT)
            self.actor = self.other
            self.assertEqual(self.client.get(self.url, params=self.reference).status_code, 404)
            self.assertFalse(self.client.get(self.config).json()["configured"])
            other_url = f"/api/scan-jobs/{self.other_job}/virustotal"
            self.assertEqual(self.client.get(other_url, params=self.reference).json()["status"], "not_cached")
        with self.session() as session:
            events = list(session.scalars(select(AuditEvent)))
            self.assertTrue(any(event.action == "virustotal.lookup" and event.status_code == 200 for event in events))
            self.assertNotIn(KEY, str([event.__dict__ for event in events]))

    def test_shared_key_quota_errors_stale_cache_and_removal(self):
        config = self.enable()
        with patch.object(vt, "fetch_report", return_value=None) as fetch:
            self.assertEqual(self.client.post(self.config + "/test", json={"revision": config["revision"]}).json()["last_test_status"], "connected")
            response = self.client.post(self.url, json=self.reference)
            self.assertEqual(response.status_code, 429, response.text)
            self.assertIn("Retry-After", response.headers)
            self.actor = self.other
            self.enable()
            self.assertEqual(self.client.post(self.config + "/test", json={"revision": 1}).status_code, 429)
            self.assertEqual(fetch.call_count, 1)
        self.actor = self.admin
        self.release_quota()
        with patch.object(vt, "fetch_report", return_value=REPORT):
            self.assertEqual(self.client.post(self.url, json=self.reference).status_code, 200)
        with self.session() as session:
            cache = session.get(VirusTotalCache, (self.admin.organization_id, DIGEST))
            cache.checked_at -= timedelta(days=2)
            cache.expires_at -= timedelta(days=2)
            session.commit()
        self.release_quota()
        with patch.object(vt, "fetch_report", side_effect=vt.ProviderError("quota_exceeded", "Quota exhausted", 429, 120)):
            self.assertEqual(self.client.post(self.url, json=self.reference).status_code, 429)
        cached = self.client.get(self.url, params=self.reference).json()
        self.assertTrue(cached["stale"])
        self.assertEqual(cached["report"], REPORT)
        self.assertEqual(self.client.post(self.url, json=self.reference).status_code, 429)
        self.release_quota()
        with patch.object(vt, "fetch_report", return_value=None):
            response = self.client.post(self.url, json=self.reference)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["status"], "not_found")
            self.assertIsNone(response.json()["report"])
        self.assertEqual(self.client.put(self.config, json={"revision": 0, "enabled": False}).status_code, 409)
        response = self.client.request("DELETE", self.config, json={"revision": 1})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()["configured"])
        self.assertEqual(self.client.get(self.url, params=self.reference).json()["status"], "not_found")

    def test_shortcut_hash_rejected_and_configuration_race_drops_result(self):
        self.enable()
        assessment = self.client.get(f"/api/scan-jobs/{self.job}/assessment").json()
        self.assertEqual(assessment["collectors"]["startup_folders"]["assessments"][0]["executable_hashes"], [DIGEST])
        with self.session() as session:
            session.get(ScanJob, self.job).result = report([entry(shortcut=NETWORK, executable_sha256=DIGEST)])
            session.commit()
        with patch.object(vt, "fetch_report") as fetch:
            self.assertEqual(self.client.post(self.url, json=self.reference).status_code, 404)
            self.assertNotIn("executable_hashes", self.client.get(f"/api/scan-jobs/{self.job}/assessment").json()["collectors"]["startup_folders"]["assessments"][0])
            fetch.assert_not_called()
        with self.session() as session:
            session.get(ScanJob, self.job).result = report([dict(entry(name="agent.exe"), file_type=".exe", executable_sha256=DIGEST)])
            session.commit()
        def changed(*_):
            with self.session() as session:
                config = session.get(VirusTotalIntegration, self.admin.organization_id)
                config.revision += 1
                config.enabled = False
                session.commit()
            return REPORT
        with patch.object(vt, "fetch_report", side_effect=changed):
            self.assertEqual(self.client.post(self.url, json=self.reference).status_code, 409)
        self.assertEqual(self.client.get(self.url, params=self.reference).json()["status"], "not_cached")
