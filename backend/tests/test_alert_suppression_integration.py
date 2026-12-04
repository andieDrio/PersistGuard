"""Real PostgreSQL suppression tests; only an empty dedicated regression DB."""
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, delete, text
from sqlalchemy.orm import Session

from persistguard.api import app
from persistguard.alerts import process_alerts
from persistguard.auth import AuthenticatedUser, database_session, linked_account
from persistguard.models import (Organization, User, Endpoint, ScanJob, DetectionRule,
    PublishedDetectionRule, AlertActivityEvent, AlertEvaluation, DetectionAlert, AuditEvent)
from test_startup_folders import report, entry, SHORTCUT


@unittest.skipUnless(os.getenv("PERSISTGUARD_TEST_DATABASE_URL"), "Requires PostgreSQL")
class SuppressionIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(os.environ["PERSISTGUARD_TEST_DATABASE_URL"])
        self.addCleanup(self.engine.dispose)
        with self.engine.connect() as c:
            if c.execute(text("SELECT current_database()")).scalar_one() != "persistguard_regression":
                self.skipTest("Requires dedicated persistguard_regression database")
            self.assertFalse(c.scalar(select(Organization.id).limit(1)), "Regression DB must be empty")
        self.when = datetime.now(timezone.utc)
        with Session(self.engine) as s, s.begin():
            orgs = [Organization(name="Suppression "+str(uuid4())) for _ in range(2)]
            users = [User(organization=o, email="admin@example.test", role="admin") for o in orgs]
            devices = [Endpoint(organization=orgs[i], hostname="Fixture", os_family="windows",
                       status="approved") for i in (0, 0, 1)]
            s.add_all(users+devices)
            s.flush()
            self.orgs = [o.id for o in orgs]
            self.users = [u.id for u in users]
            self.devices = [d.id for d in devices]
        self.addCleanup(self.cleanup)
        self.actor = self.identity()
        def db():
            with Session(self.engine) as s:
                yield s
        old = app.dependency_overrides.copy()
        self.addCleanup(lambda: (app.dependency_overrides.clear(), app.dependency_overrides.update(old)))
        app.dependency_overrides.update({database_session: db, linked_account: lambda: self.actor})
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def identity(self, tenant=0, role="admin"):
        return AuthenticatedUser("test", self.users[tenant], self.orgs[tenant], role, True)

    def cleanup(self):
        with Session(self.engine) as s, s.begin():
            for model in (AlertActivityEvent, AlertEvaluation, DetectionAlert, ScanJob, AuditEvent):
                s.execute(delete(model).where(model.organization_id.in_(self.orgs)))
            rules = select(DetectionRule.id).where(DetectionRule.organization_id.in_(self.orgs))
            s.execute(delete(PublishedDetectionRule).where(PublishedDetectionRule.rule_id.in_(rules)))
            for model in (DetectionRule, Endpoint, User):
                s.execute(delete(model).where(model.organization_id.in_(self.orgs)))
            s.execute(delete(Organization).where(Organization.id.in_(self.orgs)))

    def scan(self, device=0, entries=None, run=True, finished=None):
        tenant = int(device == 2)
        with Session(self.engine) as s, s.begin():
            job = ScanJob(organization_id=self.orgs[tenant], endpoint_id=self.devices[device],
                requested_by=self.users[tenant], scan_type="persistence_full_scan", status="completed",
                finished_at=finished or self.when, result=report(entries if entries is not None else [entry(shortcut=SHORTCUT)]))
            s.add(job)
            s.flush()
            key = job.id
        if run:
            process_alerts(self.engine)
        return key

    def rows(self, model):
        with Session(self.engine) as s:
            return list(s.scalars(select(model).where(model.organization_id.in_(self.orgs))))

    def receipt(self, key):
        with Session(self.engine) as s:
            return s.get(AlertEvaluation, key)

    def generated(self, key):
        matches = [a for a in self.rows(DetectionAlert) if a.scan_job_id == key]
        self.assertEqual(len(matches), 1)
        self.assertIsNone(self.receipt(key).suppressed_alert_id)
        return matches[0]

    def suppressed(self, key, anchor):
        r = self.receipt(key)
        self.assertEqual(r.suppressed_alert_id, anchor.id)
        self.assertTrue(r.suppressed_evidence["findings"])
        self.assertFalse(any(a.scan_job_id == key for a in self.rows(DetectionAlert)))
        return r

    def pair(self):
        a = self.generated(self.scan())
        b = self.scan()
        return a, self.suppressed(b, a)

    def age(self, anchor, hours):
        with Session(self.engine) as s, s.begin():
            s.get(DetectionAlert, anchor.id).created_at = datetime.now(timezone.utc)-timedelta(hours=hours)

    def rule(self, score, version=1, key=None):
        with Session(self.engine) as s, s.begin():
            r = s.get(DetectionRule, key) if key else DetectionRule(organization_id=self.orgs[0],
                name="Fixture rule", source="startup_folders", field="path", pattern="fixture.lnk",
                score=score, enabled=True, published_version=version)
            r.score, r.published_version = score, version
            s.add(r)
            s.flush()
            s.add(PublishedDetectionRule(rule_id=r.id, version=version, name=r.name, source=r.source,
                field=r.field, pattern=r.pattern, score=score))
            return r.id

    def test_a01_first_detection(self):
        self.generated(self.scan())

    def test_a02_duplicate(self):
        # Warm up baseline so successive real scan timestamps have stable comparison evidence.
        self.scan(finished=self.when-timedelta(minutes=2))
        a = self.generated(self.scan(finished=self.when-timedelta(minutes=1)))
        self.suppressed(self.scan(), a)

    def test_a03_expiry(self):
        a = self.generated(self.scan())
        self.age(a, 25)
        self.generated(self.scan())

    def test_a04_disabled(self):
        self.generated(self.scan())
        with Session(self.engine) as s, s.begin():
            s.get(Organization, self.orgs[0]).suppression_enabled = False
        self.generated(self.scan())

    def test_a05_not_sliding(self):
        a = self.generated(self.scan())
        self.age(a, 23)
        self.suppressed(self.scan(), a)
        self.age(a, 25)
        self.generated(self.scan())

    def test_b01_critical(self):
        self.rule(100)
        for _ in range(2):
            self.assertEqual(self.generated(self.scan()).severity, "critical")

    def test_b02_increased_severity(self):
        a = self.generated(self.scan())
        self.rule(100)
        b = self.generated(self.scan())
        self.assertGreater(b.score, a.score)
        self.assertNotEqual(b.severity, a.severity)

    def test_b03_changed_findings(self):
        self.generated(self.scan())
        self.generated(self.scan(entries=[entry(shortcut=SHORTCUT), entry(name="other.lnk", shortcut=SHORTCUT)]))

    def test_b04_rule_version(self):
        key = self.rule(30)
        self.generated(self.scan())
        self.rule(30, 2, key)
        self.generated(self.scan())

    def test_b05_resolved(self):
        a = self.generated(self.scan())
        response = self.client.patch(f"/api/alerts/{a.id}", json={"revision":a.revision,"status":"resolved","comment":"Reviewed suppression history and confirmed remediation."})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["resolution_comment"], "Reviewed suppression history and confirmed remediation.")
        self.generated(self.scan())

    def test_c01_concurrent_duplicates(self):
        keys = [self.scan(run=False) for _ in range(2)]
        barrier = Barrier(2, timeout=10)
        def worker():
            barrier.wait()
            process_alerts(self.engine, limit=1)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(worker) for _ in keys]
            for f in futures:
                f.result(timeout=30)
        alerts = self.rows(DetectionAlert)
        self.assertEqual(len(alerts), 1)
        self.generated(alerts[0].scan_job_id)
        self.suppressed(next(k for k in keys if k != alerts[0].scan_job_id), alerts[0])

    def test_c02_idempotent(self):
        self.pair()
        before = [len(self.rows(m)) for m in (DetectionAlert, AlertEvaluation, AuditEvent)]
        process_alerts(self.engine)
        self.assertEqual(before, [len(self.rows(m)) for m in (DetectionAlert, AlertEvaluation, AuditEvent)])

    def test_c03_tenant(self):
        self.generated(self.scan())
        self.generated(self.scan(device=2))

    def test_c04_endpoint(self):
        self.generated(self.scan())
        self.generated(self.scan(device=1))

    def test_d01_evidence(self):
        a, r = self.pair()
        self.assertEqual(r.suppressed_evidence, a.evidence)
        response = self.client.get(f"/api/alerts/{a.id}/suppressed")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["observations"][0]["evidence"], r.suppressed_evidence)

    def test_d02_immutable(self):
        a, _ = self.pair()
        self.assertEqual(self.generated(a.scan_job_id).evidence, a.evidence)

    def test_d03_audit(self):
        a, r = self.pair()
        events = self.rows(AuditEvent)
        self.assertCountEqual([(e.action,e.target_id,e.organization_id,e.status_code) for e in events],
            [("alerts.generated",a.id,self.orgs[0],201),("alerts.suppressed",r.scan_job_id,self.orgs[0],200)])

    def test_e01_roles(self):
        path = "/api/alerts/suppression-settings"
        body = {"enabled":False,"cooldown_hours":12,"revision":1}
        for role in ("viewer","analyst","admin"):
            self.actor = self.identity(role=role)
            self.assertEqual(self.client.get(path).status_code,200)
            self.assertEqual(self.client.patch(path,json=body).status_code,200 if role=="admin" else 403)
        self.actor = self.identity(1)
        self.assertEqual(self.client.get(path).json()["cooldown_hours"],24)

    def test_e02_history_scope(self):
        a, _ = self.pair()
        self.actor = self.identity(1)
        self.assertEqual(self.client.get(f"/api/alerts/{a.id}/suppressed").status_code,404)

    def test_e03_validation_and_pagination(self):
        path = "/api/alerts/suppression-settings"
        for hours in (0,73,True):
            self.assertEqual(self.client.patch(path,json={"enabled":True,"cooldown_hours":hours,"revision":1}).status_code,422)
        for revision,hours in ((1,1),(2,72)):
            body = {"enabled":True,"cooldown_hours":hours,"revision":revision}
            self.assertEqual(self.client.patch(path,json=body).status_code,200)
            self.assertEqual(self.client.patch(path,json=body).status_code,409)
        a = self.generated(self.scan())
        keys = [self.scan() for _ in range(26)]
        history = f"/api/alerts/{a.id}/suppressed"
        pages = [self.client.get(history,params={"offset":offset}).json() for offset in (0,25)]
        self.assertEqual([len(p["observations"]) for p in pages],[25,1])
        self.assertEqual([p["total"] for p in pages],[26,26])
        self.assertCountEqual([r["scan_job_id"] for p in pages for r in p["observations"]],list(map(str,keys)))


    def test_sup21_tenant_total_independent_of_filters(self):
        anchor, _ = self.pair()
        self.scan()
        self.generated(self.scan(device=1))
        for filters in ({}, {"severity":"critical"}, {"status":"resolved"},
                        {"query":"no matching endpoint"}, {"offset":25}):
            response = self.client.get("/api/alerts", params=filters)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["suppressed_total"], 2)
            if filters:
                self.assertEqual(response.json()["alerts"], [])
        self.assertEqual(self.client.get(f"/api/alerts/{anchor.id}/suppressed").json()["total"], 2)

    def test_sup22_per_alert_counts(self):
        first, _ = self.pair()
        self.scan()
        second = self.generated(self.scan(device=1))
        self.scan(device=1)
        self.age(first, 25)
        third = self.generated(self.scan())
        response = self.client.get("/api/alerts")
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertEqual(data["suppressed_total"], 3)
        self.assertEqual({row["id"]:row["suppressed_count"] for row in data["alerts"]},
                         {str(first.id):2, str(second.id):1, str(third.id):0})

    def test_sup23_counter_and_history_tenant_isolation(self):
        first, receipt = self.pair()
        second = self.generated(self.scan(device=2))
        foreign_scan = self.scan(device=2)
        self.scan(device=2)
        for tenant, anchor, total, other in ((0, first, 1, second), (1, second, 2, first)):
            self.actor = self.identity(tenant, role="viewer")
            response = self.client.get("/api/alerts")
            self.assertEqual(response.status_code, 200, response.text)
            data = response.json()
            self.assertEqual(data["suppressed_total"], total)
            self.assertEqual([(row["id"],row["suppressed_count"]) for row in data["alerts"]], [(str(anchor.id),total)])
            history = self.client.get(f"/api/alerts/{anchor.id}/suppressed")
            self.assertEqual(history.status_code, 200, history.text)
            self.assertEqual(history.json()["total"], total)
            ids = [row["scan_job_id"] for row in history.json()["observations"]]
            self.assertIn(str(receipt.scan_job_id if tenant == 0 else foreign_scan), ids)
            self.assertNotIn(str(foreign_scan if tenant == 0 else receipt.scan_job_id), ids)
            self.assertEqual(self.client.get(f"/api/alerts/{other.id}/suppressed").status_code, 404)

    def test_sup24_history_retained_after_resolution_and_disable(self):
        anchor, receipt = self.pair()
        path = f"/api/alerts/{anchor.id}/suppressed"
        original = self.client.get(path).json()
        response = self.client.patch(f"/api/alerts/{anchor.id}", json={"revision":anchor.revision,"status":"resolved","comment":"Reviewed suppression history and confirmed remediation."})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["resolution_comment"], "Reviewed suppression history and confirmed remediation.")
        for disabled in (False, True):
            if disabled:
                response = self.client.patch("/api/alerts/suppression-settings", json={"enabled":False,"cooldown_hours":24,"revision":1})
                self.assertEqual(response.status_code, 200, response.text)
            data = self.client.get("/api/alerts", params={"status":"resolved"}).json()
            self.assertEqual(data["suppressed_total"], 1)
            self.assertEqual([(row["id"],row["suppressed_count"]) for row in data["alerts"]], [(str(anchor.id),1)])
            self.assertEqual(self.client.get(path).json(), original)
            self.assertEqual(self.receipt(receipt.scan_job_id).suppressed_evidence, receipt.suppressed_evidence)
