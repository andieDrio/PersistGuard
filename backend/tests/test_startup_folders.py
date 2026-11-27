import os
import unittest
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from persistguard.api import app
from persistguard.auth import AuthenticatedUser, database_session, linked_account
from persistguard.custom_rules import CustomRule
from persistguard.models import CaseRecord, Endpoint, Organization, ScanJob, User
from persistguard.normalize_inventory import normalize_inventory
from persistguard.scan_assessment import assess_scan_report


COMMON = {"scope": "common", "folder_path": r"C:\ProgramData\Fixture\Startup"}
USER = {"scope": "current_user", "folder_path": r"C:\Users\Fixture\Startup", "user_sid": "S-1-5-21-123"}
DIGEST = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
SHORTCUT = {"status": "parsed", "target_path": r"C:\Fixture\powershell.exe", "target_source": "link_info",
            "arguments": "-enc FIXTURE", "working_directory": r"C:\Fixture"}
NETWORK = dict(SHORTCUT, status="unsupported", network_share=r"\\files.example.invalid\share",
               network_device="Z:", network_path_suffix=r"Tools\agent.exe", error="unresolved_network_target")


def entry(scope=COMMON, name="fixture.lnk", **extra):
    return dict(scope, mechanism="startup_folder", path=scope["folder_path"] + "\\" + name,
                file_type=".lnk", **extra)


def report(entries, scope=COMMON, status="collected"):
    return {"collectors": {"startup_folders": {"status": "collected" if status == "absent" else status, "report": {
        "os_family": "windows", "entries": entries, "coverage": [dict(scope, status=status)],
    }}}}


class StartupFolderTests(unittest.TestCase):
    def test_network_fields_are_stored_without_command_hash_or_domain_signals(self):
        current = report([entry(shortcut=NETWORK, executable_sha256=DIGEST)])
        normalized = normalize_inventory("startup_folders", current["collectors"]["startup_folders"]["report"])
        self.assertEqual(normalized.artifacts[0].commands, [])
        rule = CustomRule("Unresolved network command", "startup_folders", "command", "-enc", 40)
        result = assess_scan_report(current, "fixture", rules=(rule,),
                                   indicators=frozenset({("sha256", DIGEST), ("domain", "files.example.invalid")}))
        finding = result["collectors"]["startup_folders"]["assessments"][0]
        self.assertEqual((finding["score"], finding["shortcut"]), (0, NETWORK))
        for field in ("network_share", "network_device", "network_path_suffix"):
            invalid = dict(SHORTCUT, **{field: NETWORK[field]})
            result = assess_scan_report(report([entry(shortcut=invalid)]), "fixture")
            self.assertEqual(result["collectors"]["startup_folders"]["error"], "invalid_collector_report")

    def test_environment_evidence_is_preserved_without_command_or_ioc_signals(self):
        shortcut = dict(SHORTCUT, status="unsupported", environment_target=r"%SystemRoot%\System32\powershell.exe",
                        error="unresolved_environment_target")
        current = report([entry(shortcut=shortcut, executable_sha256=DIGEST)])
        normalized = normalize_inventory("startup_folders", current["collectors"]["startup_folders"]["report"])
        self.assertEqual(normalized.artifacts[0].commands, [])
        rule = CustomRule("Unresolved command", "startup_folders", "command", "powershell.exe", 40)
        result = assess_scan_report(current, "fixture", rules=(rule,), indicators=frozenset({("sha256", DIGEST)}))
        finding = result["collectors"]["startup_folders"]["assessments"][0]
        self.assertEqual(finding["score"], 0)
        self.assertEqual(finding["shortcut"], shortcut)
        invalid = dict(shortcut, status="parsed")
        result = assess_scan_report(report([entry(shortcut=invalid)]), "fixture")
        self.assertEqual(result["collectors"]["startup_folders"]["error"], "invalid_collector_report")

    def test_parsed_shortcut_commands_are_assessed_as_stored_configuration(self):
        current = report([entry(shortcut=SHORTCUT, executable_sha256=DIGEST)])
        normalized = normalize_inventory("startup_folders", current["collectors"]["startup_folders"]["report"])
        command, = normalized.artifacts[0].commands
        self.assertEqual((command.executable, command.arguments, command.working_directory),
                         (SHORTCUT["target_path"], SHORTCUT["arguments"], SHORTCUT["working_directory"]))
        self.assertIsNone(command.executable_sha256)
        result = assess_scan_report(current, "fixture", indicators=frozenset({("sha256", DIGEST)}))
        finding, = result["collectors"]["startup_folders"]["assessments"]
        self.assertEqual((finding["score"], finding["reasons"]), (25, ["Encoded startup command"]))
        self.assertEqual((finding["shortcut"], finding["attack_technique"]), (SHORTCUT, "T1547.001"))
        command_rule = CustomRule("Stored arguments", "startup_folders", "command", "-enc fixture", 40)
        finding = assess_scan_report(current, "fixture", rules=(command_rule,))["collectors"]["startup_folders"]["assessments"][0]
        self.assertEqual(finding["score"], 65)

    def test_unsupported_and_failed_shortcuts_never_supply_command_or_hash_signals(self):
        for status in ("unsupported", "error"):
            shortcut = dict(SHORTCUT, status=status, error="unsupported_shortcut_target")
            current = report([entry(shortcut=shortcut, executable_sha256=DIGEST)])
            result = assess_scan_report(current, "fixture", indicators=frozenset({("sha256", DIGEST)}))
            finding = result["collectors"]["startup_folders"]["assessments"][0]
            self.assertEqual(finding["score"], 0)
            self.assertEqual(finding["shortcut"]["status"], status)

    def test_malformed_parsed_targets_are_rejected_instead_of_becoming_commands(self):
        for target in (r"\\example.invalid\share\powershell.exe", r"..\powershell.exe", "", "C:\\Fixture\\..\\powershell.exe"):
            result = assess_scan_report(report([entry(shortcut=dict(SHORTCUT, target_path=target))]), "fixture")
            collector = result["collectors"]["startup_folders"]
            self.assertEqual((collector["status"], collector["error"], collector["assessments"]),
                             ("error", "invalid_collector_report", []))

    def test_new_existing_and_unknown_require_matching_successful_scope(self):
        for scope in (COMMON, USER):
            current = report([entry(scope)], scope)
            for baseline, expected, score in (
                (report([], scope), "new", 10), (current, "existing", 0),
                (report([], scope, "absent"), "new", 10),
                (report([], scope, "partial"), "unknown", 0),
                (report([], scope, "error"), "unknown", 0),
                (report([], dict(scope, folder_path=r"C:\Other\Startup")), "unknown", 0),
                ({"collectors": {}}, "unknown", 0), (None, "unknown", 0),
            ):
                with self.subTest(scope=scope["scope"], expected=expected, baseline=baseline):
                    result = assess_scan_report(current, "fixture", baseline)["collectors"]["startup_folders"]["assessments"][0]
                    self.assertEqual((result["baseline_status"], result["score"]), (expected, score))
                    self.assertEqual(result.get("attack_technique"), "T1547.001" if score else None)

    def test_user_identity_and_current_collection_gap_prevent_false_new_signals(self):
        for scope in (dict(USER, user_sid="S-1-5-21-456"), {k: v for k, v in USER.items() if k != "user_sid"}):
            result = assess_scan_report(report([entry(scope)], scope), "fixture", report([], USER))
            self.assertEqual(result["collectors"]["startup_folders"]["assessments"][0]["baseline_status"], "unknown")
        current = report([entry()], status="partial")
        result = assess_scan_report(current, "fixture", report([]))
        self.assertEqual(result["collectors"]["startup_folders"]["assessments"][0]["score"], 0)

    def test_normalization_does_not_invent_shortcut_commands_or_hash_evidence(self):
        shortcut = entry(command="powershell.exe -enc ignored", target=r"C:\inferred.exe")
        executable = dict(entry(name="fixture.exe"), file_type=".exe", executable_sha256=DIGEST.upper())
        raw = report([shortcut, executable])["collectors"]["startup_folders"]["report"]
        normalized = normalize_inventory("startup_folders", raw)
        self.assertEqual(normalized.artifacts[0].commands, [])
        self.assertEqual(normalized.artifacts[1].commands[0].executable_sha256, DIGEST)
        assessed = assess_scan_report(report([shortcut, executable]), "fixture", indicators=frozenset({("sha256", DIGEST)}))
        findings = assessed["collectors"]["startup_folders"]["assessments"]
        self.assertEqual([item["score"] for item in findings], [0, 60])
        self.assertEqual(findings[1]["attack_technique"], "T1547.001")

    def test_path_rules_score_folder_evidence_and_legacy_reports_stay_compatible(self):
        rule = CustomRule("Fixture path", "startup_folders", "path", "fixture.lnk", 40)
        result = assess_scan_report(report([entry()]), "fixture", rules=(rule,))
        self.assertEqual(result["collectors"]["startup_folders"]["assessments"][0]["score"], 40)
        legacy = {"collectors": {source: {"status": "error", "error": "fixture"}
                                 for source in ("registry", "scheduled_tasks", "services")}}
        self.assertNotIn("startup_folders", assess_scan_report(legacy, "fixture")["collectors"])
        targeted = assess_scan_report(report([entry()]), "fixture", target_source="registry")
        self.assertEqual(set(targeted["collectors"]), {"registry"})


@unittest.skipUnless(os.environ.get("PERSISTGUARD_TEST_DATABASE_URL"), "Requires a migrated PostgreSQL test database")
class StartupFolderIntegrationTests(unittest.TestCase):
    def test_findings_case_evidence_rules_and_tenant_role_boundaries(self):
        engine = create_engine(os.environ["PERSISTGUARD_TEST_DATABASE_URL"])
        self.addCleanup(engine.dispose)
        with engine.connect() as connection:
            # Keep an outer transaction open; closing the connection rolls all
            # fixture records back, including API savepoint commits.
            connection.begin()
            def database():
                with Session(connection, join_transaction_mode="create_savepoint") as session:
                    yield session

            with Session(connection, join_transaction_mode="create_savepoint") as session:
                orgs = [Organization(name="Startup fixture"), Organization(name="Other tenant")]
                users = [User(organization=org, email="fixture@example.test", role="admin") for org in orgs]
                endpoint = Endpoint(organization=orgs[0], hostname="Startup fixture", os_family="windows")
                session.add_all(users + [endpoint])
                session.flush()
                case = CaseRecord(organization_id=orgs[0].id, title="Startup case")
                now = datetime.now(timezone.utc)
                jobs = [ScanJob(organization_id=orgs[0].id, endpoint_id=endpoint.id, requested_by=users[0].id,
                                scan_type="persistence_full_scan", status="completed", result=raw,
                                created_at=now + timedelta(seconds=index), finished_at=now + timedelta(seconds=index))
                        for index, raw in enumerate((report([]), report([entry(shortcut=dict(SHORTCUT, arguments="--fixture-only"))])))]
                session.add_all(jobs + [case])
                session.flush()
                job_id, case_id = jobs[1].id, case.id
                actor = AuthenticatedUser("fixture", users[0].id, orgs[0].id, "admin", True)
                admin = actor
                other = AuthenticatedUser("other", users[1].id, orgs[1].id, "admin", True)
                session.commit()

            before = app.dependency_overrides.copy()
            app.dependency_overrides.update({database_session: database, linked_account: lambda: actor})
            try:
                with TestClient(app) as client:
                    assessment_url = f"/api/scan-jobs/{job_id}/assessment"
                    case_url = f"/api/workspace/cases/{case_id}/findings"
                    rules_url = "/api/detection-rules"
                    definition = {"name": "Startup fixture path", "source": "startup_folders", "field": "path",
                                  "pattern": "fixture.lnk", "score": 40}
                    for role in ("viewer", "analyst", "admin"):
                        actor = AuthenticatedUser("fixture", admin.user_id, admin.organization_id, role, True)
                        response = client.get(assessment_url)
                        self.assertEqual(response.status_code, 200, response.text)
                        finding = response.json()["collectors"]["startup_folders"]["assessments"][0]
                        self.assertEqual((finding["baseline_status"], finding["score"]), ("new", 10))
                        self.assertEqual(finding["shortcut"]["arguments"], "--fixture-only")
                        feed = client.get("/api/findings", params={"query": "Startup Folders T1547.001"})
                        self.assertEqual(feed.status_code, 200, feed.text)
                        self.assertEqual(feed.json()["total"], 1)
                        link = {"scan_job_id": str(job_id), "source": "startup_folders", "artifact_index": 0,
                                "fingerprint": finding["fingerprint"]}
                        response = client.post(case_url, json=link)
                        self.assertEqual(response.status_code, 403 if role == "viewer" else 201 if role == "analyst" else 200, response.text)
                        response = client.post(rules_url, json=definition)
                        self.assertEqual(response.status_code, 201 if role == "admin" else 403, response.text)
                    rule = response.json()
                    tested = client.post(f"{rules_url}/{rule['id']}/test", json={"revision": rule["revision"],
                                         "samples": [{"path": entry()["path"]}, {"path": "ordinary"}]})
                    self.assertEqual(tested.status_code, 200, tested.text)
                    published = client.put(f"{rules_url}/{rule['id']}/activation", json={"revision": rule["revision"], "enabled": True})
                    self.assertEqual(published.status_code, 200, published.text)
                    self.assertEqual(client.get(assessment_url).json()["collectors"]["startup_folders"]["assessments"][0]["score"], 50)
                    saved = client.get(case_url).json()[0]
                    self.assertEqual(saved["evidence"]["score"], 10)
                    self.assertEqual(saved["evidence"]["shortcut"]["target_path"], SHORTCUT["target_path"])
                    self.assertEqual(saved["evidence"]["shortcut"]["arguments"], "--fixture-only")
                    before_change = client.get(assessment_url).json()["collectors"]["startup_folders"]["assessments"][0]
                    with Session(connection, join_transaction_mode="create_savepoint") as session:
                        job = session.get(ScanJob, job_id)
                        job.result = report([entry(shortcut=dict(SHORTCUT, arguments="--changed-fixture"))])
                        session.commit()
                    after_change = client.get(assessment_url).json()["collectors"]["startup_folders"]["assessments"][0]
                    self.assertEqual(after_change["score"], before_change["score"])
                    self.assertNotEqual(after_change["fingerprint"], before_change["fingerprint"])
                    self.assertEqual(client.get(case_url).json()[0]["evidence"]["shortcut"]["arguments"], "--fixture-only")
                    missing = dict(link, artifact_index=100)
                    self.assertEqual(client.post(case_url, json=missing).status_code, 404)
                    environment = dict(SHORTCUT, status="unsupported", environment_target=r"%SystemRoot%\System32\cmd.exe",
                                       error="unresolved_environment_target")
                    for stored in (environment, NETWORK):
                        actor = admin
                        with Session(connection, join_transaction_mode="create_savepoint") as session:
                            stored_case = CaseRecord(organization_id=admin.organization_id, title="Unresolved evidence case")
                            session.add(stored_case)
                            session.get(ScanJob, job_id).result = report([entry(shortcut=stored)])
                            session.flush()
                            stored_url = f"/api/workspace/cases/{stored_case.id}/findings"
                            session.commit()
                        stored_finding = client.get(assessment_url).json()["collectors"]["startup_folders"]["assessments"][0]
                        stored_link = dict(link, fingerprint=stored_finding["fingerprint"])
                        response = client.post(stored_url, json=stored_link)
                        self.assertEqual(response.status_code, 201, response.text)
                        self.assertEqual(response.json()["evidence"]["shortcut"], stored)
                        for role in ("admin", "analyst", "viewer"):
                            actor = AuthenticatedUser("fixture", admin.user_id, admin.organization_id, role, True)
                            self.assertEqual(client.get(stored_url).json()[0]["evidence"]["shortcut"], stored)
                        if stored is NETWORK:
                            with Session(connection, join_transaction_mode="create_savepoint") as session:
                                changed = dict(NETWORK, network_share=r"\\changed.example.invalid\share")
                                session.get(ScanJob, job_id).result = report([entry(shortcut=changed)])
                                session.commit()
                            current = client.get(assessment_url).json()["collectors"]["startup_folders"]["assessments"][0]
                            self.assertEqual(current["score"], stored_finding["score"])
                            self.assertNotEqual(current["fingerprint"], stored_finding["fingerprint"])
                            self.assertEqual(client.get(stored_url).json()[0]["evidence"]["shortcut"], stored)
                        actor = other
                        self.assertEqual(client.get(stored_url).status_code, 404)
                    actor = other
                    self.assertEqual(client.get(assessment_url).status_code, 404)
                    self.assertEqual(client.get(case_url).status_code, 404)
                    self.assertEqual(client.post(case_url, json=link).status_code, 404)
                    self.assertEqual(client.get("/api/findings").json()["total"], 0)
            finally:
                app.dependency_overrides.clear()
                app.dependency_overrides.update(before)
