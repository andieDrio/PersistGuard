"""Persistent browser authentication: real role/tenant checks and local store safety."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete
from sqlalchemy.orm import Session

from persistguard.api import app
from persistguard.auth import database_session
from persistguard.browser_sessions import (
    BrowserSessions,
    COOKIE_NAME,
    SESSION_SECONDS,
    StoreUnavailable,
    login_key,
    session_cookie_name,
)
from persistguard.models import Organization, User, AuditEvent

PASSWORD = "Synthetic-test-password-2026!"
ORIGIN = "https://dashboard.example.test"


class BrowserSessionStoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(TemporaryDirectory())
        self.key = Path(self.directory)/"key"
        self.key.write_bytes(Fernet.generate_key())
        self.store = BrowserSessions(Path(self.directory)/"auth",self.key)
        self.username = "existing-user"
        self.store.provision(self.username,uuid4(),"https://issuer.example.test/","existing",PASSWORD)
        self.credential = self.store.credential(self.username)

    def test_store00_duplicate_provision_cannot_replace_existing_account_credential(self):
        original = self.store.credential(self.username)
        with self.assertRaises(ValueError):
            self.store.provision(self.username.upper(), uuid4(), "https://other.example.test/", "other", PASSWORD + "different")
        self.assertEqual(self.store.credential(self.username), original)

    def test_store01_survives_store_recreation_without_exposing_credentials(self):
        token,record = self.store.create(self.credential)
        restored = BrowserSessions(self.store.directory,self.key).load(token)
        self.assertEqual(restored,record)
        self.assertNotIn("existing",token)
        self.assertEqual(len(token),43)
        for path in self.store.directory.rglob("*.enc"):
            self.assertNotIn(PASSWORD.encode(),path.read_bytes())
            self.assertNotIn(self.username.encode(),path.read_bytes())

    def test_store02_tampering_and_path_traversal_never_authenticate(self):
        token,_ = self.store.create(self.credential)
        for invalid in (None,"../../key",token+"x",("A" if token[0]!="A" else "B")+token[1:]):
            self.assertIsNone(self.store.load(invalid))
        self.assertTrue(self.key.exists())

    def test_store03_absolute_expiry_is_enforced_and_record_removed(self):
        token,record = self.store.create(self.credential)
        with patch("persistguard.browser_sessions.time.time",return_value=record["expires_at"]):
            self.assertIsNone(self.store.load(token))
        self.assertFalse(list((self.store.directory/"sessions").glob("*.enc")))

    def test_store04_revocation_rejects_replayed_cookie(self):
        token,_ = self.store.create(self.credential)
        self.store.revoke(token)
        self.assertIsNone(BrowserSessions(self.store.directory,self.key).load(token))

    def test_store05_password_reset_and_credential_removal_invalidate_sessions(self):
        token,_ = self.store.create(self.credential)
        self.store.provision(self.username,self.credential["user_id"],self.credential["issuer"],self.credential["subject"],PASSWORD+"2",replace=True)
        self.assertIsNone(self.store.load(token))
        fresh,_ = self.store.create(self.store.credential(self.username))
        (self.store.directory/"credentials"/(login_key(self.username)+".enc")).unlink()
        self.assertIsNone(self.store.load(fresh))

    def test_store06_throttle_coordinates_concurrent_workers_and_persists(self):
        def attempt(_):
            return BrowserSessions(self.store.directory,self.key).attempt(self.username)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(attempt,range(8)))
        self.assertEqual(sum(results),5)
        self.assertFalse(BrowserSessions(self.store.directory,self.key).attempt(self.username))
        self.store.accepted(self.username)
        self.assertTrue(self.store.attempt(self.username))

    def test_store07_corrupt_storage_fails_closed(self):
        token,_ = self.store.create(self.credential)
        path = next((self.store.directory/"sessions").glob("*.enc"))
        path.write_bytes(b"corrupt")
        with self.assertRaises(StoreUnavailable):
            self.store.load(token)

    def test_store08_expired_throttle_buckets_do_not_lock_account_forever(self):
        for _ in range(5):self.assertTrue(self.store.attempt(self.username))
        self.assertFalse(self.store.attempt(self.username))
        import time
        with patch("persistguard.browser_sessions.time.time",return_value=time.time()+301):
            self.assertTrue(self.store.attempt(self.username))

    def test_store09_cookie_name_is_isolated_per_application_instance(self):
        with patch.dict(os.environ,{"PERSISTGUARD_SESSION_COOKIE_NAME":"pg_browser_session_candidate"}):
            self.assertEqual(session_cookie_name(),"pg_browser_session_candidate")
        with patch.dict(os.environ,{"PERSISTGUARD_SESSION_COOKIE_NAME":"pg_browser_session_primary"}):
            self.assertEqual(session_cookie_name(),"pg_browser_session_primary")
        with patch.dict(os.environ,{"PERSISTGUARD_SESSION_COOKIE_NAME":"invalid cookie name"}):
            with self.assertRaises(ValueError):
                session_cookie_name()


@unittest.skipUnless(os.getenv("PERSISTGUARD_TEST_DATABASE_URL"),"Requires dedicated PostgreSQL")
class BrowserAuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.public_key=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)

    def setUp(self):
        self.engine = create_engine(os.environ["PERSISTGUARD_TEST_DATABASE_URL"])
        self.addCleanup(self.engine.dispose)
        self.directory = self.enterContext(TemporaryDirectory())
        self.key = Path(self.directory)/"key"
        self.key.write_bytes(Fernet.generate_key())
        public=Path(self.directory)/"public.pem"
        public.write_bytes(self.public_key)
        self.enterContext(patch.dict(os.environ,{
            "PERSISTGUARD_AUTH_DIRECTORY":str(Path(self.directory)/"auth"),
            "PERSISTGUARD_SESSION_KEY_FILE":str(self.key),
            "PERSISTGUARD_DASHBOARD_ORIGINS":ORIGIN,
            "PERSISTGUARD_SESSION_INSECURE_LOOPBACK":"false",
            "PERSISTGUARD_SESSION_COOKIE_NAME":COOKIE_NAME,
            "PERSISTGUARD_AUTH_ISSUER":"https://browser-identity.example.test/",
            "PERSISTGUARD_AUTH_AUDIENCE":"https://persistguard.example.test/api",
            "PERSISTGUARD_AUTH_PUBLIC_KEY_FILE":str(public),
        }))
        self.store = BrowserSessions.configured()
        with Session(self.engine) as db,db.begin():
            organizations=[Organization(name="Browser auth "+str(uuid4())) for _ in range(2)]
            accounts=[User(organization=organizations[int(role=="other")],email=f"{role}-{uuid4()}@example.test",role="admin" if role=="other" else role,
                           platform_admin=role=="admin",identity_issuer="https://browser-identity.example.test/",identity_subject=str(uuid4())) for role in ("admin","analyst","viewer","other")]
            db.add_all(accounts);db.flush()
            self.orgs=[o.id for o in organizations]
            self.accounts={role:{"id":a.id,"email":a.email,"username":f"{role}-{uuid4()}","issuer":a.identity_issuer,"subject":a.identity_subject} for role,a in zip(("admin","analyst","viewer","other"),accounts)}
        self.addCleanup(self.cleanup_records)
        for account in self.accounts.values():
            self.store.provision(account["username"],account["id"],account["issuer"],account["subject"],PASSWORD)
        original = app.dependency_overrides.copy()
        def db():
            with Session(self.engine) as connection:yield connection
        app.dependency_overrides[database_session]=db
        self.addCleanup(lambda:(app.dependency_overrides.clear(),app.dependency_overrides.update(original)))
        self.client = TestClient(app,base_url=ORIGIN)
        self.addCleanup(self.client.close)

    def cleanup_records(self):
        with Session(self.engine) as db,db.begin():
            for model in (AuditEvent,User):db.execute(delete(model).where(model.organization_id.in_(self.orgs)))
            db.execute(delete(Organization).where(Organization.id.in_(self.orgs)))

    def login(self,role="admin",client=None):
        result=(client or self.client).post("/api/auth/login",headers={"Origin":ORIGIN},json={"username":self.accounts[role]["username"],"password":PASSWORD})
        self.assertEqual(result.status_code,200,result.text)
        return result.json()

    def headers(self,data):
        return {"Origin":ORIGIN,"X-CSRF-Token":data["csrf_token"]}

    def test_auth01_login_sets_secure_opaque_cookie_and_no_authentication_token_in_body(self):
        result=self.client.post("/api/auth/login",headers={"Origin":ORIGIN},json={"username":self.accounts["admin"]["username"],"password":PASSWORD})
        self.assertEqual(result.status_code,200,result.text)
        cookie=result.headers["set-cookie"]
        for flag in ("HttpOnly","Secure","SameSite=strict","Max-Age=28800","Path=/"):self.assertIn(flag,cookie)
        self.assertNotIn("Domain=",cookie)
        self.assertEqual(set(result.json()),{"authenticated","csrf_token","expires_at"})
        self.assertNotIn(PASSWORD,result.text)
        self.assertEqual(result.headers["cache-control"],"no-store")
        data=self.client.get("/api/session").json()
        self.assertTrue(data["platform_admin"])
        self.assertEqual(data["profile"]["id"],str(self.accounts["admin"]["id"]))

    def test_auth02_candidate_and_primary_sessions_coexist_in_one_browser(self):
        primary=self.login()
        primary_cookie=self.client.cookies.get(COOKIE_NAME)
        self.assertIsNotNone(primary_cookie)
        with patch.dict(os.environ,{"PERSISTGUARD_SESSION_COOKIE_NAME":"pg_browser_session_candidate"}):
            candidate=self.login()
            candidate_cookie=self.client.cookies.get("pg_browser_session_candidate")
            self.assertIsNotNone(candidate_cookie)
            self.assertEqual(self.client.get("/api/auth/session").status_code,200)
            candidate_identity=self.client.get("/api/session")
            self.assertEqual(candidate_identity.status_code,200,candidate_identity.text)
            self.assertTrue(candidate_identity.json()["platform_admin"])
            logout=self.client.post("/api/auth/logout",headers=self.headers(candidate))
            self.assertEqual(logout.status_code,200,logout.text)
            self.assertIn("pg_browser_session_candidate=",logout.headers["set-cookie"])
        self.assertEqual(self.client.cookies.get(COOKIE_NAME),primary_cookie)
        self.assertEqual(self.client.get("/api/auth/session").json(),primary)
        self.assertEqual(self.client.post("/api/auth/logout",headers=self.headers(primary)).status_code,200)

    def test_auth03_cookie_restores_identity_in_new_client(self):
        first=self.login()
        with TestClient(app,base_url=ORIGIN) as fresh:
            fresh.cookies.update(self.client.cookies)
            restored=fresh.get("/api/auth/session")
            self.assertEqual(restored.status_code,200,restored.text)
            self.assertEqual(restored.json(),first)
            self.assertTrue(fresh.get("/api/session").json()["platform_admin"])

    def test_auth05_logout_revokes_server_record_and_replay(self):
        data=self.login();cookie=self.client.cookies.get(COOKIE_NAME)
        result=self.client.post("/api/auth/logout",headers=self.headers(data))
        self.assertEqual(result.status_code,200,result.text)
        self.assertIn("Max-Age=0",result.headers["set-cookie"])
        self.client.cookies.set(COOKIE_NAME,cookie)
        self.assertEqual(self.client.get("/api/session").status_code,401)

    def test_auth06_cookie_mutations_require_both_exact_origin_and_csrf(self):
        data=self.login()
        body={"enabled":False,"cooldown_hours":12,"revision":1}
        for headers in ({},{"Origin":ORIGIN},{"X-CSRF-Token":data["csrf_token"]},
                        {"Origin":"https://attacker.example.test","X-CSRF-Token":data["csrf_token"]},
                        {"Origin":ORIGIN,"X-CSRF-Token":"wrong"}):
            self.assertEqual(self.client.patch("/api/alerts/suppression-settings",headers=headers,json=body).status_code,403)
        self.assertEqual(self.client.get("/api/alerts/suppression-settings").json()["revision"],1)
        malformed=self.client.patch("/api/alerts/suppression-settings",headers=[(b"origin",ORIGIN.encode()),(b"x-csrf-token",b"\xff")],json=body)
        self.assertEqual(malformed.status_code,403)
        self.assertEqual(self.client.patch("/api/alerts/suppression-settings",headers=self.headers(data),json=body).status_code,200)

    def test_auth07_analyst_and_viewer_never_gain_admin_from_sign_in(self):
        for role in ("analyst","viewer"):
            data=self.login(role)
            profile=self.client.get("/api/session").json()
            self.assertEqual(profile["profile"]["role"],role)
            self.assertFalse(profile["platform_admin"])
            self.assertEqual(self.client.patch("/api/alerts/suppression-settings",headers=self.headers(data),json={"enabled":False,"cooldown_hours":12,"revision":1}).status_code,403)

    def test_auth08_only_existing_platform_grant_can_select_another_tenant(self):
        self.login()
        selected=self.client.get("/api/session",headers={"X-PersistGuard-Tenant":str(self.orgs[1])})
        self.assertEqual(selected.status_code,200,selected.text)
        self.assertEqual(selected.json()["tenant"]["id"],str(self.orgs[1]))
        self.login("viewer")
        self.assertEqual(self.client.get("/api/session",headers={"X-PersistGuard-Tenant":str(self.orgs[1])}).status_code,403)

    def test_auth09_role_and_platform_revocation_apply_to_existing_cookie(self):
        data=self.login()
        with Session(self.engine) as db,db.begin():
            user=db.get(User,self.accounts["admin"]["id"]);user.platform_admin=False;user.role="viewer"
        profile=self.client.get("/api/session").json()
        self.assertFalse(profile["platform_admin"])
        self.assertEqual(profile["profile"]["role"],"viewer")
        self.assertEqual(self.client.patch("/api/alerts/suppression-settings",headers=self.headers(data),json={"enabled":False,"cooldown_hours":12,"revision":1}).status_code,403)

    def test_auth10_inactive_home_cannot_use_existing_cookie_or_platform_grant(self):
        self.login()
        with Session(self.engine) as db,db.begin():db.get(Organization,self.orgs[0]).status="disabled"
        for path in ("/api/auth/session","/api/alerts"):
            self.assertEqual(self.client.get(path).status_code,403)
        self.assertEqual(self.client.get("/api/session",headers={"X-PersistGuard-Tenant":str(self.orgs[1])}).status_code,403)

    def test_auth11_wrong_unknown_and_disabled_login_errors_are_generic(self):
        for username in (self.accounts["admin"]["username"],"unknown-user"):
            result=self.client.post("/api/auth/login",headers={"Origin":ORIGIN},json={"username":username,"password":"Secret-must-not-be-echoed"})
            self.assertEqual(result.status_code,401,result.text)
            self.assertEqual(result.json(),{"detail":"Username or password is incorrect."})
            self.assertNotIn(username,result.text)
        with Session(self.engine) as db,db.begin():db.get(Organization,self.orgs[0]).status="disabled"
        result=self.client.post("/api/auth/login",headers={"Origin":ORIGIN},json={"username":self.accounts["admin"]["username"],"password":PASSWORD})
        self.assertEqual(result.status_code,401)

    def test_auth12_password_reset_and_expiry_reject_existing_session(self):
        self.login();account=self.accounts["admin"]
        self.store.provision(account["username"],account["id"],account["issuer"],account["subject"],PASSWORD,replace=True)
        self.assertEqual(self.client.get("/api/auth/session").status_code,401)
        data=self.login()
        import time
        with patch("persistguard.browser_sessions.time.time",return_value=time.time()+SESSION_SECONDS+1):
            self.assertEqual(self.client.get("/api/auth/session").status_code,401)

    def test_auth13_login_and_logout_reject_cross_origin_requests(self):
        result=self.client.post("/api/auth/login",json={"username":self.accounts["admin"]["username"],"password":PASSWORD})
        self.assertEqual(result.status_code,403)
        data=self.login()
        result=self.client.post("/api/auth/logout",headers={"Origin":"https://attacker.example.test","X-CSRF-Token":data["csrf_token"]})
        self.assertEqual(result.status_code,403)
        self.assertEqual(self.client.get("/api/session").status_code,200)

    def test_auth14_malformed_and_oversized_forms_never_echo_passwords(self):
        marker="never-echo-this-password"
        for value in ({"username":"x","password":[marker]},{"username":"x","password":marker,"platform_admin":True}):
            result=self.client.post("/api/auth/login",headers={"Origin":ORIGIN},json=value)
            self.assertEqual(result.status_code,400)
            self.assertNotIn(marker,result.text)
        result=self.client.post("/api/auth/login",headers={"Origin":ORIGIN,"Content-Type":"application/json"},content=marker*500)
        self.assertEqual(result.status_code,413)
        self.assertNotIn(marker,result.text)

    def test_auth15_failed_login_throttle_survives_new_client(self):
        for _ in range(5):
            self.assertEqual(self.client.post("/api/auth/login",headers={"Origin":ORIGIN},json={"username":self.accounts["admin"]["username"],"password":"incorrect"}).status_code,401)
        with TestClient(app,base_url=ORIGIN) as fresh:
            result=fresh.post("/api/auth/login",headers={"Origin":ORIGIN},json={"username":self.accounts["admin"]["username"],"password":PASSWORD})
            self.assertEqual(result.status_code,429)
            self.assertNotIn("set-cookie",result.headers)

    def test_auth16_changed_identity_binding_does_not_reuse_old_session(self):
        self.login()
        with Session(self.engine) as db,db.begin():db.get(User,self.accounts["admin"]["id"]).identity_subject="changed-"+str(uuid4())
        self.assertEqual(self.client.get("/api/session").status_code,403)

    def test_auth17_failed_audit_never_issues_authenticated_cookie(self):
        with patch("persistguard.browser_auth.commit_audit_event",side_effect=HTTPException(503,"Audit log unavailable")):
            result=self.client.post("/api/auth/login",headers={"Origin":ORIGIN},json={"username":self.accounts["admin"]["username"],"password":PASSWORD})
        self.assertEqual(result.status_code,503)
        self.assertNotIn("set-cookie",result.headers)
        self.assertFalse(list((self.store.directory/"sessions").glob("*.enc")))

    def test_auth18_logout_still_revokes_and_clears_cookie_when_audit_fails(self):
        data=self.login();cookie=self.client.cookies.get(COOKIE_NAME)
        with patch("persistguard.browser_auth.commit_audit_event",side_effect=HTTPException(503,"Audit log unavailable")):
            result=self.client.post("/api/auth/logout",headers=self.headers(data))
        self.assertEqual(result.status_code,503)
        self.assertIn("Max-Age=0",result.headers["set-cookie"])
        self.client.cookies.set(COOKIE_NAME,cookie)
        self.assertEqual(self.client.get("/api/session").status_code,401)

    def test_auth19_insecure_cookie_opt_in_is_limited_to_loopback_origins(self):
        with patch.dict(os.environ,{"PERSISTGUARD_SESSION_INSECURE_LOOPBACK":"true"}):
            result=self.client.post("/api/auth/login",headers={"Origin":ORIGIN},json={"username":self.accounts["admin"]["username"],"password":PASSWORD})
            self.assertEqual(result.status_code,503)

    def test_auth20_invalid_authorization_does_not_fall_back_to_valid_cookie(self):
        self.login()
        self.assertEqual(self.client.get("/api/session",headers={"Authorization":"Bearer invalid"}).status_code,401)
        self.assertEqual(self.client.get("/api/session").status_code,200)

    def test_auth21_username_is_case_insensitive_and_email_is_not_login(self):
        account=self.accounts["admin"]
        denied=self.client.post("/api/auth/login",headers={"Origin":ORIGIN},json={"username":account["email"],"password":PASSWORD})
        self.assertEqual(denied.status_code,400)
        accepted=self.client.post("/api/auth/login",headers={"Origin":ORIGIN},json={"username":account["username"].upper(),"password":PASSWORD})
        self.assertEqual(accepted.status_code,200,accepted.text)
        self.assertEqual(self.client.get("/api/session").json()["profile"]["email"],account["email"])

    def test_auth22_operator_password_provisioning_preserves_viewer_permissions(self):
        from persistguard.provision_login import main
        account=self.accounts["viewer"]
        with patch("sys.argv",["provision_login","--user-id",str(account["id"]),"--username",account["username"],"--replace"]), patch("getpass.getpass",return_value=PASSWORD+"new"):
            main()
        result=self.client.post("/api/auth/login",headers={"Origin":ORIGIN},json={"username":account["username"],"password":PASSWORD+"new"})
        self.assertEqual(result.status_code,200,result.text)
        profile=self.client.get("/api/session").json()
        self.assertEqual(profile["profile"]["role"],"viewer")
        self.assertFalse(profile["platform_admin"])

    def test_auth23_failed_operator_audit_restores_previous_credential(self):
        from persistguard.provision_login import main
        account=self.accounts["admin"];original=self.store.credential(account["username"])
        with patch("sys.argv",["provision_login","--user-id",str(account["id"]),"--username",account["username"],"--replace"]), patch("getpass.getpass",return_value=PASSWORD+"new"), patch("persistguard.provision_login.commit_audit_event",side_effect=HTTPException(503,"Audit unavailable")):
            with self.assertRaises(HTTPException):main()
        self.assertEqual(self.store.credential(account["username"]),original)
        self.login()
