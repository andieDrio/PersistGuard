"""Stage A: bounded readiness, genuine PostgreSQL failures and recovery."""
import asyncio
import os
import socket
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

import httpx2
from cryptography.fernet import Fernet
from fastapi import HTTPException
from fastapi.testclient import TestClient
from persistguard.api import app
from persistguard.auth import AuthenticatedUser, database_session, local_identity
from persistguard.database import (
    DatabaseConfigurationError,
    DatabaseDeadlines,
    DatabaseLifecycle,
)
from persistguard.readiness import (
    Readiness,
    WorkerHealth,
    build_identity,
    check_dependencies,
    SCHEMA_REVISION,
)
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

FAST = {"PERSISTGUARD_DB_CONNECT_SECONDS": "2", "PERSISTGUARD_DB_POOL_SECONDS": "1",
        "PERSISTGUARD_DB_LOCK_MS": "150", "PERSISTGUARD_DB_STATEMENT_MS": "500",
        "PERSISTGUARD_READY_MS": "100", "PERSISTGUARD_WORKER_STALE_SECONDS": "30"}


class ResilienceConfigurationTests(unittest.TestCase):
    def test_a01_invalid_or_unbounded_configuration_is_rejected(self):
        for name, values in {
            "PERSISTGUARD_DB_CONNECT_SECONDS": ("0", "-1", "1", "31", "1.5", "secret-value"),
            "PERSISTGUARD_DB_POOL_SECONDS": ("0", "-1", "31", "NaN"),
            "PERSISTGUARD_DB_LOCK_MS": ("0", "49", "30001", "９９"),
            "PERSISTGUARD_DB_STATEMENT_MS": ("0", "99", "120001", "9"*5000),
        }.items():
            for value in values:
                with self.subTest(name=name, value_length=len(value)), patch.dict(os.environ, FAST | {name:value}):
                    with self.assertRaises(DatabaseConfigurationError) as error:
                        DatabaseDeadlines.configured()
                    self.assertNotIn("secret-value", str(error.exception))
        with patch.dict(os.environ, FAST | {"PERSISTGUARD_DB_LOCK_MS":"500"}):
            with self.assertRaises(DatabaseConfigurationError): DatabaseDeadlines.configured()

    def test_a02_operator_build_metadata_is_allowlisted(self):
        with patch.dict(os.environ, {"PERSISTGUARD_BUILD_REVISION":"A"*40,"PERSISTGUARD_BUILD_VERSION":"stage-a.1"}):
            self.assertEqual(build_identity()["revision"], "a"*40)
            self.assertEqual(build_identity()["version"], "stage-a.1")
        with patch.dict(os.environ, {"PERSISTGUARD_BUILD_REVISION":"C:/private/key", "PERSISTGUARD_BUILD_VERSION":"https://private/password"}):
            self.assertEqual(build_identity()["revision"], "unknown")
            self.assertEqual(build_identity()["version"], "unversioned")

    def test_a03_authentication_storage_probe_uses_synthetic_records_and_cleans_up(self):
        with TemporaryDirectory() as directory:
            key=Path(directory)/"key"; key.write_bytes(Fernet.generate_key())
            with patch.dict(os.environ, {"PERSISTGUARD_DATABASE_URL":"", "PERSISTGUARD_AUTH_DIRECTORY":str(Path(directory)/"auth"),
                 "PERSISTGUARD_SESSION_KEY_FILE":str(key), "PERSISTGUARD_DASHBOARD_ORIGINS":"https://dashboard.example.test",
                 "PERSISTGUARD_SESSION_INSECURE_LOOPBACK":"false"}):
                self.assertEqual(check_dependencies(), {"database":"unavailable", "authentication":"ready"})
                self.assertEqual(list((Path(directory)/"auth").rglob("*.probe")), [])
                key.write_bytes(b"broken")
                self.assertEqual(check_dependencies()["authentication"], "unavailable")

    def test_a04_authentication_storage_write_failure_is_sanitized(self):
        with patch.dict(os.environ, {"PERSISTGUARD_DATABASE_URL":"", "PERSISTGUARD_DASHBOARD_ORIGINS":"https://dashboard.example.test",
                 "PERSISTGUARD_SESSION_INSECURE_LOOPBACK":"false"}), patch("persistguard.readiness.BrowserSessions.configured", side_effect=OSError("private-path-and-key")):
            result=check_dependencies()
            self.assertEqual(result["authentication"], "unavailable")
            self.assertNotIn("private-path-and-key", str(result))


    def test_a24_readiness_schema_revision_tracks_stage_b_migration_head(self):
        self.assertEqual(SCHEMA_REVISION, "0029_alert_assignment_evidence")

    def test_a20_schema_mismatch_degrades_readiness_without_schema_changes(self):
        with patch.dict(os.environ, {"PERSISTGUARD_DATABASE_URL": "postgresql+psycopg://candidate:synthetic@127.0.0.1:55432/candidate"}):
            with patch("persistguard.readiness.identity_engine") as engine:
                engine.return_value.connect.return_value.__enter__.return_value.scalar.return_value="older_revision"
                self.assertEqual(check_dependencies()["database"],"schema_mismatch")


class ReadinessTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.env=patch.dict(os.environ, FAST); self.env.start()
        self.runtime=Readiness()
        self.previous=getattr(app.state,"readiness",None)
        app.state.readiness=self.runtime
        self.overrides=app.dependency_overrides.copy()
        self.stop=asyncio.Event()
        self.worker_task=asyncio.create_task(self.stop.wait())
        for name in ("alerts","scheduler"):
            health=WorkerHealth(task=self.worker_task); health.completed(True)
            self.runtime.workers[name]=health
        self.checker=patch("persistguard.readiness.check_dependencies", return_value={"database":"ready","authentication":"ready"})
        self.checker.start()
        self.client=httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app),base_url="https://dashboard.example.test")

    async def asyncTearDown(self):
        await self.client.aclose()
        await self.runtime.close()
        self.stop.set(); await self.worker_task
        app.state.readiness=self.previous
        app.dependency_overrides.clear(); app.dependency_overrides.update(self.overrides)
        self.checker.stop(); self.env.stop()

    async def test_a05_liveness_and_public_readiness_are_separate_and_redacted(self):
        self.assertEqual((await self.client.get("/healthz")).json(), {"status":"ok"})
        result=await self.client.get("/readyz")
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.json(),{"status":"ready"})
        self.assertEqual(result.headers["cache-control"],"no-store")
        self.assertNotIn("build",result.text)

    async def test_a06_required_dependency_failure_returns_503_and_recovers(self):
        # Verify immediate dependency recovery with caching disabled.
        # Stage B RESB20 separately verifies cache reuse and expiry.
        self.runtime.cache_ttl = 0
        for component in ("database","authentication"):
            with patch("persistguard.readiness.check_dependencies", return_value={"database":"ready","authentication":"ready",component:"unavailable"}):
                result=await self.client.get("/readyz")
                self.assertEqual(result.status_code,503)
                self.assertEqual(result.json(),{"status":"not_ready"})
                self.assertEqual(result.headers["retry-after"],"5")
                self.assertEqual((await self.client.get("/healthz")).status_code,200)
            self.assertEqual((await self.client.get("/readyz")).status_code,200)

    async def test_a07_worker_failure_staleness_and_stop_degrade_readiness(self):
        health=self.runtime.workers["alerts"]
        for state in ("starting","degraded","stale","stopped"):
            health.completed(True)
            if state=="starting": health.completed_at=0
            elif state=="degraded": health.completed(False)
            elif state=="stale": health.completed_at=time.monotonic()-31
            else: health.task=None
            self.assertEqual((await self.client.get("/readyz")).status_code,503,state)
        health.task=self.worker_task; health.completed(True)
        self.assertEqual((await self.client.get("/readyz")).status_code,200)

    async def test_a08_draining_never_starts_another_dependency_probe(self):
        self.runtime.draining=True
        self.assertEqual((await self.client.get("/readyz")).status_code,503)
        self.assertIsNone(self.runtime.probe)

    async def test_a09_concurrent_timed_out_polls_share_one_retained_probe(self):
        release=threading.Event(); calls=[]
        def slow():
            calls.append(True); release.wait(5)
            return {"database":"ready","authentication":"ready"}
        try:
            with patch("persistguard.readiness.check_dependencies",side_effect=slow):
                started=time.monotonic()
                results=await asyncio.gather(*(self.client.get("/readyz") for _ in range(12)))
                self.assertTrue(all(result.status_code==503 for result in results))
                self.assertLess(time.monotonic()-started,2)
                self.assertEqual(len(calls),1)
                self.assertFalse(self.runtime.probe.done())
                self.assertEqual((await self.client.get("/readyz")).status_code,503)
                self.assertEqual(len(calls),1)
        finally:
            release.set()
            await self.runtime.probe
        self.assertEqual((await self.client.get("/readyz")).status_code,200)

    async def test_a10_cancelled_waiter_does_not_cancel_probe_or_return_stale_health(self):
        release=threading.Event()
        def slow():
            release.wait(5); return {"database":"ready","authentication":"ready"}
        try:
            with patch("persistguard.readiness.check_dependencies",side_effect=slow):
                waiter=asyncio.create_task(self.runtime.snapshot())
                await asyncio.sleep(.02); waiter.cancel()
                with self.assertRaises(asyncio.CancelledError): await waiter
                self.assertFalse(self.runtime.probe.cancelled())
                self.runtime.draining=True
                release.set(); await self.runtime.probe
                self.assertEqual(await self.runtime.snapshot(),{"lifecycle":"draining"})
        finally: release.set()

    async def test_a11_diagnostics_require_existing_server_verified_platform_grant(self):
        for role,platform in (("admin",False),("analyst",False),("viewer",False)):
            app.dependency_overrides[local_identity]=lambda role=role,platform=platform: AuthenticatedUser("fixture",uuid4(),uuid4(),role,True,platform)
            result=await self.client.get("/api/operations/readiness")
            self.assertEqual(result.status_code,403)
            self.assertNotIn("checks",result.text)
        app.dependency_overrides[local_identity]=lambda: AuthenticatedUser("fixture",uuid4(),uuid4(),"admin",True,True)
        result=await self.client.get("/api/operations/readiness")
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.json()["checks"]["database"],"ready")
        self.assertEqual(set(result.json()["build"]),{"revision","version","schema"})
        app.dependency_overrides.pop(local_identity)
        self.assertEqual((await self.client.get("/api/operations/readiness")).status_code,401)

    async def test_a12_unexpected_probe_errors_are_sanitized(self):
        with patch("persistguard.readiness.check_dependencies",side_effect=RuntimeError("private-password-path")):
            result=await self.client.get("/readyz")
            self.assertEqual(result.status_code,503)
            self.assertNotIn("private-password-path",result.text)


    async def test_a21_worker_results_track_failure_and_recovery(self):
        from persistguard.alerts import run_alerts
        from persistguard.scan_schedules import run_scheduler
        for runner,path in ((run_alerts,"persistguard.alerts.process_alerts"),
                            (run_scheduler,"persistguard.scan_schedules.process_due_schedules")):
            health=WorkerHealth()
            for failed in (True,False):
                stop=asyncio.Event()
                def process(engine):
                    stop.set()
                    if failed: raise OperationalError("private-query",{},Exception("private-secret"))
                with patch(path,side_effect=process), patch("persistguard.alerts.identity_engine"), patch("persistguard.scan_schedules.identity_engine"):
                    await runner("fixture",stop,health)
                self.assertEqual(health.successful,not failed)
                self.assertGreater(health.completed_at,0)

    async def test_a22_temporary_http_errors_preserve_custom_retry_and_prevent_caching(self):
        def unavailable(): raise HTTPException(503,"Service temporarily unavailable",headers={"Retry-After":"12"})
        app.dependency_overrides[local_identity]=unavailable
        result=await self.client.get("/api/operations/readiness")
        self.assertEqual(result.status_code,503)
        self.assertEqual(result.headers["retry-after"],"12")
        self.assertEqual(result.headers["cache-control"],"no-store")


@unittest.skipUnless(os.getenv("PERSISTGUARD_TEST_DATABASE_URL"),"Requires isolated PostgreSQL")
class DatabaseFailureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for name in ("PERSISTGUARD_DATABASE_URL","PERSISTGUARD_TEST_DATABASE_URL"):
            value=os.environ.get(name)
            if not value: raise RuntimeError("Missing isolated database configuration")
            url=make_url(value)
            if (url.database,url.username)!=("persistguard_regression","persistguard_regression"):
                raise RuntimeError("Unapproved database target")
            engine=create_engine(url,connect_args={"connect_timeout":5})
            try:
                with engine.connect() as c:
                    if tuple(c.execute(text("SELECT current_database(),current_user,rolsuper FROM pg_roles WHERE rolname=current_user")).one()) != ("persistguard_regression","persistguard_regression",False):
                        raise RuntimeError("Unapproved database identity")
            finally: engine.dispose()

    def setUp(self):
        self.enterContext(patch.dict(os.environ,FAST))
        self.manager=DatabaseLifecycle(); self.addCleanup(self.manager.dispose)
        self.url=os.environ["PERSISTGUARD_TEST_DATABASE_URL"]
        self.engine=self.manager.engine(self.url)

    def test_a13_server_deadlines_override_url_options_and_apply_to_new_connections(self):
        url=make_url(self.url).update_query_dict({"options":"-c statement_timeout=0 -c lock_timeout=0 -c application_name=stage_a_fixture","connect_timeout":"0"})
        engine=self.manager.engine(url)
        with engine.connect() as c:
            self.assertEqual(c.scalar(text("SHOW statement_timeout")),"500ms")
            self.assertEqual(c.scalar(text("SHOW lock_timeout")),"150ms")
            self.assertEqual(c.scalar(text("SHOW application_name")),"stage_a_fixture")

    def test_a14_pool_exhaustion_is_bounded_and_recovers(self):
        held=[]
        try:
            for _ in range(self.engine.pool.size()+self.engine.pool._max_overflow): held.append(self.engine.connect())
            started=time.monotonic()
            with self.assertRaises(PoolTimeoutError): self.engine.connect()
            self.assertGreaterEqual(time.monotonic()-started,.9)
            self.assertLess(time.monotonic()-started,3)
        finally:
            for connection in held: connection.close()
        with self.engine.connect() as c: self.assertEqual(c.scalar(text("SELECT 1")),1)
        self.assertEqual(self.engine.pool.checkedout(),0)

    def test_a15_statement_timeout_rolls_back_partial_write_and_recovers(self):
        table="stagea_"+uuid4().hex
        with self.engine.begin() as c: c.execute(text(f"CREATE TABLE {table} (id integer)"))
        try:
            started=time.monotonic()
            with self.assertRaises(OperationalError):
                with self.engine.begin() as c:
                    c.execute(text(f"INSERT INTO {table} VALUES (1)"))
                    c.execute(text("SELECT pg_sleep(3)"))
            self.assertLess(time.monotonic()-started,2)
            with self.engine.connect() as c: self.assertEqual(c.scalar(text(f"SELECT count(*) FROM {table}")),0)
        finally:
            with self.engine.begin() as c: c.execute(text(f"DROP TABLE {table}"))

    def test_a16_real_row_lock_timeout_preserves_data_and_recovers(self):
        table="stagea_"+uuid4().hex
        with self.engine.begin() as c:
            c.execute(text(f"CREATE TABLE {table} (id integer PRIMARY KEY, value integer)"))
            c.execute(text(f"INSERT INTO {table} VALUES (1,0)"))
        try:
            with self.engine.connect() as owner:
                transaction=owner.begin()
                owner.execute(text(f"UPDATE {table} SET value=1 WHERE id=1"))
                started=time.monotonic()
                with self.assertRaises(OperationalError):
                    with self.engine.begin() as c: c.execute(text(f"UPDATE {table} SET value=2 WHERE id=1"))
                self.assertLess(time.monotonic()-started,1.5)
                transaction.rollback()
            with self.engine.begin() as c:
                self.assertEqual(c.scalar(text(f"SELECT value FROM {table} WHERE id=1")),0)
                c.execute(text(f"UPDATE {table} SET value=3 WHERE id=1"))
            with self.engine.connect() as c: self.assertEqual(c.scalar(text(f"SELECT value FROM {table} WHERE id=1")),3)
        finally:
            with self.engine.begin() as c: c.execute(text(f"DROP TABLE {table}"))

    def test_a17_stalled_connection_handshake_is_bounded_and_real_db_recovers(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0)); listener.listen(1)
            listener.settimeout(5)
            release=threading.Event()
            def stall():
                try:
                    connection,_=listener.accept()
                    with connection: release.wait(5)
                except OSError: pass
            thread=threading.Thread(target=stall); thread.start()
            stalled=make_url(self.url).set(host="127.0.0.1",port=listener.getsockname()[1]).update_query_dict({"sslmode":"disable"})
            try:
                started=time.monotonic()
                with self.assertRaises(OperationalError): self.manager.engine(stalled).connect()
                self.assertLess(time.monotonic()-started,5)
            finally: release.set(); thread.join(6)
        with self.engine.connect() as c: self.assertEqual(c.scalar(text("SELECT 1")),1)

    def test_a18_dependency_returns_sanitized_retryable_failure_and_closes_transaction(self):
        with patch("persistguard.auth.identity_engine",return_value=self.engine):
            dependency=database_session(); session=next(dependency)
            session.execute(text("SELECT 1"))
            error=OperationalError("private-sql",{},Exception("private-password"))
            from fastapi import HTTPException
            with self.assertRaises(HTTPException) as result: dependency.throw(error)
            self.assertEqual(result.exception.status_code,503)
            self.assertEqual(result.exception.headers["Retry-After"],"5")
            self.assertNotIn("private",result.exception.detail)
        self.assertEqual(self.engine.pool.checkedout(),0)

    def test_a19_actual_database_probe_checks_schema_without_external_provider(self):
        with patch("persistguard.readiness.identity_engine",return_value=self.engine):
            self.assertEqual(check_dependencies()["database"],"ready")

    def test_a23_real_lifespan_checks_both_workers_database_and_auth_store(self):
        with TemporaryDirectory() as directory:
            key=Path(directory)/"key"; key.write_bytes(Fernet.generate_key())
            with patch.dict(os.environ, {"PERSISTGUARD_AUTH_DIRECTORY":str(Path(directory)/"auth"),
                 "PERSISTGUARD_SESSION_KEY_FILE":str(key),"PERSISTGUARD_DASHBOARD_ORIGINS":"https://dashboard.example.test",
                 "PERSISTGUARD_SESSION_INSECURE_LOOPBACK":"false", "PERSISTGUARD_INTEGRATION_KEY_FILE":""}):
                with TestClient(app) as client:
                    deadline=time.monotonic()+5
                    while True:
                        result=client.get("/readyz")
                        if result.status_code==200 or time.monotonic()>=deadline: break
                        time.sleep(.02)
                    self.assertEqual(result.status_code,200,result.text)
                    self.assertEqual(result.json(),{"status":"ready"})
                    self.assertEqual(set(app.state.readiness.workers),{"alerts","scheduler"})
                self.assertTrue(app.state.readiness.draining)
                self.assertEqual(list((Path(directory)/"auth").rglob("*.probe")),[])


class SchedulerConfigurationRegressionTests(unittest.IsolatedAsyncioTestCase):

    async def test_res24_scheduler_configuration_failure(self):
        import asyncio
        from unittest.mock import patch

        from persistguard import scan_schedules
        from persistguard.database import DatabaseConfigurationError
        from persistguard.readiness import WorkerHealth

        stop = asyncio.Event()
        health = WorkerHealth()
        sensitive = "synthetic-private-config-marker"

        async def controlled_wait(awaitable, timeout):
            awaitable.close()

            self.assertEqual(timeout, 30)
            self.assertFalse(health.successful)
            self.assertGreater(health.completed_at, 0)
            self.assertFalse(asyncio.current_task().done())

            stop.set()
            return True

        with (
            patch.object(
                scan_schedules,
                "identity_engine",
                side_effect=DatabaseConfigurationError(sensitive),
            ) as acquire,
            patch.object(
                scan_schedules,
                "process_due_schedules",
            ) as process,
            patch.object(
                scan_schedules.asyncio,
                "wait_for",
                side_effect=controlled_wait,
            ),
            self.assertLogs(
                scan_schedules.logger,
                level="WARNING",
            ) as logs,
        ):
            task = asyncio.create_task(
                scan_schedules.run_scheduler(
                    "fixture", stop, health
                )
            )
            await task

        acquire.assert_called_once_with("fixture")
        process.assert_not_called()

        self.assertTrue(stop.is_set())
        self.assertTrue(task.done())
        self.assertIsNone(task.exception())
        self.assertFalse(health.successful)
        self.assertNotIn(sensitive, "\n".join(logs.output))

    async def test_res25_scheduler_configuration_recovery(self):
        import asyncio
        from unittest.mock import patch, sentinel

        from persistguard import scan_schedules
        from persistguard.database import DatabaseConfigurationError
        from persistguard.readiness import WorkerHealth

        stop = asyncio.Event()
        health = WorkerHealth()
        states = []

        async def controlled_wait(awaitable, timeout):
            awaitable.close()

            self.assertEqual(timeout, 30)
            self.assertGreater(health.completed_at, 0)
            self.assertFalse(asyncio.current_task().done())

            states.append(health.successful)

            if len(states) == 1:
                raise asyncio.TimeoutError

            stop.set()
            return True

        with (
            patch.object(
                scan_schedules,
                "identity_engine",
                side_effect=[
                    DatabaseConfigurationError(
                        "synthetic configuration failure"
                    ),
                    sentinel.engine,
                ],
            ) as acquire,
            patch.object(
                scan_schedules,
                "process_due_schedules",
            ) as process,
            patch.object(
                scan_schedules.asyncio,
                "wait_for",
                side_effect=controlled_wait,
            ),
            self.assertLogs(
                scan_schedules.logger,
                level="WARNING",
            ),
        ):
            task = asyncio.create_task(
                scan_schedules.run_scheduler(
                    "fixture", stop, health
                )
            )
            await task

        self.assertEqual(states, [False, True])
        self.assertEqual(acquire.call_count, 2)
        process.assert_called_once_with(sentinel.engine)

        self.assertTrue(health.successful)
        self.assertTrue(stop.is_set())
        self.assertTrue(task.done())
        self.assertIsNone(task.exception())
