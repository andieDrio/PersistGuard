"""Isolated lifecycle checks; no live server or database is touched."""
import asyncio
import os
import threading
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from fastapi import FastAPI
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from persistguard import alerts
from persistguard.database import DatabaseLifecycle


class ShutdownTests(unittest.IsolatedAsyncioTestCase):
    async def test_b01_active_workers_finish_before_pool_disposal(self):
        manager = DatabaseLifecycle()
        app = FastAPI()
        entered = [threading.Event(), threading.Event()]
        release = threading.Event()
        finished = [threading.Event(), threading.Event()]
        disposed = threading.Event()
        engine = Mock()
        engine.dispose.side_effect = disposed.set

        def work(index):
            entered[index].set()
            if not release.wait(5):
                raise RuntimeError("test timed out waiting for release")
            finished[index].set()

        async def run_lifespan():
            async with alerts.application_lifespan(app):
                manager.engine("fixture")
                for event in entered:
                    self.assertTrue(await asyncio.to_thread(event.wait, 3))

        with patch.dict(os.environ, {"PERSISTGUARD_DATABASE_URL": "fixture"}), \
             patch.object(alerts, "database_lifecycle", manager), \
             patch("persistguard.database.create_engine", return_value=engine), \
             patch("persistguard.alerts.identity_engine", return_value=engine), \
             patch("persistguard.scan_schedules.identity_engine", return_value=engine), \
             patch("persistguard.alerts.process_alerts", side_effect=lambda _: work(0)), \
             patch("persistguard.scan_schedules.process_due_schedules", side_effect=lambda _: work(1)):
            task = asyncio.create_task(run_lifespan())
            try:
                for event in entered:
                    self.assertTrue(await asyncio.to_thread(event.wait, 3))
                await asyncio.sleep(0.05)
                self.assertTrue(app.state.readiness.draining)
                self.assertFalse(disposed.is_set())
                self.assertFalse(task.done())
            finally:
                release.set()
                await asyncio.wait_for(task, 5)
            self.assertTrue(all(event.is_set() for event in finished))
            self.assertTrue(disposed.is_set())
            engine.dispose.assert_called_once()


@unittest.skipUnless(os.getenv("PERSISTGUARD_TEST_DATABASE_URL"), "Requires isolated PostgreSQL")
class DatabaseInterruptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for name in ("PERSISTGUARD_DATABASE_URL", "PERSISTGUARD_TEST_DATABASE_URL"):
            value = os.environ.get(name)
            if not value:
                raise RuntimeError("Missing isolated database configuration")
            url = make_url(value)
            if url.get_backend_name() != "postgresql" or (url.database, url.username) != ("persistguard_regression", "persistguard_regression"):
                raise RuntimeError("Unapproved database target")
            engine = create_engine(url, connect_args={"connect_timeout": 5})
            try:
                with engine.connect() as connection:
                    identity = connection.execute(text("SELECT current_database(), current_user, rolsuper FROM pg_roles WHERE rolname = current_user")).one()
                    if tuple(identity) != ("persistguard_regression", "persistguard_regression", False):
                        raise RuntimeError("Unapproved database identity")
            finally:
                engine.dispose()

    def test_b03_terminated_test_connection_rolls_back_and_pool_recovers(self):
        manager = DatabaseLifecycle()
        self.addCleanup(manager.dispose)
        engine = manager.engine(os.environ["PERSISTGUARD_TEST_DATABASE_URL"])
        table = "stageb_" + uuid4().hex
        with engine.begin() as connection:
            connection.execute(text(f"CREATE TABLE {table} (id integer)"))
        try:
            with engine.connect() as victim:
                transaction = victim.begin()
                victim.execute(text(f"INSERT INTO {table} VALUES (1)"))
                pid = victim.scalar(text("SELECT pg_backend_pid()"))
                # Terminate only the backend owned by this test's connection.
                with engine.connect() as controller:
                    self.assertTrue(controller.scalar(text("SELECT pg_terminate_backend(:pid)"), {"pid": pid}))
                with self.assertRaises(DBAPIError):
                    victim.execute(text("SELECT 1"))
                transaction.rollback()
            with engine.begin() as connection:
                self.assertEqual(connection.scalar(text(f"SELECT count(*) FROM {table}")), 0)
                connection.execute(text(f"INSERT INTO {table} VALUES (2)"))
            with engine.connect() as connection:
                self.assertEqual(connection.scalar(text(f"SELECT id FROM {table}")), 2)
            self.assertEqual(engine.pool.checkedout(), 0)
        finally:
            with engine.begin() as connection:
                connection.execute(text(f"DROP TABLE {table}"))


class ShutdownProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_b02_retained_probe_finishes_before_pool_disposal(self):
        manager = DatabaseLifecycle()
        app = FastAPI()
        entered, release, disposed = (threading.Event() for _ in range(3))
        engine = Mock()
        engine.dispose.side_effect = disposed.set

        def probe():
            entered.set()
            if not release.wait(5):
                raise RuntimeError("test timed out waiting for release")
            return {"database": "ready", "authentication": "ready"}

        async def run_lifespan():
            async with alerts.application_lifespan(app):
                manager.engine("fixture")
                snapshot = asyncio.create_task(app.state.readiness.snapshot())
                self.assertTrue(await asyncio.to_thread(entered.wait, 3))
                return snapshot

        with patch.dict(os.environ, {"PERSISTGUARD_DATABASE_URL": "", "PERSISTGUARD_READY_MS": "100"}), \
             patch.object(alerts, "database_lifecycle", manager), \
             patch("persistguard.database.create_engine", return_value=engine), \
             patch("persistguard.readiness.check_dependencies", side_effect=probe):
            task = asyncio.create_task(run_lifespan())
            try:
                self.assertTrue(await asyncio.to_thread(entered.wait, 3))
                await asyncio.sleep(0.15)
                self.assertFalse(disposed.is_set())
                self.assertFalse(task.done())
            finally:
                release.set()
                snapshot = await asyncio.wait_for(task, 5)
                await snapshot
            self.assertTrue(disposed.is_set())
            engine.dispose.assert_called_once()
