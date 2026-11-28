import asyncio
import gc
import os
import unittest
import warnings
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from unittest.mock import Mock, patch

from sqlalchemy import text
from sqlalchemy.orm import Session

from persistguard import alerts
from persistguard.auth import database_session
from persistguard.database import DatabaseLifecycle


class DatabaseLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.manager = DatabaseLifecycle()
        self.addCleanup(self.manager.dispose)

    def test_db01_reuse(self):
        with patch("persistguard.database.create_engine") as factory:
            self.assertIs(self.manager.engine("one"), self.manager.engine("one"))
            factory.assert_called_once_with("one", pool_pre_ping=True)

    def test_db02_concurrent_creation(self):
        with patch("persistguard.database.create_engine") as factory:
            with ThreadPoolExecutor(max_workers=8) as pool:
                engines = list(pool.map(self.manager.engine, ["one"] * 32))
            self.assertTrue(all(engine is engines[0] for engine in engines))
            factory.assert_called_once()

    def test_db03_normal_shutdown(self):
        with patch("persistguard.database.create_engine"):
            with self.manager.lifespan():
                engine = self.manager.engine("one")
                engine.dispose.assert_not_called()
            engine.dispose.assert_called_once()

    def test_db04_idempotent_cleanup(self):
        with patch("persistguard.database.create_engine"):
            engine = self.manager.engine("one")
            self.manager.dispose()
            self.manager.dispose()
            engine.dispose.assert_called_once()

    def test_db05_url_change_at_quiescence(self):
        first, second = Mock(), Mock()
        with patch("persistguard.database.create_engine", side_effect=[first, second]):
            with self.manager.lifespan():
                self.assertIs(self.manager.engine("one"), first)
                self.assertIs(self.manager.engine("two"), second)
                first.dispose.assert_not_called()
            first.dispose.assert_called_once()
            second.dispose.assert_called_once()

    def test_db06_request_exception_returns_connection(self):
        engine = self.manager.engine("sqlite://")
        with patch.dict(os.environ, {"PERSISTGUARD_DATABASE_URL": "sqlite://"}), patch(
            "persistguard.auth.identity_engine", return_value=engine
        ):
            dependency = database_session()
            session = next(dependency)
            connection = session.connection()
            with self.assertRaisesRegex(ValueError, "request"):
                dependency.throw(ValueError("request"))
            self.assertTrue(connection.closed)

    def test_db07_transaction_exception_rolls_back(self):
        engine = self.manager.engine("sqlite://")
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE fixture (id integer)"))
        with self.assertRaises(ValueError):
            with Session(engine) as session, session.begin():
                session.execute(text("INSERT INTO fixture VALUES (1)"))
                raise ValueError("worker")
        with engine.connect() as connection:
            self.assertEqual(connection.scalar(text("SELECT count(*) FROM fixture")), 0)

    def _shutdown_events(self, fail=False):
        events = []
        manager = self.manager

        @asynccontextmanager
        async def scheduler(app):
            try:
                yield
            finally:
                events.append("scheduler stopped")

        async def worker(url, stop):
            await stop.wait()
            await asyncio.sleep(0)
            events.append("alert stopped")

        async def run():
            with patch.object(alerts, "database_lifecycle", manager), patch.object(
                alerts, "scheduler_lifespan", scheduler
            ), patch.object(alerts, "run_alerts", worker), patch.dict(
                os.environ, {"PERSISTGUARD_DATABASE_URL": "fixture"}
            ), patch("persistguard.database.create_engine") as factory:
                factory.return_value.dispose.side_effect = lambda: events.append("disposed")
                async with alerts.application_lifespan(None):
                    manager.engine("fixture")
                    if fail:
                        raise ValueError("lifespan")

        if fail:
            with self.assertRaisesRegex(ValueError, "lifespan"):
                asyncio.run(run())
        else:
            asyncio.run(run())
        return events

    def test_db08_alert_stops_before_disposal(self):
        events = self._shutdown_events()
        self.assertLess(events.index("alert stopped"), events.index("disposed"))

    def test_db09_scheduler_stops_before_disposal(self):
        events = self._shutdown_events()
        self.assertLess(events.index("scheduler stopped"), events.index("disposed"))

    def test_db10_lifespan_exception(self):
        self.assertEqual(self._shutdown_events(True), ["alert stopped", "scheduler stopped", "disposed"])

    def test_db11_repeated_and_nested_lifespans(self):
        with patch("persistguard.database.create_engine", side_effect=lambda *a, **k: Mock()):
            for _ in range(3):
                with self.manager.lifespan():
                    engine = self.manager.engine("one")
                    with self.manager.lifespan():
                        self.assertIs(engine, self.manager.engine("one"))
                    engine.dispose.assert_not_called()
                    with self.assertRaises(RuntimeError):
                        self.manager.dispose()
                engine.dispose.assert_called_once()

    @unittest.skipUnless(os.getenv("PERSISTGUARD_TEST_DATABASE_URL"), "Requires PostgreSQL regression database")
    def test_db12_postgresql_pool_cleanup(self):
        url = os.environ["PERSISTGUARD_TEST_DATABASE_URL"]
        from sqlalchemy.engine import make_url
        self.assertEqual(make_url(url).database, "persistguard_regression")
        self.assertEqual(make_url(url).username, "persistguard_regression")
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            with self.manager.lifespan():
                engine = self.manager.engine(url)
                with engine.connect() as connection:
                    self.assertEqual(connection.execute(text(
                        "SELECT current_database(), current_user, current_setting('is_superuser')"
                    )).one(), ("persistguard_regression", "persistguard_regression", "off"))
                    raw = connection.connection.driver_connection
                self.assertEqual(engine.pool.checkedout(), 0)
                self.assertFalse(raw.closed)
            self.assertTrue(raw.closed)
            del raw, engine
            gc.collect()
        self.assertFalse([w for w in caught if issubclass(w.category, ResourceWarning)])
