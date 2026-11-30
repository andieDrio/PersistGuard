"""Permanent Stage B shutdown and readiness regressions."""

import asyncio
import json
import os
import threading
import unittest

from types import SimpleNamespace
from unittest.mock import Mock, patch

from fastapi import FastAPI, HTTPException

from persistguard import alerts
from persistguard.database import DatabaseLifecycle
from persistguard.readiness import (
    Readiness,
    WorkerHealth,
    start_supervised_worker,
    readiness_response,
    operations_readiness,
)
from persistguard.worker_supervisor import RestartPolicy


HEALTHY = {
    "database": "ready",
    "authentication": "ready",
}


class ReadinessRegressionTests(
    unittest.IsolatedAsyncioTestCase
):
    def runtime(self, ttl=2):
        with patch.dict(
            os.environ,
            {
                "PERSISTGUARD_READY_CACHE_SECONDS": str(ttl),
                "PERSISTGUARD_READY_MS": "5000",
            },
        ):
            return Readiness()

    async def wait_until(self, condition):
        async with asyncio.timeout(3):
            while not condition():
                await asyncio.sleep(0.001)

    async def test_resb15_concurrent_shutdown(self):
        runtime = self.runtime()

        stops = [
            asyncio.Event(),
            asyncio.Event(),
        ]

        for name, stop in zip(
            ("alerts", "scheduler"), stops
        ):
            runtime.workers[name] = WorkerHealth(
                stop=stop
            )

        runtime.begin_drain()

        self.assertTrue(runtime.draining)
        self.assertTrue(
            all(stop.is_set() for stop in stops)
        )

        started = runtime._drain_started_at
        runtime.begin_drain()

        self.assertEqual(
            runtime._drain_started_at, started
        )

        self.assertEqual(
            await runtime.snapshot(),
            {"lifecycle": "draining"},
        )

        self.assertIsNone(runtime.probe)

    async def verify_lifespan_disposal(self, probe_only):
        manager = DatabaseLifecycle()
        app = FastAPI()

        count = 1 if probe_only else 2

        entered = [
            threading.Event() for _ in range(count)
        ]

        finished = [
            threading.Event() for _ in range(count)
        ]

        release = threading.Event()
        disposal_order = []
        snapshots = []
        engine = Mock()

        def dispose():
            disposal_order.append(
                all(event.is_set() for event in finished)
            )

        engine.dispose.side_effect = dispose

        def work(index):
            entered[index].set()

            if not release.wait(10):
                raise RuntimeError("Synthetic test timeout")

            finished[index].set()
            return HEALTHY

        async def run_lifespan():
            async with alerts.application_lifespan(app):
                manager.engine("fixture")

                if probe_only:
                    snapshots.append(
                        asyncio.create_task(
                            app.state.readiness.snapshot()
                        )
                    )

                for event in entered:
                    self.assertTrue(
                        await asyncio.to_thread(
                            event.wait, 3
                        )
                    )

        with (
            patch.dict(
                os.environ,
                {
                    "PERSISTGUARD_DATABASE_URL":
                        "" if probe_only else "fixture",
                },
            ),
            patch.object(
                alerts, "database_lifecycle", manager
            ),
            patch(
                "persistguard.database.create_engine",
                return_value=engine,
            ),
            patch(
                "persistguard.alerts.identity_engine",
                return_value=engine,
            ),
            patch(
                "persistguard.scan_schedules.identity_engine",
                return_value=engine,
            ),
            patch(
                "persistguard.alerts.process_alerts",
                side_effect=lambda _: work(0),
            ),
            patch(
                "persistguard.scan_schedules.process_due_schedules",
                side_effect=lambda _: work(1),
            ),
            patch(
                "persistguard.readiness.check_dependencies",
                side_effect=lambda: work(0),
            ),
        ):
            task = asyncio.create_task(run_lifespan())

            try:
                await self.wait_until(
                    lambda: all(
                        event.is_set() for event in entered
                    )
                )

                await self.wait_until(
                    lambda: app.state.readiness.draining
                )

                runtime = app.state.readiness

                if not probe_only:
                    self.assertEqual(
                        len(runtime.workers), 2
                    )

                    self.assertTrue(
                        all(
                            health.stop.is_set()
                            for health in runtime.workers.values()
                        )
                    )

                for _ in range(2):
                    task.cancel()
                    await asyncio.sleep(0.01)

                    self.assertFalse(task.done())
                    engine.dispose.assert_not_called()

                release.set()

                with self.assertRaises(
                    asyncio.CancelledError
                ):
                    await asyncio.wait_for(task, 5)

                self.assertEqual(disposal_order, [True])
                engine.dispose.assert_called_once()

            finally:
                release.set()

                await asyncio.gather(
                    task, *snapshots,
                    return_exceptions=True,
                )

    async def test_resb16_cancellation_safe_disposal(self):
        for probe_only in (False, True):
            with self.subTest(probe_only=probe_only):
                await self.verify_lifespan_disposal(
                    probe_only
                )

    async def test_resb17_shutdown_warning(self):
        runtime = self.runtime()
        runtime.shutdown_warning_seconds = 0.01

        release = asyncio.Event()
        task = asyncio.create_task(release.wait())

        runtime.begin_drain()

        waiter = asyncio.create_task(
            runtime.wait_for_consumer(task)
        )

        try:
            with self.assertLogs(
                "persistguard.readiness",
                level="WARNING",
            ) as logs:
                await self.wait_until(
                    lambda: runtime._shutdown_warning_emitted
                )

            self.assertTrue(
                any(
                    "Graceful shutdown budget exceeded"
                    in message
                    for message in logs.output
                )
            )

            self.assertFalse(task.done())
            self.assertFalse(waiter.done())

            waiter.cancel()
            await asyncio.sleep(0)

            self.assertFalse(waiter.done())
            self.assertFalse(task.cancelled())

            release.set()

            with self.assertRaises(
                asyncio.CancelledError
            ):
                await asyncio.wait_for(waiter, 2)

            self.assertTrue(task.done())
            self.assertFalse(task.cancelled())

        finally:
            release.set()

            await asyncio.gather(
                waiter, task,
                return_exceptions=True,
            )

    async def verify_restart_status(self, exhausted):
        runtime = self.runtime()
        stop = asyncio.Event()
        health = WorkerHealth()
        runtime.workers["alerts"] = health
        calls = 0

        async def worker():
            nonlocal calls
            calls += 1
            raise RuntimeError("Synthetic failure")

        task = start_supervised_worker(
            "alerts", worker, stop, health, 30
        )

        health.supervisor.policy = RestartPolicy(
            initial_delay=0.001 if exhausted else 10,
            max_delay=0.002 if exhausted else 30,
        )

        expected = (
            "exhausted" if exhausted else "restarting"
        )

        try:
            await self.wait_until(
                lambda: health.status(600) == expected
            )

            with patch(
                "persistguard.readiness.check_dependencies",
                return_value=HEALTHY,
            ):
                request = SimpleNamespace(
                    app=SimpleNamespace(
                        state=SimpleNamespace(
                            readiness=runtime
                        )
                    )
                )

                response = await readiness_response(
                    request, diagnostics=True
                )

            self.assertEqual(response.status_code, 503)

            data = json.loads(response.body)

            self.assertEqual(data["status"], "not_ready")
            self.assertEqual(
                data["checks"]["alerts"], expected
            )

            self.assertEqual(
                response.headers["cache-control"],
                "no-store",
            )

            self.assertEqual(
                response.headers["retry-after"], "5"
            )

            self.assertEqual(
                calls, 6 if exhausted else 1
            )

        finally:
            runtime.begin_drain()
            await asyncio.wait_for(task, 2)
            await runtime.close()

    async def test_resb18_restarting_readiness(self):
        await self.verify_restart_status(False)

    async def test_resb19_exhausted_readiness(self):
        await self.verify_restart_status(True)

    async def test_resb20_cache_policy(self):
        with patch.dict(os.environ):
            os.environ.pop(
                "PERSISTGUARD_READY_CACHE_SECONDS",
                None,
            )
            self.assertEqual(Readiness().cache_ttl, 2)

        for ttl in (-1, 6):
            with self.subTest(ttl=ttl):
                with self.assertRaises(ValueError):
                    self.runtime(ttl)

        for ttl in (0, 2, 5):
            with self.subTest(ttl=ttl):
                runtime = self.runtime(ttl)

                with patch(
                    "persistguard.readiness.check_dependencies",
                    return_value=HEALTHY,
                ) as probe:
                    first = await runtime.snapshot()
                    first["database"] = "modified"

                    second = await runtime.snapshot()

                    self.assertEqual(
                        second["database"], "ready"
                    )

                    self.assertEqual(
                        probe.call_count,
                        2 if ttl == 0 else 1,
                    )

                    if ttl == 0:
                        self.assertIsNone(
                            runtime._dependency_cache
                        )
                    else:
                        runtime._dependency_cache_at -= (
                            ttl + 1
                        )

                        await runtime.snapshot()

                        self.assertEqual(
                            probe.call_count, 2
                        )

                await runtime.close()

    async def test_resb21_single_flight_and_recovery(self):
        runtime = self.runtime()
        runtime.timeout = 0.02

        entered = threading.Event()
        release = threading.Event()

        def check():
            entered.set()

            if not release.wait(5):
                raise RuntimeError("Synthetic timeout")

            return HEALTHY

        with patch(
            "persistguard.readiness.check_dependencies",
            side_effect=check,
        ) as probe:
            requests = [
                asyncio.create_task(runtime.snapshot())
                for _ in range(25)
            ]

            try:
                self.assertTrue(
                    await asyncio.to_thread(
                        entered.wait, 2
                    )
                )

                results = await asyncio.gather(*requests)

                self.assertEqual(probe.call_count, 1)

                self.assertTrue(
                    all(
                        result["dependencies"] == "timeout"
                        for result in results
                    )
                )

                self.assertIsNone(
                    runtime._dependency_cache
                )

                self.assertFalse(runtime.probe.done())

            finally:
                release.set()

                if runtime.probe is not None:
                    await asyncio.shield(runtime.probe)

                await asyncio.gather(
                    *requests, return_exceptions=True
                )

            result = await runtime.snapshot()

            self.assertEqual(result["database"], "ready")
            self.assertEqual(probe.call_count, 1)

        await runtime.close()

        runtime = self.runtime()
        runtime.timeout = 0.01

        release = asyncio.Event()
        observed = asyncio.Event()

        async def failing_probe():
            await release.wait()
            raise RuntimeError("Synthetic private failure")

        observer = runtime._observe_probe_completion

        def observe(task):
            observer(task)
            observed.set()

        with (
            patch.object(
                runtime,
                "_run_dependency_probe",
                side_effect=failing_probe,
            ),
            patch.object(
                runtime,
                "_observe_probe_completion",
                side_effect=observe,
            ),
        ):
            try:
                result = await runtime.snapshot()

                self.assertEqual(
                    result["dependencies"], "timeout"
                )

                release.set()

                await asyncio.wait_for(
                    observed.wait(), 2
                )

                self.assertIsNone(
                    runtime._dependency_cache
                )

            finally:
                release.set()

                if runtime.probe is not None:
                    await asyncio.gather(
                        runtime.probe,
                        return_exceptions=True,
                    )

        # Restore the normal timeout after the deliberate
        # retained-probe timeout scenario.
        runtime.timeout = self.runtime().timeout

        with patch(
            "persistguard.readiness.check_dependencies",
            side_effect=[
                RuntimeError("Synthetic private failure"),
                HEALTHY,
            ],
        ) as probe:
            result = await runtime.snapshot()

            self.assertEqual(
                result["dependencies"], "unavailable"
            )

            result = await runtime.snapshot()

            self.assertEqual(result["database"], "ready")
            self.assertEqual(probe.call_count, 2)

        await runtime.close()

    async def test_resb22_live_health_and_draining(self):
        runtime = self.runtime()
        stop = asyncio.Event()
        task = asyncio.create_task(stop.wait())

        health = WorkerHealth(task=task)
        health.completed(True)

        runtime.workers["alerts"] = health

        try:
            with patch(
                "persistguard.readiness.check_dependencies",
                return_value=HEALTHY,
            ) as probe:
                first = await runtime.snapshot()

                self.assertEqual(first["alerts"], "ready")

                health.completed(False)

                second = await runtime.snapshot()

                self.assertEqual(
                    second["alerts"], "degraded"
                )

                health.completed(True)
                health.completed_at -= (
                    runtime.stale_seconds + 1
                )

                third = await runtime.snapshot()

                self.assertEqual(third["alerts"], "stale")

                runtime.begin_drain()

                self.assertEqual(
                    await runtime.snapshot(),
                    {"lifecycle": "draining"},
                )

                self.assertEqual(probe.call_count, 1)

        finally:
            stop.set()
            await task
            await runtime.close()

    async def test_resb23_diagnostics_rbac(self):
        runtime = self.runtime(0)

        request = SimpleNamespace(
            app=SimpleNamespace(
                state=SimpleNamespace(readiness=runtime)
            )
        )

        for role, platform_admin in (
            ("admin", False),
            ("analyst", False),
            ("viewer", False),
            ("viewer", True),
        ):
            with self.subTest(
                role=role,
                platform_admin=platform_admin,
            ):
                user = SimpleNamespace(
                    role=role,
                    platform_admin=platform_admin,
                )

                with self.assertRaises(
                    HTTPException
                ) as denied:
                    await operations_readiness(
                        request, user
                    )

                self.assertEqual(
                    denied.exception.status_code, 403
                )

        operator = SimpleNamespace(
            role="admin",
            platform_admin=True,
        )

        sentinel = "SYNTHETIC_PRIVATE_VALUE"

        with (
            patch(
                "persistguard.readiness.check_dependencies",
                side_effect=RuntimeError(sentinel),
            ),
            patch.dict(
                os.environ,
                {
                    "PERSISTGUARD_BUILD_VERSION":
                        sentinel + "/invalid",
                    "PERSISTGUARD_BUILD_REVISION":
                        sentinel,
                },
            ),
        ):
            public = await readiness_response(request)

            diagnostic = await operations_readiness(
                request, operator
            )

        self.assertEqual(public.status_code, 503)
        self.assertEqual(diagnostic.status_code, 503)

        self.assertEqual(
            json.loads(public.body),
            {"status": "not_ready"},
        )

        data = json.loads(diagnostic.body)

        self.assertEqual(
            data["checks"]["dependencies"],
            "unavailable",
        )

        self.assertEqual(
            data["build"]["revision"], "unknown"
        )

        self.assertEqual(
            data["build"]["version"], "unversioned"
        )

        self.assertNotIn(
            sentinel, diagnostic.body.decode()
        )

        for response in (public, diagnostic):
            self.assertEqual(
                response.headers["cache-control"],
                "no-store",
            )

        await runtime.close()
