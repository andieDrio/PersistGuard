"""Permanent Stage B worker supervision regressions."""

import asyncio
import unittest
from unittest.mock import Mock, patch

from persistguard import alerts, scan_schedules
from persistguard.readiness import (
    WorkerHealth,
    start_supervised_worker,
)
from persistguard.worker_supervisor import (
    RestartPolicy,
    WorkerSupervisor,
)


class SupervisorRegressionTests(
    unittest.IsolatedAsyncioTestCase
):
    async def wait_until(self, condition):
        async with asyncio.timeout(3):
            while not condition():
                await asyncio.sleep(0.001)

    async def verify_actual_worker(self, module, name,
                                   processor, runner, gap):
        stop = asyncio.Event()
        health = WorkerHealth()

        processing = Mock(
            side_effect=[
                RuntimeError("Synthetic worker failure"),
                None,
            ]
        )

        with (
            patch.object(
                module,
                "identity_engine",
                return_value=Mock(),
            ),
            patch.object(
                module,
                processor,
                processing,
            ),
        ):
            task = start_supervised_worker(
                name,
                lambda: runner("fixture", stop, health),
                stop,
                health,
                gap,
            )

            health.supervisor.policy = RestartPolicy(
                initial_delay=0.02
            )

            try:
                await self.wait_until(
                    lambda: health.status(600)
                    == "restarting"
                )

                await self.wait_until(
                    lambda: health.status(600)
                    == "ready"
                )

                self.assertEqual(processing.call_count, 2)
                self.assertEqual(
                    health.supervisor.restart_count, 1
                )
                self.assertEqual(
                    health.supervisor.max_healthy_gap_seconds,
                    gap,
                )

            finally:
                stop.set()
                await asyncio.wait_for(task, 3)

        self.assertEqual(health.status(600), "stopped")

    async def test_resb04_actual_alert_recovery(self):
        await self.verify_actual_worker(
            alerts,
            "alerts",
            "process_alerts",
            alerts.run_alerts,
            30,
        )

    async def test_resb05_actual_scheduler_recovery(self):
        await self.verify_actual_worker(
            scan_schedules,
            "scheduler",
            "process_due_schedules",
            scan_schedules.run_scheduler,
            90,
        )

    async def test_resb06_premature_normal_exit(self):
        stop = asyncio.Event()
        calls = 0

        async def worker():
            nonlocal calls
            calls += 1

            if calls == 2:
                stop.set()

        supervisor = WorkerSupervisor(
            "fixture",
            worker,
            stop,
            policy=RestartPolicy(initial_delay=0.001),
        )

        await asyncio.wait_for(supervisor.run(), 2)

        self.assertEqual(calls, 2)
        self.assertEqual(supervisor.restart_count, 1)

    async def test_resb07_exponential_backoff(self):
        policy = RestartPolicy()

        self.assertEqual(policy.initial_delay, 1)
        self.assertEqual(policy.max_restarts, 5)
        self.assertEqual(policy.healthy_reset_seconds, 120)

        self.assertEqual(
            [policy.delay(i) for i in range(1, 6)],
            [1, 2, 4, 8, 16],
        )

        with self.assertRaises(ValueError):
            policy.delay(0)

    async def test_resb08_maximum_backoff(self):
        policy = RestartPolicy()

        self.assertEqual(policy.max_delay, 30)

        for attempt in (6, 7, 10, 20):
            self.assertEqual(policy.delay(attempt), 30)

    async def test_resb09_restart_budget_exhaustion(self):
        stop = asyncio.Event()
        health = WorkerHealth()
        calls = 0

        async def worker():
            nonlocal calls
            calls += 1
            raise RuntimeError("Synthetic failure")

        task = start_supervised_worker(
            "alerts", worker, stop, health, 30
        )

        health.supervisor.policy = RestartPolicy(
            initial_delay=0.001,
            max_delay=0.002,
        )

        try:
            await self.wait_until(
                lambda: health.status(600)
                == "exhausted"
            )

            self.assertEqual(calls, 6)
            self.assertEqual(
                health.supervisor.restart_count, 5
            )

            await asyncio.sleep(0.01)
            self.assertEqual(calls, 6)

        finally:
            stop.set()
            await asyncio.wait_for(task, 2)

    async def test_resb10_sustained_health_reset(self):
        stop = asyncio.Event()

        supervisor = WorkerSupervisor(
            "fixture", stop.wait, stop,
            max_healthy_gap_seconds=30,
        )

        supervisor.restart_count = 4

        with patch(
            "persistguard.worker_supervisor.time.monotonic",
            side_effect=[100, 130, 160, 190, 220],
        ):
            for _ in range(4):
                supervisor.completed(True)
                self.assertEqual(
                    supervisor.restart_count, 4
                )

            supervisor.completed(True)

        self.assertEqual(supervisor.restart_count, 0)

    async def test_resb11_short_and_interrupted_health(self):
        for timestamps, outcomes in (
            ([100, 120], [True, True]),
            ([100, 130, 140, 160, 190, 220],
             [True, True, False, True, True, True]),
            ([100, 130, 260, 290],
             [True, True, True, True]),
        ):
            with self.subTest(timestamps=timestamps):
                stop = asyncio.Event()

                supervisor = WorkerSupervisor(
                    "fixture", stop.wait, stop,
                    max_healthy_gap_seconds=30,
                )

                supervisor.restart_count = 4

                with patch(
                    "persistguard.worker_supervisor.time.monotonic",
                    side_effect=timestamps,
                ):
                    for outcome in outcomes:
                        supervisor.completed(outcome)

                self.assertEqual(
                    supervisor.restart_count, 4
                )

    async def test_resb12_no_overlapping_workers(self):
        stop = asyncio.Event()
        health = WorkerHealth()
        active = 0
        maximum_active = 0
        calls = 0

        async def worker():
            nonlocal active, maximum_active, calls

            calls += 1
            active += 1
            maximum_active = max(maximum_active, active)

            try:
                if calls == 1:
                    raise RuntimeError("Synthetic failure")

                await stop.wait()

            finally:
                active -= 1

        task = start_supervised_worker(
            "alerts", worker, stop, health, 30
        )

        health.supervisor.policy = RestartPolicy(
            initial_delay=0.001
        )

        try:
            with self.assertRaises(RuntimeError):
                start_supervised_worker(
                    "alerts", worker, stop, health, 30
                )

            self.assertIs(health.task, task)

            await self.wait_until(lambda: calls == 2)

            with self.assertRaises(RuntimeError):
                await health.supervisor.run()

            self.assertEqual(maximum_active, 1)

        finally:
            stop.set()
            await asyncio.wait_for(task, 2)

        second_stop = asyncio.Event()

        second = start_supervised_worker(
            "alerts",
            second_stop.wait,
            second_stop,
            health,
            30,
        )

        try:
            self.assertIsNot(second, task)
            self.assertIs(health.task, second)

        finally:
            second_stop.set()
            await asyncio.wait_for(second, 2)

    async def test_resb13_shutdown_interrupts_backoff(self):
        stop = asyncio.Event()
        health = WorkerHealth()
        calls = 0

        async def worker():
            nonlocal calls
            calls += 1
            raise RuntimeError("Synthetic failure")

        task = start_supervised_worker(
            "alerts", worker, stop, health, 30
        )

        health.supervisor.policy = RestartPolicy(
            initial_delay=10
        )

        try:
            await self.wait_until(
                lambda: health.status(600)
                == "restarting"
            )

        finally:
            stop.set()
            await asyncio.wait_for(task, 1)

        self.assertEqual(calls, 1)
        self.assertEqual(health.status(600), "stopped")

    async def test_resb14_shutdown_prevents_start(self):
        stop = asyncio.Event()
        stop.set()
        calls = 0

        async def worker():
            nonlocal calls
            calls += 1

        supervisor = WorkerSupervisor(
            "fixture", worker, stop
        )

        await asyncio.wait_for(supervisor.run(), 2)

        self.assertEqual(calls, 0)
        self.assertEqual(supervisor.restart_count, 0)
        self.assertEqual(supervisor.state, "stopped")
