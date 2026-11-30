"""Permanent process lifecycle controller regression."""

import threading
import unittest

from unittest.mock import Mock

from operations.process_supervisor.controller import (
    ProcessController,
)
from operations.process_supervisor.restart_policy import (
    ProcessRestartPolicy,
)


class ControllerTests(unittest.TestCase):

    def setUp(self):
        self.stop = threading.Event()

        self.policy = ProcessRestartPolicy(
            initial_delay=0.001,
            max_delay=0.002,
        )

        self.child = Mock()
        self.child.poll.return_value = None

        self.spawn = Mock(return_value=self.child)
        self.health = Mock(return_value=True)
        self.shutdown = Mock(
            side_effect=self.exit_child
        )

    def exit_child(self, process):
        process.poll.return_value = 0

    def controller(self, policy=None):
        return ProcessController(
            spawn=self.spawn,
            check_health=self.health,
            request_stop=self.shutdown,
            stop=self.stop,
            policy=policy or self.policy,
            poll_interval=0.001,
        )

    def test_shutdown_prevents_spawn(self):
        self.stop.set()
        controller = self.controller()
        controller.run()

        self.spawn.assert_not_called()
        self.assertEqual(controller.state, "stopped")

    def test_restart_budget_exhaustion(self):
        self.child.poll.return_value = 7

        controller = self.controller()
        controller.run()

        self.assertEqual(self.spawn.call_count, 6)
        self.assertEqual(controller.state, "exhausted")

    def test_startup_failure_exhaustion(self):
        self.spawn.side_effect = OSError(
            "Synthetic startup failure"
        )

        controller = self.controller()
        controller.run()

        self.assertEqual(self.spawn.call_count, 6)
        self.assertEqual(controller.state, "exhausted")

    def test_normal_exit_is_restarted(self):
        self.child.poll.return_value = 0

        controller = self.controller()
        controller.run()

        self.assertEqual(self.spawn.call_count, 6)
        self.assertEqual(controller.state, "exhausted")

    def test_recovery_after_exit(self):
        failed = Mock()
        failed.poll.return_value = 7

        self.spawn.side_effect = [
            failed, self.child
        ]

        def health(process):
            self.stop.set()
            return True

        self.health.side_effect = health

        controller = self.controller()
        controller.run()

        self.assertEqual(self.spawn.call_count, 2)
        self.shutdown.assert_called_once_with(self.child)
        self.assertEqual(controller.state, "stopped")

    def test_unready_process_not_restarted(self):
        observations = []

        def health(process):
            observations.append(False)

            if len(observations) == 3:
                self.stop.set()

            return False

        self.health.side_effect = health

        controller = self.controller()
        controller.run()

        self.spawn.assert_called_once()
        self.assertEqual(len(observations), 3)

    def test_health_exception_contained(self):
        def health(process):
            self.stop.set()
            raise RuntimeError("Synthetic failure")

        self.health.side_effect = health

        controller = self.controller()
        controller.run()

        self.spawn.assert_called_once()
        self.assertEqual(controller.state, "stopped")

    def test_graceful_shutdown_once(self):
        def health(process):
            self.stop.set()
            return True

        self.health.side_effect = health

        controller = self.controller()
        controller.run()

        self.shutdown.assert_called_once_with(self.child)
        self.assertIsNone(controller.process)
        self.assertEqual(controller.last_exit_code, 0)

    def test_concurrent_run_rejected(self):
        controller = self.controller()

        controller._run_lock.acquire()

        try:
            with self.assertRaises(RuntimeError):
                controller.run()
        finally:
            controller._run_lock.release()

        self.spawn.assert_not_called()

    def test_backoff_interrupted_by_shutdown(self):
        self.child.poll.return_value = 7

        policy = ProcessRestartPolicy(
            initial_delay=10,
            max_delay=10,
        )

        controller = self.controller(policy)

        timer = threading.Timer(
            0.05, self.stop.set
        )

        timer.start()

        try:
            controller.run()
        finally:
            timer.cancel()
            timer.join()

        self.spawn.assert_called_once()
        self.assertEqual(controller.state, "stopped")

    def test_unresolved_ownership_rejected(self):
        controller = self.controller()
        controller.process = self.child

        with self.assertRaises(RuntimeError):
            controller.run()

        self.spawn.assert_not_called()

    def test_unresolved_owner_not_drained(self):
        controller = self.controller()
        controller.process = self.child

        with self.assertRaises(RuntimeError):
            controller.run()

        self.shutdown.assert_not_called()
        self.assertIs(controller.process, self.child)

    def test_controller_is_single_use(self):
        self.stop.set()

        controller = self.controller()
        controller.run()

        self.stop.clear()

        with self.assertRaises(RuntimeError):
            controller.run()

        self.spawn.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
