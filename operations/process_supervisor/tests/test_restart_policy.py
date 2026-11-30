"""Permanent external restart policy regression."""

import unittest

from operations.process_supervisor.restart_policy import (
    ProcessRestartPolicy,
    RestartBudget,
)


class RestartPolicyTests(unittest.TestCase):

    def test_approved_defaults(self):
        policy = ProcessRestartPolicy()

        self.assertEqual(policy.initial_delay, 1)
        self.assertEqual(policy.max_restarts, 5)
        self.assertEqual(policy.max_delay, 30)
        self.assertEqual(policy.healthy_reset_seconds, 120)
        self.assertEqual(policy.shutdown_warning_seconds, 30)

    def test_exponential_backoff(self):
        policy = ProcessRestartPolicy()

        self.assertEqual(
            [policy.delay(i) for i in range(1, 6)],
            [1, 2, 4, 8, 16],
        )

    def test_backoff_cap(self):
        policy = ProcessRestartPolicy()

        self.assertEqual(policy.delay(6), 30)
        self.assertEqual(policy.delay(100), 30)

    def test_restart_budget_exhaustion(self):
        budget = RestartBudget()

        self.assertEqual(
            [budget.next_restart() for _ in range(5)],
            [1, 2, 4, 8, 16],
        )

        self.assertIsNone(budget.next_restart())
        self.assertIsNone(budget.next_restart())
        self.assertEqual(budget.restart_count, 5)

    def test_sustained_health_resets_budget(self):
        budget = RestartBudget()
        budget.next_restart()
        budget.next_restart()

        for now in range(121):
            budget.observe(True, now)

        self.assertEqual(budget.restart_count, 0)
        self.assertEqual(budget.next_restart(), 1)

    def test_short_health_does_not_reset(self):
        budget = RestartBudget()
        budget.next_restart()

        for now in range(61):
            budget.observe(True, now)

        self.assertEqual(budget.restart_count, 1)

    def test_interrupted_health_does_not_reset(self):
        budget = RestartBudget()
        budget.next_restart()

        for now in range(60):
            budget.observe(True, now)

        budget.observe(False, 60)

        for now in range(61, 121):
            budget.observe(True, now)

        self.assertEqual(budget.restart_count, 1)

    def test_missing_observations_reset_health_window(self):
        budget = RestartBudget()
        budget.next_restart()

        budget.observe(True, 0)
        budget.observe(True, 120)

        self.assertEqual(budget.restart_count, 1)

    def test_invalid_configuration(self):
        cases = [
            {"initial_delay": 0},
            {"initial_delay": True},
            {"max_restarts": 0},
            {"max_restarts": 6},
            {"max_restarts": True},
            {"max_delay": 31},
            {"initial_delay": 5, "max_delay": 1},
            {"healthy_reset_seconds": float("nan")},
            {"shutdown_warning_seconds": -1},
        ]

        for values in cases:
            with self.subTest(values=values):
                with self.assertRaises(ValueError):
                    ProcessRestartPolicy(**values)

    def test_backwards_observation_rejected(self):
        budget = RestartBudget()
        budget.observe(True, 10)

        with self.assertRaises(ValueError):
            budget.observe(True, 9)

    def test_invalid_restart_attempt(self):
        policy = ProcessRestartPolicy()

        for attempt in (0, -1, True, 1.5):
            with self.subTest(attempt=attempt):
                with self.assertRaises(ValueError):
                    policy.delay(attempt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
