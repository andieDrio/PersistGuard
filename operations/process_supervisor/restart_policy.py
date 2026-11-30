"""Restart policy for external process supervision."""

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class ProcessRestartPolicy:
    initial_delay: float = 1.0
    max_restarts: int = 5
    max_delay: float = 30.0
    healthy_reset_seconds: float = 120.0
    shutdown_warning_seconds: float = 30.0

    def __post_init__(self):
        for value in (
            self.initial_delay,
            self.max_delay,
            self.healthy_reset_seconds,
            self.shutdown_warning_seconds,
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError("Invalid supervisor timing")

        if (
            type(self.max_restarts) is not int
            or not 1 <= self.max_restarts <= 5
        ):
            raise ValueError("Invalid restart budget")

        if not (
            self.initial_delay <= self.max_delay <= 30
        ):
            raise ValueError("Invalid backoff limits")

    def delay(self, attempt: int) -> float:
        if (
            type(attempt) is not int
            or attempt < 1
        ):
            raise ValueError("Invalid restart attempt")

        return min(
            self.max_delay,
            self.initial_delay * (
                2 ** min(attempt - 1, 30)
            ),
        )


class RestartBudget:
    def __init__(self, policy=None):
        self.policy = policy or ProcessRestartPolicy()
        self.restart_count = 0
        self.healthy_since = None
        self.last_observed = None

    def observe(self, healthy: bool, now: float):
        if type(healthy) is not bool:
            raise ValueError("Invalid health observation")

        if not math.isfinite(now):
            raise ValueError("Invalid observation time")

        if (
            self.last_observed is not None
            and now < self.last_observed
        ):
            raise ValueError("Observation time moved backwards")

        previous = self.last_observed
        self.last_observed = now

        if not healthy:
            self.healthy_since = None
            return

        if (
            self.healthy_since is None
            or previous is None
            or now - previous > 5
        ):
            self.healthy_since = now

        if (
            now - self.healthy_since
            >= self.policy.healthy_reset_seconds
        ):
            self.restart_count = 0

    def next_restart(self):
        self.healthy_since = None
        self.last_observed = None

        if self.restart_count >= self.policy.max_restarts:
            return None

        self.restart_count += 1
        return self.policy.delay(self.restart_count)
