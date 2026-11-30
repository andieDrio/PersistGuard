"""Bounded restart supervision for asynchronous background workers."""

import asyncio
import logging
import math
import time
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RestartPolicy:
    initial_delay: float = 1.0
    max_restarts: int = 5
    max_delay: float = 30.0
    healthy_reset_seconds: float = 120.0

    def delay(self, attempt: int) -> float:
        if attempt < 1:
            raise ValueError("Invalid restart attempt")
        return min(
            self.max_delay,
            self.initial_delay * (2 ** (attempt - 1)),
        )


class WorkerSupervisor:
    def __init__(
        self,
        name,
        worker,
        stop,
        *,
        policy=None,
        max_healthy_gap_seconds=90.0,
    ):
        self.name = name
        self.worker = worker
        self.stop = stop
        self.policy = policy or RestartPolicy()

        if (
            not math.isfinite(max_healthy_gap_seconds)
            or max_healthy_gap_seconds <= 0
        ):
            raise ValueError("Invalid maximum healthy gap")

        self.max_healthy_gap_seconds = max_healthy_gap_seconds
        self.restart_count = 0
        self.state = "starting"
        self._running = False
        self._healthy_since = None
        self._last_success = None

    def completed(self, successful):
        now = time.monotonic()

        if not successful:
            self._healthy_since = None
            self._last_success = None
            return

        if (
            self._healthy_since is None
            or self._last_success is None
            or now - self._last_success
            > self.max_healthy_gap_seconds
        ):
            self._healthy_since = now

        self._last_success = now

        if (
            now - self._healthy_since
            >= self.policy.healthy_reset_seconds
        ):
            self.restart_count = 0


    async def run(self):
        if self._running:
            raise RuntimeError("Worker supervisor already running")

        self._running = True

        try:
            while not self.stop.is_set():
                self.state = "running"
                self._healthy_since = None
                self._last_success = None

                try:
                    await self.worker()
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.warning(
                        "Background worker terminated unexpectedly"
                    )

                if self.stop.is_set():
                    break

                if self.restart_count >= self.policy.max_restarts:
                    self.state = "exhausted"
                    logger.error(
                        "Background worker restart budget exhausted"
                    )
                    await self.stop.wait()
                    break

                self.restart_count += 1
                self.state = "restarting"

                try:
                    await asyncio.wait_for(
                        self.stop.wait(),
                        timeout=self.policy.delay(
                            self.restart_count
                        ),
                    )
                except TimeoutError:
                    pass
        finally:
            self.state = "stopped"
            self._running = False
