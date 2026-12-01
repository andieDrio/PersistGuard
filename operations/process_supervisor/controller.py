"""External process lifecycle coordination.

Process creation, health checks and graceful stop delivery
are supplied by platform-specific adapters.
"""

import json
import logging
import threading
import time
import uuid

from .restart_policy import RestartBudget

logger = logging.getLogger(__name__)


class ProcessController:
    _DIAGNOSTIC_FIELDS = frozenset({"state", "exit_code"})

    def __init__(
        self,
        *,
        spawn,
        check_health,
        request_stop,
        stop,
        policy=None,
        poll_interval=1.0,
        clock=time.monotonic,
    ):
        if not 0 < poll_interval <= 2:
            raise ValueError("Invalid polling interval")

        self.spawn = spawn
        self.check_health = check_health
        self.request_stop = request_stop
        self.stop = stop
        self.budget = RestartBudget(policy)
        self.poll_interval = poll_interval
        self.clock = clock

        self.state = "starting"
        self.process = None
        self.last_exit_code = None
        self._run_lock = threading.Lock()
        self._started = False
        self.correlation_id = uuid.uuid4().hex

    def _emit_diagnostic(self, event, level=logging.INFO, **fields):
        safe_fields = {
            key: value
            for key, value in fields.items()
            if key in self._DIAGNOSTIC_FIELDS
        }
        payload = {
            "event": event,
            "component": "process_supervisor",
            "correlation_id": self.correlation_id,
            **safe_fields,
        }
        logger.log(level, json.dumps(payload, sort_keys=True))

    def _observe_health(self):
        try:
            healthy = self.check_health(self.process) is True
        except Exception:
            healthy = False

        self.budget.observe(healthy, self.clock())

        self.state = "healthy" if healthy else "unready"

    def _drain(self):
        process = self.process

        if process is None:
            return

        self.state = "draining"

        if process.poll() is None:
            try:
                self.request_stop(process)
            except Exception:
                self._emit_diagnostic(
                    "graceful_stop_request_failed",
                    level=logging.ERROR,
                    state=self.state,
                )

        started = self.clock()
        warned = False

        while process.poll() is None:
            if (
                not warned
                and self.clock() - started
                >= self.budget.policy.shutdown_warning_seconds
            ):
                warned = True
                self._emit_diagnostic(
                    "process_drain_waiting",
                    level=logging.WARNING,
                    state=self.state,
                    exit_code=None,
                )

            time.sleep(self.poll_interval)

        self.last_exit_code = process.poll()
        self.process = None

    def run(self):
        if not self._run_lock.acquire(blocking=False):
            raise RuntimeError("Process controller already running")

        if self._started:
            self._run_lock.release()
            raise RuntimeError("Process controller is single-use")

        if self.process is not None:
            self._run_lock.release()
            raise RuntimeError("Previous process ownership unresolved")

        self._started = True
        self._emit_diagnostic("controller_started", state=self.state)

        try:
            if self.process is not None:
                raise RuntimeError("Previous process ownership unresolved")

            while not self.stop.is_set():
                self.state = "starting"

                try:
                    self.process = self.spawn()
                except Exception as error:
                    owned_process = getattr(error, "process", None)
                    if owned_process is not None:
                        # Startup input failed after process creation. Adopt the
                        # still-owned child and drain it before releasing control.
                        self.process = owned_process
                        self.stop.set()
                    else:
                        self._emit_diagnostic(
                            "process_start_failed",
                            level=logging.WARNING,
                            state=self.state,
                        )
                        self.process = None

                if self.process is not None:
                    while not self.stop.is_set():
                        code = self.process.poll()

                        if code is not None:
                            self.last_exit_code = code
                            self.process = None
                            break

                        self._observe_health()

                        if self.stop.wait(self.poll_interval):
                            break

                if self.stop.is_set():
                    break

                delay = self.budget.next_restart()

                if delay is None:
                    self.state = "exhausted"
                    self._emit_diagnostic(
                        "restart_budget_exhausted",
                        level=logging.ERROR,
                        state=self.state,
                        exit_code=self.last_exit_code,
                    )
                    return

                self.state = "restarting"

                if self.stop.wait(delay):
                    break

        finally:
            try:
                if self.process is not None:
                    self._drain()

                if self.state != "exhausted":
                    self.state = "stopped"
                    self._emit_diagnostic(
                        "controller_stopped",
                        state=self.state,
                        exit_code=self.last_exit_code,
                    )
            finally:
                self._run_lock.release()
