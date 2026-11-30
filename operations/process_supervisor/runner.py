"""Integrated external supervisor runner.

Candidate-only integration. Not a Windows service installer.
"""

import threading

from .controller import ProcessController
from .recovery_guard import RecoveryGuard
from .singleton import SupervisorLock
from .windows_adapter import WindowsProcessAdapter


class SupervisorRunner:
    def __init__(
        self,
        *,
        component,
        lock_directory,
        command,
        cwd,
        check_health,
        env=None,
        stdin_writer=None,
        policy=None,
        poll_interval=1.0,
    ):
        self.stop = threading.Event()

        self.lock = SupervisorLock(
            lock_directory,
            component,
        )

        self.recovery = RecoveryGuard(
            lock_directory,
            component,
        )

        self.adapter = WindowsProcessAdapter(
            command,
            cwd,
            env=env,
            stdin_writer=stdin_writer,
        )

        self.controller = ProcessController(
            spawn=self.adapter.spawn,
            check_health=check_health,
            request_stop=self.adapter.request_stop,
            stop=self.stop,
            policy=policy,
            poll_interval=poll_interval,
        )

        self._run_guard = threading.Lock()
        self._started = False

    def request_shutdown(self):
        self.stop.set()

    def run(self):
        with self._run_guard:
            if self._started:
                raise RuntimeError(
                    "Supervisor runner is single-use"
                )

            self._started = True

        with self.lock:
            self.recovery.begin()
            self.controller.run()

            exited = (
                self.controller.process is None
                and self.adapter.owned_process_exited()
            )

            self.recovery.complete(
                process_exited=exited
            )

        return self.controller.state
