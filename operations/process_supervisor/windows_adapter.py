"""Windows subprocess ownership and graceful stop adapter."""

import os
import signal
import subprocess
import threading

from pathlib import Path


class OwnedProcessStartError(RuntimeError):
    """Child was created, but private startup input could not be delivered."""

    def __init__(self, process):
        super().__init__("Owned child startup input failed")
        self.process = process


class WindowsProcessAdapter:
    def __init__(self, command, cwd, *, env=None, stdin_writer=None):
        if os.name != "nt":
            raise RuntimeError("Windows platform required")

        if not isinstance(command, (list, tuple)):
            raise ValueError("Command must be an argument sequence")

        if not command or any(
            not isinstance(arg, str)
            or not arg
            or "\x00" in arg
            for arg in command
        ):
            raise ValueError("Invalid process arguments")

        executable = Path(command[0])

        if (
            not executable.is_absolute()
            or not executable.is_file()
            or executable.suffix.lower() != ".exe"
        ):
            raise ValueError("Explicit executable required")

        directory = Path(cwd)

        if (
            not directory.is_absolute()
            or not directory.is_dir()
        ):
            raise ValueError("Invalid working directory")

        self.command = (
            str(executable.resolve()),
            *command[1:],
        )

        self.cwd = str(directory.resolve())
        self.env = None if env is None else dict(env)
        if stdin_writer is not None and not callable(stdin_writer):
            raise ValueError("Invalid stdin writer")
        self.stdin_writer = stdin_writer

        self._lock = threading.Lock()
        self._child = None

    def spawn(self):
        with self._lock:
            if (
                self._child is not None
                and self._child.poll() is None
            ):
                raise RuntimeError(
                    "Owned process is already running"
                )

            self._child = subprocess.Popen(
                self.command,
                cwd=self.cwd,
                env=self.env,
                shell=False,
                stdin=(subprocess.PIPE if self.stdin_writer else subprocess.DEVNULL),
                creationflags=(
                    subprocess.CREATE_NEW_PROCESS_GROUP
                ),
            )

            if self.stdin_writer is not None:
                try:
                    self.stdin_writer(self._child.stdin)
                except Exception:
                    raise OwnedProcessStartError(self._child) from None
                finally:
                    self._child.stdin.close()
            return self._child

    def owned_process_exited(self):
        with self._lock:
            return (
                self._child is None
                or self._child.poll() is not None
            )

    def request_stop(self, process):
        with self._lock:
            if (
                self._child is None
                or process is not self._child
            ):
                raise RuntimeError(
                    "Process ownership mismatch"
                )

            if process.poll() is not None:
                return

            process.send_signal(
                signal.CTRL_BREAK_EVENT
            )
