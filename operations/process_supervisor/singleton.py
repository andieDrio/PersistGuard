"""Cross-process supervisor ownership on Windows."""

import errno
import msvcrt
import os
import threading

from pathlib import Path

from .component import validate_component


class SupervisorAlreadyRunning(RuntimeError):
    """The requested supervisor lock is already held."""


class SupervisorLock:
    def __init__(self, directory, component):
        validate_component(component)

        directory = Path(directory)

        if not directory.is_absolute():
            raise ValueError("Absolute lock directory required")

        if not directory.is_dir():
            raise ValueError("Lock directory must exist")

        self.path = (
            directory.resolve() / f"{component}.lock"
        )

        self._file = None
        self._guard = threading.Lock()

    @property
    def acquired(self):
        with self._guard:
            return self._file is not None

    def acquire(self):
        with self._guard:
            if self._file is not None:
                raise SupervisorAlreadyRunning(
                    "Supervisor lock already acquired"
                )

            descriptor = os.open(
                self.path,
                os.O_CREAT | os.O_RDWR | os.O_BINARY,
                0o600,
            )

            try:
                handle = os.fdopen(descriptor, "r+b")
            except BaseException:
                os.close(descriptor)
                raise

            try:
                # Windows permits locking beyond EOF.
                # No initialization write is necessary.
                handle.seek(0)

                try:
                    msvcrt.locking(
                        handle.fileno(),
                        msvcrt.LK_NBLCK,
                        1,
                    )
                except OSError as exc:
                    if exc.errno in (
                        errno.EACCES,
                        errno.EAGAIN,
                        errno.EDEADLK,
                    ):
                        raise SupervisorAlreadyRunning(
                            "Supervisor lock is already held"
                        ) from None

                    raise

                self._file = handle

            except BaseException:
                handle.close()
                raise

        return self

    def release(self):
        with self._guard:
            handle = self._file

            if handle is None:
                return

            try:
                handle.seek(0)

                msvcrt.locking(
                    handle.fileno(),
                    msvcrt.LK_UNLCK,
                    1,
                )
            finally:
                try:
                    handle.close()
                finally:
                    self._file = None

    def __enter__(self):
        return self.acquire()

    def __exit__(self, exc_type, exc, traceback):
        self.release()
        return False
