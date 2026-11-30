"""Fail-closed recovery marker for supervisor ownership."""

import json
import os
import time

from pathlib import Path

from .component import validate_component


class RecoveryRequired(RuntimeError):
    """Previous supervisor ownership requires reconciliation."""


class RecoveryGuard:
    def __init__(self, directory, component):
        validate_component(component)

        directory = Path(directory)

        if (
            not directory.is_absolute()
            or not directory.is_dir()
        ):
            raise ValueError("Invalid recovery directory")

        self.path = (
            directory.resolve()
            / f"{component}.recovery"
        )

        self._owned = False

    def begin(self):
        if self._owned:
            raise RecoveryRequired(
                "Recovery marker already owned"
            )

        try:
            handle = self.path.open(
                "x", encoding="utf-8"
            )
        except FileExistsError:
            raise RecoveryRequired(
                "Previous supervisor requires reconciliation"
            ) from None

        with handle:
            json.dump(
                {
                    "version": 1,
                    "supervisor_pid": os.getpid(),
                    "created_at": time.time(),
                },
                handle,
            )

            handle.flush()
            os.fsync(handle.fileno())

        self._owned = True

    def complete(self, *, process_exited):
        if process_exited is not True:
            raise RecoveryRequired(
                "Child process exit is not confirmed"
            )

        if not self._owned:
            raise RecoveryRequired(
                "Recovery marker ownership is missing"
            )

        self.path.unlink()
        self._owned = False
