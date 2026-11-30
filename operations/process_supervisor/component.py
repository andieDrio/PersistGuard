"""Shared supervisor component name validation."""

import re


_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}


def validate_component(component):
    if (
        not isinstance(component, str)
        or not re.fullmatch(
            r"[a-z][a-z0-9_-]{0,63}", component
        )
        or component in _RESERVED
    ):
        raise ValueError("Invalid supervisor component")

    return component
