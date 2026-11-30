"""Restricted Windows child-process environment."""

from collections.abc import Mapping

ALLOWED_ENVIRONMENT = frozenset({
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PROGRAMDATA",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "USERNAME",
    "USERDOMAIN",
    "TEMP",
    "TMP",
})

REQUIRED_ENVIRONMENT = frozenset({
    "SYSTEMROOT",
    "LOCALAPPDATA",
    "PROGRAMFILES",
})


def build_child_environment(source):
    """Return a new environment containing only approved names."""

    if not isinstance(source, Mapping):
        raise ValueError("Environment mapping required")

    result = {}

    for name, value in source.items():
        if not isinstance(name, str):
            raise ValueError("Invalid environment name")

        normalized = name.upper()

        if normalized not in ALLOWED_ENVIRONMENT:
            continue

        if normalized in result:
            raise ValueError("Duplicate environment name")

        if (
            not isinstance(value, str)
            or not value.strip()
            or "\x00" in value
        ):
            raise ValueError("Invalid environment value")

        result[normalized] = value

    if not REQUIRED_ENVIRONMENT.issubset(result):
        raise ValueError("Required environment missing")

    return result
