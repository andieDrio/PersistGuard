"""Build an isolated Stage B candidate API environment.

This module does not start processes, connect to databases,
modify the current environment, or import the API application.
"""

import os
import stat
from pathlib import Path

from sqlalchemy.engine import URL

CANDIDATE_DATABASE = "persistguard_stageb_20261201"
CANDIDATE_DB_USER = "persistguard_stageb_app"
CANDIDATE_DB_HOST = "127.0.0.1"
CANDIDATE_DB_PORT = 55432

CANDIDATE_API_HOST = "127.0.0.1"
CANDIDATE_API_PORT = 18000

CANDIDATE_ISSUER = "urn:persistguard:stageb:candidate"
CANDIDATE_AUDIENCE = "persistguard-stageb-candidate"

CANDIDATE_ORIGIN = "http://127.0.0.1:18000"
CANDIDATE_DASHBOARD_ORIGIN = "http://127.0.0.1:3432"


class CandidateConfigurationError(ValueError):
    """Candidate configuration failed validation."""


def _require(condition, message):
    if not condition:
        raise CandidateConfigurationError(message)


def _check_path(path, *, directory):
    """Reject missing paths and Windows reparse points."""

    try:
        info = path.lstat()
    except OSError:
        raise CandidateConfigurationError(
            "Required candidate path unavailable"
        ) from None

    attributes = getattr(info, "st_file_attributes", 0)

    _require(
        not attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT,
        "Candidate reparse points are not permitted",
    )

    _require(
        not stat.S_ISLNK(info.st_mode),
        "Candidate symbolic links are not permitted",
    )

    expected = (
        stat.S_ISDIR(info.st_mode)
        if directory
        else stat.S_ISREG(info.st_mode)
    )

    _require(
        expected,
        "Unexpected candidate path type",
    )


def _parse_pgpass_fields(line):
    fields = []
    current = []
    escaped = False

    for character in line:
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(character)

    if escaped:
        raise CandidateConfigurationError("Invalid candidate credential format")

    fields.append("".join(current))
    if len(fields) != 5:
        raise CandidateConfigurationError("Invalid candidate credential format")
    return fields


def read_candidate_database_password(root):
    """Read the single fixed-identity Stage B credential from its private pgpass file."""

    private = root / "database" / "private"
    path = private / "app.pgpass"
    _check_path(private, directory=True)
    _check_path(path, directory=False)

    try:
        if path.stat().st_size > 8192:
            raise CandidateConfigurationError("Candidate credential file oversized")
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        raise CandidateConfigurationError("Candidate credential file unavailable") from None

    matches = []
    for line in lines:
        if not line or line.startswith("#"):
            continue
        host, port, database, user, password = _parse_pgpass_fields(line)
        if (
            host == CANDIDATE_DB_HOST
            and port == str(CANDIDATE_DB_PORT)
            and database in ("*", CANDIDATE_DATABASE)
            and user == CANDIDATE_DB_USER
        ):
            if not password or "\x00" in password or len(password) > 4096:
                raise CandidateConfigurationError("Invalid candidate credential")
            matches.append(password)

    if len(matches) != 1:
        raise CandidateConfigurationError("Candidate credential identity is ambiguous or missing")
    return matches[0]


def candidate_root():
    """Resolve the dedicated candidate root without creating it."""

    _require(
        os.name == "nt",
        "Windows candidate platform required",
    )

    local = os.environ.get("LOCALAPPDATA")

    _require(
        isinstance(local, str) and bool(local),
        "LOCALAPPDATA unavailable",
    )

    base = Path(local)

    _require(
        base.is_absolute(),
        "Absolute LOCALAPPDATA required",
    )

    _require(
        ".." not in base.parts,
        "Parent traversal is not permitted",
    )

    _require(
        not str(base).startswith("\\\\"),
        "Network and device paths are not permitted",
    )

    root = base / "PersistGuard" / "StageB-Candidate-20261201-0922"

    for path in reversed((root, *root.parents)):
        _check_path(path, directory=True)

    return root


def _validate_storage(root):
    """Validate required candidate paths without modifying them."""

    directories = (
        root / "auth",
        root / "auth" / "credentials",
        root / "auth" / "sessions",
        root / "keys",
        root / "locks",
        root / "logs",
        root / "evidence",
    )

    for directory in directories:
        _check_path(directory, directory=True)

    required_keys = (
        root / "keys" / "session.key",
        root / "keys" / "jwt-signing-public.pem",
        root / "keys" / "jwt-signing-private.pem",
    )

    for key in required_keys:
        _check_path(key, directory=False)

        try:
            size = key.stat().st_size
        except OSError:
            raise CandidateConfigurationError(
                "Candidate key unavailable"
            ) from None

        _require(
            0 < size <= 16384,
            "Unexpected candidate key size",
        )


def build_candidate_environment(
    *,
    database_password,
    candidate_only=False,
):
    """Return candidate application settings without applying them.

    The returned dictionary contains a database secret and must
    never be printed, logged, or persisted as plaintext.
    """

    _require(
        candidate_only is True,
        "Explicit candidate authorization required",
    )

    _require(
        isinstance(database_password, str)
        and bool(database_password)
        and "\x00" not in database_password
        and len(database_password) <= 4096,
        "Invalid candidate database password",
    )

    root = candidate_root()

    _validate_storage(root)

    database_url = URL.create(
        drivername="postgresql+psycopg",
        username=CANDIDATE_DB_USER,
        password=database_password,
        host=CANDIDATE_DB_HOST,
        port=CANDIDATE_DB_PORT,
        database=CANDIDATE_DATABASE,
        query={
            "sslmode": "disable",
            "gssencmode": "disable",
            "connect_timeout": "5",
        },
    )

    return {
        "PERSISTGUARD_DATABASE_URL":
            database_url.render_as_string(
                hide_password=False
            ),
        "PERSISTGUARD_AUTH_DIRECTORY":
            str(root / "auth"),
        "PERSISTGUARD_SESSION_KEY_FILE":
            str(root / "keys" / "session.key"),
        "PERSISTGUARD_SESSION_COOKIE_NAME":
            "pg_browser_session_candidate",
        "PERSISTGUARD_AUTH_PUBLIC_KEY_FILE":
            str(root / "keys" / "jwt-signing-public.pem"),
        "PERSISTGUARD_AUTH_ISSUER":
            CANDIDATE_ISSUER,
        "PERSISTGUARD_AUTH_AUDIENCE":
            CANDIDATE_AUDIENCE,
        "PERSISTGUARD_DASHBOARD_ORIGINS":
            CANDIDATE_DASHBOARD_ORIGIN,
        "PERSISTGUARD_SESSION_INSECURE_LOOPBACK":
            "true",
        "PERSISTGUARD_DB_CONNECT_SECONDS":
            "5",
        "PERSISTGUARD_DB_POOL_SECONDS":
            "5",
        "PERSISTGUARD_DB_LOCK_MS":
            "5000",
        "PERSISTGUARD_DB_STATEMENT_MS":
            "15000",
        "PERSISTGUARD_READY_MS":
            "5000",
        "PERSISTGUARD_READY_CACHE_SECONDS":
            "2",
        "PERSISTGUARD_WORKER_STALE_SECONDS":
            "600",
        "PERSISTGUARD_SHUTDOWN_WARNING_SECONDS":
            "30",
    }
