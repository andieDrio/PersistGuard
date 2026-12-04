"""Guarded, Windows-only Stage B candidate API launcher.

The executable requires explicit candidate authorization.
It never accepts an arbitrary database URL, bind address,
authentication directory, or password command-line argument.
"""

import argparse
import getpass
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import warnings
from contextlib import contextmanager
from pathlib import Path

import psycopg
import uvicorn
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy.engine import make_url

from .api_launcher import build_api_config
from .candidate_environment import (
    CANDIDATE_API_HOST,
    CANDIDATE_API_PORT,
    CANDIDATE_DATABASE,
    CANDIDATE_DB_HOST,
    CANDIDATE_DB_PORT,
    CANDIDATE_DB_USER,
    build_candidate_environment,
    candidate_root,
)
from .secret_transfer import read_password

EXPECTED_REVISION = "0029_alert_assignment_evidence"

EXPECTED_PUBLIC_FINGERPRINT = (
    "779ad8ec553fa4d7c0a7c76d753d00e755cc718cf11434439b2c178d9c97ddab"
)

EXPECTED_HBA_HASH = (
    "0c8dc6e6e57399790417a6e13b3a8e1b5e27aa19708a2122148fbfe3bdcecd42"
)


class LaunchRejected(RuntimeError):
    """Candidate runtime guard rejected the launch."""

    def __init__(self, message, *, diagnostic=None):
        super().__init__(message)
        self.diagnostic = diagnostic


def require(condition, message):
    if not condition:
        raise LaunchRejected(message)


def failure_diagnostic(stage, error):
    """Return a sanitized, secret-free launch failure record."""
    record = {
        "component": "candidate_launcher",
        "event": "launch_failed",
        "stage": stage,
        "error_type": type(error).__name__,
    }
    detail = getattr(error, "diagnostic", None)
    if isinstance(detail, str) and detail:
        record["detail"] = detail[:512]
    return json.dumps(record, separators=(",", ":"))


def run_guarded_stage(stage, operation):
    try:
        return operation()
    except Exception as error:
        print(failure_diagnostic(stage, error), file=sys.stderr)
        raise


def forbidden_environment_name(name):
    name = name.upper()

    return (
        name.startswith("PERSISTGUARD_")
        or name.startswith("PG")
        or name.startswith("UVICORN_")
        or name.startswith("PYTHON")
        or name == "DATABASE_URL"
    )


def sanitized_environment(source):
    """Copy the environment without application overrides."""

    return {
        name: value
        for name, value in source.items()
        if not forbidden_environment_name(name)
    }


@contextmanager
def isolated_environment(settings):
    """Apply settings only within the dedicated launcher process."""

    original = dict(os.environ)

    try:
        clean = sanitized_environment(original)
        clean.update(settings)

        os.environ.clear()
        os.environ.update(clean)

        yield
    finally:
        os.environ.clear()
        os.environ.update(original)


def verify_hba(root):
    """Verify the HBA file belonging to the isolated candidate cluster."""

    path = root / "database" / "cluster" / "pg_hba.conf"

    require(
        hashlib.sha256(path.read_bytes()).hexdigest()
        == EXPECTED_HBA_HASH,
        "Candidate HBA integrity mismatch",
    )


ACL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'

try {
    if ($PSVersionTable.PSVersion.Major -ne 7) {
        throw 'Approved PowerShell runtime required'
    }

    Import-Module Microsoft.PowerShell.Security -ErrorAction Stop

    $root = $env:PG_CANDIDATE_ACL_ROOT

    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

    $allowed = @(
        $sid,
        'S-1-5-18',
        'S-1-5-32-544'
    )

    $ancestor = Get-Item -LiteralPath $root -Force

    while ($null -ne $ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Reparse ancestor'
        }

        $ancestor = $ancestor.Parent
    }

    $protectedRoots = @('auth', 'keys', 'locks', 'evidence')
    $queue = [System.Collections.Generic.Queue[string]]::new()

    foreach ($relative in $protectedRoots) {
        $path = Join-Path $root $relative

        if (-not (Test-Path -LiteralPath $path -PathType Container)) {
            throw 'Protected runtime directory missing'
        }

        $queue.Enqueue($path)
    }

    while ($queue.Count -gt 0) {
        $path = $queue.Dequeue()

        $item = Get-Item -LiteralPath $path -Force

        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Reparse point'
        }

        $acl = Get-Acl -LiteralPath $path

        $owner = $acl.GetOwner(
            [Security.Principal.SecurityIdentifier]
        ).Value

        $isRoot = $path -in @(
            foreach ($relative in $protectedRoots) {
                Join-Path $root $relative
            }
        )

        $isSupervisorFile = $path -in @((Join-Path $root 'locks\candidate-api.lock'), (Join-Path $root 'locks\candidate-api.recovery'))
        $ownerAllowed = $owner -eq $sid -or ($isSupervisorFile -and $owner -eq 'S-1-5-32-544')

        if (
            -not $ownerAllowed -or
            -not $acl.AreAccessRulesCanonical -or
            $acl.AreAccessRulesProtected -ne $isRoot
        ) {
            throw ('Owner or DACL mismatch: path={0}; owner={1}; expectedOwner={2}; canonical={3}; protected={4}; expectedProtected={5}' -f $path,$owner,$sid,$acl.AreAccessRulesCanonical,$acl.AreAccessRulesProtected,$isRoot)
        }

        $rules = @(
            $acl.GetAccessRules(
                $true,
                $true,
                [Security.Principal.SecurityIdentifier]
            )
        )

        if ($rules.Count -ne 3) {
            throw ('ACE count mismatch: path={0}; count={1}; owner={2}' -f $path,$rules.Count,$owner)
        }

        $seen = @()

        foreach ($rule in $rules) {
            $identity = $rule.IdentityReference.Value

            if (
                $identity -notin $allowed -or
                $identity -in $seen -or
                $rule.AccessControlType -ne 'Allow' -or
                $rule.FileSystemRights -ne 'FullControl' -or
                $rule.IsInherited -eq $isRoot -or
                $rule.PropagationFlags -ne 'None'
            ) {
                throw ('ACE mismatch: path={0}; identity={1}; type={2}; rights={3}; inherited={4}; root={5}; propagation={6}' -f $path,$identity,$rule.AccessControlType,$rule.FileSystemRights,$rule.IsInherited,$isRoot,$rule.PropagationFlags)
            }

            $seen += $identity

            $expected = if ($item.PSIsContainer) {
                [Security.AccessControl.InheritanceFlags]::ContainerInherit `
                    -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
            } else {
                [Security.AccessControl.InheritanceFlags]::None
            }

            if ($rule.InheritanceFlags -ne $expected) {
                throw ('Inheritance mismatch: path={0}; actual={1}; expected={2}' -f $path,$rule.InheritanceFlags,$expected)
            }
        }

        if ($item.PSIsContainer) {
            foreach ($child in @(
                Get-ChildItem -LiteralPath $path -Force
            )) {
                $queue.Enqueue($child.FullName)
            }
        }
    }

    exit 0
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
"""


def verify_storage_permissions(root):
    """Validate Windows ACLs using a bounded native subprocess."""

    # Use the explicitly approved PowerShell 7 installation.
    # Do not resolve a shell executable through PATH.
    powershell = Path(
        r"C:\Program Files\PowerShell\7\pwsh.exe"
    )

    require(
        powershell.is_file(),
        "Native ACL verifier unavailable",
    )

    # The ACL subprocess does not require database credentials
    # or arbitrary inherited application configuration.
    allowed = {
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
    }

    child_environment = {
        name: value
        for name, value in os.environ.items()
        if name.upper() in allowed
    }

    child_environment["PG_CANDIDATE_ACL_ROOT"] = str(root)

    result = subprocess.run(
        [
            str(powershell),
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            ACL_SCRIPT,
        ],
        env=child_environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
        check=False,
        shell=False,
    )

    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "ACL verifier returned no diagnostic").strip()
        raise LaunchRejected(
            "Candidate storage permissions rejected",
            diagnostic=detail[:512],
        )


def verify_keys(root):
    keys = root / "keys"

    fernet = Fernet(
        (keys / "session.key").read_bytes().strip()
    )

    payload = b"candidate-launcher-key-check"

    require(
        fernet.decrypt(fernet.encrypt(payload)) == payload,
        "Candidate session key rejected",
    )

    public = serialization.load_pem_public_key(
        (keys / "jwt-signing-public.pem").read_bytes()
    )

    require(
        isinstance(public, rsa.RSAPublicKey)
        and public.key_size == 3072,
        "Candidate RSA key rejected",
    )

    fingerprint = hashlib.sha256(
        public.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).hexdigest()

    require(
        fingerprint == EXPECTED_PUBLIC_FINGERPRINT,
        "Candidate RSA fingerprint mismatch",
    )


def verify_database(settings):
    """Perform a read-only identity and schema preflight."""

    url = make_url(
        settings["PERSISTGUARD_DATABASE_URL"]
    )

    require(
        url.drivername == "postgresql+psycopg"
        and url.host == CANDIDATE_DB_HOST
        and url.port == CANDIDATE_DB_PORT
        and url.username == CANDIDATE_DB_USER
        and url.database == CANDIDATE_DATABASE
        and bool(url.password),
        "Candidate database URL rejected",
    )

    with psycopg.connect(
        host=CANDIDATE_DB_HOST,
        port=CANDIDATE_DB_PORT,
        dbname=CANDIDATE_DATABASE,
        user=CANDIDATE_DB_USER,
        password=url.password,
        connect_timeout=5,
        sslmode="disable",
        gssencmode="disable",
        options=(
            "-c default_transaction_read_only=on "
            "-c statement_timeout=15000 "
            "-c lock_timeout=5000"
        ),
    ) as connection:

        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT current_database(),
                       current_user,
                       session_user,
                       current_setting('transaction_read_only'),
                       host(inet_server_addr()),
                       inet_server_port()
                """
            )

            require(
                cursor.fetchone() == (
                    CANDIDATE_DATABASE,
                    CANDIDATE_DB_USER,
                    CANDIDATE_DB_USER,
                    "on",
                    "127.0.0.1",
                    CANDIDATE_DB_PORT,
                ),
                "Candidate database identity rejected",
            )

            cursor.execute(
                """
                SELECT rolsuper, rolcreatedb, rolcreaterole,
                       rolreplication, rolbypassrls
                FROM pg_roles
                WHERE rolname = current_user
                """
            )

            require(
                cursor.fetchone() == (
                    False, False, False, False, False,
                ),
                "Candidate role privileges rejected",
            )

            cursor.execute(
                """
                SELECT roleid
                FROM pg_auth_members
                WHERE member = (
                    SELECT oid FROM pg_roles WHERE rolname = current_user
                )
                LIMIT 1
                """
            )

            require(
                cursor.fetchall() == [],
                "Candidate role memberships rejected",
            )

            cursor.execute(
                """
                SELECT pg_get_userbyid(datdba)
                FROM pg_database
                WHERE datname = current_database()
                """
            )

            require(
                cursor.fetchone() == (CANDIDATE_DB_USER,),
                "Candidate database owner rejected",
            )

            cursor.execute(
                "SELECT version_num FROM public.alembic_version"
            )

            require(
                cursor.fetchall() == [(EXPECTED_REVISION,)],
                "Candidate schema revision rejected",
            )

        connection.rollback()


def reserve_listener():
    """Bind an exclusive Windows loopback socket."""

    listener = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    )

    try:
        listener.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_EXCLUSIVEADDRUSE,
            1,
        )

        listener.bind(
            (CANDIDATE_API_HOST, CANDIDATE_API_PORT)
        )

        listener.listen(socket.SOMAXCONN)

        return listener

    except BaseException:
        listener.close()
        raise


def run_candidate(*, candidate_only=False, database_password):
    """Run only after all candidate-specific guards succeed."""

    require(
        candidate_only is True,
        "Explicit candidate authorization required",
    )

    require(
        os.name == "nt",
        "Windows candidate platform required",
    )

    require(
        "persistguard.api" not in sys.modules,
        "API already imported",
    )

    settings = run_guarded_stage(
        "build_candidate_environment",
        lambda: build_candidate_environment(
            database_password=database_password,
            candidate_only=True,
        ),
    )

    root = candidate_root()

    with isolated_environment(settings):
        run_guarded_stage("verify_hba", lambda: verify_hba(root))
        run_guarded_stage(
            "verify_storage_permissions",
            lambda: verify_storage_permissions(root),
        )
        run_guarded_stage("verify_keys", lambda: verify_keys(root))
        run_guarded_stage(
            "verify_database",
            lambda: verify_database(settings),
        )

        config = run_guarded_stage(
            "build_api_config",
            lambda: build_api_config(
                port=CANDIDATE_API_PORT,
                candidate_only=True,
            ),
        )

        backend = Path(__file__).resolve().parents[2] / "backend"

        require(
            (backend / "persistguard" / "api.py").is_file(),
            "Candidate API source unavailable",
        )

        with reserve_listener() as listener:
            sys.path.insert(0, str(backend))

            previous = signal.getsignal(signal.SIGBREAK)

            try:
                # Uvicorn replays captured signals after shutdown.
                # Keep replay of a handled SIGBREAK nonfatal.
                signal.signal(
                    signal.SIGBREAK,
                    lambda *_: None,
                )

                server = uvicorn.Server(config)

                server.run(sockets=[listener])

                require(
                    server.started,
                    "Candidate API did not complete startup",
                )
            finally:
                signal.signal(signal.SIGBREAK, previous)
                sys.path.remove(str(backend))


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid candidate launcher arguments.\n")


def main(argv=None):
    parser = SafeArgumentParser(
        description="Guarded Stage B candidate API launcher"
    )

    parser.add_argument(
        "--candidate-only",
        action="store_true",
        required=True,
    )

    parser.add_argument(
        "--run",
        action="store_true",
        required=True,
    )

    parser.add_argument(
        "--supervisor-stdin",
        action="store_true",
        help=argparse.SUPPRESS,
    )

    args = parser.parse_args(argv)

    try:
        # Never fall back to echoed password input.
        if args.supervisor_stdin:
            password = read_password(sys.stdin.buffer)
        else:
            with warnings.catch_warnings():
                warnings.simplefilter(
                    "error",
                    getpass.GetPassWarning,
                )

                password = getpass.getpass(
                    "Candidate PostgreSQL password: "
                )

        run_candidate(
            candidate_only=True,
            database_password=password,
        )

        return 0

    except KeyboardInterrupt:
        return 130

    except Exception:
        print(
            "Candidate launcher stopped: runtime guard or execution failure.",
            file=sys.stderr,
        )

        return 1

    finally:
        password = None


if __name__ == "__main__":
    raise SystemExit(main())
