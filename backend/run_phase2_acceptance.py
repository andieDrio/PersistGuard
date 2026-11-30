"""Run Phase 2 acceptance only after verifying both isolated database identities.

Uses the existing compatibility environment. Missing URLs are entered without
echo and kept only in this process and its test children. Never creates or resets
a database, changes credentials, or applies migrations.
"""
import getpass
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url


def main():
    os.chdir(Path(__file__).resolve().parent)
    for name in ("PERSISTGUARD_DATABASE_URL", "PERSISTGUARD_TEST_DATABASE_URL"):
        value = os.environ.get(name) or getpass.getpass(f"{name} (input hidden): ")
        try:
            url = make_url(value)
            if url.get_backend_name() != "postgresql" or url.database != "persistguard_regression" or url.username != "persistguard_regression":
                raise ValueError("Unexpected database target")
            engine = create_engine(url, connect_args={"connect_timeout": 5})
            try:
                with engine.connect() as connection:
                    identity = connection.execute(text(
                        "SELECT current_database(), current_user, rolsuper "
                        "FROM pg_roles WHERE rolname = current_user"
                    )).one()
                    if tuple(identity) != ("persistguard_regression", "persistguard_regression", False):
                        raise ValueError("Unexpected database identity")
            finally:
                engine.dispose()
        except Exception:
            print(f"STOP: {name} could not be verified as the dedicated non-superuser regression database.")
            return 1
        os.environ[name] = value
        print(f"{name}: database=persistguard_regression user=persistguard_regression superuser=off")

    commands = [
        ("Python compilation", ["-m", "compileall", "-q", "persistguard", "tests", "migrations"]),
        ("Dependency consistency", ["-m", "pip", "check"]),
        ("Alembic current", ["-m", "alembic", "current"]),
        ("Alembic drift", ["-m", "alembic", "check"]),
        ("SUP21-SUP24", ["-X", "tracemalloc=10", "-W", "always", "-m", "unittest", "discover", "-s", "tests", "-p", "test_alert_suppression_integration.py", "-k", "sup2", "-v"]),
        ("Full backend regression", ["-X", "tracemalloc=10", "-W", "always", "-m", "unittest", "discover", "-s", "tests", "-v"]),
    ]
    log_path = Path(tempfile.gettempdir()) / "PersistGuard-Phase2-acceptance.log"
    with log_path.open("w", encoding="utf-8") as log:
        log.write("Both database URLs verified: database=persistguard_regression user=persistguard_regression superuser=off\n")
        for name, arguments in commands:
            print(f"\n{name}", flush=True)
            log.write(f"\n{name}\n")
            result = subprocess.run([sys.executable, *arguments], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
            print(result.stdout, end="", flush=True)
            log.write(result.stdout)
            log.flush()
            targeted_warning = re.search(r"(?:ResourceWarning|StarletteDeprecationWarning):|(?:unclosed|closing (?:the )?closed).*connection", result.stdout, re.I)
            skipped = re.search(r"\bskipped[= ]|\.\.\. skipped", result.stdout)
            # 120 Phase 2 + 29 browser-authentication + 25 Stage A + 23 Stage B cases.
            expected_count = 4 if name == "SUP21-SUP24" else 197 if name == "Full backend regression" else None
            count_ok = expected_count is None or re.search(rf"Ran {expected_count} tests? in", result.stdout)
            schema_ok = name != "Alembic current" or "0024_alert_suppression (head)" in result.stdout
            if result.returncode or targeted_warning or skipped or not count_ok or not schema_ok:
                print(f"STOP: acceptance failed at {name}. Log: {log_path}")
                return 1
    print(f"Acceptance completed. Log: {log_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
