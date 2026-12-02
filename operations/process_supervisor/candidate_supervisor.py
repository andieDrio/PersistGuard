"""Interactive, candidate-only supervisor for the guarded API launcher."""

import os
from pathlib import Path
import sys
import sysconfig

from .candidate_environment import (
    CANDIDATE_API_PORT,
    build_candidate_environment,
    candidate_root,
    read_candidate_database_password,
)
from .candidate_launcher import verify_storage_permissions
from .child_environment import build_child_environment
from .cli import SafeArgumentParser, supervise_runner
from .health_probe import HttpReadinessProbe
from .listener_ownership import owned_listener_ready
from .runner import SupervisorRunner
from .secret_transfer import validate_password, write_password


def candidate_command():
    # Windows venv executables can spawn a second interpreter process; launch
    # the real interpreter directly so the listener belongs to the owned PID.
    executable = Path(getattr(sys, "_base_executable", sys.executable)).resolve()
    packages = Path(sysconfig.get_paths()["purelib"]).resolve()
    if not executable.is_file() or not packages.is_dir():
        raise ValueError("Candidate interpreter unavailable")
    bootstrap = (
        "import runpy,site,sys; "
        "p=sys.argv.pop(1); site.addsitedir(p); sys.path.remove(p); sys.path.insert(0,p); "
        "runpy.run_module('operations.process_supervisor.candidate_launcher',run_name='__main__')"
    )
    return [str(executable), "-c", bootstrap, str(packages),
            "--candidate-only", "--run", "--supervisor-stdin"]


def main(argv=None):
    parser = SafeArgumentParser(allow_abbrev=False)
    parser.add_argument("--candidate-only", action="store_true", required=True)
    parser.parse_args(argv)
    password = None
    try:
        root = candidate_root()
        environment = build_child_environment(os.environ)
        # Validate protected storage before reading the private credential.
        # The exact Stage B pgpass identity is selected locally; no password
        # is requested from the console or exposed in command-line arguments.
        verify_storage_permissions(root)
        password = read_candidate_database_password(root)
        validate_password(password)
        build_candidate_environment(database_password=password, candidate_only=True)
        repo = Path(__file__).resolve().parents[2]
        probe = HttpReadinessProbe("127.0.0.1", CANDIDATE_API_PORT)
        runner = SupervisorRunner(
            component="candidate-api",
            lock_directory=str(root / "locks"),
            command=candidate_command(),
            cwd=str(repo),
            env=environment,
            stdin_writer=lambda stream: write_password(stream, password),
            check_health=lambda process: owned_listener_ready(process, probe, port=CANDIDATE_API_PORT),
        )
        return supervise_runner(runner)
    except KeyboardInterrupt:
        return 130
    except Exception:
        print("Candidate supervisor unavailable; inspect protected operator logs.", file=sys.stderr)
        return 1
    finally:
        password = None


if __name__ == "__main__":
    raise SystemExit(main())
