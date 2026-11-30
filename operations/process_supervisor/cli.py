"""Candidate-only operational supervisor interface."""

import argparse
import json
import logging
import signal
import sys
import threading

from .health_probe import HttpReadinessProbe
from .listener_ownership import owned_listener_ready
from .recovery_guard import RecoveryGuard, RecoveryRequired
from .runner import SupervisorRunner
from .singleton import SupervisorLock, SupervisorAlreadyRunning


EXIT_OK = 0
EXIT_EXHAUSTED = 10
EXIT_DUPLICATE = 11
EXIT_RECOVERY_REQUIRED = 12
EXIT_CONFIGURATION = 13
EXIT_RUNTIME_FAILURE = 14


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(
            2,
            "Invalid supervisor arguments. "
            "Use --help for supported options.\n",
        )


def build_parser():
    parser = SafeArgumentParser(
        description=(
            "PersistGuard candidate-only process supervisor"
        ),
        allow_abbrev=False,
    )

    commands = parser.add_subparsers(
        dest="action",
        required=True,
    )

    status = commands.add_parser(
        "status",
        allow_abbrev=False,
    )

    status.add_argument(
        "--component", required=True
    )

    status.add_argument(
        "--lock-directory", required=True
    )

    run = commands.add_parser(
        "run",
        allow_abbrev=False,
    )

    run.add_argument(
        "--candidate-only",
        action="store_true",
        required=True,
    )

    run.add_argument(
        "--component", required=True
    )

    run.add_argument(
        "--lock-directory", required=True
    )

    run.add_argument(
        "--cwd", required=True
    )

    run.add_argument(
        "--health-host",
        default="127.0.0.1",
    )

    run.add_argument(
        "--health-port",
        type=int,
        required=True,
    )

    run.add_argument(
        "--health-timeout",
        type=float,
        default=1.0,
    )

    run.add_argument(
        "command",
        nargs=argparse.REMAINDER,
    )

    return parser


def inspect_status(args):
    lock = SupervisorLock(
        args.lock_directory,
        args.component,
    )

    recovery = RecoveryGuard(
        args.lock_directory,
        args.component,
    )

    # Observation only. Do not create a lock file
    # or remove a recovery marker.
    marker_exists = recovery.path.exists()

    print(json.dumps({
        "component": args.component,
        "lock_file_exists": lock.path.exists(),
        "recovery_marker_exists": marker_exists,
        "ownership": "not_verified",
        "launch_authorized": False,
    }))

    return EXIT_OK


def run_candidate(args):
    command = list(args.command)

    if command and command[0] == "--":
        command.pop(0)

    if not command:
        raise ValueError("Child command required")

    # The native ownership check currently verifies IPv4 loopback listeners.
    # Do not claim ownership for an address it cannot inspect.
    if args.health_host != "127.0.0.1":
        raise ValueError("Candidate health requires IPv4 loopback")

    probe = HttpReadinessProbe(
        args.health_host,
        args.health_port,
        timeout=args.health_timeout,
    )

    runner = SupervisorRunner(
        component=args.component,
        lock_directory=args.lock_directory,
        command=command,
        cwd=args.cwd,
        check_health=lambda process: owned_listener_ready(
            process, probe, port=args.health_port
        ),
    )

    return supervise_runner(runner)


def supervise_runner(runner):

    shutdown_requested = False
    relay_finished = threading.Event()

    def request_shutdown(signum, frame):
        nonlocal shutdown_requested
        shutdown_requested = True

    def relay_shutdown():
        while not relay_finished.is_set():
            if shutdown_requested:
                runner.request_shutdown()
                return
            relay_finished.wait(0.05)

    relay = threading.Thread(
        target=relay_shutdown,
        name="supervisor-shutdown-relay",
        daemon=True,
    )
    previous = {}

    try:
        for name in ("SIGINT", "SIGBREAK"):
            signum = getattr(signal, name, None)

            if signum is not None:
                previous[signum] = signal.signal(
                    signum,
                    request_shutdown,
                )

        relay.start()
        state = runner.run()

    finally:
        relay_finished.set()
        if relay.ident is not None:
            relay.join()
        for signum, handler in previous.items():
            signal.signal(signum, handler)

    if state == "exhausted":
        print("Supervisor restart budget exhausted.")
        return EXIT_EXHAUSTED

    if state == "stopped":
        print("Supervisor stopped.")
        return EXIT_OK

    return EXIT_RUNTIME_FAILURE


def main(argv=None):
    args = build_parser().parse_args(argv)

    try:
        if args.action == "status":
            return inspect_status(args)

        return run_candidate(args)

    except SupervisorAlreadyRunning:
        print(
            "Supervisor ownership unavailable.",
            file=sys.stderr,
        )
        return EXIT_DUPLICATE

    except RecoveryRequired:
        print(
            "Operator recovery required.",
            file=sys.stderr,
        )
        return EXIT_RECOVERY_REQUIRED

    except (ValueError, OSError):
        print(
            "Supervisor configuration or I/O failure.",
            file=sys.stderr,
        )
        return EXIT_CONFIGURATION

    except Exception:
        print(
            "Supervisor runtime failure.",
            file=sys.stderr,
        )
        return EXIT_RUNTIME_FAILURE
