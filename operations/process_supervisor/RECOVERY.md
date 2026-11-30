# External Supervisor Recovery Procedure

Status: Candidate only. Not approved for production deployment.

## Normal operation

The supervisor holds an exclusive component lock and creates
a recovery marker before launching a managed process.

The marker is removed only after normal controller completion
and confirmation that the directly owned process has exited.

Readiness failure alone does not authorize process termination.
Candidate CLI readiness requires the supervised child to own the exclusive
`127.0.0.1` listener both before and after the HTTP probe. A different process
answering on the port is not considered healthy. The current native ownership
check covers IPv4 loopback only; the CLI rejects other health addresses. Listener
query failure is unready, not permission to terminate another process.

## Recovery required

CLI exit code 12 indicates unresolved previous ownership.

Do not automatically delete the recovery marker.
Do not repeatedly relaunch the supervisor.
Do not terminate processes using an executable name alone.

## Operator reconciliation

1. Prevent new launches for the affected candidate component.
2. Preserve supervisor logs and recovery-marker evidence.
3. Identify the exact candidate environment and launch records.
4. Inspect the supervisor and child process identities,
   creation times, executable paths and process relationships.
5. Verify candidate listener ownership and application state.
6. If a child remains active, use its approved graceful
   shutdown procedure.
7. Confirm that the supervisor, managed child and relevant
   descendants have exited.
8. Confirm that candidate transactions and recovery obligations
   have been reconciled.
9. Obtain authorized operator approval before clearing the
   recovery marker.
10. Perform marker reconciliation while holding the same
    component lock and preventing concurrent launch attempts.
11. Start only the approved isolated candidate and verify
    readiness, ownership and recovery behavior.

If process identity or exit cannot be established, remain
fail-closed and escalate. A missing PID alone is insufficient.

## CLI exit codes

- 0: Normal completion or read-only status.
- 2: Invalid CLI arguments.
- 10: Restart budget exhausted.
- 11: Supervisor ownership unavailable.
- 12: Operator recovery required.
- 13: Configuration or I/O failure.
- 14: Supervisor runtime failure.

## Safety limitations

The recovery marker is not a security boundary against
unauthorized filesystem modification.

Lock directories must be restricted to authorized operators.

All launches of the same component must use the same
canonical ownership directory and component identifier.

For an independently provisioned Stage B candidate only, the interactive entry
point is `python -m operations.process_supervisor.candidate_supervisor --candidate-only`.
It validates the fixed candidate paths and storage ACLs before taking the lock,
asks for the database password without echo, and transfers it over a private
child stdin pipe on each start. The password is not placed in arguments, the
child environment, or a file by the supervisor. The child repeats its guards.
The password remains in the supervisor process's memory while it is running;
Python strings cannot be reliably erased. Protect the operator account and
process. No automatic launch or production service installation is included.

The current adapter verifies the directly owned subprocess,
not arbitrary descendant process trees.

The status command does not prove process ownership or
authorize a new launch.

No automatic recovery-marker removal tool is provided.

Production deployment, Windows service installation and
unattended operation require separate acceptance.
