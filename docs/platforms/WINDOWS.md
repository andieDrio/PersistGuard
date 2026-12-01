# Windows Endpoint Security Implementation

**Product:** PersistGuard Advanced XDR
**Baseline:** [Product Security Features](../security/SECURITY_FEATURES.md)
**Status:** Windows is the first implementation/lab target; platform-wide product acceptance remains pending.

## Objective

Deliver the same normalized XDR outcomes and security posture as every other supported OS, using Windows-native telemetry and enforcement. Windows is not allowed to weaken the shared security baseline.

## Native implementation requirements

- Service lifecycle: Windows Service Control Manager; dedicated least-privilege virtual/service account; explicit service SID and ACLs.
- Device identity: per-install key protected with TPM/CNG/DPAPI where supported; never export private keys in plaintext.
- Persistence/endpoint telemetry: Registry Run/RunOnce, services, scheduled tasks, startup folders, WMI and supported Windows event sources; record privilege and collection coverage.
- Process/network: process lineage, signer/hash, command-line with sensitive argument redaction, socket metadata and Windows event telemetry.
- Tamper protection: signed binaries/configuration, protected install/config/key directories, service and binary integrity monitoring, bounded recovery.
- Update: signed manifest and package, publisher verification, rollback-safe atomic replacement, downgrade protection and auditable operator control.
- Installer: signed MSI/MSIX or approved package, explicit elevation, secure ACL defaults, clean uninstall and key revocation.

## Security requirements

- Enforce code signing and publisher verification for release artifacts and updates.
- Use service-specific identities; avoid LocalSystem unless a documented capability requires it.
- Apply restrictive NTFS ACLs to binaries, configuration, logs, spool and key material.
- Validate named pipes/IPC with explicit ACLs and peer identity; protect against DLL search-order hijacking and untrusted plugin loading.
- Use Windows Firewall policy and TLS/mTLS for gateway communications; fail closed on certificate errors.
- Protect against service stop/disable, binary/config replacement, log clearing and policy tampering; alert rather than silently self-heal without audit.
- Ensure uninstall/repair and recovery remain available to authorized administrators.

## Current evidence and gaps

- Stage B/C PostgreSQL Windows virtual service identities and per-environment ACL isolation were verified on the lab host on 2026-12-01. This is database service isolation evidence, not proof of endpoint agent anti-tamper.
- Windows supervisor tests and structured diagnostic redaction have local test evidence.
- Agent Windows-specific adapters and Windows service update workflow exist in repository/CI.
- Full endpoint installer signing, TPM-backed device identity, anti-tamper, secure update provenance, reboot persistence and fleet runtime acceptance remain NOT VERIFIED.

## Required tests

Service identity and ACL negative tests; unprivileged tamper attempts; signature/hash verification; certificate expiry/revocation; replay rejection; service restart/reboot; upgrade/downgrade/rollback; uninstall/key revocation; telemetry loss and recovery; tenant/device identity isolation.

## Acceptance

Use SEC-01 through SEC-11 in the shared baseline. Do not label Windows generally available until native runtime, package, signing and security tests pass on every declared Windows release/architecture.
