# Linux and Ubuntu Endpoint Security Implementation

**Product:** PersistGuard Advanced XDR
**Baseline:** [Product Security Features](../security/SECURITY_FEATURES.md)
**Status:** Planned; current non-Windows fallbacks are not Linux implementations.

## Objective

Provide the same normalized XDR security outcomes using Linux-native interfaces, with an explicit distribution/kernel/init-system support matrix. Ubuntu LTS is an initial named target, not a substitute for validating all Linux distributions.

## Native implementation requirements

- Lifecycle: systemd unit with dedicated system user/group, strict service sandboxing and documented capabilities; define support for non-systemd distributions separately.
- Telemetry: auditd/eBPF or other supported collectors for process, exec, network, file integrity and security events; kernel-version and privilege requirements must be explicit.
- Persistence: systemd services/timers, cron, shell/profile startup, desktop autostart, udev and supported init mechanisms.
- Device identity/key storage: TPM2, kernel keyring, systemd-creds or OS secret service as available; avoid plaintext key files.
- Packaging: signed DEB for Ubuntu/Debian and RPM for declared RPM distributions; repository metadata signing, package verification and safe upgrade/rollback.
- Permissions: dedicated service account, minimal Linux capabilities, restrictive ownership/modes, SELinux/AppArmor profiles where supported.

## Security requirements

- Do not run the full agent as root by default. Use a narrowly scoped privileged helper for collectors that require elevated access.
- Harden systemd unit (`NoNewPrivileges`, `ProtectSystem`, `ProtectHome`, `PrivateTmp`, capability bounding, filesystem paths) consistent with required collectors.
- Validate kernel/eBPF compatibility and verifier constraints; do not load unsigned/untrusted modules or disable Secure Boot protections.
- Protect Unix sockets with filesystem permissions and peer credentials; validate IPC caller identity.
- Enforce package signature and repository metadata validation; prevent downgrade and partial-update states.
- Report missing audit/eBPF permissions or kernel features as explicit capability gaps.

## Current evidence and gaps

- Go agent and gateway test binaries cross-compile for Linux amd64 and arm64; this is compile-only.
- Current `!windows` agent fallbacks explicitly reject service mode, device-key storage, certificate renewal and Windows-specific inventory functions.
- systemd service, audit/eBPF collectors, DEB/RPM packaging, SELinux/AppArmor profiles and Ubuntu native runtime/security tests are NOT VERIFIED.

## Required tests

Ubuntu LTS x64/arm64 native runtime; systemd lifecycle and hardening; unprivileged execution; file/IPC permissions; package signature/upgrade/rollback; audit/eBPF permission behavior; kernel compatibility; certificate rotation/revocation; tamper; telemetry integrity and uninstall.

## Acceptance

Use SEC-01 through SEC-11 in the shared baseline. Name every supported distribution, version, kernel range and architecture; never generalize one Ubuntu test to all Linux.
