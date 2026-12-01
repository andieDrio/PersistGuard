# macOS Endpoint Security Implementation

**Product:** PersistGuard Advanced XDR
**Baseline:** [Product Security Features](../security/SECURITY_FEATURES.md)
**Status:** Planned; no functional macOS endpoint implementation accepted yet.

## Objective

Provide the same normalized XDR security outcomes as other platforms using Apple-supported APIs and security controls. Preserve native evidence and explicitly report capabilities restricted by macOS privacy/TCC or entitlements.

## Native implementation requirements

- Lifecycle: launchd LaunchDaemon/LaunchAgent with signed and notarized installer/package; controlled launch configuration and uninstall.
- Endpoint telemetry: Endpoint Security framework where entitled and approved; Unified Logging, process execution, code-signing identity, network metadata and persistence locations as permitted.
- Persistence: LaunchDaemons, LaunchAgents, Login Items, configuration profiles and supported background items; do not claim visibility beyond granted permissions.
- Device identity/key storage: Keychain and Secure Enclave where available; private keys non-exportable where supported.
- Integrity/update: Developer ID signing, hardened runtime, notarization, signed update manifest, anti-rollback and verified package replacement.
- Permissions: explain and request only necessary TCC/privacy permissions; report denied/revoked permission state to dashboard.

## Security requirements

- Use least-privileged launchd identities and filesystem ownership/modes.
- Enforce code-signing and notarization validation; verify update signatures and bundle identity before installation.
- Protect Keychain items and use Secure Enclave-backed keys where hardware supports it.
- Do not bypass SIP, Gatekeeper, TCC or platform security policy.
- Detect agent/daemon termination, launch configuration modification and binary replacement where supported; log and report tamper events.
- TLS/mTLS and certificate lifecycle follow the shared baseline.

## Current evidence and gaps

- Go source cross-compiles for darwin/amd64 and darwin/arm64; this is compile-only.
- Existing generic `!windows` fallbacks reject several Windows-specific capabilities; these are not macOS implementations.
- launchd integration, Endpoint Security entitlement, Keychain/Secure Enclave, signed/notarized packaging and native runtime tests are NOT VERIFIED.

## Required tests

Native Intel and Apple silicon builds; signing/notarization verification; launchd lifecycle; TCC permission grant/denial/revocation; Keychain access control; endpoint telemetry coverage; update rollback; uninstall; tamper and certificate failure tests.

## Acceptance

Use SEC-01 through SEC-11 in the shared baseline. Do not claim parity until supported macOS versions and architectures pass native tests.
