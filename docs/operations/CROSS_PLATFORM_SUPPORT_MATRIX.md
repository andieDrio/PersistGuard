# Cross-Platform Support and Validation Matrix

**Status date:** 2026-12-01
**Status:** Architecture scope clarified; platform support is not yet accepted.

## Product scope

PersistGuard is intended to protect and report on commonly used endpoint operating systems, with a shared control plane and platform-specific endpoint capabilities. Target families are:

- Windows 10/11 and supported Windows Server releases.
- macOS on Apple silicon and Intel where supported by the release toolchain.
- Linux distributions, including Ubuntu LTS, with an explicit initial architecture and init-system support policy.
- Android and iOS as mobile platforms with a separately defined mobile agent/application capability model.

A successful compile is not platform support. A platform is release-supported only when its adapter, packaging, installation/upgrade/uninstall, least-privilege identity, persistence/lifecycle, telemetry, update path, recovery behavior, and automated/runtime validation are documented and tested.

## Current evidence-based status

| Platform | Current repository evidence | Current status | Acceptance still required |
|---|---|---|---|
| Windows 10/11 x64 | Windows-specific Go agent adapters and tests exist; Stage B/C PostgreSQL services and ACL isolation verified on Windows 11 host | **Partial implementation / lab verified** | Full candidate API integration, supported Windows versions, install/upgrade/uninstall, service restart/reboot behavior, signing and end-to-end acceptance |
| Linux x64 / arm64 | Go agent and gateway test binaries cross-compiled from Windows host; generic `!windows` agent adapters currently return explicit Windows-required errors for service mode, device-key storage, certificate renewal, scheduled-task inventory, services inventory, startup folders and startup inventory | **Compile-only; not functionally supported** | Linux-specific adapters, systemd lifecycle, key storage, permissions, distro matrix, DEB/RPM packaging and native runtime tests |
| Ubuntu LTS x64 / arm64 | Included in Linux target intent; no Ubuntu runtime or package evidence in this session | **Not verified** | Named Ubuntu LTS releases, systemd, package installation/upgrade/removal, permissions, telemetry and recovery tests |
| macOS Intel / Apple silicon | Go agent and gateway test binaries cross-compiled for darwin/amd64 and darwin/arm64; non-Windows agent adapters are shared with Linux and currently return Windows-required errors for core capabilities | **Compile-only; not functionally supported** | macOS-specific launchd lifecycle, Keychain/device-key storage, persistence inventory, permissions, notarized PKG, runtime tests on both architectures |
| Android arm64 | Go agent and gateway test binaries cross-compiled for android/arm64; no Android-specific agent application, service, permission, or packaging implementation evidenced | **Compile-only; not functionally supported** | Define supported mobile capabilities; Android app/service architecture, Android background execution constraints, permissions, secure key storage, APK/AAB signing, supported API levels and device tests |
| iOS arm64 | Cross-compile attempt stopped because the current host lacks the required external cgo linker/toolchain | **Not build-verified; not functionally supported** | Apple/Xcode toolchain, iOS app architecture, App Store/TestFlight signing, Keychain, background execution constraints, supported iOS versions and physical-device tests |

The 2026-12-01 Go compile audit used Go 1.27.4, `CGO_ENABLED=0`, and `go test -c` for the agent and gateway. Both modules compiled for Windows/amd64, Linux/amd64, Linux/arm64, Darwin/amd64, Darwin/arm64, and Android/arm64. iOS/arm64 did not compile because external cgo linking is required. These results prove source-level compile compatibility only; they do not prove the binaries can run or provide supported endpoint behavior on those platforms.

## Capability boundaries

- The current endpoint agent's `*_other.go` files are `!windows` fallbacks, not Linux/macOS implementations. They explicitly reject several Windows-specific capabilities. Do not label those platforms supported based on successful Go compilation.
- The current candidate API launcher and its storage/ACL checks are explicitly Windows-only. It uses Windows environment variables and PowerShell/Windows ACL inspection. Do not reuse it unchanged on macOS or Linux.
- The gateway is a server component. Android/iOS compilation is not a deployment target for the gateway service; mobile support should be a dedicated app/agent that communicates with the gateway over the authenticated API.
- PostgreSQL and the central API/database are server-side components. Do not attempt to host the Stage B PostgreSQL clusters on Android or iOS.
- Mobile operating systems impose background execution, persistence, filesystem, and privilege restrictions. Mobile functionality must be defined as a separate capability profile; it must not promise desktop-equivalent persistence inspection or continuous monitoring without platform-supported APIs and policy approval.

## Required architecture boundaries

1. Keep shared detection, event schema, enrollment, authentication, policy, and API contracts platform-neutral.
2. Put OS-specific collection, persistence discovery, key storage, service lifecycle, package management, and update logic behind explicit platform adapters.
3. Select adapters by supported build tags and runtime platform checks. Never use a generic non-Windows stub as evidence of support.
4. Define capability negotiation so the backend records which collection and remediation capabilities are available on each enrolled endpoint.
5. Fail closed when a platform capability is unavailable; report `unsupported` or `not_available` rather than emitting fabricated empty inventory.
6. Maintain per-platform CI compile, unit, integration, packaging, signing, upgrade, uninstall, and runtime test jobs. Physical-device testing is required for mobile acceptance.

## Stage B/C blockers discovered during cross-platform review

The following launcher/database mismatch was identified during the initial cross-platform review and was resolved for the Windows Stage B candidate on 2026-12-05. It remains useful as historical context:

- Historical launcher configuration targeted database `persistguard_stageb_candidate`, a same-named role, and loopback port 5432.
- The verified isolated Stage B environment uses database `persistguard_stageb_20261201`, app role `persistguard_stageb_app`, and loopback PostgreSQL port 55432.
- The current candidate API listens on loopback port 18000; the short-lived mTLS test API used port 18001 and was removed after verification.
- The candidate launcher validates Windows-specific paths, environment variables, and ACLs. A cross-platform implementation must not weaken these controls by simply skipping validation.

Stage B candidate API startup is no longer blocked on the Windows host: the isolated API is running on `127.0.0.1:18000`, and the 2026-12-05 synthetic Nginx/FastAPI mTLS preflight passed 17/17. The Windows candidate still does not establish general cross-platform support. A platform-neutral configuration contract and per-OS identity/ACL adapters remain required before non-Windows acceptance.

Stage C currently contains only a synthetic Stage B backup restore. It proves limited restore mechanics, not recovery of a representative non-synthetic system. A representative backup requires explicit source/provenance approval before use.

## Acceptance gates

- **CP-01 Scope:** supported OS releases, CPU architectures, editions/distributions, and capability profiles approved.
- **CP-02 Adapter contract:** shared interfaces and per-platform implementations have unit tests; unsupported features return explicit capability status.
- **CP-03 Security:** per-platform least-privilege identities, protected key storage, ACL/mode/entitlement controls and secret redaction verified.
- **CP-04 Lifecycle:** install, start, stop, restart, upgrade, rollback and uninstall tested using native OS mechanisms.
- **CP-05 Packaging:** signed/notarized platform artifacts and reproducible manifests verified.
- **CP-06 Runtime:** native runtime and API integration tests pass on supported OS/architecture targets.
- **CP-07 Mobile:** Android/iOS capability profile, permissions, background execution, key storage, app distribution and physical-device tests accepted.
- **CP-08 Recovery:** representative backup provenance, restore consistency, rollback and recovery objectives verified.

No platform is considered generally available until the applicable gates are satisfied and evidence is recorded in the quality gates and failure register.
