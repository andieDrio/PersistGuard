# PersistGuard Advanced XDR — Product Security Features and Hardening Baseline

**Document type:** Canonical product security baseline
**Status:** Required security architecture and acceptance baseline; implementation is mixed and must be evidenced per control
**Applies to:** Super Administrator Dashboard, tenant/API services, gateway, endpoint agents, update/distribution pipeline, operational infrastructure, and all supported OS adapters.

## 1. Security objective

PersistGuard is itself a high-value cybersecurity platform. Compromise of the control plane, signing/update pipeline, gateway, or endpoint agent could provide an attacker with broad visibility or privileged access across customer environments. Security is therefore a product feature and release gate, not an optional deployment setting.

The product objective is one Advanced XDR platform with a common security outcome and normalized telemetry contract across Windows, macOS, Linux/Ubuntu, Android and iOS. Platform-specific documents define native implementation; this baseline defines the controls that every component must satisfy. Where an OS does not expose a capability, the agent must report an explicit capability limitation and never fabricate equivalent telemetry.

## 2. Status vocabulary

- **IMPLEMENTED / VERIFIED:** source implementation and reproducible evidence are available for the stated scope.
- **IMPLEMENTED / PARTIAL:** some implementation exists, but coverage, enforcement, or evidence is incomplete.
- **REQUIRED / NOT VERIFIED:** security requirement is defined; repository evidence does not yet establish full implementation.
- **NOT APPLICABLE:** only with a documented platform/component rationale and approved capability mapping.

A policy statement, roadmap entry, successful compile, or unit mock is not proof of runtime enforcement.

## 3. Existing security controls evidenced in the repository

| Area | Evidence/status | Limitation |
|---|---|---|
| Engineering safety rules | IMPLEMENTED: root constraints prohibit production access without authorization, secret commits, and weakening security checks | Governance rules do not themselves prove runtime security |
| Tenant/role enforcement | IMPLEMENTED / PARTIAL: documented live role/tenant validation and feature-specific evidence exist | Must verify every API, object, export, websocket, background job and Super Administrator operation |
| Browser authentication boundary | IMPLEMENTED / PARTIAL: browser auth, cookie mutation CSRF/origin checks, expiry and account revocation are documented | Re-review session lifecycle, MFA, secure cookie settings, CSRF coverage and all routes |
| TLS/mTLS | IMPLEMENTED / PARTIAL: gateway TLS/mTLS and certificate-validation test requirements exist; live gateway validation is documented | Inventory every service-to-service and agent-to-gateway path; enforce rotation/revocation and fail-closed validation |
| Database least privilege | IMPLEMENTED / VERIFIED for isolated Stage B/C roles and clusters | Does not establish production-wide role review, encryption-at-rest or secret rotation |
| Windows service isolation | IMPLEMENTED / VERIFIED for the two local Stage B/C PostgreSQL service identities and filesystem ACL separation | Does not prove endpoint agent anti-tamper or cross-platform isolation |
| Secret-safe supervisor diagnostics | IMPLEMENTED / PARTIAL: allowlisted structured lifecycle fields and redaction tests | Broader application logging and crash-dump paths require review |
| HTTP evidence minimization | IMPLEMENTED: response body content replaced with digest/byte count and cookie redaction in the documented gate | Revalidate all telemetry/logging sinks and retention |
| Artifact integrity | IMPLEMENTED / PARTIAL: local SHA-256 manifests for staged candidate artifacts | Hash alone does not establish publisher authenticity; signed release provenance required |
| CI/security quality gate | IMPLEMENTED / PARTIAL: source workflow includes Windows/Linux agent tests, supervisor checks and quality gates | Expand OS matrix, native runtime tests, SAST, dependency/secret scanning, SBOM, signing and release attestations |
| Detection catalog | IMPLEMENTED as detection requirements/catalog | Detection catalog is not proof every platform produces required telemetry |

## 4. Product-wide security features — required baseline

### 4.1 Identity, authentication and access control

- Strong user authentication for all dashboard/API access; require MFA for Super Administrator and privileged roles.
- Prefer phishing-resistant MFA (passkeys/FIDO2) for privileged operators; enforce step-up authentication for sensitive actions.
- Short-lived access tokens, refresh-token rotation and replay detection; immediate session/device revocation.
- Server-side RBAC with tenant/organization/resource scoping; deny by default and enforce authorization at every API, websocket, export, job and object lookup.
- Separate Super Administrator, tenant administrator, analyst, responder, auditor and service identities. No shared human/service credentials.
- Just-in-time privileged access, approval for high-impact actions, and time-bounded elevation.
- Agent identity bound to a device enrollment record and cryptographic key; support secure enrollment, rotation, revocation and re-enrollment.

**Status:** Existing role/tenant and browser authentication controls are partial evidence; universal MFA, JIT access and complete endpoint identity lifecycle are NOT VERIFIED.

### 4.2 Transport and service trust

- TLS 1.2 minimum where compatibility requires; prefer TLS 1.3. Disable obsolete protocol versions and weak cipher suites.
- Mutual TLS or equivalent cryptographic workload identity for agent/gateway/control-plane service links.
- Verify certificate chain, hostname/SAN, validity, usage and revocation policy. Fail closed on invalid identity; no insecure fallback.
- Certificate issuance, renewal, rotation, revocation, expiry monitoring and emergency trust-anchor rollover.
- Replay protection, request timestamps/nonces where appropriate, bounded clock skew, and idempotency for retried state-changing requests.
- Explicit outbound destination policy for agents; prevent arbitrary proxy, DNS, redirect or SSRF paths from bypassing trust controls.

**Status:** TLS/mTLS implementation evidence exists for selected paths; complete fleet-wide enforcement and lifecycle are NOT VERIFIED.

### 4.3 Secrets, cryptographic keys and data protection

- Central secrets manager/KMS for server-side secrets; never embed credentials in source, images, installers, command-line arguments, telemetry or logs.
- Per-device private keys generated and stored in OS-protected facilities (TPM/CNG/DPAPI, Keychain/Secure Enclave, Linux kernel keyring/TPM/secret service, Android Keystore, iOS Keychain/Secure Enclave where available).
- Encrypt sensitive data in transit and at rest; document key ownership, rotation, backup, recovery and destruction.
- Envelope encryption for tenant-sensitive data where appropriate; strict tenant-scoped key access and separation of duties.
- Passwords stored only with a modern password hash (Argon2id preferred; approved bcrypt/scrypt alternative); never reversible encryption.
- Redact credentials, tokens, private key material, cookies, authorization headers and sensitive command output from logs and crash reports.
- Define data classification, minimization, retention, deletion, export and backup expiry.

**Status:** Secret-handling rules and isolated local credential storage exist; centralized KMS, comprehensive at-rest encryption and cross-platform device key protection are NOT VERIFIED.

### 4.4 Endpoint agent self-protection and tamper resistance

- Signed agent binaries, installers, configuration and update manifests; verify signatures before install/update/execute.
- Secure boot/OS code-signing trust where available; verify loaded modules and update chain.
- Least-privilege agent service identity; narrowly scoped privileged helper only when required.
- Protect agent configuration, keys, logs, policy cache and update state against unprivileged modification and deletion.
- Detect service/process termination, debugger/handle tampering where OS APIs permit, policy changes, binary replacement, security setting changes and telemetry interruption.
- Watchdog/recovery behavior must be bounded, observable, resistant to restart storms and safe during upgrades/uninstall.
- Remote disable/uninstall or policy changes require strong authorization, audit, and where appropriate dual control. Never make an agent impossible for an authorized owner to remove.
- Anti-tamper must not hide from OS security controls, disable EDR/AV, evade user consent, or use stealth/persistence outside documented product function.

**Status:** Windows supervisor and local service isolation have partial/verified components; fleet-wide signed update chain and endpoint anti-tamper are NOT VERIFIED.

### 4.5 Telemetry integrity and ingestion security

- Authenticate every enrolled endpoint; bind events to device ID, tenant ID, agent version, boot/session context and a monotonic or server-validated sequence.
- Sign or MAC high-value event batches where feasible; include schema version, timestamps, event IDs and integrity metadata.
- Reject malformed, oversized, replayed, stale or unauthorized telemetry; rate-limit per device and tenant.
- Preserve original event provenance; distinguish observed facts, inferred detections and enrichment.
- Use bounded queues, backpressure, retry with jitter, deduplication and durable local spool with encryption and retention caps.
- Report dropped events, collector failures, clock skew and capability gaps as health/security signals.
- Normalize common fields across OS while preserving native source and evidence references.

**Status:** Detection/event requirements exist; end-to-end cryptographic event provenance and cross-platform normalized capability reporting are NOT VERIFIED.

### 4.6 Dashboard, API and web application hardening

- Validate all external input at boundaries; parameterized SQL; safe output encoding; strict schema/version validation.
- Enforce server-side tenant and object authorization for every operation, including bulk actions, search, downloads, reports, websocket subscriptions and asynchronous jobs.
- Secure cookies (`HttpOnly`, `Secure`, appropriate `SameSite`), CSRF protection, origin validation and session rotation.
- Restrictive CORS allowlist; CSP, HSTS, frame restrictions, MIME sniffing protection, referrer policy and permissions policy.
- Rate limits and abuse controls for login, enrollment, token issuance, APIs, expensive searches, exports and ingestion; use shared counters across instances.
- Protect against SSRF, SQL/command injection, XSS, CSRF, path traversal, insecure deserialization, request smuggling, cache poisoning and mass assignment.
- Safe file upload/download: allowlists, size caps, content inspection, malware scanning where applicable, storage isolation and non-executable paths.
- Generic external errors; no stack traces, SQL details, secrets or internal topology in responses.

**Status:** Selected browser authentication, tenant enforcement and validation controls are evidenced; comprehensive route-by-route security testing and header/rate-limit coverage are NOT VERIFIED.

### 4.7 Control-plane and infrastructure isolation

- Separate public edge, API, ingestion, detection workers, management plane, databases, queues, object storage and signing infrastructure.
- Private network boundaries, default-deny firewall/security groups, service-to-service identity and egress allowlists.
- Separate production, staging, test and recovery credentials/accounts/networks; no credential or data reuse across environments.
- Harden OS/container images; run non-root/non-admin where possible; drop unnecessary capabilities; read-only filesystems where feasible.
- Centralized patching, vulnerability management, configuration baselines, secure time, backup protection and disaster recovery.
- Admin access through hardened bastion/identity-aware access; no direct database exposure to the Internet.

**Status:** Stage B/C local environment separation is verified; production control-plane isolation and deployment hardening require separate evidence.

### 4.8 Audit, detection and response security

- Append-only or tamper-evident audit trail for authentication, privilege changes, enrollment, policy, configuration, exports, detections and response actions.
- Record actor, target, tenant, source device/IP, timestamp, correlation ID, outcome and approval reference; never record secrets.
- Alert on privileged login anomalies, MFA bypass, token reuse, mass export, tenant boundary violations, agent tampering, certificate failures, unusual API use and audit pipeline interruption.
- Protect audit data with restricted writers/readers, integrity chaining/signatures and independent retention.
- Response actions require scoped authorization, precondition checks, dry-run where practical, approval for destructive actions, and immutable outcome evidence.
- Incident response playbooks for control-plane compromise, signing-key compromise, agent update compromise, tenant isolation failure, data exfiltration and ransomware.

**Status:** Some immutable history and detection catalog capabilities exist; comprehensive tamper-evident security audit and product compromise playbooks are NOT VERIFIED.

### 4.9 Secure development and software supply chain

- Threat model each trust boundary and security-sensitive feature (STRIDE plus abuse cases).
- Mandatory code review and security review for authentication, authorization, cryptography, agent privilege, update, ingestion and response code.
- SAST, dependency/SCA audit, secret scanning, container/image scanning, IaC scanning, license review and fuzzing for parsers/protocols.
- Generate SBOM (CycloneDX or SPDX) per release; sign artifacts and provenance attestations; pin dependencies and use reproducible builds where feasible.
- Protect signing keys in HSM/KMS; separate build, approval and release duties; support key revocation and emergency update freeze.
- CI must test all claimed platforms and reject unsigned, unverified or policy-violating artifacts.
- Vulnerability disclosure, patch SLAs, CVE tracking and release security advisories.

**Status:** CI and artifact hash evidence exist; complete SBOM, signed provenance, SAST/SCA enforcement and release signing are NOT VERIFIED.

### 4.10 Resilience and availability

- Rate limits, quotas, bounded payloads, timeouts, circuit breakers, queue backpressure and graceful degradation.
- Encrypted, access-controlled backups with immutable/offline copy where feasible; regularly tested restore and rollback.
- RPO/RTO defined per service tier and verified by authorized recovery exercises.
- Protect against resource exhaustion and ingestion floods; tenant fairness and per-device quotas.
- Fail safely when the control plane is unavailable; endpoint local collection/spooling must be bounded and must not silently weaken security policy.

**Status:** Stage B/C isolated DB and synthetic restore evidence exists; representative recovery and operational acceptance remain NOT ACCEPTED.

## 5. Cross-platform equivalence contract

Every OS adapter must publish a versioned capability manifest. At minimum: process telemetry, network telemetry, persistence discovery, service/daemon inventory, scheduled execution, startup locations, user/session context, file integrity, security product status, device identity/key protection, agent health/tamper, policy enforcement and response capabilities.

Each capability has one of: `supported`, `partial`, `unsupported`, `permission_required`, `not_available`, `error`. Include adapter version, OS build/API level, privilege level, collection timestamp, coverage metadata and reason. Empty results must not be confused with unsupported collection.

The central XDR pipeline normalizes common event semantics and preserves native evidence. Detection rules declare required capabilities and confidence/coverage constraints. A rule must not claim equivalent detection if a platform lacks the required signal.

## 6. Required platform documents

- [Windows](../platforms/WINDOWS.md)
- [macOS](../platforms/MACOS.md)
- [Linux and Ubuntu](../platforms/LINUX_UBUNTU.md)
- [Android](../platforms/ANDROID.md)
- [iOS](../platforms/IOS.md)

All platform documents inherit this baseline; platform-specific differences must be explicit, not silent reductions in security.

## 7. Security acceptance gates

- **SEC-01 Threat model:** assets, trust boundaries, STRIDE threats, abuse cases and mitigations documented.
- **SEC-02 Identity:** MFA, device enrollment, credential lifecycle, server-side RBAC/tenant authorization tested.
- **SEC-03 Transport:** TLS/mTLS, certificate validation, rotation/revocation and replay defenses tested.
- **SEC-04 Data/keys:** encryption, key custody/rotation, secret redaction, retention/deletion verified.
- **SEC-05 Agent integrity:** signed artifacts, secure update, anti-tamper and least privilege validated per OS.
- **SEC-06 Ingestion:** authenticated device identity, schema validation, replay/abuse controls and event integrity verified.
- **SEC-07 Web/API:** route-level authorization, CSRF/CORS/CSP/HSTS, SSRF/injection/XSS and rate-limit tests pass.
- **SEC-08 Audit/response:** tamper-evident audit, privileged action controls and compromise playbooks tested.
- **SEC-09 Supply chain:** SAST/SCA/secret scan, SBOM, signed provenance, release signing and reproducible build evidence.
- **SEC-10 Resilience:** protected backups, restore/rollback, RPO/RTO and DoS/resource exhaustion controls tested.
- **SEC-11 Platform parity:** each supported OS publishes capability manifest and passes native security/lifecycle acceptance.

No gate is PASS based solely on documentation. Record test references, exact OS/build, artifact hash, commit SHA and reviewer. Exceptions require explicit scope, compensating controls, owner and expiry.

## 8. Immediate priority order

1. Inventory current authentication, authorization, TLS/mTLS, CORS/CSRF/CSP, rate limits, secrets, cryptographic key handling, audit logging and update-signing implementation route-by-route.
2. Threat model the Super Administrator Dashboard and endpoint enrollment/control plane first.
3. Verify tenant isolation and privileged action authorization with negative tests.
4. Define device identity, certificate lifecycle, signed update and telemetry integrity contracts.
5. Build OS adapters against the shared capability manifest.
6. Add security CI gates, SBOM and signed release provenance.
7. Complete recovery and incident response validation.

This document defines required product behavior. It does not assert that all listed controls already exist.
