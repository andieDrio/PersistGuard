# Windows Startup Folder coverage

Full Windows scans include `startup_folders`. Existing targeted scans retain
their Registry, Scheduled Tasks, or Services scope.

The collector reads the current agent account's Startup known folder and the
Common Startup known folder, retaining full item paths, scope, and user SID.
It never creates folders. A service account's folder is not the interactive
user's folder; other profiles are outside this increment.
[Microsoft known-folder IDs](https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid)

Enumeration uses a local physical-volume directory handle, rejecting network
paths and reparse points. It does not recurse, execute files, read scripts, or
resolve `.lnk` targets. It parses supported stored shortcut fields as described
below. `desktop.ini` and ordinary subdirectories are excluded.
The limit is 4,096 items per folder; truncation or skipped reparse points produce
partial coverage. Executable hashes use the existing time, file-count, byte,
and local-file limits. A missing hash is not a benign verdict.

New entries score 10 points only with comparable successful folder coverage;
an absent folder in the earlier scan is comparable. User folders require the
same SID and folder path. Failed, partial, missing, or incompatible scopes
remain `unknown`. Path rules and reported executable-hash IOCs use the existing
tenant-scoped assessment pipeline. Unsupported shortcuts provide no command
signals. Target hashes are never inferred from a shortcut.

## Stored shortcut evidence

The parser follows the [Microsoft Shell Link binary format](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/).
It reads local LinkInfo paths and StringData arguments/working directories from
the `.lnk` file. Unicode fields and unambiguous ASCII ANSI fields are supported.
Non-ASCII ANSI-only strings remain unsupported because the code page is not
recorded. Relative-path-only, network-only, environment-based, and advertised
targets remain unsupported. Relative paths, when available, are retained as
unresolved text. Target paths describe stored configuration, not current file
existence or observed execution. Alternate resolution flags are not guessed.

Environment-based shortcuts additionally retain `environment_target` from the
[EnvironmentVariableDataBlock](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/2224d03c-f417-44a0-81e3-df169938ba72).
The parser requires the fixed 788-byte block and terminated strings, prefers
Unicode, and accepts ASCII ANSI only when Unicode is absent. Duplicate, malformed,
unterminated, and invalid UTF-16 blocks are rejected. The dashboard labels this
text **Environment target (unresolved)** and names its source. Variables are never
expanded. These shortcuts remain `unsupported` for command assessment, even if a
local LinkInfo path is also present; their environment text contributes no command
or IOC signals. Path rules and safely comparable new-entry signals still apply.

Network LinkInfo additionally retains `network_share`, optional `network_device`,
and `network_path_suffix` from bounded
[CommonNetworkRelativeLink](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/23bb5877-e3dd-4799-9f50-79f05f938537)
and LinkInfo fields. These are separate stored strings; no target path is
constructed. Unicode is preferred, and ANSI-only strings require ASCII. Invalid
sizes, offsets, flags, UTF-16, or missing terminators produce a collection issue.
Network and mixed local/network shortcuts remain `unsupported` for command and
IOC signals. The agent never looks up a mapping, resolves a hostname, connects to
a share, opens a target, or hashes it. A remote-drive VolumeID without a network
block remains unsupported without inventing a share or mapping. Other user
profiles, IDList resolution, and observed execution remain outside this increment.

No Shell/COM resolver is used by the collector. The stored target is never
opened, hashed, or executed; no environment expansion or network access occurs.
Reading `.lnk` bytes is limited to 1 MiB per file and 8 MiB/256 files/10 seconds
per collector. Malformed, unsupported, unreadable, and limited files retain their
inventory paths and produce partial coverage with issue codes. Direct Startup
executables retain the existing hash behavior; `.lnk` hashes never stand in for
target hashes.

Only `parsed` local LinkInfo targets contribute structured command signals.
An encoded PowerShell flag describes stored startup configuration; it does not
prove execution. Scored findings and saved case snapshots display **Stored
shortcut evidence**, parse status, target source, arguments, and working
directory. Older reports without these fields remain accepted.

Scored folder entries map to [T1547.001](https://attack.mitre.org/techniques/T1547/001/).
Coverage remains **Partial**: inventory and baseline signals do not prove
execution or detection effectiveness.

## Deployment order

1. Apply `0019_startup_folder_sources` to the intended test deployment.
2. Deploy the new backend, gateway, and dashboard together.
3. Upgrade the test agent and run a full scan.

The new gateway accepts old three-collector reports. Old gateways reject the
new four-collector reports. The migration expands rule and case-finding source
constraints, preserving tenant foreign keys and permissions. Downgrade requires
archiving/removing Startup Folder rules and case links before narrowing these
constraints; it does not discard evidence automatically.

From the repository root, with the normal Python environment activated and
`PERSISTGUARD_DATABASE_URL` pointing to the intended deployment:

```powershell
Push-Location backend
try {
    python -m alembic upgrade head
    if ($LASTEXITCODE -ne 0) { throw 'Migration failed' }
    python -m alembic check
    if ($LASTEXITCODE -ne 0) { throw 'Model/migration mismatch' }
} finally { Pop-Location }
```

Expected: revision `0019_startup_folder_sources`; no new upgrade operations.

## Read-only manual validation

Run in your own PowerShell terminal from the repository root:

```powershell
& .\agent\tests\windows-integration-smoke.ps1
```

Expected: statuses for Registry, Scheduled Tasks, Services, and `startup_folders`,
followed by `PASS: Windows agent local smoke test completed.` Partial coverage
remains visible and must be reviewed locally. This performs no enrollment or
network writes.

For GUI validation, queue a **full** scan for an authorized test endpoint. Use
its existing gateway URL, DPAPI key, certificate, and server CA variables:

```powershell
Push-Location agent
try {
    go run . --run-inventory-job --gateway-url $gatewayURL --device-key $deviceKey --client-cert $clientCert --server-ca $serverCA
    if ($LASTEXITCODE -ne 0) { throw 'Inventory job failed' }
} finally { Pop-Location }
```

Expected in **Scan history → Coverage**: **Startup Folders**, scope, full folder
path, per-folder status, current-account SID, and collection gaps. The view
explains shortcut/profile limitations. **Findings** shows stored shortcut evidence
on scored shortcut entries. Legacy scans without a folder collector show an upgrade notice.
A clean or first scan can have zero scored folder findings. A second full scan
establishes comparisons; do not add files to real Startup folders for testing.

All three roles can read their organization's evidence. Admin and Analyst can
attach scored findings to cases. Viewer cannot attach evidence. Only Admin
can create, test, and publish Startup Folders rules. Cross-tenant scan and case
lookups must return 404.

## Automated verification evidence (2026-11-20)

Verified locally: 51 backend tests with PostgreSQL, agent tests, gateway tests
with authenticated four-collector uploads, migration upgrade/model check and
downgrade/re-upgrade on a disposable database, and a Linux agent build. All 26
existing browser tests passed; the three new role checks passed after correcting
the test's native-select interaction. Desktop and mobile screenshots were
reviewed. The disposable database server was stopped after verification.

The documented local Windows smoke test passed: Registry, Scheduled Tasks, and
Startup Folders reported `collected`. Services reported `partial` with one
`query_config/access_denied` issue; the aggregate remained `partial`. No endpoint
persistence settings or permissions were changed. This is collection evidence,
not technique-level detection validation.

- Windows fixtures use ordinary temporary directories, never real Startup
  locations: executable hashing, unresolved shortcuts, Unicode paths, absent
  and network folders, junction rejection, entry limits, cancellation, full
  and targeted scope.
- Backend fixtures: new/existing/unknown baselines, changed SID, collection gaps,
  reported-hash IOCs, path rules, and legacy compatibility.
- Disposable PostgreSQL integration: all roles, tenant isolation, rule
  publication, saved case evidence preserved after rescoring.
- Gateway fixtures: old/new full reports, partial coverage, malformed collector
  sets, and targeted scope rejection.
- Dashboard browser fixtures: all three roles and mobile evidence navigation.

These checks do not establish a deployed Windows service rollout or technique
execution effectiveness. Record endpoint-specific deployment validation
separately in the coverage matrix.

### Stored shortcut increment verification

- The parser passed malformed-offset, truncation, UTF-16, ASCII ANSI, alternate
  target, relative-path, remote-volume, and terminal-block fixtures. Its final
  five-second fuzz run processed 111,759 inputs without a failure.
- Windows created a shortcut in an ordinary temporary folder. The inert target
  file was removed before collection; the parser still recovered the stored
  local target, arguments, and working directory. No real Startup entry was
  created. Separate fixtures verified size/file/byte budgets and retained paths
  for malformed files.
- The backend suite passed with PostgreSQL. The final eight shortcut tests
  additionally verified malformed parsed-target rejection and a changed
  shortcut fingerprint while preserving previously attached case evidence.
- All 32 browser tests passed. Shortcut fields were checked for Admin, Analyst,
  and mobile Viewer, with unsupported/error/legacy states and inert hostile
  text. Desktop/mobile evidence screenshots were reviewed.
- The Linux agent build passed. The disposable test database was stopped.
- A read-only host scan collected both common and current-account folder
  scopes. This host had zero shortcut entries, so actual shortcut parsing was
  verified with fixtures, not claimed as deployed endpoint evidence.

### Environment evidence increment (2026-11-22)

- Agent fixtures cover Unicode, ASCII fallback, environment-only links, conflicting
  ANSI text, alternate flags, duplicate/invalid blocks, and missing terminators.
  The Windows agent suite and Linux build passed; parser fuzzing passed.
- All 55 backend tests passed against disposable PostgreSQL, including rejection
  of `parsed` environment targets, no command/hash signals, case snapshots, all
  three roles, and tenant isolation. The test database was stopped.
- All 40 browser tests passed, including environment scan/case rendering for all
  roles, mobile wrapping, and inert hostile text. Desktop/mobile screenshots were
  reviewed. Browser responses for the new display checks use synthetic evidence;
  backend integration checks verify actual snapshot persistence separately.
- `npm run test:manual:environment` built and served the environment fixture.
  Dashboard proxy, case attachment, saved snapshot, and Viewer read checks passed.
  This remains fixture evidence; no real Startup entry or target was executed.

### Network evidence increment (2026-11-24)

- The Windows agent suite passed, including a network shortcut written only to
  an ordinary local temporary folder. Stored Unicode/ASCII share, device, and
  suffix fields, mixed local/network/environment representations, truncations,
  invalid extents/flags, and malformed strings were verified. The Linux build
  passed. Parser fuzzing processed 56,122 inputs without a failure.
- All 56 backend tests passed with disposable PostgreSQL. Network fields supply
  no command, SHA-256, or domain IOC signal, and cannot claim `parsed` status.
  Saved case evidence remains intact after the current network share changes;
  the finding fingerprint changes. All roles can read owned snapshots, while
  cross-tenant reads return 404. The test database was stopped afterward.
- All 43 browser tests passed in an isolated dashboard copy because the previous
  manual GUI server was still running. All roles, mobile wrapping, inert hostile
  strings, and stored scan/case display were checked. Desktop/mobile screenshots
  were reviewed. The browser display tests use synthetic responses; PostgreSQL
  tests independently verify snapshot persistence and authorization.
- The network manual launcher built and served its fixture in that copy on
  alternate loopback ports. Proxy assessment, case attachment, stored fields,
  and Viewer read checks passed. Its test servers were stopped; the user's
  existing manual server was left running. No real Startup entry, network share,
  target existence, or execution effectiveness was tested.

### User-operated network GUI verification (2026-11-27)

The user ran the network fixture launcher in their own terminal/browser. Their
screenshots confirmed a Startup Folder finding attached to `Test Only`, with the
stored share, mapped device, path suffix, unsupported status, provenance, and SGT
timestamp retained in case evidence. They then confirmed that Viewer still saw
the case while the Create case form was hidden. A read-only Viewer API check
returned that saved network snapshot and `can_manage=false`. No source behavior
changed during this verification, and the user's manual server was left running.
Manual Analyst, duplicate-attachment, and Viewer status-edit/attach checks were
not confirmed in this session. Automated role/tenant checks are recorded above.
This remains synthetic fixture validation; fresh VM integration is still pending.

### Pre-commit review (2026-11-27)

Raw diagnostics preserved from an invalid collector report could crash the
Coverage tab. The dashboard now checks coverage/issue arrays, record shapes,
and display strings, warns about malformed details, and preserves valid
diagnostics and findings. The regression failed before the fix; all 46 browser
tests then passed, including Admin/Analyst/Viewer and mobile coverage checks.
All 56 PostgreSQL backend tests, agent/gateway tests, typecheck, migration/model
consistency, and whitespace checks passed. The review made no commit, left the
user's manual server running, and did not extend claims of VM or live detection
validation.
