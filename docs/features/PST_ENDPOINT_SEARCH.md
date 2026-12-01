# Philippine time, endpoint search, and indicator dialogs

Owner-directed update — 2026-11-28.

All dashboard dates use **Philippine Standard Time (PST), Asia/Manila, UTC+08:00**,
including Alerts, scans, endpoint heartbeat/enrollment, activity/notifications,
profile settings, IOC metadata, rule versions, validation records, schedules,
and VirusTotal context. A shared formatter ignores the browser's local timezone.
Schedule input is explicitly PST and converts to the correct UTC instant even
when the browser uses another timezone. Existing activity preferences migrate to
Manila; profile timezone is now read-only. API/database instants remain timezone
aware; existing evidence is not rewritten. PST here does not mean US Pacific time.

Endpoint search matches hostname, reported IP substrings, and MAC addresses with
colon/hyphen/dot separators or compact hexadecimal text. Filtering happens on the
backend before pagination and combines with verified tenant scope. Platform Admin
can choose all/one tenant; Tenant Admin/Analyst/Viewer stay in their own company.
Endpoint names and IDs render on separate lines. IP/MAC columns distinguish absent
reports with **Not reported**. Search is discovery context, not device identity.

Updated agents collect active local interfaces using the OS networking API and
send optional `network.ip_addresses` / `network.mac_addresses` in the mTLS heartbeat.
No packet capture, network scan, DNS request, or remote command is involved.
Only the certificate-linked endpoint can be updated. The gateway rechecks active
tenant/credential authorization in the update, validates at most 64 IPs and 64
Ethernet MACs within a 16 KiB body, normalizes/deduplicates values, and records the
report time. Old empty-body heartbeats and collection failures preserve existing
metadata; successful empty reports may clear it. Values are agent-reported context.

IOCs and Blocklist now use a labeled read-only **Detected type** textbox. IOC forms
retain **Include in Blocklist**. Blocklist forms always imply membership and omit
the checkbox. View/Delete dialogs use an entity card, type badge, compact severity
and membership cells, comment, and PST update time. Destructive confirmations keep
their existing tenant permissions, revisions, audit, and evidence retention.

## Setup and manual checks

Apply migration `0023_ph_time_endpoint_network`, restart the backend/gateway, and
rebuild the dashboard. Deploy the updated agent through the existing
[Windows rollout procedure](../operations/windows-production-rollout.md). No new enrollment is
needed. An old running agent cannot supply metadata it never collected; until
upgraded, IP/MAC may remain Not reported. The existing lab provides a separate
network-reporting binary using the VM's existing key/certificate. Running its
heartbeat once populates the current report without replacing the old watcher;
use the updated watcher for continuous network refreshes.

For a manual fixture test in your own host PowerShell:

```powershell
Set-Location C:\Users\APM\Desktop\PersistGuard\dashboard
npm run test:manual
```

Expected: `MANUAL GUI TEST READY`. Open [API Integration](http://127.0.0.1:3426/#api-integration),
connect with `dashboard-platform-deadbeef`, then:

1. Endpoints: search `Regression`, `192.168.134.148`, and `00-50-56-AA-BB-CC`.
   Each matches the home fixture. `10.20.30.40` matches only after selecting All
   tenants or the second company. Network values here are explicitly fixtures.
2. Alerts: timestamp labels and values show PST. Repeat in a browser set to a
   different timezone; 00:00 UTC must display as 08:00 PST.
3. Blocklist → Add: no membership checkbox. Enter an entity; Detected type updates
   in a read-only textbox. IOC → Add retains the membership checkbox.
4. View/Delete an indicator: inspect the compact metadata cards and PST update
   time. Check mobile scrolling, Escape, focus return, and delete confirmation.
5. Schedules: First run / Next run fields are labeled PST and retain the same
   intended PST wall time after saving. Backend timestamps still identify the
   correct instant.

## Verification

**73 backend tests**, **75 browser tests**, and both Go agent/gateway suites passed.
PostgreSQL tests cover tenant-scoped hostname/IP/IPv6/normalized-MAC search.
Gateway tests cover certified ownership, normalization, malformed/oversized
reports, rejection of forged fields, and legacy heartbeat preservation. Browser
checks include a US Pacific browser timezone, Philippine rendering, contextual
membership fields, read-only type input, mobile view/delete cards, and regression
coverage for all roles. Production build and schema consistency checks passed.

The live lab keeps its existing VM enrollment, TLS trust, integration state, and
cache. The final read-only check found VirusTotal unconfigured after existing API
remove/configure audit events at 11:57 PST; this update did not restore or replace
that credential. Cached report checks still passed. Local binaries, update packages,
credentials, database files, and screenshots
remain outside Git.

Live guest reporting was subsequently confirmed at **12:05:59 PST** on 2026-11-28:
the existing enrolled MAT endpoint supplied **two IPs and two MACs** while remaining
connected. Read-only live browser checks passed for hostname, both IPs, hyphenated
uppercase MAC and compact MAC searches. Platform Admin, Analyst, and Viewer could
find their tenant's endpoint; a separate Tenant Admin could not. PST rendering
also passed with the browser timezone set to US Pacific. Actual addresses and
local test summaries remain in ignored lab storage.
