import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const dashboardDirectory = fileURLToPath(new URL("../", import.meta.url));
const fixturePort = Number(process.env.DASHBOARD_MANUAL_FIXTURE_PORT ?? 3425);
const dashboardPort = Number(process.env.DASHBOARD_MANUAL_PORT ?? 3426);
const fixtureURL = `http://127.0.0.1:${fixturePort}`;
const dashboardURL = `http://127.0.0.1:${dashboardPort}`;
const shortcutMode = process.argv.includes("--shortcut=network") ? "network"
  : process.argv.includes("--shortcut=environment") ? "environment" : "local";
const children = new Set();
let stopping = false;

function stop(code = 0) {
  if (stopping) return;
  stopping = true;
  process.exitCode = code;
  for (const child of children) child.kill();
}

process.on("SIGINT", () => stop());
process.on("SIGTERM", () => stop());

function requireFreePort(port) {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once("error", () => reject(new Error(`Port ${port} is already in use. Stop its server before retrying.`)));
    probe.listen(port, "127.0.0.1", () => probe.close(resolve));
  });
}

function launch(args, env) {
  const child = spawn(process.execPath, args, { cwd: dashboardDirectory, env, stdio: "inherit", windowsHide: true });
  children.add(child);
  child.on("error", error => { console.error(error.message); stop(1); });
  child.on("exit", code => {
    children.delete(child);
    if (!stopping) {
      console.error("A manual GUI test server stopped. Restart npm run test:manual to continue.");
      stop(code || 1);
    }
  });
}

async function waitForURL(url) {
  const deadline = Date.now() + 30_000;
  while (!stopping && Date.now() < deadline) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(1500) });
      await response.body?.cancel();
      if (response.ok) return;
    } catch { /* The server may still be starting. */ }
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  if (!stopping) throw new Error(`Test server did not become ready: ${url}`);
}

function buildDashboard() {
  return new Promise((resolve, reject) => {
    // Next.js rewrites are saved at build time, so the fixture API address
    // must be present for both the build and the running dashboard.
    const child = spawn(process.execPath, [require.resolve("next/dist/bin/next"), "build"], {
      cwd: dashboardDirectory, env: { ...process.env, PERSISTGUARD_API_URL: fixtureURL, PERSISTGUARD_DASHBOARD_INSTANCE: "manual-fixture" },
      stdio: "inherit", windowsHide: true,
    });
    children.add(child);
    child.on("error", reject);
    child.on("exit", code => {
      children.delete(child);
      if (code === 0 || stopping) resolve();
      else reject(new Error("Dashboard build failed. Fix the error above and retry."));
    });
  });
}

try {
  await Promise.all([requireFreePort(fixturePort), requireFreePort(dashboardPort)]);
  if (!stopping) await buildDashboard();
  if (!stopping) {
    launch([fileURLToPath(new URL("./fixtures/dashboard-api.mjs", import.meta.url))], {
      ...process.env, DASHBOARD_FIXTURE_PORT: String(fixturePort),
      DASHBOARD_SHORTCUT_EVIDENCE: shortcutMode,
    });
    await waitForURL(`${fixtureURL}/healthz`);
  }
  if (!stopping) {
    launch([require.resolve("next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", String(dashboardPort)], {
      ...process.env, PERSISTGUARD_API_URL: fixtureURL, PERSISTGUARD_DASHBOARD_INSTANCE: "manual-fixture",
    });
    await waitForURL(dashboardURL);
  }
  if (!stopping) {
    console.log(`\nMANUAL GUI TEST READY - fixture data only; no real endpoint connection.
Open this address in your own browser:
${dashboardURL}/#scan-history?scan=9d0be757-f8b9-4cbe-856e-dff4ba0c4e95&source=startup_folders&artifact=0

Sign in using these synthetic usernames and the shared fixture-only password:
Super Admin: platform-deadbeef
Tenant Admin: admin-deadbeef
Analyst: analyst-deadbeef
Viewer: viewer-deadbeef
Password: Fixture-signin-only-2026!

API Integration contains external providers only. No external key is needed to view tenant data.
The top bar contains tenant, notifications, and user controls.
Platform Admin: Tenant -> create/edit/archive/restore a company; delete only empty tenants.
Endpoints -> Filter endpoints by tenant -> All tenants or Second company.
Tenant Admin manages only Analyst/Viewer accounts in its own company; Platform Admin manages all tenants and provisions Tenant Admins. Analyst/Viewer cannot manage accounts.
Blocklist -> add blocked.example.test (Admin/Analyst); Viewer reads only.
User menu -> Settings -> edit your own display name/timezone/badges, then Notifications.
Custom API platforms: use only fixture-custom-api-key; unknown adapters are unavailable.
After signing in, open Alert Detection -> View evidence -> Open source scan without reloading.
VirusTotal synthetic test: use only fixture-virustotal-key in API Integration.
Admin: enable manual lookups -> Save VirusTotal settings -> Test connection.
Alert Detection -> View evidence -> Fixture service finding -> VirusTotal report -> Look up hash.
Scan details: Executable hashes -> search FixtureUnscoredService -> VirusTotal report.
Expected: the unscored artifact shows 0 points and still has a report action.
Viewer can read the cached report with the matching username suffix, without a lookup button.
Only the service fixture has a collected executable hash. The shortcut has no lookup button.
No real VirusTotal requests or uploads are made by this fixture server.

Expected: Baseline shows "No baseline". Findings shows "Stored shortcut evidence".
${shortcutMode === "network"
  ? "Network share (stored): \\\\files.example.invalid\\share; mapped device Z:; suffix Tools\\agent.exe; status unsupported. No share connection or mapping lookup was made."
  : shortcutMode === "environment"
  ? "Environment target (unresolved): %SystemRoot%\\System32\\cmd.exe; status unsupported. Variables were not expanded or assessed as a command."
  : "Target: C:\\Fixture\\agent.exe; arguments --fixture-only; parse status parsed."}
Open Coverage to inspect Startup Folders and collection gaps.
Automatic Alerts: one scan alert groups the scored findings. There is no Create case.
Admin/Analyst can resolve alerts through a required comment modal; the authenticated analyst is recorded. Viewer reads evidence only.
Alerts search supports partial hostname, IP address, and MAC address with endpoint suggestions.
Success notifications use global toasts that dismiss after five seconds.
IOCs / Blocklist: Add -> entity auto-detection -> Comment + Severity -> Save.
Use View/Edit/Delete modals. Removing Blocklist membership retains the IOC.
Keep this terminal open. Press Ctrl+C to stop both test servers.
Fixture actions reset when the server restarts. Reloading preserves sign-in. Log out ends the server session.
`);
  }
} catch (error) {
  console.error(error.message);
  stop(1);
}
