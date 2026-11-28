// Synthetic tenant-scoped connector: never contacts VirusTotal or stores real keys.
export const digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
export function createVirusTotalFixtures(scanIDs) {
  const scopes = new Map();
  return { async handle(request, pathname, params, scope, role, send, readJSON) {
    const configPath = "/api/integrations/virustotal";
    const scan = /^\/api\/scan-jobs\/([^/]+)\/virustotal$/.exec(pathname);
    if (pathname !== configPath && pathname !== `${configPath}/test` && !scan) return false;
    const state = scopes.get(scope) ?? { configured: false, enabled: false, revision: 0, last_test_at: null, last_test_status: null, cache: null };
    scopes.set(scope, state);
    const config = () => ({ synthetic: true, configured: state.configured, enabled: state.enabled, revision: state.revision,
      last_test_at: state.last_test_at, last_test_status: state.last_test_status,
      can_manage: role === "admin", can_lookup: role !== "viewer", secret_storage_ready: true });
    const result = () => ({ synthetic: true, sha256: digest, status: state.cache ? "found" : "not_cached", report: state.cache,
      checked_at: state.cache ? "2026-11-28T01:00:00Z" : null, expires_at: state.cache ? "2099-11-29T01:00:00Z" : null,
      stale: false, enabled: state.enabled, can_lookup: role !== "viewer" });
    const respond = (status, body) => { send(status, body); return true; };
    if (scan) {
      if (!["GET", "POST"].includes(request.method)) return respond(405, { detail: "Method not allowed" });
      if (request.method === "POST" && role === "viewer") return respond(403, { detail: "Access denied" });
      const ref = request.method === "GET" ? Object.fromEntries(params) : await readJSON(request);
      if (!scanIDs.includes(scan[1]) || ref?.source !== "services" || ![0, 1].includes(Number(ref.artifact_index)) || ref.sha256 !== digest)
        return respond(404, { detail: "Collected executable hash not found in this scan artifact." });
      if (request.method === "POST") {
        if (!state.enabled) return respond(409, { detail: "Ask an administrator to enable the VirusTotal integration." });
        state.cache = { stats: { malicious: 2, suspicious: 1, harmless: 10, undetected: 50 }, last_analysis_date: 1795827600, reputation: -3 };
      }
      return respond(200, result());
    }
    if (request.method === "GET" && pathname === configPath) return respond(200, config());
    if (role !== "admin") return respond(403, { detail: "Access denied" });
    const body = await readJSON(request);
    if (body?.revision !== state.revision) return respond(409, { detail: "Integration settings changed. Refresh before trying again." });
    if (request.method === "PUT" && pathname === configPath) {
      if (body.api_key && body.api_key !== "fixture-virustotal-key") return respond(422, { detail: "Use only fixture-virustotal-key in this synthetic test." });
      if (body.enabled && !body.api_key && !state.configured) return respond(422, { detail: "Save a VirusTotal API key before enabling lookups." });
      state.configured ||= Boolean(body.api_key); state.enabled = Boolean(body.enabled); state.revision++;
      state.last_test_at = state.last_test_status = null;
    } else if (request.method === "DELETE" && pathname === configPath) {
      state.configured = state.enabled = false; state.revision++; state.last_test_at = state.last_test_status = null;
    } else if (request.method === "POST" && pathname === `${configPath}/test`) {
      if (!state.enabled) return respond(409, { detail: "Ask an administrator to enable the VirusTotal integration." });
      state.last_test_at = "2026-11-28T01:00:00Z"; state.last_test_status = "connected";
    } else return respond(405, { detail: "Method not allowed" });
    return respond(200, config());
  } };
}
