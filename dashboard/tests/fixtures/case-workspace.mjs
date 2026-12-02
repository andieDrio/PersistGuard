// In-memory GUI fixtures only. This is not an authorization or storage backend.
export function createCaseFixtures(findFinding) {
  const workspaces = new Map();
  const statuses = ["new", "in_progress", "resolved"];
  const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;

  function workspace(scope) {
    if (!workspaces.has(scope)) workspaces.set(scope, new Map());
    return workspaces.get(scope);
  }

  function snapshot(scope, query, offset) {
    const matches = [...workspace(scope).values()].filter(row => row.title.toLowerCase().includes(query.trim().toLowerCase()));
    const counts = Object.fromEntries(statuses.map(status => [status, 0]));
    for (const row of matches) counts[row.status]++;
    return { case_counts: counts, cases: matches.slice().reverse().slice(offset, offset + 50)
      .map(({ id, title, status, created_at }) => ({ id, title, status, created_at })) };
  }

  async function handle(request, pathname, params, scope, role, send, readJSON) {
    const match = /^\/api\/workspace\/cases\/([^/]+)(\/findings)?$/.exec(pathname);
    if (pathname !== "/api/workspace/cases" && !match) return false;
    const respond = (status, data) => { send(status, data); return true; };
    if (!["GET", "POST", "PATCH"].includes(request.method)) return respond(405, { detail: "Method not allowed" });
    if (request.method !== "GET" && role === "viewer") return respond(403, { detail: "Active admin or analyst access required" });
    const records = workspace(scope);
    if (pathname === "/api/workspace/cases") {
      if (request.method !== "POST") return respond(405, { detail: "Method not allowed" });
      const body = await readJSON(request);
      const title = typeof body?.title === "string" ? body.title.trim() : "";
      if (!title || title.length > 200 || title.includes("\0")) return respond(422, { detail: "Enter a case title of 1 to 200 characters" });
      const record = { id: crypto.randomUUID(), title, status: "new", created_at: new Date().toISOString(), links: new Map() };
      records.set(record.id, record);
      return respond(201, { id: record.id, title, status: record.status, created_at: record.created_at });
    }
    const record = records.get(match[1]);
    if (!record) return respond(404, { detail: "Case not found" });
    if (!match[2]) {
      if (request.method !== "PATCH") return respond(405, { detail: "Method not allowed" });
      const body = await readJSON(request);
      if (!statuses.includes(body?.status)) return respond(422, { detail: "Invalid case status" });
      record.status = body.status;
      return respond(200, { id: record.id, title: record.title, status: record.status });
    }
    if (request.method === "GET") {
      const offset = Number(params.get("offset") ?? 0);
      if (!Number.isSafeInteger(offset) || offset < 0 || offset > 2147483647) return respond(422, { detail: "Invalid offset" });
      return respond(200, [...record.links.values()].reverse().slice(offset, offset + 50).map(link => link.summary));
    }
    if (request.method !== "POST") return respond(405, { detail: "Method not allowed" });
    const body = await readJSON(request);
    if (typeof body?.scan_job_id !== "string" || !uuid.test(body.scan_job_id) || !["registry", "services", "scheduled_tasks", "startup_folders"].includes(body?.source) ||
        !Number.isInteger(body?.artifact_index) || body.artifact_index < 0 || body.artifact_index > 2147483647 ||
        typeof body?.fingerprint !== "string" || !/^[a-f0-9]{64}$/.test(body.fingerprint)) return respond(422, { detail: "Invalid finding reference" });
    const key = `${body.scan_job_id}:${body.source}:${body.artifact_index}`;
    const existing = record.links.get(key);
    if (existing) return existing.fingerprint === body.fingerprint ? respond(200, existing.summary) :
      respond(409, { detail: "This case already contains an earlier snapshot of the finding." });
    const finding = findFinding(body.scan_job_id, body.source, body.artifact_index);
    if (!finding || finding.score <= 0) return respond(404, { detail: "Scored finding not found. Refresh the scan assessment." });
    if (finding.fingerprint !== body.fingerprint) return respond(409, { detail: "This finding changed. Refresh the scan assessment before attaching it." });
    const { fingerprint, ...evidence } = structuredClone(finding);
    const summary = { id: crypto.randomUUID(), scan_job_id: body.scan_job_id, source: body.source,
      artifact_index: body.artifact_index, evidence, attached_at: new Date().toISOString() };
    record.links.set(key, { fingerprint, summary });
    return respond(201, summary);
  }

  return { snapshot, handle };
}
