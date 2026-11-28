// Isolated synthetic management data; no real keys are stored or sent anywhere.
export const homeTenant = "4e0d5601-fef9-44ab-92af-b914e0ea3cd0";
export const secondTenant = "a5366cf5-8242-4fd9-9a5e-cb7d7f018580";
export function createManagementFixtures(endpoint, caseSnapshot, detectionSnapshot = () => ({})) {
  const scopes = new Map();
  const timestamp = () => new Date().toISOString();
  function state(scope) {
    if (!scopes.has(scope)) scopes.set(scope, {
      tenants: [{ id: homeTenant, name: "Regression tenant", status: "active", revision: 1, created_at: "2026-01-01T00:00:00Z", protected: true },
        { id: secondTenant, name: "Second company", status: "active", revision: 1, created_at: "2026-01-02T00:00:00Z", protected: false }],
      profiles: new Map(), blocklists: new Map(), integrations: new Map(), events: [],
    });
    return scopes.get(scope);
  }
  function context(scope, role, platform, selected) {
    const value = state(scope);
    if (selected && selected !== homeTenant && !platform) return { denied: true };
    const tenant = value.tenants.find(row => row.id === (selected || homeTenant));
    if (!tenant) return { missing: true };
    const profileKey = platform ? "platform" : role;
    if (!value.profiles.has(profileKey)) value.profiles.set(profileKey, { id: crypto.randomUUID(), email: `${profileKey}@example.test`, display_name: "",
      role, revision: 1, activity_timezone: "Asia/Manila", notifications_enabled: true, seen: null });
    return { state: value, tenant, profile: value.profiles.get(profileKey), tenantScope: `${scope}:${tenant.id}` };
  }
  function records(map, tenant) {
    if (!map.has(tenant)) map.set(tenant, []);
    return map.get(tenant);
  }
  async function handle(request, pathname, params, scope, role, platform, context, send, readJSON) {
    const { state: value, tenant, profile, tenantScope } = context;
    const respond = (code, body) => { send(code, body); return true; };
    const canWrite = role !== "viewer";
    const tenantMatch = /^\/api\/tenants\/([^/]+)$/.exec(pathname);
    const customMatch = /^\/api\/integrations\/custom\/([^/]+)$/.exec(pathname);
    const blockMatch = /^\/api\/blocklist\/([^/]+)$/.exec(pathname);
    if (pathname === "/api/session") return respond(200, { profile, platform_admin: platform, tenant, home_tenant_id: homeTenant,
      tenants: platform ? value.tenants.filter(row => row.status === "active") : [tenant] });
    if (pathname === "/api/profile" && request.method === "PATCH") {
      const body = await readJSON(request);
      if (body?.revision !== profile.revision) return respond(409, { detail: "Profile changed. Refresh before saving again." });
      Object.assign(profile, { display_name: body.display_name, activity_timezone: body.activity_timezone,
        notifications_enabled: body.notifications_enabled, revision: profile.revision + 1 });
      return respond(200, profile);
    }
    if (pathname === "/api/tenants" && request.method === "GET") return respond(200, { tenants: platform ? value.tenants : [tenant], can_manage: platform, current_tenant_id: tenant.id, home_tenant_id: homeTenant });
    if (pathname === "/api/tenants" || tenantMatch) {
      if (!platform) return respond(403, { detail: "Platform Admin access required" });
      const body = await readJSON(request);
      if (!tenantMatch && request.method === "POST") {
        const row = { id: crypto.randomUUID(), name: String(body?.name ?? "").trim(), status: "active", revision: 1, created_at: timestamp() };
        if (!row.name) return respond(422, { detail: "Enter a company name" });
        value.tenants.push(row);
        value.events.push({ id: `tenant:${row.id}`, title: "Tenant created", kind: "tenant", tenant: row.name, occurred_at: row.created_at, href: "#tenant", severity: "info" });
        return respond(201, row);
      }
      const row = value.tenants.find(item => item.id === tenantMatch?.[1]);
      if (!row) return respond(404, { detail: "Tenant not found" });
      if (body?.revision !== row.revision) return respond(409, { detail: "Tenant changed. Refresh before trying again." });
      if ((request.method === "DELETE" || body.status !== "active") && row.protected) return respond(409, { detail: "An organization hosting Platform Admin accounts cannot be archived or deleted." });
      if (request.method === "DELETE") {
        if ([homeTenant, secondTenant].includes(row.id)) return respond(409, { detail: "Tenant contains records. Archive it to preserve evidence." });
        value.tenants.splice(value.tenants.indexOf(row), 1); return respond(200, { deleted: true });
      }
      Object.assign(row, { name: body.name, status: body.status, revision: row.revision + 1 });
      return respond(200, row);
    }
    if (tenant.status !== "active") return respond(403, { detail: "No active local account" });
    if (pathname === "/api/notifications") {
      const base = [{ id: `endpoint:${tenant.id}`, title: "Endpoint enrolled: Regression fixture", tenant: tenant.name,
        occurred_at: "2026-01-01T00:00:00Z", kind: "endpoint", href: "#endpoints", severity: "info" }];
      const items = [...value.events.filter(item => platform || item.tenant === tenant.name), ...base].reverse();
      return respond(200, { items, unread: items.filter(item => !profile.seen || item.occurred_at > profile.seen).length,
        enabled: profile.notifications_enabled, scope: platform ? "platform" : "tenant", as_of: timestamp(), has_more: false });
    }
    if (pathname === "/api/notifications/read") { profile.seen = (await readJSON(request)).as_of; return respond(200, { seen_at: profile.seen }); }
    if (pathname === "/api/blocklist" || blockMatch) {
      const entries = records(value.blocklists, tenant.id);
      if (request.method === "GET") return respond(200, { entries, total: entries.length, can_manage: canWrite });
      if (!canWrite) return respond(403, { detail: "Access denied" });
      const body = await readJSON(request);
      if (!blockMatch) {
        const row = { id: crypto.randomUUID(), kind: body.kind, value: String(body.value).toLowerCase(), revision: 1, created_at: timestamp() };
        if (!row.value || row.value === "bad") return respond(422, { detail: "Enter a valid indicator for its selected type." });
        entries.push(row); return respond(200, row);
      }
      const row = entries.find(item => item.id === blockMatch[1]);
      if (!row) return respond(404, { detail: "Blocklist entry not found" });
      if (body.revision !== row.revision) return respond(409, { detail: "Blocklist entry changed. Refresh before trying again." });
      entries.splice(entries.indexOf(row), 1); return respond(200, { removed: true, ioc_retained: true });
    }
    if (pathname === "/api/integrations/custom" || customMatch) {
      const entries = records(value.integrations, tenant.id);
      if (request.method === "GET") return respond(200, { integrations: entries, can_manage: role === "admin" });
      if (role !== "admin") return respond(403, { detail: "Access denied" });
      const body = await readJSON(request);
      if (body?.api_key && body.api_key !== "fixture-custom-api-key") return respond(422, { detail: "Use only fixture-custom-api-key in this synthetic test." });
      if (!customMatch) {
        if (entries.some(row => row.platform_name.toLowerCase() === String(body.platform_name).toLowerCase())) return respond(409, { detail: "This platform name already exists." });
        const row = { id: crypto.randomUUID(), platform_name: body.platform_name, revision: 1, key_configured: true, adapter_available: false, created_at: timestamp() };
        entries.push(row); return respond(201, row);
      }
      const row = entries.find(item => item.id === customMatch[1]);
      if (!row) return respond(404, { detail: "Integration not found" });
      if (body.revision !== row.revision) return respond(409, { detail: "Integration changed. Refresh before trying again." });
      if (request.method === "DELETE") { entries.splice(entries.indexOf(row), 1); return respond(200, { deleted: true }); }
      Object.assign(row, { platform_name: body.platform_name, revision: row.revision + 1 }); return respond(200, row);
    }
    if (pathname === "/api/workspace" && ["dashboard", "endpoints"].includes(params.get("section"))) {
      const section = params.get("section");
      const filter = params.get("tenant_id");
      const all = params.get("all_tenants") === "true";
      if ((all || (filter && filter !== tenant.id)) && !platform) return respond(403, { detail: "Platform Admin access required" });
      const endpointRows = [{ ...endpoint, organization_id: homeTenant, tenant_name: "Regression tenant", status: "approved", connected: true, last_seen: timestamp(), ip_addresses:["192.168.134.148"],mac_addresses:["00:50:56:aa:bb:cc"],network_reported_at:timestamp() },
        { ...endpoint, id: "a905caee-0d0a-4224-8f67-2c4112f194c4", hostname: "Second company device", organization_id: secondTenant, tenant_name: "Second company", status: "approved", connected: false, last_seen: null, ip_addresses:["10.20.30.40"],mac_addresses:["00:50:56:11:22:33"],network_reported_at:timestamp() }]
        .filter(row => section === "dashboard" && platform || all || row.organization_id === (filter || tenant.id))
        .filter(row => { const query=(params.get("endpoint_query")||"").toLowerCase(); const compact=query.replace(/[:.\-]/g,""); return row.hostname.toLowerCase().includes(query)||row.ip_addresses.some(ip=>ip.includes(query))||row.mac_addresses.some(mac=>mac.replace(/:/g,"").includes(compact)); });
      const cases = caseSnapshot(tenantScope);
      return respond(200, { tenant: { name: tenant.name, count: platform ? value.tenants.length : 1 }, can_manage: canWrite, platform_admin: platform,
        ...(platform && { tenant_options: value.tenants }), overview_scope: platform ? "platform" : "tenant", new_tenants: 0,
        endpoint_counts: { total: endpointRows.length, new_installed: 1, connected: endpointRows.filter(row => row.connected).length, disconnected: endpointRows.filter(row => !row.connected).length },
        case_counts: cases.case_counts, ...detectionSnapshot(tenantScope, tenant.id === homeTenant),
        ...(section === "endpoints" && { endpoints: endpointRows }),
        ...(section === "dashboard" && { recent_activity: [{ id: "fixture-enrolled", kind: "endpoint", title: "Endpoint enrolled: Regression fixture", tenant: tenant.name, occurred_at: "2026-01-01T00:00:00Z", href: "#endpoints", severity: "info" }] }),
      });
    }
    return false;
  }
  return { context, handle };
}
