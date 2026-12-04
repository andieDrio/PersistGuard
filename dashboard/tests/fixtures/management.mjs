// Isolated synthetic management data; no real keys are stored or sent anywhere.
export const homeTenant = "4e0d5601-fef9-44ab-92af-b914e0ea3cd0";
export const secondTenant = "a5366cf5-8242-4fd9-9a5e-cb7d7f018580";
export function createManagementFixtures(endpoint, caseSnapshot, detectionSnapshot = () => ({})) {
  const scopes = new Map();
  const timestamp = () => new Date().toISOString();
  function state(scope) {
    if (!scopes.has(scope)) scopes.set(scope, {
      tenants: [{ id: homeTenant, tenant_code: "PG-000001", name: "Regression tenant", category: "private", agent_capacity: 100, expires_at: null, status: "active", revision: 1, created_at: "2026-01-01T00:00:00Z", protected: true },
        { id: secondTenant, tenant_code: "PG-000002", name: "Second company", category: "public", agent_capacity: 50, expires_at: null, status: "active", revision: 1, created_at: "2026-01-02T00:00:00Z", protected: false }],
      profiles: new Map(), blocklists: new Map(), integrations: new Map(), virustotal: new Map(), groups: new Map(), events: [],
      users: [
        { id: "fixture-platform-admin", tenant_id: homeTenant, tenant_name: "Regression tenant", email: "platform@example.test", display_name: "Platform Owner", role: "admin", platform_admin: true, is_active: true, revision: 1, created_at: "2026-01-01T00:00:00Z" },
        { id: "fixture-tenant-admin-a", tenant_id: homeTenant, tenant_name: "Regression tenant", email: "admin-a@example.test", display_name: "Tenant A Admin", role: "admin", platform_admin: false, is_active: true, revision: 1, created_at: "2026-01-01T00:00:00Z" },
        { id: "fixture-analyst-a", tenant_id: homeTenant, tenant_name: "Regression tenant", email: "analyst-a@example.test", display_name: "Tenant A Analyst", role: "analyst", platform_admin: false, is_active: true, revision: 1, created_at: "2026-01-01T00:00:00Z" },
        { id: "fixture-viewer-a", tenant_id: homeTenant, tenant_name: "Regression tenant", email: "viewer-a@example.test", display_name: "Tenant A Viewer", role: "viewer", platform_admin: false, is_active: true, revision: 1, created_at: "2026-01-01T00:00:00Z" },
        { id: "fixture-tenant-admin-b", tenant_id: secondTenant, tenant_name: "Second company", email: "admin-b@example.test", display_name: "Tenant B Admin", role: "admin", platform_admin: false, is_active: true, revision: 1, created_at: "2026-01-02T00:00:00Z" },
        { id: "fixture-analyst-b", tenant_id: secondTenant, tenant_name: "Second company", email: "analyst-b@example.test", display_name: "Tenant B Analyst", role: "analyst", platform_admin: false, is_active: true, revision: 1, created_at: "2026-01-02T00:00:00Z" },
        { id: "fixture-viewer-b", tenant_id: secondTenant, tenant_name: "Second company", email: "viewer-b@example.test", display_name: "Tenant B Viewer", role: "viewer", platform_admin: false, is_active: true, revision: 1, created_at: "2026-01-02T00:00:00Z" },
      ],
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
    const userMatch = /^\/api\/managed-users\/([^/]+)$/.exec(pathname);
    const groupMatch = /^\/api\/tenants\/([^/]+)\/groups(?:\/([^/]+)(?:\/endpoints)?)?$/.exec(pathname);
    const customMatch = /^\/api\/integrations\/custom\/([^/]+)$/.exec(pathname);
    const blockMatch = /^\/api\/blocklist\/([^/]+)$/.exec(pathname);
    if (pathname === "/api/platform/overview") {
      if (!platform) return respond(403, { detail: "Platform Admin access required" });
      return respond(200, {
        scope: "platform", generated_at: timestamp(),
        freshness: { connected_threshold_seconds: 120, new_install_window_hours: 24, note: "Synthetic fixture data for browser verification." },
        tenants: { total: value.tenants.length, active: value.tenants.filter(row => row.status === "active").length, suspended: value.tenants.filter(row => row.status === "suspended").length },
        endpoints: { total: 2, approved: 2, pending: 0, revoked: 0, connected: 1, offline: 1, new_24h: 1 },
        alerts: { total: 3, open: 2, by_severity: { critical: 1, high: 1, medium: 1, low: 0, info: 0 } },
        iocs: { total: 4, blocklisted: 2 },
        trends: {
          period_days: 7, timezone: "UTC",
          tenants_created: Array.from({ length: 7 }, (_, index) => ({ date: new Date(Date.now() - (6 - index) * 86400000).toISOString().slice(0, 10), count: index === 6 ? 1 : 0 })),
          endpoints_enrolled: Array.from({ length: 7 }, (_, index) => ({ date: new Date(Date.now() - (6 - index) * 86400000).toISOString().slice(0, 10), count: index === 5 ? 2 : 0 })),
          alerts_created: Array.from({ length: 7 }, (_, index) => ({ date: new Date(Date.now() - (6 - index) * 86400000).toISOString().slice(0, 10), count: index === 4 ? 3 : 0 })),
          iocs_added: Array.from({ length: 7 }, (_, index) => ({ date: new Date(Date.now() - (6 - index) * 86400000).toISOString().slice(0, 10), count: index === 3 ? 4 : 0 })),
        },
        recent_activity: [{ id: "fixture-audit-1", tenant_name: "Regression tenant", actor_id: "fixture-platform-admin", action: "tenants.create", status_code: 201, occurred_at: timestamp() }],
      });
    }
    if (pathname === "/api/session") return respond(200, { profile, platform_admin: platform, can_manage_users: platform || role === "admin", can_manage_integrations: platform || role === "admin", tenant, home_tenant_id: homeTenant,
      tenants: platform ? value.tenants.filter(row => row.status === "active") : [tenant] });
    if (pathname === "/api/profile" && request.method === "PATCH") {
      const body = await readJSON(request);
      if (body?.revision !== profile.revision) return respond(409, { detail: "Profile changed. Refresh before saving again." });
      Object.assign(profile, { display_name: body.display_name, activity_timezone: body.activity_timezone,
        notifications_enabled: body.notifications_enabled, revision: profile.revision + 1 });
      return respond(200, profile);
    }
    if (pathname === "/api/managed-users" && request.method === "GET") {
      if (role !== "admin") return respond(403, { detail: "Tenant Admin access required" });
      const users = platform ? value.users : value.users.filter(row => row.tenant_id === tenant.id && ["analyst", "viewer"].includes(row.role));
      return respond(200, { users, can_manage: true, manageable_roles: platform ? ["admin", "analyst", "viewer"] : ["analyst", "viewer"], tenant_id: platform ? null : tenant.id });
    }
    if (pathname === "/api/managed-users" && request.method === "POST") {
      if (role !== "admin") return respond(403, { detail: "Tenant Admin access required" });
      const body = await readJSON(request);
      const targetTenant = platform ? body?.tenant_id : tenant.id;
      if (!targetTenant || (!platform && body?.tenant_id && body.tenant_id !== tenant.id)) return respond(403, { detail: "User management is limited to your tenant" });
      const target = value.tenants.find(row => row.id === targetTenant && row.status === "active");
      if (!target) return respond(409, { detail: "Target tenant is not active" });
      const roles = platform ? ["admin", "analyst", "viewer"] : ["analyst", "viewer"];
      if (!roles.includes(body?.role)) return respond(403, { detail: "You cannot assign that account role" });
      if (value.users.some(row => row.email.toLowerCase() === String(body?.email ?? "").toLowerCase())) return respond(409, { detail: "Account already exists" });
      const row = { id: crypto.randomUUID(), tenant_id: target.id, tenant_name: target.name, email: String(body.email), display_name: String(body.display_name), role: body.role, platform_admin: false, is_active: true, revision: 1, created_at: timestamp() };
      value.users.push(row);
      return respond(201, row);
    }
    if (userMatch && request.method === "PATCH") {
      if (role !== "admin") return respond(403, { detail: "Tenant Admin access required" });
      const row = value.users.find(item => item.id === userMatch[1]);
      if (!row) return respond(404, { detail: "User not found" });
      if (row.platform_admin || (!platform && (row.tenant_id !== tenant.id || !["analyst", "viewer"].includes(row.role)))) return respond(403, { detail: "Account is outside the permitted management scope" });
      const body = await readJSON(request);
      const roles = platform ? ["admin", "analyst", "viewer"] : ["analyst", "viewer"];
      if (!roles.includes(body?.role)) return respond(403, { detail: "You cannot assign that account role" });
      if (body?.revision !== row.revision) return respond(409, { detail: "Account changed. Refresh before trying again." });
      row.role = body.role; row.is_active = body.is_active ?? row.is_active; row.revision += 1;
      return respond(200, row);
    }
    if (pathname === "/api/tenants" && request.method === "GET") return respond(200, { tenants: platform ? value.tenants : [tenant], can_manage: platform, can_manage_groups: role === "admin", can_view_groups: true, current_tenant_id: tenant.id, home_tenant_id: homeTenant });
    if (pathname === "/api/tenants" || tenantMatch) {
      if (!platform) return respond(403, { detail: "Platform Admin access required" });
      const body = await readJSON(request);
      if (!tenantMatch && request.method === "POST") {
        const row = { id: crypto.randomUUID(), tenant_code: `PG-${String(value.tenants.length + 1).padStart(6, "0")}`, name: String(body?.name ?? "").trim(), category: body?.category === "public" ? "public" : "private", agent_capacity: Number(body?.agent_capacity ?? 100), expires_at: body?.expires_at ?? null, status: "active", revision: 1, created_at: timestamp() };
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
      Object.assign(row, { name: body.name, category: body.category ?? row.category, agent_capacity: body.agent_capacity ?? row.agent_capacity, expires_at: Object.hasOwn(body, "expires_at") ? body.expires_at : row.expires_at, status: body.status, revision: row.revision + 1 });
      return respond(200, row);
    }
    if (groupMatch) {
      const targetTenant = groupMatch[1];
      if (!platform && targetTenant !== tenant.id) return respond(404, { detail: "Tenant not found" });
      if (request.method !== "GET" && role !== "admin") return respond(403, { detail: "Access denied" });
      if (platform && !value.tenants.some(row => row.id === targetTenant)) return respond(404, { detail: "Tenant not found" });
      const groups = records(value.groups, targetTenant);
      if (request.method === "GET") return respond(200, { groups: groups.map(group => ({ ...group, endpoint_count: group.endpoint_ids.length })) });
      if (request.method === "POST" && !groupMatch[2]) {
        const body = await readJSON(request);
        const name = String(body?.name ?? "").trim();
        if (!name || name.length > 100) return respond(422, { detail: "Enter a valid group name" });
        if (groups.some(group => group.name.toLowerCase() === name.toLowerCase())) return respond(409, { detail: "Group already exists" });
        const group = { id: crypto.randomUUID(), organization_id: targetTenant, name, created_at: timestamp(), endpoint_ids: [] };
        groups.push(group);
        return respond(201, { ...group, endpoint_count: 0 });
      }
      const group = groups.find(item => item.id === groupMatch[2]);
      if (!group) return respond(404, { detail: "Group not found" });
      if (request.method === "POST" && pathname.endsWith("/endpoints")) {
        const body = await readJSON(request);
        const validEndpoints = [{ id: endpoint.id, organization_id: homeTenant }, { id: "a905caee-0d0a-4224-8f67-2c4112f194c4", organization_id: secondTenant }]
          .filter(row => row.organization_id === targetTenant).map(row => row.id);
        const ids = Array.isArray(body?.endpoint_ids) ? body.endpoint_ids.map(String) : [];
        if (!ids.length || ids.some(id => !validEndpoints.includes(id))) return respond(404, { detail: "Endpoint not found in tenant" });
        group.endpoint_ids = [...new Set([...group.endpoint_ids, ...ids])];
        return respond(200, { group_id: group.id, assigned_endpoint_count: ids.length });
      }
      if (request.method === "DELETE") {
        groups.splice(groups.indexOf(group), 1);
        return respond(200, { deleted: true });
      }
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
    if (pathname === "/api/integrations/virustotal/test" && request.method === "POST") {
      if (role !== "admin") return respond(403, { detail: "Access denied" });
      const config = value.virustotal.get(tenant.id) ?? { revision: 1, configured: true, enabled: true };
      config.last_test_status = "connected"; config.last_test_at = timestamp();
      value.virustotal.set(tenant.id, config);
      return respond(200, { ...config, can_manage: true, can_lookup: true, secret_storage_ready: true });
    }
    if (pathname === "/api/integrations/virustotal") {
      const config = value.virustotal.get(tenant.id) ?? { configured: false, enabled: false, revision: 0, last_test_at: null, last_test_status: null };
      if (request.method === "GET") return respond(200, { ...config, can_manage: role === "admin", can_lookup: role === "admin" || role === "analyst", secret_storage_ready: true });
      if (role !== "admin") return respond(403, { detail: "Access denied" });
      const body = await readJSON(request);
      if (request.method === "PUT") {
        if (body.revision !== config.revision) return respond(409, { detail: "Integration settings changed." });
        const updated = { ...config, configured: true, enabled: Boolean(body.enabled), revision: config.revision + 1 };
        value.virustotal.set(tenant.id, updated);
        return respond(200, { ...updated, can_manage: true, can_lookup: true, secret_storage_ready: true });
      }
      if (request.method === "DELETE") {
        const removed = { configured: false, enabled: false, revision: config.revision + 1, last_test_at: null, last_test_status: null };
        value.virustotal.set(tenant.id, removed);
        return respond(200, { ...removed, can_manage: true, can_lookup: true, secret_storage_ready: true });
      }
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
        os_counts: { windows: endpointRows.filter(row => row.os_family === "windows").length, macos: 0, linux: 0, server: 0, android: 0, ios: 0 },
        case_counts: cases.case_counts, ...detectionSnapshot(tenantScope, tenant.id === homeTenant),
        ...(section === "endpoints" && { endpoints: endpointRows }),
        ...(section === "dashboard" && { recent_activity: [{ id: "fixture-enrolled", kind: "endpoint", title: "Endpoint enrolled: Regression fixture", tenant: tenant.name, occurred_at: "2026-01-01T00:00:00Z", href: "#endpoints", severity: "info" }] }),
      });
    }
    return false;
  }
  return { context, handle };
}
