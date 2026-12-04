"use client";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { readAPI } from "./api";
import { activityTime, type Tenant } from "./session-controls";
import { notify } from "./toast";

type Result = { tenants: Tenant[]; can_manage: boolean; can_manage_groups: boolean; can_view_groups: boolean; current_tenant_id: string; home_tenant_id: string };
type TenantGroup = { id: string; organization_id: string; name: string; created_at: string; endpoint_count: number };
type ManagedUser = { id: string; tenant_id: string; tenant_name: string; email: string; display_name: string; role: "admin" | "analyst" | "viewer"; platform_admin: boolean; is_active: boolean; revision: number; created_at: string };
type UserResult = { users: ManagedUser[]; can_manage: boolean; manageable_roles: ("admin" | "analyst" | "viewer")[]; tenant_id: string | null };
type EndpointOption = { id: string; hostname: string; os_family: string; group_id?: string | null };

export function TenantManagement({ token, switchTenant, view = "tenants" }: { token: string; switchTenant?: (id: string) => void; view?: "tenants" | "users" }) {
  const [data, setData] = useState<Result>();
  const [userData, setUserData] = useState<UserResult>();
  const [userTenant, setUserTenant] = useState("");
  const [userQuery, setUserQuery] = useState("");
  const [userPage, setUserPage] = useState(0);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<Tenant | null>(null);
  const [viewingTenant, setViewingTenant] = useState<Tenant | null>(null);
  const detailDialog = useRef<HTMLDialogElement>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const createDialog = useRef<HTMLDialogElement>(null);
  const [groupTenant, setGroupTenant] = useState<Tenant | null>(null);
  const [groups, setGroups] = useState<TenantGroup[]>([]);
  const [groupName, setGroupName] = useState("");
  const [groupId, setGroupId] = useState("");
  const [endpointRows, setEndpointRows] = useState<EndpointOption[]>([]);
  const [groupRevision, setGroupRevision] = useState(0);
  const groupDialog = useRef<HTMLDialogElement>(null);
  const submission = useRef<AbortController | null>(null);
  useEffect(() => {
    if (!token) return;
    const request = new AbortController();
    readAPI<Result>("tenants", token, request.signal).then(async tenantResult => {
      const accountResult = tenantResult.can_manage || tenantResult.can_manage_groups
        ? await readAPI<UserResult>("managed-users", token, request.signal) : undefined;
      if (!request.signal.aborted) {
        setData(tenantResult); setUserData(accountResult); setError("");
        setUserTenant(current => current || (tenantResult.can_manage ? "" : tenantResult.current_tenant_id));
      }
    }).catch(cause => { if (!request.signal.aborted) setError(cause.message); });
    return () => { request.abort(); submission.current?.abort(); };
  }, [token, revision]);
  async function mutate(path: string, method: string, body: Record<string, unknown>, message: string) {
    if (busy) return false;
    const request = new AbortController(); submission.current = request;
    setBusy(true); setError("");
    try {
      await readAPI(path, token, request.signal, method, body);
      if (!request.signal.aborted) {
        window.dispatchEvent(new Event("pg-tenants-updated"));
        if (method === "DELETE" && data && path === `tenants/${data.current_tenant_id}`) switchTenant?.(data.home_tenant_id);
        notify(message); setEditing(null); setRevision(value => value + 1); return true;
      }
    } catch (cause) { if (!request.signal.aborted) { const message = cause instanceof Error ? cause.message : "Tenant update failed."; setError(message); notify(message, "error"); } }
    finally { if (!request.signal.aborted) setBusy(false); }
    return false;
  }
  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const request = new AbortController();
    submission.current = request;
    setBusy(true); setError("");
    try {
      const created = await readAPI<Tenant>("tenants", token, request.signal, "POST", {
        name: values.get("name"), category: values.get("category"),
        agent_capacity: Number(values.get("agent_capacity")), expires_at: values.get("expires_at") || null,
      });
      if (!request.signal.aborted) {
        window.dispatchEvent(new Event("pg-tenants-updated"));
        setCreateOpen(false);
        setViewingTenant(created);
        setRevision(value => value + 1);
        notify(`Tenant ${created.name} created successfully.`);
      }
    } catch (cause) { if (!request.signal.aborted) { const message = cause instanceof Error ? cause.message : "Tenant creation failed."; setError(message); notify(message, "error"); } }
    finally { if (!request.signal.aborted) setBusy(false); }
  }
  async function createUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    const body: Record<string, unknown> = {
      username: values.get("username"), email: values.get("email"),
      display_name: values.get("display_name"), role: values.get("role"),
      password: values.get("password"),
    };
    if (data?.can_manage) body.tenant_id = values.get("tenant_id");
    if (await mutate("managed-users", "POST", body, "User account created.")) {
      form.reset(); setUserPage(0); setRevision(value => value + 1);
    }
  }
  async function updateUserRole(account: ManagedUser, role: ManagedUser["role"]) {
    await mutate(`managed-users/${account.id}`, "PATCH", { revision: account.revision, role, is_active: account.is_active }, "User role updated.");
  }
  async function updateUserStatus(account: ManagedUser, is_active: boolean) {
    if (!is_active && !window.confirm(`Deactivate ${account.email}? Existing sessions and tokens will be invalidated. Historical evidence will be retained.`)) return;
    await mutate(`managed-users/${account.id}`, "PATCH", { revision: account.revision, role: account.role, is_active }, is_active ? "User account activated." : "User account deactivated.");
  }
  async function createGroup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!groupTenant || !groupName.trim()) return;
    if (await mutate(`tenants/${groupTenant.id}/groups`, "POST", { name: groupName }, "Group created.")) {
      setGroupName(""); setGroupRevision(value => value + 1);
    }
  }
  async function assignEndpoints(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!groupTenant || !groupId) return;
    const ids = new FormData(event.currentTarget).getAll("endpoint_ids").map(String);
    if (ids.length && await mutate(`tenants/${groupTenant.id}/groups/${groupId}/endpoints`, "POST", { endpoint_ids: ids }, "Endpoints assigned to group.")) {
      setGroupRevision(value => value + 1);
    }
  }
  async function edit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (!editing) return;
    const values = new FormData(event.currentTarget);
    await mutate(`tenants/${editing.id}`, "PATCH", { revision: editing.revision, name: values.get("name"), category: values.get("category"),
      agent_capacity: Number(values.get("agent_capacity")), expires_at: values.get("expires_at") || null, status: editing.status }, "Tenant updated.");
  }
  useEffect(() => {
    const dialog = createDialog.current;
    if (!dialog) return;
    if (createOpen && !dialog.open) dialog.showModal();
    if (!createOpen && dialog.open) dialog.close();
  }, [createOpen]);
  useEffect(() => {
    const dialog = detailDialog.current;
    if (!dialog) return;
    if (viewingTenant && !dialog.open) dialog.showModal();
    if (!viewingTenant && dialog.open) dialog.close();
  }, [viewingTenant]);
  useEffect(() => {
    const dialog = groupDialog.current;
    if (!dialog) return;
    if (groupTenant && !dialog.open) dialog.showModal();
    if (!groupTenant && dialog.open) dialog.close();
  }, [groupTenant]);
  useEffect(() => {
    if (!token || !groupTenant) return;
    const request = new AbortController();
    Promise.all([
      readAPI<{ groups: TenantGroup[] }>(`tenants/${groupTenant.id}/groups`, token, request.signal),
      readAPI<{ endpoints: EndpointOption[] }>(`workspace?section=endpoints&tenant_id=${groupTenant.id}`, token, request.signal),
    ]).then(([groupResult, endpointResult]) => {
      if (!request.signal.aborted) {
        setGroups(groupResult.groups);
        setEndpointRows(endpointResult.endpoints);
        setGroupId(groupResult.groups[0]?.id ?? "");
      }
    }).catch(cause => { if (!request.signal.aborted) setError(cause.message); });
    return () => request.abort();
  }, [token, groupTenant, groupRevision]);
  const rows = data?.tenants.filter(row => [row.name, row.tenant_code, row.status].join(" ").toLowerCase().includes(query.trim().toLowerCase())) ?? [];
  const userPageSize = 5;
  const filteredUsers = useMemo(() => (userData?.users ?? []).filter(account => (!userTenant || account.tenant_id === userTenant) && [account.display_name, account.email, account.tenant_name, account.role].join(" ").toLowerCase().includes(userQuery.trim().toLowerCase())), [userData?.users, userTenant, userQuery]);
  const userPageCount = Math.max(1, Math.ceil(filteredUsers.length / userPageSize));
  const pagedUsers = filteredUsers.slice(userPage * userPageSize, (userPage + 1) * userPageSize);
  return <main id={view === "users" ? "users" : "tenant"}><div className="heading"><div><h1>{view === "users" ? "Users" : "Tenant"}</h1><p>{view === "users" ? "Manage user accounts and their tenant-scoped access." : data?.can_manage ? "Manage all customer tenants and their access." : "Manage your tenant and its Analyst/Viewer accounts."}</p></div>{view === "tenants" && data?.can_manage && <div className="heading-actions"><button className="button primary create-tenant-action" disabled={busy} onClick={() => setCreateOpen(true)}>Create tenant</button></div>}</div>
    {!token ? <p className="panel section-note">Connect the API to view your tenant.</p> : <>
      {view === "tenants" && <div className="stats"><div className="stat panel"><span>Number of Tenants</span><strong>{data?.tenants.length ?? "—"}</strong></div></div>}
      {error && <p className="api-error" role="alert">{error}</p>}
      {error && !data && <button className="button" onClick={() => setRevision(value => value + 1)}>Retry tenants</button>}
      {!data && !error && <p className="panel section-note" role="status">Loading {view === "users" ? "users" : "tenants"}...</p>}
      {view === "tenants" && <>
      {editing && <form className="panel workspace-form" onSubmit={edit} aria-label="Edit tenant"><label>Tenant name<input name="name" defaultValue={editing.name} required maxLength={160} disabled={busy} autoFocus /></label>
        <label>Tenant ID<input value={editing.tenant_code} readOnly disabled /></label>
        <label>Date Creation<input value={activityTime(editing.created_at)} readOnly disabled /></label>
        <label>Category<select name="category" defaultValue={editing.category} disabled={busy}><option value="public">Public</option><option value="private">Private</option></select></label>
        <label>Agent Capacity<input name="agent_capacity" type="number" min={1} max={100000} defaultValue={editing.agent_capacity} required disabled={busy} /></label>
        <label>Expiration Date<input name="expires_at" type="date" defaultValue={editing.expires_at ?? ""} disabled={busy} /></label>
        <button className="button primary" disabled={busy}>Save tenant</button><button className="button" type="button" disabled={busy} onClick={() => setEditing(null)}>Cancel tenant edit</button></form>}
      {data && <section className="panel jobs"><div className="filters tenant-filters"><label className="search tenant-search"><input aria-label="Search tenants" value={query} placeholder="Search company, ID, or status" onChange={event => setQuery(event.target.value)} /></label>
        <button className="button" disabled={busy} onClick={() => { setEditing(null); setRevision(value => value + 1); }}>Refresh tenants</button></div>
        <div className="table-scroll"><table><thead><tr><th>Tenant</th><th>Tenant ID</th><th>Category</th><th>Agent Capacity</th><th>Expiration Date</th><th>Status</th><th>Date Creation</th>{(data.can_manage || data.can_view_groups) && <th>Actions</th>}</tr></thead><tbody>
          {rows.map(row => <tr key={row.id}><td className="tenant-company"><button className="tenant-name-link" type="button" aria-label={`View tenant ${row.name}`} onClick={() => setViewingTenant(row)}>{row.name}</button></td><td><button className="tenant-code-link mono" type="button" aria-label={`View tenant ${row.name} (${row.tenant_code})`} onClick={() => setViewingTenant(row)}>{row.tenant_code}</button></td><td>{row.category === "public" ? "Public" : "Private"}</td><td>{row.agent_capacity.toLocaleString()}</td><td>{row.expires_at ?? "No expiry"}</td><td>{row.status === "suspended" ? "Archived" : "Active"}</td><td>{activityTime(row.created_at)}</td>
            {(data.can_manage || data.can_view_groups) && <td><div className="heading-actions">{data.can_view_groups && (data.can_manage || row.id === data.current_tenant_id) && <button className="button" disabled={busy} onClick={() => setGroupTenant(row)}>Groups</button>}{data.can_manage && <><button className="button" disabled={busy} onClick={() => setEditing(row)}>Edit</button>
              <button className="button" disabled={busy || row.protected} onClick={() => {
                const active = row.status === "active";
                if (window.confirm(`${active ? "Archive" : "Restore"} ${row.name}? ${active ? "Operational access and agents pause; evidence is retained." : "Tenant access will be restored."}`))
                  void mutate(`tenants/${row.id}`, "PATCH", { revision: row.revision, name: row.name, status: active ? "suspended" : "active" }, active ? "Tenant archived; evidence retained." : "Tenant restored.");
              }}>{row.status === "active" ? "Archive" : "Restore"}</button>
              <button className="button" disabled={busy || row.protected} onClick={() => {
                if (window.confirm(`Delete ${row.name}? Only empty tenants can be deleted. Archive a tenant with records instead.`))
                  void mutate(`tenants/${row.id}`, "DELETE", { revision: row.revision }, "Empty tenant deleted.");
              }}>Delete empty tenant</button></>}</div></td>}
          </tr>)}
        </tbody></table></div>{!rows.length && <p className="section-note" role="status">No tenants match this view.</p>}
      </section>}
      </>}
      {view === "users" && userData && <section className="panel jobs" aria-labelledby="tenant-users-heading">
        <header className="user-section-heading"><h2 id="tenant-users-heading">User accounts</h2><p>{data?.can_manage ? "Create and manage tenant administrators, analysts, and viewers across customer tenants." : "Manage Analyst and Viewer accounts in your tenant only."}</p></header>
        {userData.can_manage && <form className="workspace-form user-create-form" onSubmit={createUser} aria-label="Create tenant user">
          <h3>Create user account</h3>
          {data?.can_manage && <label>Tenant<select name="tenant_id" value={userTenant || data.tenants[0]?.id || ""} onChange={event => { setUserTenant(event.target.value); setUserPage(0); }} required>{data.tenants.filter(tenant => tenant.status === "active").map(tenant => <option key={tenant.id} value={tenant.id}>{tenant.name}</option>)}</select></label>}
          <label>Username<input name="username" minLength={3} maxLength={64} pattern="[A-Za-z0-9._-]+" required /></label>
          <label>Email<input name="email" type="email" maxLength={254} required /></label>
          <label>Display name<input name="display_name" maxLength={160} required /></label>
          <label>Role<select name="role" defaultValue={data?.can_manage ? "admin" : "analyst"}>{userData.manageable_roles.map(role => <option key={role} value={role}>{role === "admin" ? "Tenant Admin" : role === "analyst" ? "Analyst" : "Viewer"}</option>)}</select></label>
          <label>Initial password<input name="password" type="password" minLength={12} maxLength={128} autoComplete="new-password" required /></label>
          <button className="button primary" disabled={busy}>Create account</button>
        </form>}
        <div className="filters user-filters"><label className="search user-search"><input aria-label="Search users" value={userQuery} placeholder="Search name, email, tenant, or role" onChange={event => { setUserQuery(event.target.value); setUserPage(0); }} /></label>
          {data?.can_manage && <label className="user-tenant-filter">Tenant<select aria-label="Tenant for user management" value={userTenant} onChange={event => { setUserTenant(event.target.value); setUserPage(0); }}><option value="">All tenants</option>{data.tenants.map(tenant => <option key={tenant.id} value={tenant.id}>{tenant.name}</option>)}</select></label>}
          <button className="button" disabled={busy} onClick={() => { setUserPage(0); setRevision(value => value + 1); }}>Refresh users</button></div>
        <div className="table-scroll"><table><thead><tr><th>Name</th><th>Email</th>{data?.can_manage && <th>Tenant</th>}<th>Role</th><th>Account status</th><th>Access</th></tr></thead><tbody>
          {pagedUsers.map(account => <tr key={account.id}>
            <td>{account.display_name || "—"}</td><td>{account.email}</td>{data?.can_manage && <td>{account.tenant_name}</td>}
            <td>{account.platform_admin ? "Platform Super Admin" : account.role === "admin" ? "Tenant Admin" : account.role === "analyst" ? "Analyst" : "Viewer"}</td>
            <td>{account.is_active ? "Active" : "Deactivated"}</td>
            <td>{!account.platform_admin && userData.manageable_roles.includes(account.role) ? <div className="user-access-controls"><select aria-label={`Role for ${account.email}`} value={account.role} disabled={busy} onChange={event => void updateUserRole(account, event.target.value as ManagedUser["role"])}>{userData.manageable_roles.map(role => <option key={role} value={role}>{role === "admin" ? "Tenant Admin" : role === "analyst" ? "Analyst" : "Viewer"}</option>)}</select><select aria-label={`Account status for ${account.email}`} value={account.is_active ? "active" : "deactivated"} disabled={busy} onChange={event => void updateUserStatus(account, event.target.value === "active")}><option value="active">Active</option><option value="deactivated">Deactivated</option></select></div> : "Protected"}</td>
          </tr>)}
           {!pagedUsers.length && <tr><td colSpan={data?.can_manage ? 6 : 5} className="user-empty-cell">No users match these filters.</td></tr>}
         </tbody></table></div>
         <footer className="pagination user-pagination" role="contentinfo" aria-label="User pagination"><span>Showing {filteredUsers.length ? userPage * userPageSize + 1 : 0}–{Math.min((userPage + 1) * userPageSize, filteredUsers.length)} of {filteredUsers.length} users · Page {userPage + 1} of {userPageCount}</span><div><button className="button" disabled={userPage === 0} onClick={() => setUserPage(page => Math.max(0, page - 1))}>Previous users</button><button className="button" disabled={userPage + 1 >= userPageCount} onClick={() => setUserPage(page => Math.min(userPageCount - 1, page + 1))}>Next users</button></div></footer>

      </section>}
    </>}
    <dialog ref={detailDialog} className="tenant-create-dialog tenant-details-dialog" aria-labelledby="tenant-details-title" onClose={() => setViewingTenant(null)}>
      <div className="dialog-title"><div><h2 id="tenant-details-title">Tenant details</h2><p>Complete customer organization profile.</p></div>
        <button className="button" type="button" onClick={() => setViewingTenant(null)}>Close</button></div>
      {viewingTenant && <>
        <dl className="tenant-details-grid">
          <div><dt>Tenant Name</dt><dd>{viewingTenant.name}</dd></div>
          <div><dt>Tenant ID</dt><dd className="mono">{viewingTenant.tenant_code}</dd></div>
          <div><dt>Category</dt><dd>{viewingTenant.category === "public" ? "Public" : "Private"}</dd></div>
          <div><dt>Agent Capacity</dt><dd>{viewingTenant.agent_capacity.toLocaleString()}</dd></div>
          <div><dt>Expiration Date</dt><dd>{viewingTenant.expires_at ?? "No expiry"}</dd></div>
          <div><dt>Status</dt><dd>{viewingTenant.status === "suspended" ? "Archived" : "Active"}</dd></div>
          <div><dt>Date Creation</dt><dd>{activityTime(viewingTenant.created_at)}</dd></div>
          <div><dt>Record Revision</dt><dd>{viewingTenant.revision}</dd></div>
        </dl>
        <div className="heading-actions">
          {data?.can_view_groups && (data.can_manage || viewingTenant.id === data.current_tenant_id) && <button className="button" type="button" onClick={() => { setGroupTenant(viewingTenant); setViewingTenant(null); }}>View groups</button>}
          {data?.can_manage && <button className="button primary" type="button" onClick={() => { setEditing(viewingTenant); setViewingTenant(null); }}>Edit tenant</button>}
        </div>
      </>}
    </dialog>
    <dialog ref={createDialog} className="tenant-create-dialog" aria-labelledby="tenant-create-title" onClose={() => setCreateOpen(false)}>
      <div className="dialog-title"><div><h2 id="tenant-create-title">Create tenant</h2><p>Register a customer organization.</p></div>
        <button className="button" type="button" onClick={() => setCreateOpen(false)}>Close</button></div>
      <form onSubmit={create}>
        <label>Tenant Name<input name="name" required maxLength={160} disabled={busy} autoFocus /></label>
        <label>Tenant ID<input value="Generated automatically (PG-######)" readOnly disabled /></label>
        <label>Category<select name="category" defaultValue="private" disabled={busy}><option value="public">Public</option><option value="private">Private</option></select></label>
        <label>Agent Capacity<input name="agent_capacity" type="number" min={1} max={100000} defaultValue={100} required disabled={busy} /></label>
        <label>Date Creation<input value="Generated automatically on save" readOnly disabled /></label>
        <label>Expiration Date<input name="expires_at" type="date" required disabled={busy} /></label>
        <div className="heading-actions"><button className="button primary" disabled={busy}>Create tenant</button><button className="button" type="button" disabled={busy} onClick={() => setCreateOpen(false)}>Cancel</button></div>
      </form>
    </dialog>
    <dialog ref={groupDialog} className="tenant-create-dialog" aria-labelledby="tenant-groups-title" onClose={() => setGroupTenant(null)}>
      <div className="dialog-title"><div><h2 id="tenant-groups-title">Tenant groups</h2><p>{groupTenant?.name} · Organize endpoints for incident tracing.</p></div>
        <button className="button" type="button" onClick={() => setGroupTenant(null)}>Close</button></div>
      {data?.can_manage_groups && <form onSubmit={createGroup}><label>New group name<input value={groupName} onChange={event => setGroupName(event.target.value)} maxLength={100} required disabled={busy} /></label>
        <button className="button primary" disabled={busy}>Create group</button></form>}
      <div className="table-scroll"><table><thead><tr><th>Group</th><th>Endpoints</th><th>Created</th><th>Actions</th></tr></thead><tbody>
        {groups.map(group => <tr key={group.id}><td>{group.name}</td><td>{group.endpoint_count}</td><td>{activityTime(group.created_at)}</td><td>{data?.can_manage_groups && <button className="button" disabled={busy} onClick={() => { void mutate(`tenants/${groupTenant?.id}/groups/${group.id}`, "DELETE", {}, "Group deleted; endpoints retained.").then(() => setGroupRevision(value => value + 1)); }}>Delete</button>}</td></tr>)}
      </tbody></table></div>
      {data?.can_manage_groups && groups.length > 0 && <form onSubmit={assignEndpoints}><label>Group<select value={groupId} onChange={event => setGroupId(event.target.value)}>{groups.map(group => <option key={group.id} value={group.id}>{group.name}</option>)}</select></label>
        <label>Endpoints<select name="endpoint_ids" multiple size={5}>{endpointRows.map(endpoint => <option key={endpoint.id} value={endpoint.id}>{endpoint.hostname} · {endpoint.os_family}</option>)}</select></label>
        <button className="button primary" disabled={busy || !groupId}>Assign selected endpoints</button></form>}
      {groups.length === 0 && <p className="section-note">No groups have been created for this tenant.</p>}
    </dialog>
  </main>;
}
