"use client";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { readAPI } from "./api";
import { activityTime, type Tenant } from "./session-controls";

type Result = { tenants: Tenant[]; can_manage: boolean; can_manage_groups: boolean; can_view_groups: boolean; current_tenant_id: string; home_tenant_id: string };
type TenantGroup = { id: string; organization_id: string; name: string; created_at: string; endpoint_count: number };
type EndpointOption = { id: string; hostname: string; os_family: string; group_id?: string | null };

export function TenantManagement({ token, switchTenant }: { token: string; switchTenant?: (id: string) => void }) {
  const [data, setData] = useState<Result>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<Tenant | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [createdTenant, setCreatedTenant] = useState<Tenant | null>(null);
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
    readAPI<Result>("tenants", token, request.signal).then(result => { if (!request.signal.aborted) { setData(result); setError(""); } })
      .catch(cause => { if (!request.signal.aborted) setError(cause.message); });
    return () => { request.abort(); submission.current?.abort(); };
  }, [token, revision]);
  async function mutate(path: string, method: string, body: Record<string, unknown>, message: string) {
    if (busy) return false;
    const request = new AbortController(); submission.current = request;
    setBusy(true); setError(""); setNotice("");
    try {
      await readAPI(path, token, request.signal, method, body);
      if (!request.signal.aborted) {
        window.dispatchEvent(new Event("pg-tenants-updated"));
        if (method === "DELETE" && data && path === `tenants/${data.current_tenant_id}`) switchTenant?.(data.home_tenant_id);
        setNotice(message); setEditing(null); setRevision(value => value + 1); return true;
      }
    } catch (cause) { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Tenant update failed."); }
    finally { if (!request.signal.aborted) setBusy(false); }
    return false;
  }
  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const request = new AbortController();
    submission.current = request;
    setBusy(true); setError(""); setNotice("");
    try {
      const created = await readAPI<Tenant>("tenants", token, request.signal, "POST", {
        name: values.get("name"), category: values.get("category"),
      });
      if (!request.signal.aborted) {
        setCreatedTenant(created);
        setNotice("Tenant created.");
        window.dispatchEvent(new Event("pg-tenants-updated"));
        setRevision(value => value + 1);
      }
    } catch (cause) { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Tenant creation failed."); }
    finally { if (!request.signal.aborted) setBusy(false); }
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
    await mutate(`tenants/${editing.id}`, "PATCH", { revision: editing.revision, name: values.get("name"), category: values.get("category"), status: editing.status }, "Tenant updated.");
  }
  useEffect(() => {
    const dialog = createDialog.current;
    if (!dialog) return;
    if (createOpen && !dialog.open) dialog.showModal();
    if (!createOpen && dialog.open) dialog.close();
  }, [createOpen]);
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
  const rows = data?.tenants.filter(row => [row.name, row.id, row.status].join(" ").toLowerCase().includes(query.trim().toLowerCase())) ?? [];
  return <main id="tenant"><div className="heading"><div><h1>Tenant</h1><p>{data?.can_manage ? "Manage customer companies and their access." : "Your organization"}</p></div>{data?.can_manage && <div className="heading-actions"><button className="button primary create-tenant-action" disabled={busy} onClick={() => { setCreatedTenant(null); setCreateOpen(true); }}>Create tenant</button></div>}</div>
    {!token ? <p className="panel section-note">Connect the API to view your tenant.</p> : <>
      <div className="stats"><div className="stat panel"><span>Number of Tenants</span><strong>{data?.tenants.length ?? "—"}</strong></div></div>
      {error && <p className="api-error" role="alert">{error}</p>}{notice && <p role="status" className="action-notice">{notice}</p>}
      {error && !data && <button className="button" onClick={() => setRevision(value => value + 1)}>Retry tenants</button>}
      {!data && !error && <p className="panel section-note" role="status">Loading tenants...</p>}
      {editing && <form className="panel workspace-form" onSubmit={edit} aria-label="Edit tenant"><label>Tenant name<input name="name" defaultValue={editing.name} required maxLength={160} disabled={busy} autoFocus /></label>
        <label>Category<select name="category" defaultValue={editing.category} disabled={busy}><option value="public">Public</option><option value="private">Private</option></select></label>
        <button className="button primary" disabled={busy}>Save tenant</button><button className="button" type="button" disabled={busy} onClick={() => setEditing(null)}>Cancel tenant edit</button></form>}
      {data && <section className="panel jobs"><div className="filters"><label className="search"><input aria-label="Search tenants" value={query} placeholder="Search company, ID, or status" onChange={event => setQuery(event.target.value)} /></label>
        <button className="button" disabled={busy} onClick={() => { setEditing(null); setRevision(value => value + 1); }}>Refresh tenants</button></div>
        <div className="table-scroll"><table><thead><tr><th>Company</th><th>Category</th><th>Status</th><th>Created</th>{(data.can_manage || data.can_view_groups) && <th>Actions</th>}</tr></thead><tbody>
          {rows.map(row => <tr key={row.id}><td className="tenant-company"><strong>{row.name}</strong><small className="mono">{row.id}</small></td><td>{row.category === "public" ? "Public" : "Private"}</td><td>{row.status === "suspended" ? "Archived" : "Active"}</td><td>{activityTime(row.created_at)}</td>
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
    <dialog ref={createDialog} className="tenant-create-dialog" aria-labelledby="tenant-create-title" onClose={() => setCreateOpen(false)}>
      <div className="dialog-title"><div><h2 id="tenant-create-title">Create tenant</h2><p>Register a customer organization.</p></div>
        <button className="button" type="button" onClick={() => setCreateOpen(false)}>Close</button></div>
      {createdTenant ? <section aria-label="Created tenant details">
        <p role="status" className="action-notice">Tenant created successfully.</p>
        <label>Tenant ID<input readOnly value={createdTenant.id} /></label>
        <label>Tenant Name<input readOnly value={createdTenant.name} /></label>
        <label>Category<input readOnly value={createdTenant.category === "public" ? "Public" : "Private"} /></label>
        <label>Date and Time Created<input readOnly value={activityTime(createdTenant.created_at)} /></label>
        <button className="button primary" type="button" onClick={() => { setCreatedTenant(null); setCreateOpen(false); }}>Done</button>
      </section> : <form onSubmit={create}>
        <label>Tenant Name<input name="name" required maxLength={160} disabled={busy} autoFocus /></label>
        <label>Category<select name="category" defaultValue="private" disabled={busy}><option value="public">Public</option><option value="private">Private</option></select></label>
        <p className="section-note">Tenant ID and creation time are generated by the server after creation.</p>
        <div className="heading-actions"><button className="button primary" disabled={busy}>Create tenant</button><button className="button" type="button" disabled={busy} onClick={() => setCreateOpen(false)}>Cancel</button></div>
      </form>}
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
