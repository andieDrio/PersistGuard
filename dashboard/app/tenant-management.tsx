"use client";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { readAPI } from "./api";
import { activityTime, type Tenant } from "./session-controls";

type Result = { tenants: Tenant[]; can_manage: boolean; current_tenant_id: string; home_tenant_id: string };

export function TenantManagement({ token, switchTenant }: { token: string; switchTenant?: (id: string) => void }) {
  const [data, setData] = useState<Result>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<Tenant | null>(null);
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
    event.preventDefault(); const form = event.currentTarget;
    if (await mutate("tenants", "POST", { name: new FormData(form).get("name") }, "Tenant created.")) form.reset();
  }
  async function edit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (!editing) return;
    await mutate(`tenants/${editing.id}`, "PATCH", { revision: editing.revision, name: new FormData(event.currentTarget).get("name"), status: editing.status }, "Tenant updated.");
  }
  const rows = data?.tenants.filter(row => [row.name, row.id, row.status].join(" ").toLowerCase().includes(query.trim().toLowerCase())) ?? [];
  return <main id="tenant"><div className="heading"><div><h1>Tenant</h1><p>{data?.can_manage ? "Manage customer companies and their access." : "Your organization"}</p></div></div>
    {!token ? <p className="panel section-note">Connect the API to view your tenant.</p> : <>
      <div className="stats"><div className="stat panel"><span>Number of Tenants</span><strong>{data?.tenants.length ?? "—"}</strong></div></div>
      {error && <p className="api-error" role="alert">{error}</p>}{notice && <p role="status" className="action-notice">{notice}</p>}
      {error && !data && <button className="button" onClick={() => setRevision(value => value + 1)}>Retry tenants</button>}
      {!data && !error && <p className="panel section-note" role="status">Loading tenants...</p>}
      {data?.can_manage && <form className="panel workspace-form" onSubmit={create}><label>Company / organization name<input name="name" required maxLength={160} disabled={busy} /></label>
        <button className="button primary" disabled={busy}>Create tenant</button></form>}
      {editing && <form className="panel workspace-form" onSubmit={edit} aria-label="Edit tenant"><label>Tenant name<input name="name" defaultValue={editing.name} required maxLength={160} disabled={busy} autoFocus /></label>
        <button className="button primary" disabled={busy}>Save tenant</button><button className="button" type="button" disabled={busy} onClick={() => setEditing(null)}>Cancel tenant edit</button></form>}
      {data && <section className="panel jobs"><div className="filters"><label className="search"><input aria-label="Search tenants" value={query} placeholder="Search company, ID, or status" onChange={event => setQuery(event.target.value)} /></label>
        <button className="button" disabled={busy} onClick={() => { setEditing(null); setRevision(value => value + 1); }}>Refresh tenants</button></div>
        <div className="table-scroll"><table><thead><tr><th>Company</th><th>Status</th><th>Created</th>{data.can_manage && <th>Actions</th>}</tr></thead><tbody>
          {rows.map(row => <tr key={row.id}><td className="tenant-company"><strong>{row.name}</strong><small className="mono">{row.id}</small></td><td>{row.status === "suspended" ? "Archived" : "Active"}</td><td>{activityTime(row.created_at)}</td>
            {data.can_manage && <td><div className="heading-actions"><button className="button" disabled={busy} onClick={() => setEditing(row)}>Edit</button>
              <button className="button" disabled={busy || row.protected} onClick={() => {
                const active = row.status === "active";
                if (window.confirm(`${active ? "Archive" : "Restore"} ${row.name}? ${active ? "Operational access and agents pause; evidence is retained." : "Tenant access will be restored."}`))
                  void mutate(`tenants/${row.id}`, "PATCH", { revision: row.revision, name: row.name, status: active ? "suspended" : "active" }, active ? "Tenant archived; evidence retained." : "Tenant restored.");
              }}>{row.status === "active" ? "Archive" : "Restore"}</button>
              <button className="button" disabled={busy || row.protected} onClick={() => {
                if (window.confirm(`Delete ${row.name}? Only empty tenants can be deleted. Archive a tenant with records instead.`))
                  void mutate(`tenants/${row.id}`, "DELETE", { revision: row.revision }, "Empty tenant deleted.");
              }}>Delete empty tenant</button></div></td>}
          </tr>)}
        </tbody></table></div>{!rows.length && <p className="section-note" role="status">No tenants match this view.</p>}
      </section>}
    </>}
  </main>;
}
