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

type Blocklist = { entries: { id: string; kind: string; value: string; revision: number; created_at: string }[]; total: number; can_manage: boolean };
export function BlocklistWorkspace({ token }: { token: string }) {
  const [data, setData] = useState<Blocklist>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [offset, setOffset] = useState(0);
  const [version, setVersion] = useState(0);
  const submission = useRef<AbortController | null>(null);
  useEffect(() => {
    if (!token) return;
    const request = new AbortController(); setData(undefined);
    readAPI<Blocklist>(`blocklist?offset=${offset}`, token, request.signal).then(result => { if (!request.signal.aborted) { setData(result); setError(""); } })
      .catch(cause => { if (!request.signal.aborted) setError(cause.message); });
    return () => { request.abort(); submission.current?.abort(); };
  }, [token, offset, version]);
  async function mutate(path: string, method: string, body: Record<string, unknown>, message: string) {
    if (busy) return false;
    const request = new AbortController(); submission.current = request; setBusy(true); setError(""); setNotice("");
    try {
      await readAPI(path, token, request.signal, method, body);
      if (!request.signal.aborted) { setNotice(message); setOffset(0); setVersion(value => value + 1); return true; }
    } catch (cause) { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Blocklist update failed."); }
    finally { if (!request.signal.aborted) setBusy(false); }
    return false;
  }
  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); const form = event.currentTarget; const fields = new FormData(form);
    if (await mutate("blocklist", "POST", { kind: fields.get("kind"), value: fields.get("value") }, "IOC added to the detection blocklist.")) form.reset();
  }
  return <main id="blocklist"><div className="heading"><h1>Blocklist</h1></div>
    <p className="panel section-note">Detection blocklist for this tenant. Entries flag matching scan evidence; endpoint and network blocking are not enabled.</p>
    {!token ? <p className="panel section-note">Connect the API to view your tenant&apos;s blocklist.</p> : <>
      {error && <p role="alert" className="api-error">{error}</p>}{notice && <p role="status">{notice}</p>}
      {error && !data && <button className="button" onClick={() => setVersion(value => value + 1)}>Retry blocklist</button>}
      {!data && !error && <p role="status">Loading blocklist...</p>}
      {data?.can_manage && <form className="panel workspace-form" onSubmit={create}><label>IOC type<select name="kind" disabled={busy}>
        <option value="domain">Domain</option><option value="ip">IP address</option><option value="sha256">SHA-256</option><option value="url">URL</option></select></label>
        <label>Blocklisted indicator<input name="value" required maxLength={2048} disabled={busy} /></label><button className="button primary" disabled={busy}>Add to Blocklist</button></form>}
      {data && <section className="panel jobs"><div className="table-heading"><h2>Blocklisted IOCs ({data.total})</h2><button className="button" disabled={busy} onClick={() => setVersion(value => value + 1)}>Refresh blocklist</button></div>
        <div className="table-scroll"><table><thead><tr><th>Type</th><th>Indicator</th>{data.can_manage && <th>Action</th>}</tr></thead><tbody>{data.entries.map(row => <tr key={row.id}>
          <td>{row.kind}</td><td className="mono indicator-value">{row.value}</td>{data.can_manage && <td><button className="button" disabled={busy} onClick={() => {
            if (window.confirm(`Remove ${row.value} from the Blocklist? The IOC record remains available.`)) void mutate(`blocklist/${row.id}`, "DELETE", { revision: row.revision }, "Removed from Blocklist; IOC record retained.");
          }}>Remove from Blocklist</button></td>}</tr>)}</tbody></table></div>
        {!data.entries.length && <p className="section-note" role="status">No blocklisted IOCs in this view.</p>}
        {(offset > 0 || data.total > 50) && <footer className="pagination"><span>{offset + (data.entries.length ? 1 : 0)}–{offset + data.entries.length} of {data.total}</span>
          <div><button className="button" disabled={!offset || busy} onClick={() => setOffset(offset - 50)}>Previous blocklist entries</button>
            <button className="button" disabled={offset + 50 >= data.total || busy} onClick={() => setOffset(offset + 50)}>Next blocklist entries</button></div></footer>}
      </section>}
    </>}
  </main>;
}
