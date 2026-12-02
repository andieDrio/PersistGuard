"use client";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Plus, Search, X, LockKeyhole, Fingerprint, ShieldAlert, Clock3, MessageSquare } from "lucide-react";
import { readAPI } from "./api";
import { useToastNotice } from "./toast";
import { activityTime } from "./session-controls";

type Indicator = { id: string; kind: string; value: string; comment: string; severity: string; is_blocklisted: boolean; revision: number; created_at: string; updated_at: string };
type Result = { entries: Indicator[]; total: number; can_manage: boolean; page_size: number };
type Action = { mode: "create" | "view" | "edit" | "delete"; item?: Indicator };
const kinds: Record<string, string> = { ip: "IP address", domain: "Domain", url: "URL", sha256: "SHA-256" };
const severities = ["critical", "high", "medium", "low", "info"];

function IndicatorModal({ token, blocklist, action, close, saved }: { token: string; blocklist: boolean; action: Action; close: () => void; saved: (message: string) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const entityInput = useRef<HTMLInputElement>(null);
  const pending = useRef<AbortController | null>(null);
  const [value, setValue] = useState(action.item?.value ?? "");
  const [comment, setComment] = useState(action.item?.comment ?? "");
  const [severity, setSeverity] = useState(action.item?.severity ?? "medium");
  const [membership, setMembership] = useState(action.item?.is_blocklisted ?? blocklist);
  const [inferred, setInferred] = useState<{ raw: string; kind?: string; value?: string; error?: string }>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const editable = action.mode === "create" || action.mode === "edit";
  const label = blocklist ? "Blocklist entry" : "IOC";
  const heading = action.mode === "create" ? `Add ${label}` : action.mode === "edit" ? `Edit ${label}` : action.mode === "delete" ? blocklist ? "Remove from Blocklist" : "Delete IOC" : `${label} details`;
  useEffect(() => { dialog.current?.showModal(); entityInput.current?.focus(); return () => pending.current?.abort(); }, []);
  useEffect(() => {
    if (!editable || !value.trim()) return;
    const request = new AbortController();
    const timer = window.setTimeout(() => {
      readAPI<{ kind: string; value: string }>("iocs/infer", token, request.signal, "POST", { value }).then(result => {
        if (!request.signal.aborted) setInferred({ raw: value, ...result });
      }).catch(cause => { if (!request.signal.aborted) setInferred({ raw: value, error: cause.message }); });
    }, 200);
    return () => { window.clearTimeout(timer); request.abort(); };
  }, [editable, value, token]);
  async function submit(event: FormEvent) {
    event.preventDefault(); if (busy) return;
    const request = new AbortController(); pending.current = request; setBusy(true); setError("");
    const path = blocklist ? "blocklist" : "iocs";
    try {
      const body = action.mode === "delete" ? { revision: action.item!.revision } : { value, comment, severity, is_blocklisted: blocklist || membership, ...(action.item && { revision: action.item.revision }) };
      await readAPI(`${path}${action.item ? `/${action.item.id}` : ""}`, token, request.signal, action.mode === "delete" ? "DELETE" : action.item ? "PATCH" : "POST", body);
      if (!request.signal.aborted) saved(action.mode === "delete" ? blocklist ? "Removed from Blocklist; IOC record retained." : "IOC deleted; saved alert evidence retained." : `${label} ${action.item ? "updated" : "added"}.`);
    } catch (cause) { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Indicator update failed."); }
    finally { if (!request.signal.aborted) setBusy(false); }
  }
  const detected = inferred?.raw === value ? inferred : undefined;
  return <dialog ref={dialog} className="indicator-dialog" aria-labelledby="indicator-title" onClose={close} onCancel={event => { if (busy) event.preventDefault(); }}>
    <div className="dialog-title"><h2 id="indicator-title">{heading}</h2><button className="button icon-button" type="button" aria-label="Close indicator modal" disabled={busy} onClick={() => dialog.current?.close()}><X size={18} /></button></div>
    {error && <p role="alert" className="api-error">{error}</p>}
    {editable ? <form onSubmit={submit} className="indicator-form">
      <label>Entity<input ref={entityInput} value={value} required maxLength={2048} disabled={busy} placeholder="IP, domain, URL, or SHA-256" onChange={event => setValue(event.target.value)} /></label>
      <div><label htmlFor="indicator-type"><LockKeyhole size={14} />Detected type</label><input id="indicator-type" readOnly aria-describedby="indicator-type-help" value={!value.trim() ? "Enter an entity" : !detected ? "Checking…" : detected.kind ? kinds[detected.kind] : "Invalid or unsupported"} /><small id="indicator-type-help" className="muted-help" role="status">Automatically detected from the entity.</small></div>
      {detected?.error && <p className="api-error">{detected.error}</p>}
      {detected?.value && detected.value !== value && <p className="mono indicator-value">Normalized: {detected.value}</p>}
      <div><label htmlFor="indicator-severity">Severity</label><select id="indicator-severity" value={severity} disabled={busy} onChange={event => setSeverity(event.target.value)}>{severities.map(level => <option key={level} value={level}>{level.charAt(0).toUpperCase() + level.slice(1)}</option>)}</select></div>
      <div><label htmlFor="indicator-comment">Comment</label><textarea id="indicator-comment" value={comment} maxLength={2000} rows={4} disabled={busy} onChange={event => setComment(event.target.value)} /></div>
      {!blocklist && <label className="checkbox-label"><input type="checkbox" checked={membership} disabled={busy} onChange={event => setMembership(event.target.checked)} />Include in Blocklist</label>}
      <p className="muted-help">Severity and comment are analyst context. Blocklist membership flags matching inventory; it does not block endpoint traffic.</p>
      <div className="heading-actions"><button className="button" type="button" disabled={busy} onClick={() => dialog.current?.close()}>Cancel</button><button className="button primary" disabled={busy || !detected?.kind}>{busy ? "Saving…" : action.item ? "Save changes" : blocklist ? "Add to Blocklist" : "Save IOC"}</button></div>
    </form> : <>
      <section className="indicator-entity-card"><div className="indicator-detail-caption"><Fingerprint size={16} />Entity</div><p className="mono indicator-value">{action.item!.value}</p><span className="badge neutral">{kinds[action.item!.kind]}</span></section>
      <dl className="indicator-details indicator-detail-grid"><div><dt><ShieldAlert size={14} />Severity</dt><dd><span className={`severity ${action.item!.severity}`}>{action.item!.severity}</span></dd></div><div><dt>Blocklist</dt><dd><span className={`badge ${action.item!.is_blocklisted ? "red" : "neutral"}`}>{action.item!.is_blocklisted ? "Included" : "Not included"}</span></dd></div><div className="indicator-detail-wide"><dt><MessageSquare size={14} />Comment</dt><dd className="preserve-lines">{action.item!.comment || "No comment."}</dd></div><div className="indicator-detail-wide"><dt><Clock3 size={14} />Last updated</dt><dd>{activityTime(action.item!.updated_at)}</dd></div></dl>
      {action.mode === "delete" ? <form onSubmit={submit} className="indicator-delete-confirm"><p>{blocklist ? "Remove this membership? The IOC remains in your catalog." : "Delete this IOC from the catalog and Blocklist? Saved alert evidence is retained."}</p><div className="heading-actions"><button className="button" type="button" disabled={busy} onClick={() => dialog.current?.close()}>Cancel</button><button className="button danger" disabled={busy}>{blocklist ? "Confirm removal" : "Confirm delete"}</button></div></form> : <div className="indicator-modal-footer"><button className="button" type="button" onClick={() => dialog.current?.close()}>Done</button></div>}
    </>}
  </dialog>;
}

export function IndicatorCatalog({ token, blocklist = false }: { token: string; blocklist?: boolean }) {
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const [revision, setRevision] = useState(0);
  const [loaded, setLoaded] = useState<{ key: string; data: Result }>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useToastNotice();
  const [action, setAction] = useState<Action>();
  const trigger = useRef<HTMLElement | null>(null);
  const path = blocklist ? "blocklist" : "iocs";
  const key = `${path}?${new URLSearchParams({ offset: String(offset), query })}`;
  const data = loaded?.key === key ? loaded.data : undefined;
  useEffect(() => {
    if (!token) return;
    const request = new AbortController(); setError("");
    const timer = window.setTimeout(() => readAPI<Result>(key, token, request.signal).then(result => { if (!request.signal.aborted) setLoaded({ key, data: result }); })
      .catch(cause => { if (!request.signal.aborted) setError(cause.message); }), 150);
    return () => { request.abort(); window.clearTimeout(timer); };
  }, [token, key, revision]);
  function open(next: Action) { trigger.current = document.activeElement as HTMLElement; setAction(next); }
  function close() { setAction(undefined); window.requestAnimationFrame(() => trigger.current?.focus()); }
  return <main id={path}><div className="heading"><div><h1>{blocklist ? "Blocklist" : "IOCs"}</h1><p>{blocklist ? "Blocklisted indicators from your tenant’s IOC catalog." : "Manage your tenant’s indicators and analyst context."}</p></div>{data?.can_manage && <button className="button primary" onClick={() => open({ mode: "create" })}><Plus size={16} />{blocklist ? "Add Blocklist entry" : "Add IOC"}</button>}</div>
    <p className="panel section-note">{blocklist ? "Entries flag matching scan evidence. Endpoint and network blocking are not enabled." : "IP, domain, URL, and SHA-256 types are detected automatically. Severity is analyst context and does not override detection scores."}</p>
    {!token ? <p className="panel section-note">Connect the API to view this tenant’s indicators.</p> : <section className="panel jobs" aria-label={blocklist ? "Blocklisted indicators" : "Indicator catalog"}>
      <div className="filters"><label className="search"><Search size={17} /><input aria-label="Search indicators" placeholder="Search entity or comment" value={query} maxLength={250} onChange={event => { setQuery(event.target.value); setOffset(0); }} /></label><button className="button" onClick={() => setRevision(value => value + 1)}>Refresh {blocklist ? "blocklist" : "IOCs"}</button></div>
      {notice && <p className="section-note" role="status">{notice}</p>}{error && <p className="api-error section-note" role="alert">{error}</p>}
      {!data && !error && <p className="section-note" role="status">Loading indicators…</p>}
      {data && <><div className="table-scroll"><table><thead><tr><th>Entity</th><th>Type</th><th>Severity</th><th>Comment</th><th>Actions</th></tr></thead><tbody>{data.entries.map(row => <tr key={row.id}>
        <td className="mono indicator-value">{row.value}{!blocklist && row.is_blocklisted && <small>Blocklisted</small>}</td><td>{kinds[row.kind]}</td><td><span className={`severity ${row.severity}`}>{row.severity}</span></td><td className="indicator-comment">{row.comment || "—"}</td><td><div className="heading-actions"><button className="button" onClick={() => open({ mode: "view", item: row })}>View</button>{data.can_manage && <><button className="button" onClick={() => open({ mode: "edit", item: row })}>Edit</button><button className="button" onClick={() => open({ mode: "delete", item: row })}>{blocklist ? "Remove from Blocklist" : "Delete IOC"}</button></>}</div></td>
      </tr>)}</tbody></table></div>{!data.entries.length && <p className="section-note" role="status">{query ? "No indicators match this search." : blocklist ? "No blocklisted IOCs in this view." : "No IOCs in this view."}</p>}
      {(offset > 0 || data.total > 50) && <footer className="pagination"><span>{data.entries.length ? offset + 1 : 0}–{offset + data.entries.length} of {data.total}</span><div><button className="button" disabled={!offset} onClick={() => setOffset(offset - 50)}>Previous indicators</button><button className="button" disabled={offset + 50 >= data.total} onClick={() => setOffset(offset + 50)}>Next indicators</button></div></footer>}</>}
    </section>}
    {action && <IndicatorModal token={token} blocklist={blocklist} action={action} close={close} saved={message => { close(); setNotice(message); setOffset(0); setRevision(value => value + 1); }} />}
  </main>;
}
