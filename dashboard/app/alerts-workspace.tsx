"use client";
import { useEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { Search, ShieldAlert, X } from "lucide-react";
import { readAPI } from "./api";
import { activityTime } from "./session-controls";
import { AlertFindings, type EvidenceSnapshot } from "./alert-findings";
import { SuppressionSettings } from "./suppression-settings";
import { SuppressedHistory } from "./suppressed-history";

type Alert = { id: string; scan_job_id: string; hostname: string; severity: string; score: number; finding_count: number; group_name?: string | null; suppressed_count: number; status: string; revision: number; detected_at: string; created_at: string };
type AlertEvidence = Omit<Alert, "suppressed_count"> & { can_manage: boolean; evidence: EvidenceSnapshot };
type Result = { suppressed_total: number; alerts: Alert[]; counts: Record<string, number>; total: number; page_size: number; can_manage: boolean; last_evaluated_at: string | null };
const statuses: Record<string, string> = { new: "New", in_progress: "In Progress", resolved: "Resolved" };

function AlertEvidenceDialog({ token, id, close }: { token: string; id: string; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [data, setData] = useState<AlertEvidence>();
  const [history, setHistory] = useState(false);
  const [error, setError] = useState("");
  const [revision, setRevision] = useState(0);
  useEffect(() => { dialog.current?.showModal(); }, []);
  useEffect(() => {
    const request = new AbortController(); setError("");
    readAPI<AlertEvidence>(`alerts/${id}`, token, request.signal).then(result => { if (!request.signal.aborted) setData(result); })
      .catch(cause => { if (!request.signal.aborted) setError(cause.message); });
    return () => request.abort();
  }, [id, token, revision]);
  return <dialog ref={dialog} className="alert-evidence-dialog" aria-labelledby="alert-evidence-title" onClose={close}>
    <div className="dialog-title"><div><h2 id="alert-evidence-title">Alert evidence</h2><p>{data?.hostname}</p></div><button className="button icon-button" aria-label="Close alert evidence" onClick={() => dialog.current?.close()}><X size={18} /></button></div>
    <p>Findings are the evidence supporting this automatic alert. This snapshot is retained when rules or IOCs change.</p>
    {error && <><p role="alert" className="api-error">{error}</p><button className="button" onClick={() => setRevision(value => value + 1)}>Retry alert evidence</button></>}
    {!data && !error && <p role="status">Loading alert evidence…</p>}
    {data && <><p><span className={`severity ${data.severity}`}>{data.severity}</span> · {data.finding_count} findings · {statuses[data.status]} · {activityTime(data.detected_at)}</p>
      <h3>Original immutable alert evidence</h3>
      <AlertFindings evidence={data.evidence} token={token} jobId={data.scan_job_id} navigate={() => dialog.current?.close()} />
      <details onToggle={event => setHistory(event.currentTarget.open)}><summary>Suppressed evidence history</summary>
        {history && <SuppressedHistory token={token} alertId={id} navigate={() => dialog.current?.close()} />}
      </details>
    </>}
  </dialog>;
}

export function AlertsWorkspace({ token }: { token: string }) {
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [offset, setOffset] = useState(0);
  const [revision, setRevision] = useState(0);
  const [loaded, setLoaded] = useState<{ key: string; data: Result }>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [settings, setSettings] = useState(false);
  const settingsTrigger = useRef<HTMLButtonElement>(null);
  const [selected, setSelected] = useState<string>();
  const pending = useRef<AbortController | null>(null);
  const trigger = useRef<HTMLElement | null>(null);
  const params = new URLSearchParams({ query, offset: String(offset) });
  if (status) params.set("status", status);
  if (severity) params.set("severity", severity);
  const key = params.toString();
  const data = loaded?.key === key ? loaded.data : undefined;
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => {
    if (!token) return;
    const request = new AbortController(); let fetching = false;
    async function refresh() {
      if (fetching || document.hidden || request.signal.aborted) return;
      fetching = true;
      try { const result = await readAPI<Result>(`alerts?${key}`, token, request.signal); if (!request.signal.aborted) { setLoaded({ key, data: result }); setError(""); } }
      catch (cause) { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Alerts unavailable."); }
      finally { fetching = false; }
    }
    const timer = window.setTimeout(refresh, 150); const poll = window.setInterval(refresh, 5000);
    return () => { request.abort(); window.clearTimeout(timer); window.clearInterval(poll); };
  }, [token, key, revision]);
  async function triage(row: Alert, next: string) {
    if (busy) return;
    const request = new AbortController(); pending.current = request; setBusy(true); setError("");
    try { await readAPI(`alerts/${row.id}`, token, request.signal, "PATCH", { revision: row.revision, status: next }); if (!request.signal.aborted) { setNotice("Alert status updated."); setRevision(value => value + 1); } }
    catch (cause) { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Alert update failed."); }
    finally { if (!request.signal.aborted) setBusy(false); }
  }
  return <main id="alerts"><div className="heading"><div><h1>Alerts</h1><p>Automatic detections from scan evidence. No manual case creation.</p></div>{token && <div className="heading-actions"><button ref={settingsTrigger} className="button" onClick={() => setSettings(true)}>Suppression settings</button><button className="button" onClick={() => setRevision(value => value + 1)}>Refresh alerts</button></div>}</div>
    <div className="stats">{Object.entries(statuses).map(([value, label]) => <button className="stat panel stat-link" aria-pressed={status === value} key={value} onClick={() => { setStatus(status === value ? "" : value); setOffset(0); }}><span>{label}</span><strong>{data?.counts[value] ?? "—"}</strong></button>)}</div>
    {token && <p className="panel section-note" role="status" aria-label="Tenant-wide historical suppression total">Tenant-wide historical suppressed observations: <strong>{data?.suppressed_total ?? "—"}</strong>. Across all queue filters, including resolved alerts and periods when suppression is disabled.</p>}
    {!token ? <p className="panel section-note">Connect the API to view this tenant’s alerts.</p> : <section className="panel jobs" aria-label="Automatic alerts">
      <div className="filters"><label className="search"><Search size={17} /><input aria-label="Search alerts by endpoint" value={query} maxLength={250} placeholder="Search endpoint" onChange={event => { setQuery(event.target.value); setOffset(0); }} /></label><select aria-label="Alert severity" value={severity} onChange={event => { setSeverity(event.target.value); setOffset(0); }}><option value="">All severities</option>{["critical", "high", "medium", "low", "info"].map(value => <option key={value}>{value}</option>)}</select></div>
      {notice && <p className="section-note" role="status">{notice}</p>}{error && <p className="api-error section-note" role="alert">{error}</p>}
      {!data && !error && <p className="section-note" role="status">Loading alerts…</p>}
      {data && <><div className="table-scroll"><table><thead><tr><th>Alert / Endpoint</th><th>Severity</th><th>Findings</th><th>Suppressed observations</th><th>Detected (PST)</th><th>Status</th><th>Evidence</th></tr></thead><tbody>{data.alerts.map(row => <tr key={row.id}>
        <td><strong><ShieldAlert size={14} /> Persistence detection</strong><small>{row.hostname} · {row.group_name ? `Group: ${row.group_name} · ` : ""}#{row.scan_job_id.slice(0, 8)}</small></td><td><span className={`severity ${row.severity}`}>{row.severity}</span></td><td>{row.finding_count}</td><td aria-label={`Suppressed observations for ${row.hostname}`}>{row.suppressed_count}</td><td>{activityTime(row.detected_at)}</td><td>{data.can_manage ? <select aria-label={`Alert status for ${row.hostname}`} value={row.status} disabled={busy} onChange={event => void triage(row, event.target.value)}>{Object.entries(statuses).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select> : statuses[row.status]}</td>
        <td><button className="button" onClick={() => { trigger.current = document.activeElement as HTMLElement; setSelected(row.id); }}>View evidence</button></td>
      </tr>)}</tbody></table></div>{!data.alerts.length && <p className="section-note" role="status">{query || status || severity ? "No alerts match these filters." : "No detection alerts yet. Alerts appear automatically after a completed or partial scan has scored findings."}</p>}
      <p className="section-note muted-help">{data.last_evaluated_at ? `Last scan evaluated ${activityTime(data.last_evaluated_at)}.` : "Waiting for scan evaluation."} Alerts preserve the rules and evidence at evaluation time; later rule/IOC changes apply to future scans.</p>
      {(offset > 0 || data.total > data.page_size) && <footer className="pagination"><span>{data.alerts.length ? offset + 1 : 0}–{offset + data.alerts.length} of {data.total}</span><div><button className="button" disabled={!offset} onClick={() => setOffset(offset - data.page_size)}>Previous alerts</button><button className="button" disabled={offset + data.page_size >= data.total} onClick={() => setOffset(offset + data.page_size)}>Next alerts</button></div></footer>}</>}
    </section>}
    {settings && <SuppressionSettings token={token} close={() => {
      flushSync(() => setSettings(false));
      settingsTrigger.current?.focus();
    }} />}
    {selected && <AlertEvidenceDialog token={token} id={selected} close={() => { setSelected(undefined); trigger.current?.focus(); }} />}
  </main>;
}
