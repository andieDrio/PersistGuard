"use client";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { flushSync } from "react-dom";
import { Activity, Search, ShieldAlert, X } from "lucide-react";
import { readAPI } from "./api";
import { activityTime } from "./session-controls";
import { AlertFindings, type EvidenceSnapshot } from "./alert-findings";
import { SuppressionSettings } from "./suppression-settings";
import { SuppressedHistory } from "./suppressed-history";
import { notify } from "./toast";

const ALERT_REFRESH_INTERVAL_MS = 15 * 60 * 1000;

export type InvestigationRow = { id: string; title: string; status: "new" | "in_progress" | "resolved"; created_at?: string; alert_count?: number; alert_severity?: string | null; alert_hostname?: string | null };
type Alert = { id: string; alert_id: string; scan_job_id: string; hostname: string; severity: string; score: number; finding_count: number; attack_techniques: string[]; assigned_to_id: string | null; assignee_name: string | null; group_name?: string | null; suppressed_count: number; status: string; revision: number; detected_at: string; created_at: string; resolution_comment?: string | null; resolved_by?: string | null; resolved_by_name?: string | null; resolved_at?: string | null };
type AlertTimeline = { id: string; event_type: string; label: string; actor_id: string; actor_name: string; previous_assignee_id: string | null; previous_assignee_name: string | null; assignee_id: string | null; assignee_name: string | null; previous_status: string | null; new_status: string | null; occurred_at: string };
type AlertEvidence = Omit<Alert, "suppressed_count"> & { endpoint_id: string; can_manage: boolean; endpoint: { id: string; hostname: string; os_family: string; os_version: string | null; agent_version: string | null; status: string; last_seen: string | null; ip_addresses: string[]; mac_addresses: string[]; group_name: string | null } | null; evidence: EvidenceSnapshot; artifacts: EvidenceSnapshot["findings"]; execution: { scan_job_id: string; scan_type: string; status: string; created_at: string; finished_at: string | null } | null; timeline: AlertTimeline[] };
type Assignee = { id: string; display_name: string; email: string; role: string };
type AssigneeResult = { current_user_id: string; can_manage: boolean; users: Assignee[] };
type AlertEvidenceTab = "overview" | "issues" | "executions" | "artifacts" | "timeline";
type Result = { suppressed_total: number; alerts: Alert[]; counts: Record<string, number>; total: number; page_size: number; can_manage: boolean; last_evaluated_at: string | null };
const statuses: Record<string, string> = { new: "New", in_progress: "In Progress", resolved: "Resolved" };
const attackTechniqueNames: Record<string, string> = {
  "T1547.001": "Registry Run Keys / Startup Folder",
  "T1053.005": "Scheduled Task",
  "T1543.003": "Windows Service",
};

type EndpointSuggestion = { id: string; hostname: string; ip_addresses: string[]; mac_addresses: string[]; os_family: string };
type SessionInfo = { profile: { display_name: string; email: string; role: string }; tenant: { name: string }; platform_admin: boolean };

function ResolveAlertDialog({ token, alert, close, submit }: { token: string; alert: Alert; close: () => void; submit: (comment: string) => Promise<boolean> }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [session, setSession] = useState<SessionInfo>();
  const [comment, setComment] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => { dialog.current?.showModal(); }, []);
  useEffect(() => {
    const request = new AbortController();
    readAPI<SessionInfo>("session", token, request.signal).then(value => { if (!request.signal.aborted) setSession(value); })
      .catch(cause => { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Unable to load analyst identity."); });
    return () => request.abort();
  }, [token]);
  async function resolve(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = comment.trim();
    if (value.length < 3) { setError("Enter a resolution comment of at least 3 characters."); return; }
    setBusy(true); setError("");
    try { if (await submit(value)) dialog.current?.close(); }
    finally { setBusy(false); }
  }
  const actor = session?.profile.display_name || session?.profile.email || "Loading authenticated analyst…";
  return <dialog ref={dialog} className="alert-resolve-dialog" aria-labelledby="resolve-alert-title" onClose={close}>
    <div className="dialog-title"><div><h2 id="resolve-alert-title">Resolve alert</h2><p>Record the remediation details and authenticated analyst.</p></div><button className="button" type="button" disabled={busy} onClick={() => dialog.current?.close()}>Cancel</button></div>
    <div className="alert-resolve-context"><strong>{alert.hostname}</strong><span>Severity: {alert.severity[0].toUpperCase() + alert.severity.slice(1)} · {alert.finding_count} findings</span><span>Resolved by: {actor}{session ? ` · ${session.profile.role}` : ""}</span></div>
    <form onSubmit={resolve}><label htmlFor="alert-resolution-comment">Resolution comment</label><textarea id="alert-resolution-comment" value={comment} onChange={event => setComment(event.target.value)} minLength={3} maxLength={2000} required disabled={busy} placeholder="Describe the investigation, remediation, and validation performed…" autoFocus /><p className="field-hint">Required · 3–2,000 characters. Your identity is recorded from the authenticated session.</p>
      {error && <p className="api-error" role="alert">{error}</p>}
      <div className="action-footer"><button className="button" type="button" disabled={busy} onClick={() => dialog.current?.close()}>Cancel</button><button className="button primary" disabled={busy || !session || comment.trim().length < 3}>{busy ? "Saving…" : "Confirm resolution"}</button></div>
    </form>
  </dialog>;
}


function AlertEvidenceDialog({ token, id, close }: { token: string; id: string; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [data, setData] = useState<AlertEvidence>();
  const [history, setHistory] = useState(false);
  const [tab, setTab] = useState<AlertEvidenceTab>("overview");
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
    <div className="dialog-title"><div><h2 id="alert-evidence-title">Alert evidence</h2><p>{data?.endpoint?.hostname ?? data?.hostname} · Scan #{data?.scan_job_id.slice(0, 8)}</p></div><button className="button icon-button" aria-label="Close alert evidence" onClick={() => dialog.current?.close()}><X size={18} /></button></div>
    <p>Findings are the evidence supporting this automatic alert. This snapshot is retained when rules or IOCs change.</p>
    {error && <><p role="alert" className="api-error">{error}</p><button className="button" onClick={() => setRevision(value => value + 1)}>Retry alert evidence</button></>}
    {!data && !error && <p role="status">Loading alert evidence…</p>}
    {data && <>
      <nav className="case-detail-tabs" aria-label="Alert evidence sections">
        {([
          ["overview", "Overview"],
          ["issues", `Issues & Insights (${data.evidence.findings.length})`],
          ["executions", "Executions"],
          ["artifacts", `Artifacts (${data.artifacts.length})`],
          ["timeline", `Timeline (${data.timeline.length})`],
        ] as [AlertEvidenceTab, string][]).map(([value, label]) => (
          <button key={value} type="button" role="tab" aria-selected={tab === value}
            className={tab === value ? "active" : ""} onClick={() => setTab(value)}>{label}</button>
        ))}
      </nav>
      {tab === "overview" && <div className="case-overview-grid">
        <section className="endpoint-evidence-card" aria-label="Endpoint details">
          <div className="endpoint-evidence-title"><div><span className="eyebrow">Affected endpoint</span><strong>{data.endpoint?.hostname ?? data.hostname}</strong></div><span className={`badge ${data.endpoint?.status === "approved" ? "green" : "neutral"}`}><span />{data.endpoint?.status ?? "Endpoint record unavailable"}</span></div>
          <dl className="endpoint-evidence-grid">
            <div><dt>Endpoint ID</dt><dd className="mono">{data.endpoint?.id ?? data.endpoint_id}</dd></div>
            <div><dt>Operating system</dt><dd>{data.endpoint?.os_family ?? "Not recorded"}{data.endpoint?.os_version ? ` · ${data.endpoint.os_version}` : ""}</dd></div>
            <div><dt>IP addresses</dt><dd>{data.endpoint?.ip_addresses?.length ? data.endpoint.ip_addresses.join(" · ") : "Not reported"}</dd></div>
            <div><dt>MAC addresses</dt><dd>{data.endpoint?.mac_addresses?.length ? data.endpoint.mac_addresses.join(" · ") : "Not reported"}</dd></div>
            <div><dt>Endpoint group</dt><dd>{data.endpoint?.group_name ?? "Unassigned"}</dd></div>
            <div><dt>Agent version</dt><dd>{data.endpoint?.agent_version ?? "Not reported"}</dd></div>
            <div><dt>Last heartbeat (PST)</dt><dd>{data.endpoint?.last_seen ? activityTime(data.endpoint.last_seen) : "Never reported"}</dd></div>
          </dl>
        </section>
        <section className="case-detail-list">
          <h3>Alert overview</h3>
          <dl className="evidence-metadata">
            <div><dt>Alert ID</dt><dd>{data.alert_id ?? id}</dd></div>
            <div><dt>Status</dt><dd>{statuses[data.status]}</dd></div>
            <div><dt>Severity</dt><dd>{data.severity.toUpperCase()}</dd></div>
            <div><dt>Score</dt><dd>{data.score}</dd></div>
            <div><dt>Assignee</dt><dd>{data.assignee_name ?? "Unassigned"}</dd></div>
            <div><dt>Detected (PHT)</dt><dd>{activityTime(data.detected_at)}</dd></div>
            <div><dt>MITRE ATT&CK</dt><dd>{data.attack_techniques.length ? data.attack_techniques.join(", ") : "No ATT&CK mapping recorded"}</dd></div>
            <div><dt>Scan execution</dt><dd>{data.execution?.status ?? "Unavailable"}</dd></div>
          </dl>
          {data.status === "resolved" && data.resolution_comment && <section className="alert-resolve-context" aria-label="Resolution details"><strong>Resolution details</strong><span>Resolved by: {data.resolved_by_name ?? "Unknown analyst"}</span><span>Resolved at: {data.resolved_at ? activityTime(data.resolved_at) : "Not recorded"}</span><p>{data.resolution_comment}</p></section>}
        </section>
      </div>}
      {tab === "issues" && <section className="case-detail-list"><h3>Issues &amp; Insights</h3><p className="evidence-section-label">Original immutable findings supporting this alert</p><AlertFindings evidence={data.evidence} token={token} jobId={data.scan_job_id} navigate={() => dialog.current?.close()} /></section>}
      {tab === "executions" && <section className="case-detail-list"><h3>Executions</h3>
        {data.execution ? <article className="case-evidence-detail" aria-label="Scan execution details">
          <header><div><span className="eyebrow">Source execution</span><h4>Scan execution</h4></div><span className="case-domain-pill">{data.execution.status}</span></header>
          <dl className="evidence-metadata">
            <div><dt>Scan job ID</dt><dd className="mono">{data.execution.scan_job_id}</dd></div>
            <div><dt>Scan type</dt><dd>{data.execution.scan_type}</dd></div>
            <div><dt>Execution status</dt><dd>{data.execution.status}</dd></div>
            <div><dt>Created at (PHT)</dt><dd>{activityTime(data.execution.created_at)}</dd></div>
            <div><dt>Finished at (PHT)</dt><dd>{data.execution.finished_at ? activityTime(data.execution.finished_at) : "Not recorded"}</dd></div>
          </dl>
        </article> : <p className="cases-empty">No scan execution record is available for this alert.</p>}
      </section>}
      {tab === "artifacts" && <section className="case-detail-list"><h3>Captured artifacts</h3>
        {data.artifacts.map(finding => <article className="case-evidence-detail" key={`${finding.source}:${finding.artifact_index}`}>
          <header><div><span className="eyebrow">{finding.source}</span><h4>Artifact #{finding.artifact_index + 1}</h4></div><span className="case-domain-pill">{finding.severity}</span></header>
          <dl className="evidence-metadata">
            <div><dt>Artifact path</dt><dd className="mono">{finding.path}</dd></div>
            <div><dt>ATT&amp;CK technique</dt><dd>{finding.attack_technique ?? "No ATT&CK mapping"}</dd></div>
            <div><dt>Score</dt><dd>{finding.score}</dd></div>
            <div><dt>Evidence fingerprint</dt><dd className="mono">{finding.fingerprint ?? "Not recorded"}</dd></div>
          </dl>
        </article>)}
        {!data.artifacts.length && <p className="cases-empty">No captured artifacts are available in this evidence snapshot.</p>}
      </section>}
      {tab === "timeline" && <section className="case-detail-list"><h3>Alert timeline</h3>
        <ol className="alert-evidence-timeline">{data.timeline.map(item => <li key={item.id}>
          <span className="timeline-marker"><Activity size={15} /></span>
          <div><strong>{item.label}</strong><p>{item.actor_name}{item.event_type === "assigned" ? ` · ${item.previous_assignee_name ?? "Unassigned"} → ${item.assignee_name ?? "Unassigned"}` : item.previous_status && item.new_status ? ` · ${statuses[item.previous_status]} → ${statuses[item.new_status]}` : ""}</p><time>{activityTime(item.occurred_at)}</time></div>
        </li>)}</ol>
        {!data.timeline.length && <p className="cases-empty">No alert activity has been recorded.</p>}
      </section>}
      <details onToggle={event => setHistory(event.currentTarget.open)}><summary>Suppressed evidence history</summary>
        {history && <SuppressedHistory token={token} alertId={id} navigate={() => dialog.current?.close()} />}
      </details>
    </>}
  </dialog>;
}

export function AlertsWorkspace({ token, embedded = false, showAlertControls = false, cases = [], canManageCases = false, onCaseStatusChange, onOpenCase }: { token: string; embedded?: boolean; showAlertControls?: boolean; cases?: InvestigationRow[]; canManageCases?: boolean; onCaseStatusChange?: (caseId: string, status: InvestigationRow["status"]) => void; onOpenCase?: (row: InvestigationRow, tab?: "overview" | "issues") => void }) {
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [offset, setOffset] = useState(0);
  const [revision, setRevision] = useState(0);
  const [loaded, setLoaded] = useState<{ key: string; data: Result }>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [assignees, setAssignees] = useState<Assignee[]>([]);
  const [currentUserId, setCurrentUserId] = useState("");
  const [assigneeLoading, setAssigneeLoading] = useState(true);
  const [assigneeError, setAssigneeError] = useState("");
  const [assigneeReload, setAssigneeReload] = useState(0);
  const [assignmentBusy, setAssignmentBusy] = useState<string>();
  const [caseStatusBusy, setCaseStatusBusy] = useState<string>();
  const [settings, setSettings] = useState(false);
  const settingsTrigger = useRef<HTMLButtonElement>(null);
  const [selected, setSelected] = useState<string>();
  const [resolving, setResolving] = useState<Alert>();
  const [suggestions, setSuggestions] = useState<EndpointSuggestion[]>([]);
  const [suggestionsOpen, setSuggestionsOpen] = useState(false);
  const pending = useRef<AbortController | null>(null);
  const trigger = useRef<HTMLElement | null>(null);
  const alertIdQuery = /^AID-[0-9]{2,}$/i.test(query.trim()) ? query.trim().toUpperCase() : "";
  const params = new URLSearchParams({ query: alertIdQuery ? "" : query, offset: String(offset) });
  if (alertIdQuery) params.set("alert_id", alertIdQuery);
  if (status) params.set("status", status);
  if (severity) params.set("severity", severity);
  const key = params.toString();
  const data = loaded?.key === key ? loaded.data : undefined;
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => {
    if (!token) return;
    const request = new AbortController();
    setAssigneeLoading(true);
    setAssigneeError("");
    readAPI<AssigneeResult>("alerts/assignees", token, request.signal)
      .then(result => {
        if (request.signal.aborted) return;
        if (!Array.isArray(result.users) || typeof result.current_user_id !== "string") throw new Error("The assignee service returned an invalid response.");
        setAssignees(result.users);
        setCurrentUserId(result.current_user_id);
      })
      .catch(cause => {
        if (!request.signal.aborted) {
          setAssignees([]);
          setCurrentUserId("");
          setAssigneeError(cause instanceof Error ? cause.message : "Unable to load active tenant users.");
        }
      })
      .finally(() => { if (!request.signal.aborted) setAssigneeLoading(false); });
    return () => request.abort();
  }, [token, assigneeReload]);
  useEffect(() => {
    if (!token || !query.trim() || /^AID-[0-9]{2,}$/i.test(query.trim())) { setSuggestions([]); return; }
    const request = new AbortController();
    const timer = window.setTimeout(() => {
      readAPI<{ endpoints: EndpointSuggestion[] }>(`alerts/endpoints?query=${encodeURIComponent(query.trim())}&limit=8`, token, request.signal)
        .then(result => { if (!request.signal.aborted) setSuggestions(result.endpoints); })
        .catch(() => { if (!request.signal.aborted) setSuggestions([]); });
    }, 180);
    return () => { request.abort(); window.clearTimeout(timer); };
  }, [token, query]);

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
    const timer = window.setTimeout(refresh, 150); const poll = window.setInterval(refresh, ALERT_REFRESH_INTERVAL_MS);
    return () => { request.abort(); window.clearTimeout(timer); window.clearInterval(poll); };
  }, [token, key, revision]);
  async function assign(row: Alert, selectedId: string): Promise<void> {
    if (assignmentBusy) return;
    const assigneeId = selectedId === "__me" ? currentUserId : selectedId || null;
    if (selectedId === "__me" && !currentUserId) { notify("Current user identity is unavailable.", "error"); return; }
    const request = new AbortController();
    setAssignmentBusy(row.id); setError("");
    try {
      await readAPI(`alerts/${row.id}/assignee`, token, request.signal, "PATCH", { revision: row.revision, assignee_id: assigneeId });
      if (!request.signal.aborted) { notify(assigneeId ? "Alert assigned successfully." : "Alert assignment cleared."); setLoaded(undefined); setRevision(value => value + 1); }
    } catch (cause) {
      if (!request.signal.aborted) { const message = cause instanceof Error ? cause.message : "Alert assignment failed."; setError(message); notify(message, "error"); }
    } finally { if (!request.signal.aborted) setAssignmentBusy(undefined); }
  }
  async function updateCaseStatus(row: InvestigationRow, next: InvestigationRow["status"]): Promise<void> {
    if (!canManageCases || caseStatusBusy) return;
    setCaseStatusBusy(row.id);
    try {
      await readAPI(`workspace/cases/${encodeURIComponent(row.id)}`, token, new AbortController().signal, "PATCH", { status: next });
      onCaseStatusChange?.(row.id, next);
      notify(`Case status changed to ${statuses[next]}.`);
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : "Case status update failed.";
      setError(message);
      notify(message, "error");
    } finally { setCaseStatusBusy(undefined); }
  }

  async function triage(row: Alert, next: string, comment?: string): Promise<boolean> {
    if (busy) return false;
    const request = new AbortController(); pending.current = request; setBusy(true); setError("");
    try {
      await readAPI(`alerts/${row.id}`, token, request.signal, "PATCH", { revision: row.revision, status: next, ...(comment ? { comment } : {}) });
      if (!request.signal.aborted) { notify(next === "resolved" ? "Alert resolved. Resolution comment and analyst recorded." : `Alert status changed to ${statuses[next]}.`); setRevision(value => value + 1); return true; }
    } catch (cause) {
      if (!request.signal.aborted) { const message = cause instanceof Error ? cause.message : "Alert update failed."; setError(message); notify(message, "error"); }
    } finally { if (!request.signal.aborted) setBusy(false); }
    return false;
  }
  const Root = embedded ? "div" : "main";
  return <Root id="alerts" className={embedded ? "alerts-workspace alerts-embedded" : "alerts-workspace"} data-refresh-interval={ALERT_REFRESH_INTERVAL_MS}>{!embedded && <div className="heading"><div><h1>Alert Detection</h1><p>Automatic detections from scan evidence. Review alert status, suppression history, and linked evidence.</p></div></div>}{showAlertControls && token && <div className="alert-integrated-actions"><button ref={settingsTrigger} className="button" onClick={() => setSettings(true)}>Suppression settings</button><button className="button" onClick={() => setRevision(value => value + 1)}>Refresh alerts</button></div>}
    {!embedded && <div className="stats">{Object.entries(statuses).map(([value, label]) => <button className="stat panel stat-link" aria-pressed={status === value} key={value} onClick={() => { setStatus(status === value ? "" : value); setOffset(0); }}><span>{label}</span><strong>{data?.counts[value] ?? "—"}</strong></button>)}</div>}
    {!embedded && token && <section className="panel suppression-summary" role="status" aria-label="Tenant-wide historical suppression total"><div><strong aria-hidden="true">{data?.suppressed_total ?? "—"}</strong></div><p>Tenant-wide historical suppressed observations: {data?.suppressed_total ?? "—"}. Across all queue filters, including resolved alerts and periods when suppression is disabled.</p></section>}
    {!token ? <p className="panel section-note">Connect the API to view this tenant’s alerts.</p> : <section className="panel jobs alert-queue-panel" aria-label="Alert queue">
      <div className="filters alert-filters" role="group" aria-label="Alert filters"><div className="alert-endpoint-search"><label className="search"><Search size={17} aria-hidden="true" /><input aria-label="Search alerts by Alert ID or endpoint" type="search" value={query} maxLength={250} placeholder="Search Alert ID, hostname, IP, or MAC" autoComplete="off" aria-expanded={suggestionsOpen && suggestions.length > 0} aria-controls="alert-endpoint-suggestions" onFocus={() => setSuggestionsOpen(true)} onBlur={() => setSuggestionsOpen(false)} onChange={event => { setQuery(event.target.value); setSuggestionsOpen(true); setOffset(0); }} /></label>{suggestionsOpen && suggestions.length > 0 && <div id="alert-endpoint-suggestions" className="alert-endpoint-suggestions" role="listbox" aria-label="Matching endpoints">{suggestions.map(endpoint => <button type="button" role="option" aria-selected="false" className="alert-endpoint-suggestion" key={endpoint.id} onMouseDown={event => event.preventDefault()} onClick={() => { setQuery(endpoint.hostname); setSuggestionsOpen(false); setOffset(0); }}><strong>{endpoint.hostname}</strong><small>{[...endpoint.ip_addresses, ...endpoint.mac_addresses].join(" · ") || endpoint.os_family}</small></button>)}</div>}</div><label className="severity-filter"><span>Severity</span><select aria-label="Alert severity" value={severity} onChange={event => { setSeverity(event.target.value); setOffset(0); }}><option value="">All severities</option>{["critical", "high", "medium", "low", "info"].map(value => <option key={value} value={value}>{value[0].toUpperCase() + value.slice(1)}</option>)}</select></label></div>
      {error && <p className="api-error section-note" role="alert">{error}</p>}
{data && <>
        <div className="table-scroll">
          <table className={embedded ? "investigations-unified-table" : undefined}>
            <thead><tr>{(embedded
              ? ["Alert ID", "HostName", "Alert Description", "MITRE ATT&CK", "Alert Status", "Detected (PST)", "Creation Date / Time", "Assignee", "Alert Severity", "Severity", "Resolution SLA", "Actions"]
              : ["Alert ID", "HostName", "Alert Description", "MITRE ATT&CK", "Alert Status", "Detected (PST)", "Assignee", "Alert Severity", "Evidence"]
            ).map(field => <th key={field}>{field}</th>)}</tr></thead>
            <tbody>
              {data.alerts.map(row => <tr key={row.id} data-record-type="alert">
                <td className="mono" title={row.id}>{row.alert_id}</td>
                <td>{row.hostname}</td>
                <td><span className="alert-row-title"><ShieldAlert size={14} aria-hidden="true" />Persistence detection</span></td>
                <td>{row.attack_techniques?.length ? <div className="mitre-technique-list">{row.attack_techniques.map(technique => <span className="mitre-technique" key={technique}><strong>{technique}</strong><small>{attackTechniqueNames[technique] ?? "MITRE ATT&CK technique"}</small></span>)}</div> : <span className="muted-help">No ATT&amp;CK mapping</span>}</td>
                <td>{data.can_manage ? <select aria-label={`Alert status for ${row.hostname}`} value={row.status} disabled={busy} onChange={event => { if (event.target.value === "resolved") setResolving(row); else void triage(row, event.target.value); }}>{Object.entries(statuses).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select> : statuses[row.status]}</td>
                <td>{activityTime(row.detected_at)}</td>
                {embedded && <td>{activityTime(row.created_at)}</td>}
                <td>{data.can_manage ? <div className="assignee-control"><select aria-label={`Assignee for ${row.hostname}`} value={row.assigned_to_id ?? ""} disabled={assigneeLoading || Boolean(assigneeError) || assignmentBusy === row.id} onChange={event => void assign(row, event.target.value)}><option value="">Unassigned</option><option value="__me">Assign to Me</option>{assignees.map(person => <option key={person.id} value={person.id}>{person.display_name} · {person.role}</option>)}</select>{assigneeLoading && <small role="status">Loading users…</small>}{assigneeError && <span className="assignee-load-error" role="alert">{assigneeError} <button type="button" className="assignee-retry" onClick={() => setAssigneeReload(value => value + 1)}>Retry</button></span>}{!assigneeLoading && !assigneeError && assignees.length === 0 && <small>No active tenant users available.</small>}</div> : (row.assignee_name ?? "Unassigned")}</td>
                <td><span className={`severity ${row.severity}`}>{row.severity[0].toUpperCase() + row.severity.slice(1)}</span></td>
                {embedded && <><td>Not classified</td><td>Not configured</td></>}
                <td><button className="button" aria-label="View evidence" onClick={() => { trigger.current = document.activeElement as HTMLElement; setSelected(row.id); }}>View Evidence</button></td>
              </tr>)}
              {embedded && cases.map(row => <tr key={`case-${row.id}`} data-record-type="case">
                <td className="mono">—</td>
                <td>{row.alert_hostname ?? "Not linked"}</td>
                <td><div className="case-description-text"><strong>{row.title}</strong></div></td>
                <td>—</td>
                 <td>{canManageCases ? <select className={`case-status-select ${row.status}`} aria-label={`Case status for ${row.title}`} value={row.status} disabled={caseStatusBusy === row.id} onChange={event => void updateCaseStatus(row, event.target.value as InvestigationRow["status"])}>{Object.entries(statuses).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select> : statuses[row.status] ?? row.status}</td><td>—</td><td>{row.created_at ? activityTime(row.created_at) : "Not recorded"}</td><td>Unassigned</td><td>{row.alert_severity ? <span className={`severity-pill ${row.alert_severity}`}>{row.alert_severity.toUpperCase()}</span> : "—"}</td>
                <td>Not classified</td><td>Not configured</td>
                <td><div className="case-row-actions"><button className="button" type="button" aria-label="Open Case" onClick={() => onOpenCase?.(row)}>Open Case</button></div></td>
              </tr>)}
            </tbody>
          </table>
        </div>
        {!data.alerts.length && <p className="section-note" role="status">{query || status || severity ? "No alerts match these filters." : "No detection alerts yet."}</p>}
        <p className="section-note muted-help">{data.last_evaluated_at ? `Last scan evaluated ${activityTime(data.last_evaluated_at)}.` : "Waiting for scan evaluation."} Alerts preserve the rules and evidence at evaluation time; later rule/IOC changes apply to future scans.</p>
        <footer className="pagination" role="contentinfo" aria-label="Alert pagination"><span>Showing {data.alerts.length ? offset + 1 : 0}–{offset + data.alerts.length} of {data.total} alerts · Page {Math.floor(offset / data.page_size) + 1} of {Math.max(1, Math.ceil(data.total / data.page_size))}</span><div><button className="button" disabled={!offset} onClick={() => setOffset(Math.max(0, offset - data.page_size))}>Previous alerts</button><button className="button" disabled={offset + data.page_size >= data.total} onClick={() => setOffset(offset + data.page_size)}>Next alerts</button></div></footer>
      </>}
    </section>}
    {settings && <SuppressionSettings token={token} close={() => {
      flushSync(() => setSettings(false));
      settingsTrigger.current?.focus();
    }} />}
    {resolving && <ResolveAlertDialog token={token} alert={resolving} close={() => setResolving(undefined)} submit={comment => triage(resolving, "resolved", comment)} />}
    {selected && <AlertEvidenceDialog token={token} id={selected} close={() => { setSelected(undefined); trigger.current?.focus(); }} />}
  </Root>;
}
