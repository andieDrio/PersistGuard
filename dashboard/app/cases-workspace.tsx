"use client";

import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Activity, AlertTriangle, ChevronRight, Clock3, FileSearch, Plus, Search, ShieldAlert, X } from "lucide-react";
import { readAPI } from "./api";
import { pstFormatter } from "./time";

type CaseRow = { id: string; title: string; status: "new" | "in_progress" | "resolved"; created_at?: string };
type CaseFinding = { id: string; scan_job_id: string; source: string; artifact_index: number; evidence: Record<string, unknown>; attached_at: string };
type Snapshot = { tenant: { name: string; count: number }; can_manage: boolean; cases: CaseRow[]; case_counts: Record<string, number> };
type DetailTab = "overview" | "issues" | "executions";
const statusLabel: Record<string, string> = { new: "New", in_progress: "In Progress", resolved: "Resolved" };
const dateTime = pstFormatter(undefined, { dateStyle: "medium", timeStyle: "short" });


function text(value: unknown, fallback = "Not recorded") {
  return typeof value === "string" && value.trim() ? value : fallback;
}

export function CasesWorkspace({ token }: { token: string }) {
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<CaseRow>();
  const [findings, setFindings] = useState<CaseFinding[]>([]);
  const [detailError, setDetailError] = useState("");
  const [tab, setTab] = useState<DetailTab>("overview");
  const [activeFinding, setActiveFinding] = useState<CaseFinding>();
  const [creating, setCreating] = useState(false);
  const [title, setTitle] = useState("");
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    readAPI<Snapshot>("workspace?section=cases", token, controller.signal)
      .then(data => { if (!controller.signal.aborted) { setSnapshot(data); setError(""); } })
      .catch(cause => { if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : "Cases are unavailable."); });
    return () => controller.abort();
  }, [token, revision]);

  useEffect(() => {
    if (!selected) { setFindings([]); setDetailError(""); return; }
    const controller = new AbortController();
    readAPI<CaseFinding[]>(`workspace/cases/${encodeURIComponent(selected.id)}/findings`, token, controller.signal)
      .then(data => { if (!controller.signal.aborted) { setFindings(data); setDetailError(""); } })
      .catch(cause => { if (!controller.signal.aborted) setDetailError(cause instanceof Error ? cause.message : "Case evidence is unavailable."); });
    return () => controller.abort();
  }, [token, selected?.id]);

  const visible = useMemo(() => (snapshot?.cases ?? []).filter(row =>
    `${row.title} ${row.id} ${row.status}`.toLowerCase().includes(query.trim().toLowerCase())), [snapshot?.cases, query]);
  const executions = useMemo(() => Array.from(new Map(findings.map(item => [item.scan_job_id, item])).values()), [findings]);

  async function createCase(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!title.trim()) return;
    setBusy(true);
    try {
      const controller = new AbortController();
      await readAPI<CaseRow>("workspace/cases", token, controller.signal, "POST", { title: title.trim() });
      setTitle(""); setCreating(false); setRevision(value => value + 1);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to create case.");
    } finally { setBusy(false); }
  }

  return <main id="cases" className="cases-workspace">
    <div className="cases-heading"><div><div className="cases-breadcrumb">Operations <ChevronRight size={13} /> Cases</div><h1>Cases</h1><p>Review correlated security cases, linked evidence, and scan executions.</p></div>
      <button className="button primary" type="button" onClick={() => setCreating(true)}><Plus size={15} /> Create case</button></div>
    <div className="cases-metrics" aria-label="Case status summary">
      {[{ label: "Total cases", value: Object.values(snapshot?.case_counts ?? {}).reduce((sum, n) => sum + n, 0), tone: "violet" },
        { label: "New", value: snapshot?.case_counts?.new ?? 0, tone: "blue" },
        { label: "In progress", value: snapshot?.case_counts?.in_progress ?? 0, tone: "amber" },
        { label: "Resolved", value: snapshot?.case_counts?.resolved ?? 0, tone: "green" }].map(item =>
        <section className="cases-metric" key={item.label}><span>{item.label}</span><strong className={item.tone}>{item.value.toLocaleString()}</strong></section>)}
    </div>
    {error && <p className="api-error" role="alert">{error}</p>}
    <section className="cases-list-panel">
      <div className="cases-list-toolbar"><strong>{snapshot?.cases.length ?? 0} cases</strong><label><Search size={15} /><input aria-label="Search cases" placeholder="Search case name or ID" value={query} onChange={event => setQuery(event.target.value)} /></label></div>
      <div className="cases-table-scroll"><table className="cases-table"><thead><tr><th>Case ID</th><th>Case Name / Description</th><th>HostName</th><th>Status</th><th>Assignee</th><th>Case Domain</th><th>Severity</th><th>Resolution SLA</th><th>Creation Date / Time</th><th /></tr></thead>
        <tbody>{visible.map(row => <tr key={row.id} className={selected?.id === row.id ? "selected" : ""}>
          <td className="mono">{row.id.slice(0, 8).toUpperCase()}</td><td><button className="case-open-link" type="button" onClick={() => { setSelected(row); setTab("overview"); setActiveFinding(undefined); }}><strong>{row.title}</strong><small>{row.id}</small></button></td>
          <td>Not linked</td><td><span className={`case-status ${row.status}`}>{statusLabel[row.status] ?? row.status}</span></td><td>Unassigned</td><td>Not recorded</td><td>Not classified</td><td>Not configured</td><td>{row.created_at ? dateTime.format(new Date(row.created_at)) : "Not recorded"}</td><td><button className="case-icon-button" type="button" aria-label={`Open case ${row.title}`} onClick={() => { setSelected(row); setTab("overview"); }}><ChevronRight size={16} /></button></td>
        </tr>)}</tbody></table>
        {!visible.length && <div className="cases-empty"><ShieldAlert size={22} /><strong>{query ? "No matching cases" : "No cases yet"}</strong><p>{query ? "Try a different search term." : "Create a case or attach findings from an alert to begin an investigation."}</p></div>}
      </div>
    </section>

    {selected && <div className="case-detail-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget) setSelected(undefined); }}>
      <section className="case-detail" role="dialog" aria-modal="true" aria-labelledby="case-detail-title">
        <header className="case-detail-header"><div><span className="case-domain-pill">Case</span><h2 id="case-detail-title">{selected.title}</h2><p className="mono">Case ID: {selected.id}</p></div><button className="case-icon-button" type="button" aria-label="Close case details" onClick={() => setSelected(undefined)}><X size={19} /></button></header>
        <nav className="case-detail-tabs" aria-label="Case detail sections">
          {([ ["overview", "Overview"], ["issues", `Issues & Insights (${findings.length})`], ["executions", `Executions (${executions.length})`] ] as [DetailTab, string][]).map(([value, label]) => <button key={value} type="button" className={tab === value ? "active" : ""} aria-pressed={tab === value} onClick={() => { setTab(value); setActiveFinding(undefined); }}>{label}</button>)}
        </nav>
        {detailError && <p className="api-error" role="alert">{detailError}</p>}
        {tab === "overview" && <div className="case-overview-grid"><section><h3>Case information</h3><dl>
          <div><dt>Case Name</dt><dd>{selected.title}</dd></div><div><dt>Case Description</dt><dd>Not recorded in the current case schema</dd></div><div><dt>HostName</dt><dd>Not linked to this case</dd></div><div><dt>Status</dt><dd>{statusLabel[selected.status] ?? selected.status}</dd></div><div><dt>Assignee</dt><dd>Unassigned</dd></div><div><dt>Case Domain</dt><dd>Not recorded</dd></div><div><dt>Severity</dt><dd>Not classified at case level</dd></div><div><dt>Resolution SLA</dt><dd>Not configured</dd></div><div><dt>Creation Date</dt><dd>{selected.created_at ? dateTime.format(new Date(selected.created_at)).split(",")[0] : "Not recorded"}</dd></div><div><dt>Creation Time</dt><dd>{selected.created_at ? dateTime.format(new Date(selected.created_at)).split(",").slice(1).join(",").trim() : "Not recorded"}</dd></div>
        </dl></section><aside><div className="case-detail-stat"><FileSearch size={18} /><strong>{findings.length}</strong><span>Linked issues / evidence</span></div><div className="case-detail-stat"><Activity size={18} /><strong>{executions.length}</strong><span>Distinct scan executions</span></div><p>Case details are tenant-scoped. Fields not yet supported by the backend are explicitly marked as unavailable rather than inferred.</p></aside></div>}
        {tab === "issues" && <div className="case-detail-list"><h3>Issues &amp; linked evidence</h3>{findings.map(item => <button type="button" className="case-evidence-row" key={item.id} onClick={() => setActiveFinding(item)}><span><AlertTriangle size={16} />{text(item.source, "Evidence source")}</span><small>Artifact #{item.artifact_index} · {item.scan_job_id}</small><ChevronRight size={16} /></button>)}{!findings.length && !detailError && <p className="cases-empty">No issues or evidence have been linked to this case.</p>}{activeFinding && <pre className="case-evidence-json">{JSON.stringify(activeFinding.evidence, null, 2)}</pre>}</div>}
        {tab === "executions" && <div className="case-detail-list"><h3>Executions</h3>{executions.map(item => <button type="button" className="case-evidence-row" key={item.scan_job_id} onClick={() => setActiveFinding(item)}><span><Clock3 size={16} />Scan execution</span><small className="mono">{item.scan_job_id}</small><ChevronRight size={16} /></button>)}{!executions.length && !detailError && <p className="cases-empty">No scan executions are linked through case evidence.</p>}{activeFinding && <div className="case-execution-detail"><strong>Execution evidence</strong><p>Scan Job ID: <span className="mono">{activeFinding.scan_job_id}</span></p><p>Source: {activeFinding.source} · Artifact index: {activeFinding.artifact_index}</p><pre>{JSON.stringify(activeFinding.evidence, null, 2)}</pre></div>}</div>}
      </section>
    </div>}
    {creating && <div className="case-detail-backdrop"><form className="case-create-dialog" role="dialog" aria-modal="true" aria-labelledby="case-create-title" onSubmit={createCase}><header><h2 id="case-create-title">Create case</h2><button className="case-icon-button" type="button" aria-label="Close" onClick={() => setCreating(false)}><X size={18} /></button></header><label>Case Name<input autoFocus required maxLength={200} value={title} onChange={event => setTitle(event.target.value)} placeholder="Enter case name" /></label><p>The current API supports saving the case name and status. Additional case metadata will remain unavailable until the backend schema is extended.</p><footer><button className="button" type="button" onClick={() => setCreating(false)}>Cancel</button><button className="button primary" type="submit" disabled={busy || !title.trim()}>{busy ? "Creating…" : "Create case"}</button></footer></form></div>}
  </main>;
}