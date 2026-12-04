"use client";

import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Activity, AlertTriangle, ChevronRight, Clock3, FileSearch, Plus, ShieldAlert, X } from "lucide-react";
import { readAPI } from "./api";
import { pstFormatter } from "./time";
import { AlertsWorkspace, type InvestigationRow } from "./alerts-workspace";

type CaseRow = InvestigationRow;
type CaseFinding = { id: string; scan_job_id: string; source: string; artifact_index: number; evidence: Record<string, unknown>; attached_at: string };
type Snapshot = { tenant: { name: string; count: number }; can_manage: boolean; cases: CaseRow[]; case_counts: Record<string, number> };
type DetailTab = "overview" | "issues" | "executions";
const statusLabel: Record<string, string> = { new: "New", in_progress: "In Progress", resolved: "Resolved" };
const dateTime = pstFormatter(undefined, { dateStyle: "medium", timeStyle: "short" });


function text(value: unknown, fallback = "Not recorded") {
  return typeof value === "string" && value.trim() ? value : fallback;
}

function EvidenceValue({ value }: { value: unknown }) {
  if (value === null) return <span className="evidence-missing">Missing in original snapshot</span>;
  if (value === undefined) return <span className="evidence-unavailable">Unavailable in this response</span>;
  if (typeof value === "boolean") return <span>{value ? "True" : "False"}</span>;
  if (typeof value === "string" || typeof value === "number") return <span className="evidence-value-text">{String(value)}</span>;
  if (Array.isArray(value)) {
    if (!value.length) return <span className="evidence-empty">Recorded empty list</span>;
    return <ul className="evidence-value-list">{value.map((item, index) => <li key={index}><EvidenceValue value={item} /></li>)}</ul>;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    if (!entries.length) return <span className="evidence-empty">Recorded empty object</span>;
    return <dl className="evidence-nested-attributes">{entries.map(([key, item]) =>
      <div key={key}><dt>{key.replaceAll("_", " ")}</dt><dd><EvidenceValue value={item} /></dd></div>)}</dl>;
  }
  return <span className="evidence-unavailable">Unsupported value</span>;
}

function EvidenceSnapshotDetails({ finding }: { finding: CaseFinding }) {
  const attachedAt = new Date(finding.attached_at);
  const timestamp = Number.isNaN(attachedAt.getTime()) ? "Timestamp unavailable" : dateTime.format(attachedAt);
  const attributes = Object.entries(finding.evidence ?? {});
  return <section className="case-evidence-detail" role="region" aria-label="Evidence snapshot details">
    <header><div><span className="eyebrow">Immutable evidence snapshot</span><h4>Evidence details</h4></div><span className="case-domain-pill">Original snapshot</span></header>
    <dl className="evidence-metadata">
      <div><dt>Evidence source</dt><dd>{text(finding.source, "Unavailable in this response")}</dd></div>
      <div><dt>Artifact index</dt><dd>{Number.isInteger(finding.artifact_index) ? finding.artifact_index : "Unavailable in this response"}</dd></div>
      <div><dt>Scan job ID</dt><dd className="mono">{text(finding.scan_job_id, "Unavailable in this response")}</dd></div>
      <div><dt>Attached at (PHT)</dt><dd>{timestamp}</dd></div>
    </dl>
    <div className="evidence-attributes-heading"><h5>Captured attributes</h5><p>Values are displayed from the stored snapshot; they are not re-collected or modified.</p></div>
    {attributes.length ? <dl className="evidence-attributes">{attributes.map(([key, value]) =>
      <div key={key}><dt>{key.replaceAll("_", " ")}</dt><dd><EvidenceValue value={value} /></dd></div>)}</dl>
      : <p className="evidence-empty">No evidence attributes were recorded in this original snapshot.</p>}
    <p className="evidence-availability-note">A null value means the attribute was missing in the original snapshot. Attributes not included in the snapshot are unavailable and cannot be inferred.</p>
  </section>;
}

export function CasesWorkspace({ token, showAlertControls = false }: { token: string; showAlertControls?: boolean }) {

  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [error, setError] = useState("");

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
    <div className="cases-heading"><div><div className="cases-breadcrumb">Operations <ChevronRight size={13} /> Alert Detection</div><h1>Alert Detection</h1><p>Review detected persistence activity, linked investigation cases, evidence, and scan executions.</p></div>
      </div>
    {error && <p className="api-error" role="alert">{error}</p>}


          <section className="cases-list-panel" aria-label="Investigation cases">
       <header className="cases-list-section-heading"><div><h2>Investigations</h2><p>Review detected alerts and manage their linked investigation cases.</p></div><button className="button primary" type="button" onClick={() => setCreating(true)}><Plus size={15} /> Create case</button></header>
     <div className="cases-metrics" aria-label="Investigation status summary">
       {[{ label: "Total investigations", value: Object.values(snapshot?.case_counts ?? {}).reduce((sum, n) => sum + n, 0), tone: "violet" },
         { label: "New", value: snapshot?.case_counts?.new ?? 0, tone: "blue" },
         { label: "In progress", value: snapshot?.case_counts?.in_progress ?? 0, tone: "amber" },
         { label: "Resolved", value: snapshot?.case_counts?.resolved ?? 0, tone: "green" }].map(item =>
         <section className="cases-metric" key={item.label}><span>{item.label}</span><strong className={item.tone}>{item.value.toLocaleString()}</strong></section>)}
     </div>
      <AlertsWorkspace token={token} embedded showAlertControls={showAlertControls} cases={snapshot?.cases ?? []} canManageCases={snapshot?.can_manage ?? false} onCaseStatusChange={(caseId, nextStatus) => setSnapshot(current => { if (!current) return current; const previous = current.cases.find(row => row.id === caseId)?.status; if (!previous || previous === nextStatus) return current; return { ...current, cases: current.cases.map(row => row.id === caseId ? { ...row, status: nextStatus } : row), case_counts: { ...current.case_counts, [previous]: Math.max(0, (current.case_counts[previous] ?? 0) - 1), [nextStatus]: (current.case_counts[nextStatus] ?? 0) + 1 } }; })} onOpenCase={(row, tab = "overview") => { setSelected(row); setTab(tab); setActiveFinding(undefined); }} />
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
        {tab === "issues" && <div className="case-detail-list"><h3>Issues &amp; linked evidence</h3>{findings.map(item => <button type="button" className="case-evidence-row" key={item.id} onClick={() => setActiveFinding(item)}><span><AlertTriangle size={16} />{text(item.source, "Evidence source")}</span><small>Artifact #{item.artifact_index} · {item.scan_job_id}</small><ChevronRight size={16} /></button>)}{!findings.length && !detailError && <p className="cases-empty">No issues or evidence have been linked to this case.</p>}{activeFinding && <EvidenceSnapshotDetails finding={activeFinding} />}</div>}
        {tab === "executions" && <div className="case-detail-list"><h3>Executions</h3>{executions.map(item => <button type="button" className="case-evidence-row" key={item.scan_job_id} onClick={() => setActiveFinding(item)}><span><Clock3 size={16} />Scan execution</span><small className="mono">{item.scan_job_id}</small><ChevronRight size={16} /></button>)}{!executions.length && !detailError && <p className="cases-empty">No scan executions are linked through case evidence.</p>}{activeFinding && <EvidenceSnapshotDetails finding={activeFinding} />}</div>}
      </section>
    </div>}
    {creating && <div className="case-detail-backdrop"><form className="case-create-dialog" role="dialog" aria-modal="true" aria-labelledby="case-create-title" onSubmit={createCase}><header><h2 id="case-create-title">Create case</h2><button className="case-icon-button" type="button" aria-label="Close" onClick={() => setCreating(false)}><X size={18} /></button></header><label>Case Name<input autoFocus required maxLength={200} value={title} onChange={event => setTitle(event.target.value)} placeholder="Enter case name" /></label><p>The current API supports saving the case name and status. Additional case metadata will remain unavailable until the backend schema is extended.</p><footer><button className="button" type="button" onClick={() => setCreating(false)}>Cancel</button><button className="button primary" type="submit" disabled={busy || !title.trim()}>{busy ? "Creating…" : "Create case"}</button></footer></form></div>}
  </main>;
}