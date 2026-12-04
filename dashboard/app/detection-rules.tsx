"use client";
import { pstFormatter } from "./time";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { Download, FlaskConical, Plus, RefreshCw, Upload, X } from "lucide-react";
import { readAPI } from "./api";
import { notify } from "./toast";

const sources = { registry: "Startup Registry", scheduled_tasks: "Scheduled Tasks", services: "Windows Services", startup_folders: "Startup Folders" };
const fields = { command: "Command", path: "Artifact path" };
type Definition = { name: string; source: keyof typeof sources; field: keyof typeof fields; pattern: string; score: number };
type Rule = Definition & { id: string; revision: number; enabled: boolean; tested: boolean; draft_version: number; published_version: number | null };
type PublishedRule = Definition & { version: number; published_at: string | null };
type RuleList = { can_manage: boolean; rules: Rule[] };
type Sample = { path: string; command: string };
type TestResult = { rule: Rule; matched_indices: number[] };
type YAMLExport = { filename: string; yaml: string };
type RuleAction = { kind: "activation"; rule: Rule; enabled: boolean } | { kind: "delete"; rule: Rule } | { kind: "rollback"; rule: Rule; version: number };

const publishedDate = pstFormatter("en-SG", {
  day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit",
  timeZone: "Asia/Manila", timeZoneName: "short",
});

const blank: Definition = { name: "", source: "services", field: "command", pattern: "", score: 40 };
const sampleRows: Sample[] = [
  { path: "FixtureAgent", command: "C:\\Fixtures\\fixture-agent.exe" },
  { path: "FixtureUpdater", command: "C:\\Fixtures\\fixture-updater.exe" },
];

const yamlTemplate = `schema_version: 1
title: Fixture service command
platform: windows
conditions:
  source: services
  field: command
  contains: fixture-agent.exe
risk:
  base_score: 40
response:
  action: alert_only
`;

function RuleYAMLImport({ token, close, saved }: { token: string; close: () => void; saved: (rule: Rule) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const inFlight = useRef<AbortController | null>(null);
  const [text, setText] = useState(yamlTemplate);
  const [example, setExample] = useState<Definition>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const tooLarge = new TextEncoder().encode(text).length > 16 * 1024;

  useEffect(() => {
    if (dialog.current && !dialog.current.open) dialog.current.showModal();
    return () => inFlight.current?.abort();
  }, []);

  function replaceText(value: string) {
    setText(value); setExample(undefined); setError("");
  }

  async function loadFile(file: File) {
    setExample(undefined); setError("");
    if (file.size > 16 * 1024) { setError("Rule YAML exceeds the 16 KiB limit."); return; }
    setBusy(true);
    try { replaceText(await file.text()); }
    catch { setError("The YAML file could not be read."); }
    finally { setBusy(false); }
  }

  async function submit(importDraft: boolean) {
    if (busy || tooLarge || !text.trim() || (importDraft && !example)) return;
    const request = new AbortController();
    inFlight.current = request;
    setBusy(true); setError("");
    if (!importDraft) setExample(undefined);
    try {
      if (importDraft) {
        const rule = await readAPI<Rule>("detection-rules/import", token, request.signal, "POST", { yaml: text });
        if (!request.signal.aborted) saved(rule);
      } else {
        const definition = await readAPI<Definition>("detection-rules/import/validate", token, request.signal, "POST", { yaml: text });
        if (!request.signal.aborted) setExample(definition);
      }
    } catch (cause) {
      if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Rule YAML could not be processed.");
    } finally {
      if (!request.signal.aborted) setBusy(false);
    }
  }

  return <dialog className="rule-yaml-dialog" ref={dialog} aria-labelledby="rule-yaml-title" onClose={close} onCancel={event => {
    if (busy) event.preventDefault();
  }}>
    <div className="dialog-title"><div><h2 id="rule-yaml-title">Import rule YAML</h2><p>Validate a Windows rule, then import it as a draft.</p></div>
      <button className="button icon-button" type="button" aria-label="Close" disabled={busy} onClick={() => dialog.current?.close()}><X size={17} /></button></div>
    <form onSubmit={event => { event.preventDefault(); void submit(false); }}>
      <label htmlFor="rule-yaml-file">YAML file</label>
      <input id="rule-yaml-file" type="file" accept=".yaml,.yml,text/yaml,application/yaml" disabled={busy}
        onChange={event => { if (event.target.files?.[0]) void loadFile(event.target.files[0]); }} />
      <label htmlFor="rule-yaml-text">YAML document</label>
      <textarea id="rule-yaml-text" className="mono" rows={12} spellCheck={false} value={text} disabled={busy}
        onChange={event => replaceText(event.target.value)} />
      {(error || tooLarge) && <p className="api-error" role="alert">{error || "Rule YAML exceeds the 16 KiB limit."}</p>}
      {example && <p className="action-notice" role="status"><strong>{example.name}</strong> · {sources[example.source]} · {fields[example.field]} contains {example.pattern} · {example.score} pts</p>}
      <div className="action-footer">
        <button className="button" type="submit" disabled={busy || tooLarge || !text.trim()}>Validate YAML</button>
        <button className="button primary" type="button" disabled={busy || !example || tooLarge} onClick={() => void submit(true)}>Import draft</button>
      </div>
    </form>
  </dialog>;
}

function RuleState({ rule }: { rule: Rule }) {
  return <span className={`badge ${rule.enabled ? "green" : rule.tested ? "blue" : "neutral"}`}><span />
    {rule.enabled ? `Active v${rule.published_version}` : rule.published_version !== null ? "Disabled" : rule.tested ? "Tested draft" : "Draft"}</span>;
}

function RuleHistory({ rule, token, exportVersion, rollbackVersion, exporting }: {
  rule: Rule; token: string; exportVersion?: (version: number) => void; rollbackVersion?: (version: number) => void; exporting: boolean;
}) {
  const [versions, setVersions] = useState<PublishedRule[]>([]);
  const [cursor, setCursor] = useState<number | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    const controller = new AbortController();
    const query = cursor === null ? "" : `?before=${cursor}`;
    readAPI<PublishedRule[]>(`detection-rules/${rule.id}/versions${query}`, token, controller.signal)
      .then(items => {
        if (controller.signal.aborted) return;
        setVersions(previous => cursor === null ? items : [...previous, ...items]);
        setHasMore(items.length === 25);
      }).catch(cause => { if (!controller.signal.aborted) setError(cause.message); })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [rule.id, token, cursor]);
  return <section className="rule-history section-note" aria-label="Rule version history">
    <h2>Published versions · {rule.name}</h2>
    {loading && <p role="status">Loading versions…</p>}
    {error && <p role="alert">{error}</p>}
    {!versions.length && !loading && !error && <p>No versions published yet.</p>}
    {!!versions.length && <div className="table-scroll"><table><thead><tr><th>Version</th><th>Definition</th><th>Points</th><th>Published</th>
      {exportVersion && <th>Export</th>}{rollbackVersion && <th>Restore</th>}</tr></thead>
      <tbody>{versions.map(version => <tr key={version.version}>
        <td>v{version.version}{version.version === rule.published_version && rule.enabled ? " · Active" : ""}</td>
        <td className="rule-condition"><strong>{version.name}</strong><br />{sources[version.source]} · {fields[version.field]} contains <code>{version.pattern}</code></td>
        <td>{version.score}</td><td>{version.published_at ? publishedDate.format(new Date(version.published_at)) : "Date unavailable"}</td>
        {exportVersion && <td><button className="button" type="button" disabled={exporting}
          onClick={() => exportVersion(version.version)}><Download size={15} />Export v{version.version}</button></td>}{rollbackVersion && <td><button className="button" type="button" disabled={exporting || (rule.enabled && rule.published_version === version.version)} onClick={() => rollbackVersion(version.version)}>Restore v{version.version}</button></td>}
      </tr>)}</tbody></table></div>}
    {hasMore && <button className="button" type="button" disabled={loading} onClick={() => {
      setError(""); setLoading(true); setCursor(versions[versions.length - 1].version);
    }}>Load older versions</button>}
  </section>;
}
function RuleActionDialog({ action, busy, close, confirm }: {
  action: RuleAction; busy: boolean; close: () => void; confirm: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const title = action.kind === "delete" ? "Delete rule" : action.kind === "rollback" ? "Restore published version" : action.enabled ? "Enable rule" : "Disable rule";
  const description = action.kind === "delete"
    ? `Delete “${action.rule.name}”? This permanently removes the rule and its published version history. Existing scan evidence snapshots remain unchanged.`
    : action.kind === "rollback"
      ? `Restore published v${action.version} for “${action.rule.name}”? This immediately changes live scoring. The draft and remaining history will be preserved.`
      : action.enabled
        ? `Enable “${action.rule.name}” for future scan assessments? This publishes the tested draft when a newer draft exists.`
        : `Disable “${action.rule.name}”? Future scan assessments will stop applying this rule. Existing evidence snapshots remain unchanged.`;
  const confirmLabel = action.kind === "delete" ? "Delete permanently" : action.kind === "rollback" ? "Restore version" : action.enabled ? "Confirm enable" : "Confirm disable";
  useEffect(() => {
    const element = dialog.current;
    if (element && !element.open) element.showModal();
    return () => { if (element?.open) element.close(); };
  }, []);
  return <dialog ref={dialog} className="rule-confirm-dialog" aria-labelledby="rule-action-title" onCancel={event => {
    event.preventDefault();
    if (!busy) close();
  }}>
    <div className="dialog-title"><div><h2 id="rule-action-title">{title}</h2><p>{description}</p></div></div>
    <div className="action-footer">
      <button className="button" type="button" disabled={busy} onClick={close}>Cancel</button>
      <button className={`button ${action.kind === "delete" ? "danger" : action.kind === "activation" && action.enabled ? "primary" : ""}`}
        type="button" disabled={busy} onClick={confirm}>{busy ? "Processing…" : confirmLabel}</button>
    </div>
  </dialog>;
}


export function DetectionRules({ token }: { token: string }) {
  const [data, setData] = useState<RuleList>();
  const [selected, setSelected] = useState<Rule | null>(null);
  const [historyId, setHistoryId] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [importing, setImporting] = useState(false);
  const [draft, setDraft] = useState<Definition>(blank);
  const [samples, setSamples] = useState(sampleRows);
  const [matches, setMatches] = useState<number[] | null>(null);
  const [loadError, setLoadError] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [pendingAction, setPendingAction] = useState<RuleAction | null>(null);
  const editorDialog = useRef<HTMLDialogElement>(null);
  const [loading, setLoading] = useState(Boolean(token));
  const [refresh, setRefresh] = useState(0);
  const [exporting, setExporting] = useState(false);
  const [exportFeedback, setExportFeedback] = useState<{ status: "success" | "error"; message: string }>();
  const exportRequest = useRef<AbortController | null>(null);

  useEffect(() => () => exportRequest.current?.abort(), []);

  useEffect(() => {
    const element = editorDialog.current;
    if (editing && element && !element.open) element.showModal();
    else if (!editing && element?.open) element.close();
  }, [editing]);

  useEffect(() => {
    if (!token) return;
    const controller = new AbortController();
    readAPI<RuleList>("detection-rules", token, controller.signal).then(result => {
      if (!controller.signal.aborted) { setData(result); setLoadError(""); }
    }).catch(cause => {
      if (!controller.signal.aborted) setLoadError(cause instanceof Error ? cause.message : "Could not load rules.");
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [token, refresh]);

  function open(rule: Rule | null) {
    setSelected(rule);
    setDraft(rule ? { name: rule.name, source: rule.source, field: rule.field, pattern: rule.pattern, score: rule.score } : blank);
    setEditing(true); setSamples(sampleRows); setMatches(null); setError("");
  }

  function updateRule(rule: Rule) {
    setSelected(rule);
    setDraft({ name: rule.name, source: rule.source, field: rule.field, pattern: rule.pattern, score: rule.score });
    setData(current => current && { ...current, rules: [...current.rules.filter(entry => entry.id !== rule.id), rule]
      .sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id)) });
  }

  async function perform(action: () => Promise<void>): Promise<boolean> {
    setBusy(true); setError("");
    try { await action(); return true; }
    catch (cause) {
      const message = cause instanceof Error ? cause.message : "The rule action could not be completed.";
      setError(message); notify(message, "error"); return false;
    } finally { setBusy(false); }
  }

  async function downloadYAML(rule: Rule, version?: number) {
    const controller = new AbortController();
    exportRequest.current = controller;
    setExporting(true); setExportFeedback(undefined);
    try {
      const query = version === undefined ? `revision=${rule.revision}` : `version=${version}`;
      const data = await readAPI<YAMLExport>(`detection-rules/${encodeURIComponent(rule.id)}/export?${query}`, token, controller.signal);
      if (controller.signal.aborted) return;
      const url = URL.createObjectURL(new Blob([data.yaml], { type: "application/yaml;charset=utf-8" }));
      const link = document.createElement("a");
      link.href = url; link.download = data.filename;
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      const label = version === undefined ? `Draft v${rule.draft_version}` : `Published v${version}`;
      setExportFeedback({ status: "success", message: `${label} YAML sent to your browser for download.` });
    } catch (cause) {
      if (!controller.signal.aborted) setExportFeedback({ status: "error", message: cause instanceof Error ? cause.message : "Could not export YAML." });
    } finally {
      if (!controller.signal.aborted) setExporting(false);
    }
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (matches === null || (selected && !dirty)) return;
    await perform(async () => {
      const payload = { ...draft, samples };
      const rule = await readAPI<Rule>(selected ? `detection-rules/${selected.id}` : "detection-rules", token,
        AbortSignal.timeout(10000), selected ? "PUT" : "POST", selected ? { ...payload, revision: selected.revision } : payload);
      updateRule(rule); setMatches(null); setEditing(false); setSelected(null);
      notify(rule.tested ? "Rule draft saved and tested." : "Rule draft saved. No sample matched; it remains disabled until a matching test passes.", rule.tested ? "success" : "info");
    });
  }

  async function testDraft() {
    if (!draft.name.trim() || !draft.pattern.trim() || !Number.isInteger(draft.score) || draft.score < 1 || draft.score > 100) {
      const message = "Complete the rule name, match text, and a whole-number score from 1 to 100 before testing.";
      setError(message); notify(message, "error"); return;
    }
    await perform(async () => {
      let matchedIndices: number[];
      if (selected && !dirty) {
        const result = await readAPI<TestResult>(`detection-rules/${selected.id}/test`, token, AbortSignal.timeout(10000), "POST", { revision: selected.revision, samples });
        updateRule(result.rule); matchedIndices = result.matched_indices;
      } else {
        const result = await readAPI<{ matched_indices: number[] }>("detection-rules/test", token, AbortSignal.timeout(10000), "POST", { ...draft, samples });
        matchedIndices = result.matched_indices;
      }
      setMatches(matchedIndices);
      const message = `${matchedIndices.length} of ${samples.length} samples matched.${matchedIndices.length ? ` Each match adds ${draft.score} points.` : " A matching sample is required before enabling this rule."}`;
      notify(message, matchedIndices.length ? "success" : "info");
    });
  }

  async function confirmPendingAction() {
    if (!pendingAction) return;
    const action = pendingAction;
    const succeeded = await perform(async () => {
      if (action.kind === "activation") {
        const rule = await readAPI<Rule>(`detection-rules/${action.rule.id}/activation`, token, AbortSignal.timeout(10000),
          "PUT", { revision: action.rule.revision, enabled: action.enabled });
        updateRule(rule);
        notify(rule.enabled ? `Rule enabled. Version ${rule.published_version} is active for future scan assessments.` : "Rule disabled.", "success");
      } else if (action.kind === "rollback") {
        const updated = await readAPI<Rule>(`detection-rules/${action.rule.id}/rollback`, token, AbortSignal.timeout(10000),
          "POST", { revision: action.rule.revision, version: action.version });
        updateRule(updated); setRefresh(value => value + 1);
        notify(`Published v${action.version} restored and active. Existing history preserved.`, "success");
      } else {
        await readAPI<{ deleted: boolean }>(`detection-rules/${action.rule.id}?revision=${action.rule.revision}`, token, AbortSignal.timeout(10000), "DELETE");
        setData(current => current && { ...current, rules: current.rules.filter(rule => rule.id !== action.rule.id) });
        setHistoryId(current => current === action.rule.id ? null : current);
        setSelected(current => current?.id === action.rule.id ? null : current);
        notify("Rule deleted.", "success");
      }
    });
    if (succeeded) setPendingAction(null);
  }

  async function rollbackVersion(rule: Rule, version: number) {
    setPendingAction({ kind: "rollback", rule, version });
  }

  if (!token) return <p className="panel section-note rules-panel">Connect the API to view your tenant’s custom rules.</p>;
  const dirty = Boolean(selected && (Object.keys(draft) as (keyof Definition)[]).some(field => draft[field] !== selected[field]));
  const locked = busy || loading;
  const historyRule = data?.rules.find(rule => rule.id === historyId);
  const hasDraft = selected && selected.draft_version !== selected.published_version;
  const feedback = error && <p className="api-error rules-message" role="alert">{error}</p>;

  return <section className="panel rules-panel" aria-labelledby="custom-rules-title">
    <div className="table-heading"><h2 id="custom-rules-title">Custom rules</h2><div className="heading-actions">
      <button className="button" type="button" disabled={locked} onClick={() => { setLoading(true); setRefresh(value => value + 1); }}><RefreshCw size={15} />Refresh rules</button>
      {data?.can_manage && <button className="button" type="button" disabled={locked} onClick={() => setImporting(true)}><Upload size={15} />Import YAML</button>}
      {data?.can_manage && <button className="button primary" type="button" disabled={locked} onClick={() => open(null)}><Plus size={16} />New rule</button>}
    </div></div>
    {loadError && <p className="api-error rules-message" role="alert">{loadError}</p>}
    {exporting && <p className="rules-message" role="status">Preparing YAML…</p>}
    {exportFeedback && <p className={`rules-message ${exportFeedback.status === "error" ? "api-error" : "action-notice"}`}
      role={exportFeedback.status === "error" ? "alert" : "status"}>{exportFeedback.message}</p>}
    {!data && !loadError && <p className="section-note" role="status">Loading rules…</p>}
    {data?.rules.length === 0 && <p className="section-note">No custom rules yet.</p>}
    {!!data?.rules.length && <div className="table-scroll"><table><thead><tr><th>Rule</th><th>Source</th><th>Match condition</th><th>Points</th><th>Status</th>
      <th aria-label="Rule actions" /></tr></thead><tbody>{data.rules.map(rule => <tr key={rule.id} className={selected?.id === rule.id ? "selected" : ""}>
      <td><strong>{rule.name}</strong></td><td>{sources[rule.source]}</td><td className="rule-condition">{fields[rule.field]} contains <code>{rule.pattern}</code></td>
      <td>{rule.score}</td><td><RuleState rule={rule} />{rule.published_version !== null && rule.published_version !== rule.draft_version && <div>Draft v{rule.draft_version}</div>}</td>
       <td><div className="rule-controls">
         {data.can_manage && (rule.enabled
           ? <button type="button" className="button" disabled={locked} aria-label={`Disable ${rule.name}`} onClick={() => setPendingAction({ kind: "activation", rule, enabled: false })}>Disable</button>
           : <button type="button" className="button" disabled={locked || !rule.tested} title={!rule.tested ? "Test this rule with a matching sample before enabling it" : undefined} aria-label={`Enable ${rule.name}`} onClick={() => setPendingAction({ kind: "activation", rule, enabled: true })}>Enable</button>)}
         {data.can_manage && <button type="button" className="button" disabled={locked} aria-label={`Edit ${rule.name}`} onClick={() => open(rule)}>Edit</button>}
         {data.can_manage && <button type="button" className="button danger" disabled={locked || rule.enabled} title={rule.enabled ? "Disable the rule before deleting it" : undefined} aria-label={`Delete ${rule.name}`} onClick={() => setPendingAction({ kind: "delete", rule })}>Delete</button>}
         {data.can_manage && <button type="button" className="button" disabled={locked || exporting} aria-label={`Export saved draft of ${rule.name}`} onClick={() => void downloadYAML(rule)}><Download size={15} />Export draft</button>}
         <button type="button" className="button" aria-expanded={historyId === rule.id} aria-label={`Version history for ${rule.name}`} onClick={() => setHistoryId(historyId === rule.id ? null : rule.id)}>History</button>
       </div></td>
    </tr>)}</tbody></table></div>}
    {!editing && feedback}
    {historyRule && <RuleHistory key={`${historyRule.id}-${historyRule.published_version}-${refresh}`} rule={historyRule} token={token}
      exporting={locked || exporting} exportVersion={data?.can_manage ? version => void downloadYAML(historyRule, version) : undefined} rollbackVersion={data?.can_manage ? version => void rollbackVersion(historyRule, version) : undefined} />}
    {importing && <RuleYAMLImport token={token} close={() => setImporting(false)} saved={rule => {
       setImporting(false); open(rule); updateRule(rule); notify("YAML imported as a draft. Test the saved draft before enabling it.", "info");
    }} />}
     {editing && data?.can_manage && <dialog ref={editorDialog} className="rule-editor-dialog" aria-labelledby="rule-editor-title" onCancel={event => {
       event.preventDefault(); if (!busy) { setEditing(false); setSelected(null); }
     }}>
       <div className="dialog-title"><div><h2 id="rule-editor-title">{selected ? "Edit rule" : "New rule"}</h2>
         <p>Define the detection condition, test it against sample inventory, then save the draft.</p></div>
         <button className="button icon-button" type="button" aria-label="Close rule editor" disabled={busy} onClick={() => { setEditing(false); setSelected(null); }}><X size={17} /></button></div>
       {error && <p className="api-error" role="alert">{error}</p>}
       <form id="rule-editor-form" className="rule-editor-form" onSubmit={save}>
         <fieldset className="rule-form rule-definition" disabled={locked} aria-label="Rule definition">
           <label>Rule name<input required maxLength={100} value={draft.name} onChange={event => { setDraft({ ...draft, name: event.target.value }); setMatches(null); }} /></label>
           <label>Source<select value={draft.source} onChange={event => { setDraft({ ...draft, source: event.target.value as Definition["source"] }); setMatches(null); }}>
             {Object.entries(sources).map(([key, name]) => <option key={key} value={key}>{name}</option>)}
           </select></label>
           <label>Match field<select value={draft.field} onChange={event => { setDraft({ ...draft, field: event.target.value as Definition["field"] }); setMatches(null); }}>
             {Object.entries(fields).map(([key, name]) => <option key={key} value={key}>{name}</option>)}
           </select></label>
           <label>Contains text<input required maxLength={256} placeholder="fixture-agent.exe" value={draft.pattern} onChange={event => { setDraft({ ...draft, pattern: event.target.value }); setMatches(null); }} /></label>
           <label>Points<input type="number" required min={1} max={100} step={1} value={Number.isNaN(draft.score) ? "" : draft.score} onChange={event => { setDraft({ ...draft, score: event.target.valueAsNumber }); setMatches(null); }} /></label>
         </fieldset>
       </form>
       <section className="rule-test" aria-label="Test rule samples">
         <h3>Test on sample inventory</h3>
         <p>Matching is case-insensitive. Test the condition before saving. A matching sample is required before enabling the rule.</p>
         {samples.map((sample, index) => <fieldset className="rule-form rule-sample" key={index} disabled={locked}>
           <legend>Sample {index + 1}{matches !== null && <span className={`badge ${matches.includes(index) ? "green" : "neutral"}`}>{matches.includes(index) ? "Match" : "No match"}</span>}</legend>
           <label>Artifact path<input maxLength={2048} value={sample.path} onChange={event => { setMatches(null); setSamples(current => current.map((item, key) => key === index ? { ...item, path: event.target.value } : item)); }} /></label>
           <label>Command<input maxLength={4096} value={sample.command} onChange={event => { setMatches(null); setSamples(current => current.map((item, key) => key === index ? { ...item, command: event.target.value } : item)); }} /></label>
         </fieldset>)}
         {matches !== null && <p className="rule-test-result" role="status">{matches.length} of {samples.length} samples matched.{matches.length > 0 ? ` Each match adds ${draft.score} points.` : " No sample matched; this draft cannot be enabled yet."}</p>}
       </section>
       {selected?.enabled && (dirty || hasDraft) && <p className="rule-form-note">Published v{selected.published_version} stays active until the tested draft is published.</p>}
       <div className="action-footer rule-editor-actions">
         <button className="button" type="button" disabled={locked} onClick={() => void testDraft()}><FlaskConical size={15} />Test Rule</button>
         <button className="button primary" type="submit" form="rule-editor-form" disabled={locked || matches === null || Boolean(selected && !dirty)}>Save draft</button>
       </div>
        </dialog>}
        {pendingAction && <RuleActionDialog action={pendingAction} busy={busy} close={() => setPendingAction(null)} confirm={() => void confirmPendingAction()} />}
   </section>;
 }
