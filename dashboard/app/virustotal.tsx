"use client";
import { pstFormatter } from "./time";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { readAPI } from "./api";
import { useToastNotice } from "./toast";
import type { Finding } from "./scan-data";

type Configuration = { configured: boolean; enabled: boolean; revision: number; can_manage: boolean;
  can_lookup: boolean; secret_storage_ready: boolean; last_test_at: string | null; last_test_status: string | null; synthetic?: boolean };
type Reputation = { sha256: string; status: "found" | "not_found" | "not_cached"; enabled: boolean; can_lookup: boolean;
  stale: boolean; checked_at: string | null; expires_at: string | null; synthetic?: boolean;
  report: { stats: Record<string, number>; last_analysis_date: number | null; reputation: number | null } | null };
const time = pstFormatter("en-SG", { dateStyle: "medium", timeStyle: "long", timeZone: "Asia/Manila" });
const timestamp = (value: string) => time.format(new Date(value));
const message = (cause: unknown) => cause instanceof Error ? cause.message : "The integration request failed.";

export function VirusTotalIntegration({ token }: { token: string }) {
  const [data, setData] = useState<Configuration>();
  const [enabled, setEnabled] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useToastNotice();
  const [busy, setBusy] = useState(false);
  const [reload, setReload] = useState(0);
  const submission = useRef<AbortController | null>(null);
  useEffect(() => {
    const request = new AbortController();
    setData(undefined); setError("");
    readAPI<Configuration>("integrations/virustotal", token, request.signal).then(result => {
      if (!request.signal.aborted) { setData(result); setEnabled(result.enabled); }
    }).catch(cause => { if (!request.signal.aborted) setError(message(cause)); });
    return () => { request.abort(); submission.current?.abort(); };
  }, [token, reload]);

  async function change(method: string, body: Record<string, unknown>, success: string, path = "integrations/virustotal") {
    if (busy) return;
    const request = new AbortController(); submission.current = request;
    setBusy(true); setError(""); setNotice("");
    try {
      const result = await readAPI<Configuration>(path, token, request.signal, method, body);
      if (!request.signal.aborted) { setData(result); setEnabled(result.enabled); setNotice(success); }
    } catch (cause) { if (!request.signal.aborted) setError(message(cause)); }
    finally { if (!request.signal.aborted) setBusy(false); }
  }
  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!data || busy) return;
    const form = event.currentTarget;
    const key = new FormData(form).get("virustotal_key")?.toString() ?? "";
    form.reset();
    void change("PUT", { revision: data.revision, enabled, ...(key && { api_key: key }) }, "VirusTotal settings saved. Use Test connection to verify access.");
  }
  return <section className="panel integration-panel" aria-labelledby="virustotal-title">
    <div className="integration-heading"><div><h2 id="virustotal-title">VirusTotal</h2>
      <p>Integrated · Manual reputation lookup for collected executable SHA-256 hashes.</p></div>
      {data && <span className="badge neutral">{data.configured ? data.enabled ? "Enabled" : "Disabled" : "Not configured"}</span>}</div>
    <p>Only the hash is sent to VirusTotal when a lookup is requested. No files are uploaded. Reports provide context and do not change detection scores or saved alert evidence.</p>
    <p>Use a key and license permitted for your organization. The public API is restricted to non-commercial use and has a four-requests-per-minute limit. <a href="https://docs.virustotal.com/docs/difference-public-private" target="_blank" rel="noreferrer">Review VirusTotal API terms</a>.</p>
    {!data && !error && <p role="status">Loading VirusTotal settings...</p>}
    {error && <p className="api-error" role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {data && <>
      {data.synthetic && <p role="status">Synthetic test data · No provider requests are made in this workspace.</p>}
      <p>Connection check: {data.last_test_status === "connected" ? "Verified" : data.last_test_status?.replaceAll("_", " ") ?? "Not tested"}
        {data.last_test_at ? ` · ${timestamp(data.last_test_at)}` : ""}</p>
      {data.can_manage ? <>
        {!data.secret_storage_ready && <p role="status">Backend secret storage is unavailable. Configure PERSISTGUARD_INTEGRATION_KEY_FILE on the backend before saving a key.</p>}
        <form className="api-connection-form" onSubmit={save}>
          <label htmlFor="virustotal-key">VirusTotal API key</label>
          <input id="virustotal-key" name="virustotal_key" type="password" autoComplete="off" minLength={16} maxLength={256}
            disabled={busy || !data.secret_storage_ready} aria-describedby="virustotal-key-help" />
          <p id="virustotal-key-help">Stored encrypted by the backend. Leave blank to keep the saved key. The saved key is never returned to this browser.</p>
          <label className="vt-enable"><input type="checkbox" checked={enabled} disabled={busy} onChange={event => setEnabled(event.target.checked)} />Enable manual VirusTotal lookups</label>
          <div className="heading-actions">
            <button type="submit" className="button primary" disabled={busy || (!data.configured && !data.secret_storage_ready)}>Save VirusTotal settings</button>
            <button className="button" type="button" disabled={busy || !data.configured || !data.enabled} onClick={() => void change("POST", { revision: data.revision }, "VirusTotal connection verified. The check uses a known hash and never uploads a file.", "integrations/virustotal/test")}>Test connection</button>
            {data.configured && <button className="button" type="button" disabled={busy} onClick={() => {
              if (window.confirm("Remove the saved VirusTotal key and disable future lookups? Cached reports remain available.")) void change("DELETE", { revision: data.revision }, "VirusTotal key removed. Cached reports remain available.");
            }}>Remove VirusTotal key</button>}
          </div>
        </form>
      </> : <p>{data.can_lookup ? "An administrator manages this connector. You can request lookups from findings with collected hashes." : "Viewer access: you can read cached reports. An administrator manages this connector and Admin or Analyst requests new lookups."}</p>}
    </>}
    <button className="button" type="button" disabled={busy} onClick={() => { setNotice(""); setReload(value => value + 1); }}>Refresh VirusTotal settings</button>
    {busy && <p role="status">Updating VirusTotal integration...</p>}
  </section>;
}

export function VirusTotalButton({ token, jobId, source, finding }: { token: string; jobId: string; source: string; finding: Finding }) {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const hashes = (finding.executable_hashes ?? []).filter(value => /^[0-9a-f]{64}$/.test(value));
  if (!token || !hashes.length) return null;
  return <><button ref={trigger} type="button" className="button attach-finding-button" onClick={() => setOpen(true)}>VirusTotal report</button>
    {open && createPortal(<VirusTotalDialog token={token} jobId={jobId} source={source} artifactIndex={finding.artifact_index} hashes={hashes} close={() => { setOpen(false); trigger.current?.focus(); }} />, document.body)}</>;
}

function VirusTotalDialog({ token, jobId, source, artifactIndex, hashes, close }: {
  token: string; jobId: string; source: string; artifactIndex: number; hashes: string[]; close: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const submission = useRef<AbortController | null>(null);
  const [sha256, setHash] = useState(hashes[0]);
  const [data, setData] = useState<Reputation>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [reload, setReload] = useState(0);
  const path = `scan-jobs/${encodeURIComponent(jobId)}/virustotal`;
  useEffect(() => {
    if (dialog.current && !dialog.current.open) dialog.current.showModal();
    return () => submission.current?.abort();
  }, []);
  useEffect(() => {
    const request = new AbortController();
    setData(undefined); setError("");
    const query = new URLSearchParams({ source, artifact_index: String(artifactIndex), sha256 });
    readAPI<Reputation>(`${path}?${query}`, token, request.signal).then(result => {
      if (!request.signal.aborted) setData(result);
    }).catch(cause => { if (!request.signal.aborted) setError(message(cause)); });
    return () => request.abort();
  }, [token, path, source, artifactIndex, sha256, reload]);
  async function lookup() {
    if (busy) return;
    const request = new AbortController(); submission.current = request;
    setBusy(true); setError("");
    try {
      const result = await readAPI<Reputation>(path, token, request.signal, "POST", { source, artifact_index: artifactIndex, sha256 });
      if (!request.signal.aborted) setData(result);
    } catch (cause) { if (!request.signal.aborted) setError(message(cause)); }
    finally { if (!request.signal.aborted) setBusy(false); }
  }
  return <dialog ref={dialog} className="case-dialog vt-dialog" onCancel={event => { event.stopPropagation(); event.preventDefault(); dialog.current?.close(); }} onClose={event => { event.stopPropagation(); close(); }} aria-labelledby="vt-report-title">
    <div className="dialog-title"><h2 id="vt-report-title">VirusTotal reputation report</h2><button className="button" type="button" aria-label="Close VirusTotal report" onClick={() => dialog.current?.close()}><X size={18} /></button></div>
    <p>Integrated reputation context for a collected executable hash. Hash-only lookup; no file upload. Detection scores and saved alert evidence stay unchanged.</p>
    <label htmlFor="vt-hash">Collected SHA-256</label>
    {hashes.length > 1 ? <select id="vt-hash" value={sha256} disabled={busy} onChange={event => setHash(event.target.value)}>{hashes.map(hash => <option key={hash}>{hash}</option>)}</select> : <p id="vt-hash" className="mono vt-hash">{sha256}</p>}
    {error && <p role="alert" className="api-error">{error}</p>}
    {!data && !error && <p role="status">Loading cached report...</p>}
    {data && <>
      {data.synthetic && <p role="status">Synthetic test report · No VirusTotal request was made.</p>}
      <p role="status">{data.status === "not_cached" ? "No cached report. Request a lookup to contact VirusTotal." : data.status === "not_found" ? "VirusTotal has no report for this hash. This does not establish that the file is safe." : "Cached VirusTotal report"}</p>
      {data.stale && <p className="api-error" role="status">Stale report: the cache has expired. A new manual lookup is required to refresh it.</p>}
      {data.checked_at && <p>Checked {timestamp(data.checked_at)} · Expires {timestamp(data.expires_at!)}</p>}
      {data.report && <><dl className="vt-stats">{Object.entries(data.report.stats).map(([name, count]) => <div key={name}><dt>{name.replaceAll("-", " ")}</dt><dd>{count}</dd></div>)}</dl>
        <p>Provider analysis: {data.report.last_analysis_date !== null ? timestamp(new Date(data.report.last_analysis_date * 1000).toISOString()) : "Unavailable"}</p>
        <p>Community reputation: {data.report.reputation ?? "Unavailable"}. Engine counts and reputation are context, not a PersistGuard malware verdict.</p>
        <a href={`https://www.virustotal.com/gui/file/${sha256}`} target="_blank" rel="noreferrer">Open this hash on VirusTotal</a></>}
      {!data.enabled && <p>An administrator must enable VirusTotal in API Integration before requesting a new lookup.</p>}
      {!data.can_lookup && <p>Viewer access: cached reports only. Ask an Admin or Analyst for a new lookup.</p>}
      <div className="heading-actions">{data.can_lookup && <button className="button primary" type="button" disabled={busy || !data.enabled} onClick={() => void lookup()}>Look up hash</button>}</div>
    </>}
    <button className="button" type="button" disabled={busy} onClick={() => setReload(value => value + 1)}>Reload cached report</button>
    {busy && <p role="status">Looking up hash on VirusTotal...</p>}
  </dialog>;
}
