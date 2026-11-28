"use client";
import { useEffect, useState } from "react";
import { readAPI } from "./api";
import { activityTime } from "./session-controls";
import { AlertFindings, type EvidenceSnapshot } from "./alert-findings";

type History = { total: number; page_size: number; observations: { scan_job_id: string; evaluated_at: string; finding_count: number; evidence: EvidenceSnapshot }[] };

export function SuppressedHistory({ token, alertId, navigate }: { token: string; alertId: string; navigate: () => void }) {
  const [offset, setOffset] = useState(0);
  const [retry, setRetry] = useState(0);
  const [loaded, setLoaded] = useState<{ key: string; data: History }>();
  const [error, setError] = useState("");
  const key = `${token}:${alertId}:${offset}:${retry}`;
  const data = loaded?.key === key ? loaded.data : undefined;
  useEffect(() => {
    const request = new AbortController(); setError("");
    readAPI<History>(`alerts/${alertId}/suppressed?offset=${offset}`, token, request.signal).then(result => {
      if (!request.signal.aborted) setLoaded({ key, data: result });
    }).catch(cause => { if (!request.signal.aborted) setError(cause.message); });
    return () => request.abort();
  }, [token, alertId, offset, retry, key]);
  return <section aria-label="Suppressed observations">
    <p>Read-only historical observations, separate from the original alert snapshot. Timestamps use Philippine Standard Time (Asia/Manila, PST, UTC+08:00).</p>
    {!data && !error && <p role="status">Loading suppressed observations…</p>}
    {error && <><p className="api-error" role="alert">{error}</p><button className="button" onClick={() => setRetry(value => value + 1)}>Retry suppressed history</button></>}
    {data && <>
      {!data.observations.length && <p role="status">No suppressed observations for this alert.</p>}
      {data.observations.map(row => <details className="suppressed-observation" key={row.scan_job_id}>
        <summary>Evaluated {activityTime(row.evaluated_at)} · {row.finding_count} findings · Scan #{row.scan_job_id.slice(0, 8)}</summary>
        <p className="mono indicator-value">Source scan: {row.scan_job_id}</p>
        <AlertFindings evidence={row.evidence} token={token} jobId={row.scan_job_id} navigate={navigate} />
      </details>)}
      <div className="pagination"><span>{data.observations.length ? offset + 1 : 0}–{offset + data.observations.length} of {data.total} observations</span><div className="heading-actions"><button className="button" disabled={!offset} onClick={() => setOffset(value => Math.max(0, value - 25))}>Previous observations</button><button className="button" disabled={offset + 25 >= data.total} onClick={() => setOffset(value => value + 25)}>Next observations</button></div></div>
    </>}
  </section>;
}
