"use client";

import { useState } from "react";
import { Search } from "lucide-react";
import { sourceNames, type Assessment, type Finding } from "./scan-data";
import { VirusTotalButton } from "./virustotal";

type HashArtifact = Finding & { source: string; collectorStatus: string; executable_hashes: string[] };
const pageSize = 10;

export function inventoryHashArtifacts(assessment: Assessment | null): HashArtifact[] {
  return Object.entries(assessment?.collectors ?? {}).flatMap(([source, collector]) => {
    if (!["collected", "partial"].includes(collector.status)) return [];
    return collector.assessments.flatMap(artifact => {
      const hashes = Array.isArray(artifact.executable_hashes) ? [...new Set(artifact.executable_hashes
        .filter(hash => typeof hash === "string" && /^[0-9a-f]{64}$/.test(hash)))] : [];
      return hashes.length && Number.isSafeInteger(artifact.artifact_index) && artifact.artifact_index >= 0 ?
        [{ ...artifact, source, collectorStatus: collector.status, executable_hashes: hashes }] : [];
    });
  });
}

export function InventoryHashes({ token, jobId, artifacts }: { token: string; jobId: string; artifacts: HashArtifact[] }) {
  const [query, setQuery] = useState("");
  const [source, setSource] = useState("");
  const [page, setPage] = useState(0);
  const terms = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const matching = artifacts.filter(artifact => (!source || artifact.source === source) && terms.every(term =>
    [artifact.path, sourceNames[artifact.source] ?? artifact.source, ...artifact.executable_hashes].join(" ").toLowerCase().includes(term)));
  const currentPage = Math.min(page, Math.max(0, Math.ceil(matching.length / pageSize) - 1));
  const offset = currentPage * pageSize;
  const shown = matching.slice(offset, offset + pageSize);
  const clear = () => { setQuery(""); setSource(""); setPage(0); };

  return <section aria-label="Collected executable hashes">
    <div className="finding-filters">
      <p className="inventory-hash-help">Reported executable hashes, including artifacts with no scored signals. Opening a report reads the cache; a new lookup is manual. Artifacts without a reported hash are omitted.</p>
      <label className="search"><Search size={16} /><input aria-label="Search executable hashes" placeholder="Search artifact, source, or SHA-256"
        value={query} maxLength={250} onChange={event => { setQuery(event.target.value); setPage(0); }} /></label>
      <div className="finding-filter-actions"><label className="filter"><select aria-label="Filter executable hashes by source" value={source}
        onChange={event => { setSource(event.target.value); setPage(0); }}><option value="">All sources</option>
        {Object.entries(sourceNames).map(([value, name]) => <option key={value} value={value}>{name}</option>)}</select></label>
        {(source || query) && <button type="button" className="button" onClick={clear}>Clear hash filters</button>}</div>
      <p className="finding-result-count" role="status">{matching.length} of {artifacts.length} artifacts with hashes</p>
    </div>
    <div className="detail-content inventory-hash-list">
      {!shown.length && <p className="detail-note" role="status">{artifacts.length ? "No executable hashes match these filters." :
        "No collected executable hashes are available. Check Coverage for missing or incomplete telemetry."}</p>}
      {shown.map(artifact => <article className="finding inventory-hash-item" key={`${artifact.source}-${artifact.artifact_index}`}
        aria-label={`${sourceNames[artifact.source] ?? artifact.source} · ${artifact.path} · artifact ${artifact.artifact_index}`}>
        <strong>{artifact.path}</strong>
        <p>{sourceNames[artifact.source] ?? artifact.source} · Artifact index {artifact.artifact_index}</p>
        <p>{artifact.score} points{artifact.score === 0 ? " · No scored signals" : ""} · {artifact.collectorStatus === "partial" ? "Partial collection" : "Collected"}</p>
        <ul aria-label="Reported SHA-256 values">{artifact.executable_hashes.map(hash => <li key={hash}><code className="mono inventory-hash-value">{hash}</code></li>)}</ul>
        <VirusTotalButton token={token} jobId={jobId} source={artifact.source} finding={artifact} />
      </article>)}
    </div>
    {matching.length > pageSize && <div className="inventory-hash-pagination"><span>{offset + 1}–{offset + shown.length} of {matching.length}</span>
      <div className="heading-actions"><button className="button" type="button" disabled={!currentPage} onClick={() => setPage(currentPage - 1)}>Previous hash artifacts</button>
        <button className="button" type="button" disabled={offset + pageSize >= matching.length} onClick={() => setPage(currentPage + 1)}>Next hash artifacts</button></div></div>}
  </section>;
}
