import { sourceNames, sourceScanHref, type Finding } from "./scan-data";
import { ShortcutEvidence } from "./shortcut-evidence";
import { VirusTotalButton } from "./virustotal";

export type EvidenceSnapshot = { findings: (Finding & { source: string })[]; scan_status: string; rules: { id: string; version: number; name: string }[] };

export function AlertFindings({ evidence, token, jobId, navigate }: { evidence: EvidenceSnapshot; token: string; jobId: string; navigate: () => void }) {
  return <>
    {evidence.scan_status === "partial" && <p className="api-error">Partial scan: some collection coverage is missing. Review the source scan.</p>}
    <div className="alert-evidence-list" aria-label="Supporting findings">{evidence.findings.map(finding => <article className="panel" key={`${finding.source}:${finding.artifact_index}`}>
      <div className="heading-actions"><span className={`severity ${finding.severity}`}>{finding.severity}</span><span>{finding.score} points</span></div>
      <h3>{finding.reasons.join(" · ")}</h3><p className="mono indicator-value">{finding.path}</p><p>{sourceNames[finding.source] ?? finding.source} · {finding.attack_technique ?? "No ATT&CK mapping"}</p>
      <ShortcutEvidence evidence={finding.shortcut} />
      <div className="heading-actions"><a className="button" href={sourceScanHref({ jobId, source: finding.source, artifactIndex: finding.artifact_index })} onClick={navigate}>Open source scan</a><VirusTotalButton token={token} jobId={jobId} source={finding.source} finding={finding} /></div>
    </article>)}</div>
    <details><summary>Detection rule versions at evaluation</summary>{evidence.rules.length ? <ul>{evidence.rules.map(rule => <li key={rule.id}>{rule.name} · version {rule.version}</li>)}</ul> : <p>Built-in detection signals and tenant IOC matching; no published custom rules were enabled.</p>}</details>
  </>;
}
