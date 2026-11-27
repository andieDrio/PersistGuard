import type { ShortcutEvidence as Evidence } from "./scan-data";

export function ShortcutEvidence({ evidence }: { evidence?: Evidence }) {
  if (!evidence) return null;
  return <section className="shortcut-evidence" aria-label="Stored shortcut evidence">
    <strong>Stored shortcut evidence</strong>
    <dl>
      <div><dt>Parse status</dt><dd>{evidence.status}</dd></div>
      {evidence.target_path && <div><dt>Target (stored)</dt><dd>{evidence.target_path}</dd></div>}
      {evidence.target_source && <div><dt>Target source</dt><dd>{evidence.target_source === "link_info" ? "Shell Link LinkInfo" : evidence.target_source}</dd></div>}
      {evidence.arguments && <div><dt>Arguments (stored)</dt><dd>{evidence.arguments}</dd></div>}
      {evidence.working_directory && <div><dt>Working directory (stored)</dt><dd>{evidence.working_directory}</dd></div>}
      {evidence.relative_path && <div><dt>Relative path (unresolved)</dt><dd>{evidence.relative_path}</dd></div>}
      {evidence.environment_target && <>
        <div><dt>Environment target (unresolved)</dt><dd>{evidence.environment_target}</dd></div>
        <div><dt>Environment source</dt><dd>Shell Link EnvironmentVariableDataBlock</dd></div>
      </>}
      {evidence.network_share && <div><dt>Network share (stored)</dt><dd>{evidence.network_share}</dd></div>}
      {evidence.network_device && <div><dt>Mapped device (stored)</dt><dd>{evidence.network_device}</dd></div>}
      {evidence.network_path_suffix && <div><dt>Network path suffix (stored)</dt><dd>{evidence.network_path_suffix}</dd></div>}
      {evidence.network_share && <div><dt>Network source</dt><dd>Shell Link CommonNetworkRelativeLink / LinkInfo</dd></div>}
      {evidence.error && <div><dt>Collection issue</dt><dd>{evidence.error.replaceAll("_", " ")}</dd></div>}
    </dl>
    <small>{evidence.environment_target && <>Environment variables were not expanded. This value was not assessed as a command. </>}
      {evidence.network_share && <>No network connection or mapping lookup was made. These fields were not assessed as a command. </>}
      Stored configuration only. The target was not resolved, opened, hashed, or executed.</small>
  </section>;
}
