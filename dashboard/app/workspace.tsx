"use client";
import { pstFormatter } from "./time";

import { useEffect, useState } from "react";
import { Activity, ArrowLeft, ArrowRight, Building2, Fingerprint, LayoutDashboard, ShieldAlert,
  Apple, Monitor, Network, Plus, Search, Server, ShieldCheck, Smartphone, Terminal, Unplug, Users, type LucideIcon } from "lucide-react";
import { readAPI } from "./api";
import { AttackCoverage } from "./attack-coverage";
import { IndicatorCatalog } from "./indicator-catalog";

import { DetectionRules } from "./detection-rules";
import { TenantManagement } from "./tenant-management";
import { type Tenant } from "./session-controls";
import { CasesWorkspace } from "./cases-workspace";

export const sections = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "cases", label: "Alert Detection", icon: ShieldAlert },
  { id: "endpoints", label: "Endpoints", icon: Monitor },
  { id: "tenant", label: "Tenant", icon: Building2 },
  { id: "users", label: "Users", icon: Users },
  { id: "network", label: "Network", icon: Network },
  { id: "rules-and-detection", label: "Rules and Detection", icon: ShieldCheck },
  { id: "iocs", label: "IOCs", icon: Fingerprint },
  { id: "blocklist", label: "Blocklist", icon: ShieldAlert },
] as const;

type Section = typeof sections[number]["id"] | "alerts";
type Endpoint = { id: string; hostname: string; last_seen: string | null; created_at: string; os_family: string; status: string; connected: boolean;
  tenant_name?: string; organization_id?: string; group_id?: string | null; group_name?: string | null; ip_addresses: string[]; mac_addresses: string[]; network_reported_at: string | null };
type Snapshot = {
  tenant: { name: string; count: number }; can_manage: boolean;
  endpoint_counts?: { total: number; new_installed: number; connected: number; disconnected: number };
  os_counts?: { windows: number; macos: number; linux: number; server: number; android: number; ios: number };
  alert_counts?: Record<string, number>; indicator_count?: number;
  cases?: { id: string; title: string; status: string }[]; case_counts?: Record<string, number>;
  top_open_cases?: { id: string; title: string; status: string; created_at: string; issue_count: number; score: number | null; severity: string | null; hostname: string | null }[];
  top_hosts?: { hostname: string; cases: number; open_cases: number; resolved_cases: number }[];
  endpoints?: Endpoint[];
  platform_admin?: boolean; tenant_options?: Tenant[]; overview_scope?: string; new_tenants?: number;
};
const pageSize = 50;
const timestamp = pstFormatter(undefined, { dateStyle: "medium", timeStyle: "short" });

function StatCards({ cards }: { cards: { label: string; value?: number; icon: LucideIcon; tone: string; caption?: string; href?: string }[] }) {
  return <div className={`stats${cards.length > 4 ? " expanded-stats" : ""}`}>{cards.map(({ label, value, icon: Icon, tone, caption, href }) => {
    const content = <><div className="stat-line"><span>{label}</span><span className={`stat-icon ${tone}`}><Icon size={17} /></span></div>
      <strong>{value?.toLocaleString() ?? "—"}</strong>{caption && <small>{caption}</small>}</>;
    return href ? <a className="stat panel stat-link" key={label} href={href}>{content}</a> : <div className="stat panel" key={label}>{content}</div>;
  })}</div>;
}


function DashboardPanels({ cases = [], hosts = [] }: {
  cases?: NonNullable<Snapshot["top_open_cases"]>;
  hosts?: NonNullable<Snapshot["top_hosts"]>;
}) {
  return <section className="dashboard-panels" aria-label="Dashboard case and host rankings">
    <section className="panel dashboard-insight-panel" aria-labelledby="top-open-cases-heading">
      <div className="dashboard-insight-heading">
        <h2 id="top-open-cases-heading">Top Open Cases (Top 10)</h2>
        <span>Highest score first</span>
      </div>
      <div className="dashboard-insight-scroll">
        <table className="dashboard-insight-table">
          <thead><tr><th scope="col">Score</th><th scope="col">Severity</th><th scope="col">Description</th><th scope="col">Issues Breakdown</th></tr></thead>
          <tbody>
            {cases.length ? cases.map(item => <tr key={item.id}>
              <td className="dashboard-score">{item.score ?? "—"}</td>
              <td>{item.severity ? <span className={`dashboard-severity severity-${item.severity}`}>{item.severity.toUpperCase()}</span> : "—"}</td>
              <td className="dashboard-case-description" title={item.title}>{item.title}{item.hostname && <small>{item.hostname}</small>}</td>
              <td><span className="dashboard-issue-count">{item.issue_count}</span><small className="dashboard-issue-status">{item.status.replace("_", " ")}</small></td>
            </tr>) : <tr><td colSpan={4} className="dashboard-empty">No open cases found.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
    <section className="panel dashboard-insight-panel" aria-labelledby="top-hosts-heading">
      <div className="dashboard-insight-heading">
        <h2 id="top-hosts-heading">Top Hosts (Top 10) | Last 30 days</h2>
        <span>By detection volume</span>
      </div>
      <div className="dashboard-insight-scroll">
        <table className="dashboard-insight-table dashboard-host-table">
          <thead><tr><th scope="col">Host Name</th><th scope="col">Cases Breakdown</th></tr></thead>
          <tbody>
            {hosts.length ? hosts.map(host => <tr key={host.hostname}>
              <td className="dashboard-host-name">{host.hostname}</td>
              <td><strong className="dashboard-host-total">{host.cases.toLocaleString()}</strong><small className="dashboard-host-breakdown">[ {host.open_cases} open · {host.resolved_cases} resolved ]</small></td>
            </tr>) : <tr><td colSpan={2} className="dashboard-empty">No host detections in the last 30 days.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  </section>;
}

export function WorkspaceSection({ section, token, switchTenant, canQueueScan = false, onQueueScan }: {
  section: Section; token: string; switchTenant?: (id: string) => void; canQueueScan?: boolean;
  onQueueScan?: (endpoint: { id: string; hostname: string; last_seen?: string | null; connected?: boolean }) => void;
}) {
  const [loaded, setLoaded] = useState<{ key: string; snapshot: Snapshot }>();
  const [issue, setIssue] = useState("");
  const [offset, setOffset] = useState(0);
  const [revision, setRevision] = useState(0);
  const [tenantFilter, setTenantFilter] = useState("current");
  const [endpointQuery, setEndpointQuery] = useState("");
  const [osFilter, setOsFilter] = useState("all");
  const requestKey = `${section}:${offset}:${tenantFilter}:${endpointQuery}`;
  const [detectionView, setDetectionView] = useState<"rules" | "coverage">("rules");

  const snapshot = loaded?.key === requestKey ? loaded.snapshot : undefined;
  const heading = sections.find(entry => entry.id === section)?.label ?? "Alert detections";
  const hasData = section !== "network" && section !== "rules-and-detection" && section !== "alerts" && section !== "iocs" && section !== "tenant" && section !== "users" && section !== "blocklist";

  useEffect(() => {
    if (!token || !hasData) return;
    const controller = new AbortController();
    let pending = false;
    async function refresh() {
      if (pending) return;
      pending = true;
      try {
        const filter = section !== "endpoints" || tenantFilter === "current" ? "" : tenantFilter === "all" ? "&all_tenants=true" : `&tenant_id=${encodeURIComponent(tenantFilter)}`;
        const data = await readAPI<Snapshot>(`workspace?section=${section}&offset=${offset}${filter}&endpoint_query=${encodeURIComponent(endpointQuery)}`, token, controller.signal);
        if (!controller.signal.aborted) { setLoaded({ key: requestKey, snapshot: data }); setIssue(""); }
      } catch (error) {
        if (!controller.signal.aborted) setIssue(error instanceof Error ? error.message : "Workspace unavailable.");
      } finally {
        pending = false;
      }
    }
    void refresh();
    const interval = section === "endpoints" || section === "dashboard" ? window.setInterval(refresh, 15000) : undefined;
    return () => { controller.abort(); window.clearInterval(interval); };
  }, [section, token, offset, hasData, revision, tenantFilter, endpointQuery, requestKey]);

  const endpoints = snapshot?.endpoint_counts;
  const filteredEndpoints = snapshot?.endpoints?.filter(endpoint => osFilter === "all" || endpoint.os_family.toLowerCase() === osFilter) ?? [];
  const listTotal = endpoints?.total ?? 0;

  if (section === "tenant" || section === "users") return <TenantManagement token={token} switchTenant={switchTenant} view={section === "users" ? "users" : "tenants"} />;
  if (section === "cases" || section === "alerts") return <CasesWorkspace token={token} showAlertControls={section === "alerts"} />;
  if (section === "blocklist" || section === "iocs") return <IndicatorCatalog token={token} blocklist={section === "blocklist"} />;

  return <main id={section}>
    <>
    <div className="heading"><div><h1>{heading}</h1></div></div>
    {section === "dashboard" && token && <p className="workspace-scope">{snapshot?.overview_scope === "platform" ? "Platform overview · All authorized companies" : snapshot?.tenant.name}</p>}
    {section === "dashboard" && <StatCards cards={[
      { label: "Total Number of Tenants", value: snapshot?.tenant.count, icon: Building2, tone: "green", href: "#tenant", caption: snapshot?.new_tenants !== undefined ? `${snapshot.new_tenants} created in the last 24 hours` : undefined },
      { label: "Total Number of Endpoints", value: endpoints?.total, icon: Monitor, tone: "ink", href: "#endpoints" },
      { label: "Newly enrolled endpoints", value: endpoints?.new_installed, icon: Plus, tone: "blue", caption: "Enrolled in the last 24 hours", href: "#endpoints" },
      { label: "Total Alerts", value: snapshot?.alert_counts && Object.values(snapshot.alert_counts).reduce((sum, count) => sum + count, 0), icon: ShieldAlert, tone: "blue", href: "#alerts" },
      { label: "Number of IOCs", value: snapshot?.indicator_count, icon: Fingerprint, tone: "amber", href: "#iocs" },
    ]} />}
    {section === "dashboard" && <DashboardPanels cases={snapshot?.top_open_cases} hosts={snapshot?.top_hosts} />}
    {section === "endpoints" && <StatCards cards={[
      { label: "Total Number of Endpoints", value: endpoints?.total, icon: Monitor, tone: "ink" },
      { label: "New Installed", value: endpoints?.new_installed, icon: Plus, tone: "blue", caption: "Enrolled in the last 24 hours" },
      { label: "Connected", value: endpoints?.connected, icon: Activity, tone: "green", caption: "Heartbeat within 2 minutes" },
      { label: "Disconnected", value: endpoints?.disconnected, icon: Unplug, tone: "amber", caption: "Approved endpoints without a recent heartbeat" },
    ]} />}
    {section === "endpoints" && <section className="panel os-filter-panel" aria-label="Operating system inventory">
      <div className="os-filter-heading"><div><h2>Operating systems</h2><p>Filter the endpoint inventory by platform</p></div>
        <span className="os-filter-total">{endpoints?.total?.toLocaleString() ?? "—"} endpoints</span></div>
      <div className="os-filter-options" role="group" aria-label="Filter endpoints by operating system">
        <button type="button" className="os-filter-option" aria-pressed={osFilter === "all"} onClick={() => setOsFilter("all")}><span>All operating systems</span><strong>{endpoints?.total?.toLocaleString() ?? "—"}</strong></button>
        {([
          { id: "windows", label: "Windows", icon: Monitor, value: snapshot?.os_counts?.windows },
          { id: "macos", label: "macOS", icon: Apple, value: snapshot?.os_counts?.macos },
          { id: "linux", label: "Linux", icon: Terminal, value: snapshot?.os_counts?.linux },
          { id: "server", label: "Server", icon: Server, value: snapshot?.os_counts?.server },
          { id: "android", label: "Android", icon: Smartphone, value: snapshot?.os_counts?.android },
          { id: "ios", label: "iOS", icon: Apple, value: snapshot?.os_counts?.ios },
        ] as const).map(({ id, label, icon: Icon, value }) => <button type="button" key={id} className="os-filter-option" aria-pressed={osFilter === id} onClick={() => setOsFilter(id)}>
          <span><Icon size={16} aria-hidden="true" />{label}</span><strong>{value?.toLocaleString() ?? "—"}</strong></button>)}
      </div>
      {osFilter !== "all" && <p className="os-filter-active" role="status">Showing {osFilter} endpoints <button type="button" className="text-button" onClick={() => setOsFilter("all")}>Clear filter</button></p>}
    </section>}
    {section === "endpoints" && (snapshot?.platform_admin || loaded?.snapshot.platform_admin) && <section className="panel endpoint-tenant-filter"><label>Filter endpoints by tenant<select aria-label="Filter endpoints by tenant" value={tenantFilter} onChange={event => { setTenantFilter(event.target.value); setOffset(0); }}>
      <option value="current">Current operational tenant</option><option value="all">All tenants</option>
      {(snapshot?.tenant_options ?? loaded?.snapshot.tenant_options ?? []).map(tenant => <option key={tenant.id} value={tenant.id}>{tenant.name}{tenant.status !== "active" ? " (Archived)" : ""}</option>)}</select></label></section>}
    {section === "network" && <section className="panel section-note"><h2>Planned for a future release</h2></section>}
    {section === "rules-and-detection" && <div className="heading-actions detection-navigation" role="group" aria-label="Rules and Detection views">
      <button className={`button ${detectionView === "rules" ? "primary" : ""}`} type="button" aria-pressed={detectionView === "rules"} onClick={() => setDetectionView("rules")}>Rules</button>
      <button className={`button ${detectionView === "coverage" ? "primary" : ""}`} type="button" aria-pressed={detectionView === "coverage"} onClick={() => setDetectionView("coverage")}>ATT&amp;CK Coverage</button>
    </div>}
    {section === "rules-and-detection" && <div hidden={detectionView !== "rules"}><section className="panel section-note"><h2>Windows inventory detection</h2>
      <p>Assessments cover startup Registry entries, Scheduled Tasks, Windows Services, and Startup Folders from upgraded agents.</p>
      <ul><li>Encoded PowerShell commands</li><li>New startup entries compared with the endpoint’s previous scan</li></ul>
      <a className="button" href="#scan-history">Open scan history <ArrowRight size={15} /></a>
    </section><DetectionRules token={token} /></div>}
    {section === "rules-and-detection" && detectionView === "coverage" && <AttackCoverage token={token} />}
    {!token && hasData && <p className="panel section-note">Connect the API to see your tenant’s live data.</p>}
    {token && !snapshot && !issue && hasData && <p className="panel section-note" role="status">Loading workspace…</p>}
    {issue && <p className="api-error" role="alert">{issue}</p>}
    {issue && <button className="button" onClick={() => setRevision(value => value + 1)}>Retry workspace</button>}
    {section === "endpoints" && token && <div className="panel endpoint-search"><label className="search"><Search size={17} /><input aria-label="Search endpoints" placeholder="Search hostname, IP address, or MAC address" value={endpointQuery} maxLength={250} onChange={event => { setEndpointQuery(event.target.value); setOffset(0); }} /></label></div>}
    {snapshot?.endpoints && <section className="panel table-scroll" aria-label="Enrolled endpoints"><table><thead><tr><th>Endpoint</th><th>Tenant</th><th>IP addresses</th><th>MAC addresses</th><th>Platform</th><th>Group</th><th>Status</th><th>Last heartbeat (PST)</th>{canQueueScan && tenantFilter === "current" && <th>Action</th>}</tr></thead>
      <tbody>{filteredEndpoints.map(endpoint => <tr key={endpoint.id}><td className="endpoint-identity"><strong>{endpoint.hostname}</strong><small className="mono">{endpoint.id}</small></td><td>{endpoint.tenant_name ?? snapshot.tenant.name}</td><td className="mono endpoint-addresses">{endpoint.ip_addresses?.length ? endpoint.ip_addresses.join(" · ") : "Not reported"}</td><td className="mono endpoint-addresses">{endpoint.mac_addresses?.length ? endpoint.mac_addresses.join(" · ") : "Not reported"}</td><td>{endpoint.os_family}</td><td>{endpoint.group_name ?? "Unassigned"}</td>
        <td><span className={`badge ${endpoint.connected ? "green" : endpoint.status === "approved" ? "amber" : "neutral"}`}><span />
          {endpoint.connected ? "Connected" : endpoint.status === "approved" ? "Disconnected" : endpoint.status}</span></td>
        <td>{endpoint.last_seen ? timestamp.format(new Date(endpoint.last_seen)) : "Never"}</td>{canQueueScan && tenantFilter === "current" && <td>{endpoint.status === "approved" && endpoint.os_family.toLowerCase() === "windows" && onQueueScan ?
          <button type="button" className="button endpoint-scan-action" aria-label={`Run scan on ${endpoint.hostname}`} onClick={() => onQueueScan({ id: endpoint.id, hostname: endpoint.hostname, last_seen: endpoint.last_seen, connected: endpoint.connected })}>Run scan</button> : "—"}</td>}</tr>)}</tbody>
    </table>{filteredEndpoints.length === 0 && <p className="section-note">{osFilter === "all" ? "No endpoints in this view." : `No ${osFilter} endpoints in this tenant view.`}</p>}</section>}
    {snapshot && listTotal > pageSize && section === "endpoints" && <footer className="pagination workspace-pagination">
      <span>{offset + 1}–{Math.min(offset + pageSize, listTotal)} of {listTotal}</span><div>
        <button type="button" className="button icon-button" aria-label="Previous page" disabled={!offset} onClick={() => setOffset(offset - pageSize)}><ArrowLeft size={15} /></button>
        <button type="button" className="button icon-button" aria-label="Next page" disabled={offset + pageSize >= listTotal} onClick={() => setOffset(offset + pageSize)}><ArrowRight size={15} /></button></div>
    </footer>}
  </></main>;
}
