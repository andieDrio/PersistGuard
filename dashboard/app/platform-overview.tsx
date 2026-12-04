"use client";
import { useEffect, useState } from "react";
import { Activity, Building2, Download, Fingerprint, Monitor, RefreshCw, ShieldAlert } from "lucide-react";
import { readAPI } from "./api";

type Overview = {
  generated_at: string;
  freshness: { connected_threshold_seconds: number; note: string };
  tenants: { total: number; active: number; suspended: number };
  endpoints: { total: number; approved: number; pending: number; revoked: number; connected: number; offline: number; new_24h: number };
  alerts: { total: number; open: number; by_severity: Record<string, number> };
  iocs: { total: number; blocklisted: number };
  trends: { period_days: number; timezone: string; tenants_created: Array<{ date: string; count: number }>; endpoints_enrolled: Array<{ date: string; count: number }>; alerts_created: Array<{ date: string; count: number }>; iocs_added: Array<{ date: string; count: number }> };
  recent_activity: Array<{ id: string; tenant_name: string; actor_id: string; action: string; status_code: number; occurred_at: string }>;
};

const numberFormat = new Intl.NumberFormat("en-PH");
const dateFormat = new Intl.DateTimeFormat("en-PH", { dateStyle: "medium", timeStyle: "short", timeZone: "Asia/Manila" });

type PlatformView = "tenant" | "endpoints" | "alerts" | "iocs";

export function PlatformOverview({ token, onNavigate }: { token: string; onNavigate: (view: PlatformView) => void }) {
  const [data, setData] = useState<Overview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function load(signal: AbortSignal) {
    setLoading(true);
    setError("");
    try {
      const result = await readAPI<Overview>("platform/overview", token, signal);
      if (!signal.aborted) setData(result);
    } catch (cause) {
      if (!signal.aborted) setError(cause instanceof Error ? cause.message : "Platform overview is unavailable.");
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }

  useEffect(() => {
    const request = new AbortController();
    void load(request.signal);
    return () => request.abort();
  }, [token]);

  const cards = data ? [
    { label: "Tenants", value: data.tenants.total, detail: data.tenants.active + " active · " + data.tenants.suspended + " suspended", icon: Building2, view: "tenant" as const, action: "View tenants" },
    { label: "Endpoints", value: data.endpoints.total, detail: data.endpoints.connected + " connected · " + data.endpoints.offline + " offline", icon: Monitor, view: "endpoints" as const, action: "View fleet" },
    { label: "New installs", value: data.endpoints.new_24h, detail: "Enrolled in the last 24 hours", icon: Download, view: "endpoints" as const, action: "Review installs" },
    { label: "Alerts", value: data.alerts.total, detail: data.alerts.open + " unresolved", icon: ShieldAlert, view: "alerts" as const, action: "Review alerts" },
    { label: "IOCs", value: data.iocs.total, detail: data.iocs.blocklisted + " blocklisted", icon: Fingerprint, view: "iocs" as const, action: "Review IOCs" },
  ] : [];
  const trendSeries = data ? [
    { label: "New tenants", points: data.trends.tenants_created },
    { label: "Endpoint enrollments", points: data.trends.endpoints_enrolled },
    { label: "Alerts created", points: data.trends.alerts_created },
    { label: "IOCs added", points: data.trends.iocs_added },
  ] : [];

  return <main className="platform-overview">
    <div className="heading">
      <div><p className="platform-eyebrow">MSSP CONTROL PLANE</p><h1>Platform overview</h1>
        <p>Cross-tenant operational visibility for the PersistGuard platform.</p></div>
      <div className="heading-actions">
        <span className="platform-scope"><Activity size={14} /> All authorized tenants</span>
        <button className="button refresh" type="button" disabled={loading} onClick={() => {
          const request = new AbortController();
          void load(request.signal);
        }}><RefreshCw size={15} className={loading ? "spin" : ""} /> Refresh</button>
      </div>
    </div>

    {error && <p className="api-error" role="alert">{error}</p>}
    {loading && !data && <p className="panel section-note" role="status">Loading platform metrics…</p>}
    {data && <>
      <div className="platform-kpis" aria-label="Platform metrics">
        {cards.map(({ label, value, detail, icon: Icon, view, action }) => <section className="platform-kpi panel" key={label}>
          <div className="platform-kpi-top"><span>{label}</span><span className="platform-kpi-icon"><Icon size={18} /></span></div>
          <strong>{numberFormat.format(value)}</strong><small>{detail}</small>
          <button className="platform-drilldown" type="button" onClick={() => onNavigate(view)}>{action} <span aria-hidden="true">→</span></button>
        </section>)}
      </div>
      <div className="platform-grid">
        <section className="panel platform-panel">
          <div className="platform-panel-heading"><div><h2>Endpoint fleet health</h2><p>Approval and heartbeat state across all tenants.</p></div></div>
          <div className="platform-fleet">
            <div><strong>{numberFormat.format(data.endpoints.approved)}</strong><span>Approved</span></div>
            <div><strong>{numberFormat.format(data.endpoints.pending)}</strong><span>Pending approval</span></div>
            <div><strong>{numberFormat.format(data.endpoints.revoked)}</strong><span>Revoked</span></div>
          </div>
          <p className="platform-footnote">Connected means an approved endpoint reported a heartbeat within {data.freshness.connected_threshold_seconds} seconds.</p>
        </section>
        <section className="panel platform-panel">
          <div className="platform-panel-heading"><div><h2>Alert severity</h2><p>{numberFormat.format(data.alerts.open)} unresolved alerts platform-wide.</p></div></div>
          <div className="platform-severities">
            {["critical", "high", "medium", "low", "info"].map(severity => <div key={severity}><span>{severity}</span><strong>{numberFormat.format(data.alerts.by_severity[severity] ?? 0)}</strong></div>)}
          </div>
        </section>
      </div>
      <section className="panel platform-panel platform-trends">
        <div className="platform-panel-heading"><div><h2>7-day platform trends</h2><p>Daily records created · UTC · zero means no records in that day</p></div></div>
        <div className="platform-trend-grid">
          {trendSeries.map(({ label, points }) => {
            const maximum = Math.max(1, ...points.map(point => point.count));
            return <div className="platform-trend" key={label}>
              <h3>{label}</h3>
              <div className="platform-trend-bars" role="img" aria-label={label + " over the last seven days"}>
                {points.map(point => <div className="platform-trend-day" key={point.date} title={point.date + ": " + point.count}>
                  <span className="platform-trend-bar" style={{ height: point.count ? Math.max(4, point.count / maximum * 100) + "%" : "0%" }} />
                  <small>{point.date.slice(5)}</small>
                </div>)}
              </div>
            </div>;
          })}
        </div>
      </section>
      <section className="panel platform-panel platform-activity">
        <div className="platform-panel-heading"><div><h2>Recent platform activity</h2><p>Latest audit events across tenant boundaries.</p></div><span>{data.recent_activity.length} events</span></div>
        {data.recent_activity.length ? <div className="table-scroll"><table><thead><tr><th>Tenant</th><th>Action</th><th>Actor</th><th>Result</th><th>Time (PHT)</th></tr></thead>
          <tbody>{data.recent_activity.map(event => <tr key={event.id}><td>{event.tenant_name}</td><td className="mono">{event.action}</td><td className="mono">{event.actor_id.slice(0, 8)}</td><td>{event.status_code}</td><td>{dateFormat.format(new Date(event.occurred_at))}</td></tr>)}</tbody></table></div>
          : <div className="platform-empty"><Activity size={20} /><strong>No platform activity recorded</strong><span>Audit events will appear here as authorized operations take place.</span></div>}
      </section>
      <p className="platform-data-note">Data generated {dateFormat.format(new Date(data.generated_at))}. {data.freshness.note}</p>
    </>}
  </main>;
}
