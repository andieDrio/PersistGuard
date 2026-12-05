"use client";
import { pstFormatter } from "./time";

import { useEffect, useRef, useState } from "react";
import {
  Activity, ArrowDown, ArrowLeft, ArrowRight, Check, ChevronDown, ChevronRight,
  CircleAlert, ClipboardList, Layers3, ListFilter, Monitor, Plug, RefreshCw, Search,
  Plus, ShieldCheck, TriangleAlert, UserRoundPlus, Users,
} from "lucide-react";
import { APIError, createAPISession, revokeAPISession, pollWhileVisible, readAPI } from "./api";
import { useToastNotice } from "./toast";
import { EndpointOnboarding } from "./endpoint-onboarding";
import { ScanControlDialog, type ScanAction, type ScanTarget, type ScanTargets } from "./scan-controls";
import { ScanScheduleHistory, ScanSchedules } from "./scan-schedules";
import { activeStatuses, parseScanLink, previewAssessment, previewJobs, scanScheduleHistoryHref, scanTypeLabel, sourceNames, terminalStatuses,
  type Assessment, type Collector, type Finding, type Job, type ScanFindingTarget, type ScanLinkTarget } from "./scan-data";
import { sections, WorkspaceSection } from "./workspace";
import { ShortcutEvidence } from "./shortcut-evidence";
import { APIIntegration } from "./api-integration";
import { Authentication } from "./authentication";
import { VirusTotalButton } from "./virustotal";
import { InventoryHashes, inventoryHashArtifacts } from "./inventory-hashes";
import { ProfileSettings, SessionControls } from "./session-controls";
import { PlatformOverview } from "./platform-overview";

const pageSize = 7;
const batchSize = 100;
const scanPollIntervalMs = 5000;
const dateFormat = pstFormatter("en-SG", { day: "numeric", month: "short", timeZone: "Asia/Manila" });
const timeFormat = pstFormatter("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: "Asia/Manila" });
const refreshTimeFormat = pstFormatter("en-GB", { timeStyle: "medium", timeZone: "Asia/Manila" });
const shortId = (id: string) => id.slice(0, 8);
const label = (value: string) => value.replaceAll("_", " ").replace(/^./, first => first.toUpperCase());
const findingSeverities = ["critical", "high", "medium", "low", "info"];
const serviceOperations = new Map([
  ["query_config", "Query configuration"],
  ["open_manager", "Open Service Control Manager"],
  ["enumerate_services", "Enumerate services"],
]);
type View = typeof sections[number]["id"] | "alerts" | "scan-history" | "scan-schedules" | "endpoint-onboarding" | "api-integration" | "profile" | "settings" | "platform-overview" | "dlp" | "audit-logs";
type Route = { view: View } | { view: "source-scan"; query: string; keepFindings: boolean } |
  { view: "schedule-history"; scheduleId: string | null };
type ScanFinding = Finding & { source: string };

function Badge({ status }: { status: string }) {
  const tone = ["completed", "collected"].includes(status) ? "green" : status === "partial" ? "amber" :
    ["failed", "error"].includes(status) ? "red" : activeStatuses.includes(status) && status !== "queued" ? "blue" : "neutral";
  return <span className={`badge ${tone}`}><span />{label(status)}</span>;
}

function CollectorCoverage({ source, collector }: { source: string; collector: Collector }) {
  // Invalid collector reports may retain raw coverage for diagnostics. Validate
  // those values at the display boundary so one bad record cannot hide the scan.
  const record = (value: unknown): value is Record<string, unknown> =>
    value !== null && typeof value === "object" && !Array.isArray(value);
  const raw: unknown = collector.coverage;
  let malformed = !Array.isArray(raw);
  const text = (value: unknown) => {
    if (value == null) return "";
    if (typeof value === "string") return value;
    malformed = true;
    return "";
  };
  const coverage = (Array.isArray(raw) ? raw : []).flatMap(item => {
    if (!record(item)) { malformed = true; return []; }
    const issues = (Array.isArray(item.issues) ? item.issues : []).flatMap(issue => {
      if (!record(issue)) { malformed = true; return []; }
      return [{ code: text(issue.code), name: text(issue.name), operation: text(issue.operation) }];
    });
    if (item.issues != null && !Array.isArray(item.issues)) malformed = true;
    return [{ scope: text(item.scope), status: text(item.status), folder_path: text(item.folder_path),
      user_sid: text(item.user_sid), error: text(item.error), issues }];
  });
  const messages = coverage.flatMap(({ error, issues }) => [
    error && label(error),
    ...(issues ?? []).map(({ code, name, operation }) => {
      const reason = code && label(code);
      if (source === "startup_folders") return [name, reason].filter(Boolean).join(" · ");
      if (source !== "services") return reason;
      const action = operation && (serviceOperations.get(operation) ?? label(operation));
      return [name, action, reason].filter(Boolean).join(" · ");
    }),
  ]);
  return <div className="coverage-item">
    <div><strong>{sourceNames[source] ?? label(source)}</strong><Badge status={collector.status} /></div>
    {source === "startup_folders" && <>
      <p>Current account and common Startup folders only. Supported shortcut fields are read from the file; targets are not resolved or accessed. Other user profiles are not collected.</p>
      {coverage.map(item => [item.scope && label(item.scope), item.status && label(item.status),
        item.folder_path, item.user_sid && `SID ${item.user_sid}`].filter(Boolean).join(" · "))
        .filter(Boolean).map((detail, index) => <p key={index}>{detail}</p>)}
    </>}
    {malformed && <p>Some coverage details are malformed and could not be displayed.</p>}
    {collector.error && <p>{collector.error}</p>}
    {messages.filter(Boolean).map((message, index) => <p key={index}>{message}</p>)}
  </div>;
}

function ScanDetail({ token = "", job, assessment, pending, error, cancel, target }: {
  token?: string;
  job: Job | undefined; assessment: Assessment | null; pending: boolean; error: string; cancel?: () => void;
  target?: ScanFindingTarget;
}) {
  const [tab, setTab] = useState<"findings" | "coverage" | "hashes">("findings");
  const [findingQuery, setFindingQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [showAll, setShowAll] = useState(false);
  const linkedOnly = Boolean(target && !showAll);
  const collectors = Object.entries(assessment?.collectors ?? {});
  const hashArtifacts = inventoryHashArtifacts(assessment);
  const findings = collectors.flatMap(([source, collector]) => collector.assessments
    .filter(item => item.score > 0).map(item => ({ ...item, source }))).sort((a, b) => b.score - a.score);
  const terms = findingQuery.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const visibleFindings = findings.filter(finding => {
    if (target && linkedOnly) return finding.source === target.source && finding.artifact_index === target.artifactIndex;
    if (severity && finding.severity !== severity) return false;
    if (!terms.length) return true;
    const searchable = [finding.path, sourceNames[finding.source] ?? label(finding.source),
      finding.attack_technique, ...finding.reasons].join(" ").toLowerCase();
    return terms.every(term => searchable.includes(term));
  });
  return <aside className="detail panel" id="scan-detail" aria-label="Scan details">
    <div className="detail-top"><div className="detail-icon"><ClipboardList size={19} /></div><div><h2>Scan details</h2>
      <p>{job ? `Scan #${shortId(job.id)}` : "Select a scan"}</p></div></div>
    {job && <>
      <dl className="detail-meta">
        <div><dt>Status</dt><dd aria-live="polite"><Badge status={job.status} /></dd></div>
        <div><dt>Endpoint</dt><dd className="mono endpoint-detail" title={job.endpoint_id}>{job.endpointLabel ?? shortId(job.endpoint_id)}</dd></div>
        <div><dt>Type</dt><dd>{scanTypeLabel(job.scan_type)}</dd></div>
        {job.schedule_id && <div><dt>Trigger</dt><dd>Recurring schedule</dd></div>}
        <div><dt>Baseline</dt><dd className={assessment?.baseline_job_id ? "mono" : ""}>{assessment?.baseline_job_id ? `#${shortId(assessment.baseline_job_id)}` : "No baseline"}</dd></div>
      </dl>
      {cancel && <div className="detail-actions"><button className="button cancel-button" type="button" onClick={cancel}>Cancel scan</button></div>}
      <div className="detail-tabs" role="group" aria-label="Scan detail view">
        <button type="button" className={tab === "findings" ? "current" : ""} aria-pressed={tab === "findings"} onClick={() => setTab("findings")}>Findings <span>{findings.length}</span></button>
        <button type="button" className={tab === "hashes" ? "current" : ""} aria-pressed={tab === "hashes"} onClick={() => setTab("hashes")}>Executable hashes <span>{hashArtifacts.length}</span></button>
        <button type="button" className={tab === "coverage" ? "current" : ""} aria-pressed={tab === "coverage"} onClick={() => setTab("coverage")}>Coverage</button>
      </div>
      {pending ? <p className="detail-note" role="status">Loading assessment...</p> : error ? <p className="detail-note" role="alert">{error}</p> : !assessment ?
        <p className="detail-note">{job.status === "canceled" ? "This scan was canceled before dispatch." :
          job.status === "queued" ? "Waiting for the Windows agent to pick up this scan." :
            "Results will appear after the agent uploads the inventory."}</p> : tab === "hashes" ?
          <InventoryHashes key={job.id} token={token} jobId={job.id} artifacts={hashArtifacts} /> : tab === "findings" ? <>
          {target && <div className="finding-filters"><div className="finding-filter-actions">
            <button className="button" type="button" onClick={() => setShowAll(!showAll)}>
              {linkedOnly ? "Show all findings" : "Show linked finding"}</button>
          </div></div>}
          {!linkedOnly && findings.length > 0 && <div className="finding-filters" role="group" aria-label="Filter scan findings">
            <label className="search"><Search size={16} /><input aria-label="Search findings" placeholder="Search reasons, paths, or ATT&CK IDs"
              value={findingQuery} onChange={event => setFindingQuery(event.target.value)} /></label>
            <div className="finding-filter-actions">
              <label className="filter"><ListFilter size={15} /><select aria-label="Filter findings by severity" value={severity}
                onChange={event => setSeverity(event.target.value)}>
                <option value="">All severities</option>{findingSeverities.map(value => <option key={value} value={value}>{label(value)}</option>)}
              </select><ChevronDown size={13} /></label>
              {(findingQuery || severity) && <button className="button" type="button" onClick={() => { setFindingQuery(""); setSeverity(""); }}>Clear filters</button>}
            </div>
            <p className="finding-result-count" role="status">{visibleFindings.length} of {findings.length} findings shown</p>
          </div>}
          <div className="detail-content">
          {visibleFindings.length === 0 && <p className="detail-note" role="status">{linkedOnly ?
            "The linked finding is unavailable in the current assessment." : findings.length === 0 ?
            "No scored signals in the available inventory." : "No findings match these filters."}</p>}
          {visibleFindings.length === 0 && hashArtifacts.length > 0 && <button className="button" type="button" onClick={() => setTab("hashes")}>Browse executable hashes</button>}
          {visibleFindings.map(finding => <div className="finding" key={`${finding.source}-${finding.artifact_index}`}>
            <div className="finding-line"><span className={`severity ${finding.severity}`}>{label(finding.severity)}</span><span className="points mono">{finding.score} pts</span></div>
            <strong>{finding.reasons.join(" · ")}</strong><p title={finding.path}>{finding.path}</p>
            <small>{sourceNames[finding.source] ?? label(finding.source)}{finding.baseline_status === "new" ? " · New since baseline" : ""}</small>
            {finding.attack_technique && <small className="attack-context">ATT&amp;CK context · {finding.attack_technique}</small>}
            <ShortcutEvidence evidence={finding.shortcut} />
            <VirusTotalButton token={token} jobId={job.id} source={finding.source} finding={finding} />
          </div>)}
        </div></> : <div className="detail-content">
          {collectors.map(([source, collector]) => <CollectorCoverage key={source} source={source} collector={collector} />)}
          {job.scan_type === "persistence_full_scan" && !assessment.collectors.startup_folders &&
            <p className="detail-note">Startup Folder inventory is unavailable for this scan. Upgrade the Windows agent and run a new full scan.</p>}
        </div>}
    </>}
  </aside>;
}

function SourceScan({ target, token, endpoints, notice }: {
  target: ScanLinkTarget | null; token: string; endpoints: ScanTarget[]; notice: string;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  const [loaded, setLoaded] = useState<{ job: Job; assessment: Assessment | null; error: string; checkedAt: Date }>();
  const [issue, setIssue] = useState("");
  const [revision, setRevision] = useState(0);
  const jobId = target?.jobId;
  const scheduleId = target?.scheduleId;

  useEffect(() => {
    heading.current?.closest(".app-scroll")?.scrollTo({ top: 0 });
    heading.current?.focus({ preventScroll: true });
  }, []);

  useEffect(() => {
    if (!token || !jobId) return;
    const path = `scan-jobs/${encodeURIComponent(jobId)}`;
    return pollWhileVisible(async request => {
      try {
        const signal = AbortSignal.any([request, AbortSignal.timeout(10000)]);
        const job = await readAPI<Job>(path, token, signal);
        if (request.aborted) return false;
        if (scheduleId && job.schedule_id !== scheduleId) {
          setLoaded(undefined);
          setIssue("This scan is unavailable for this schedule.");
          return false;
        }

        const result = { job, assessment: null as Assessment | null, error: "", checkedAt: new Date() };
        let retry = activeStatuses.includes(job.status);
        if (terminalStatuses.includes(job.status)) {
          try {
            result.assessment = await readAPI<Assessment>(`${path}/assessment`, token, signal);
          } catch (cause) {
            if (cause instanceof APIError && [401, 403].includes(cause.status)) throw cause;
            result.error = cause instanceof Error ? cause.message : "The scan assessment is unavailable.";
            retry = !(cause instanceof APIError) || cause.status >= 500 || cause.status === 429;
          }
        }
        if (request.aborted) return false;
        setLoaded(result);
        setIssue("");
        return retry;
      } catch (cause) {
        if (request.aborted) return false;
        setIssue(cause instanceof Error ? cause.message : "The source scan is unavailable.");
        if (cause instanceof APIError && [401, 403, 404].includes(cause.status)) {
          setLoaded(undefined);
          return false;
        }
        return true;
      }
    });
  }, [jobId, scheduleId, token, revision]);

  const job = loaded && { ...loaded.job, endpointLabel: endpoints.find(endpoint => endpoint.id === loaded.job.endpoint_id)?.hostname };
  return <main className="source-scan">
    <div className="heading"><div><h1 ref={heading} tabIndex={-1}>Source scan</h1>
      {loaded && <p>Last status check <time dateTime={loaded.checkedAt.toISOString()}>{refreshTimeFormat.format(loaded.checkedAt)}</time></p>}</div>
      <div className="heading-actions">
        <a className="button" href={scheduleId ? scanScheduleHistoryHref(scheduleId) : "#alerts"}>
          <ArrowLeft size={15} />{scheduleId ? "Back to run history" : "Back to Alert Detection"}</a>
        {jobId && token && <button className="button refresh" type="button" onClick={() => setRevision(value => value + 1)}>
          <RefreshCw size={15} />Refresh scan</button>}
      </div></div>
    {notice && <p className="action-notice" role="status"><Check size={16} />{notice}</p>}
    {loaded && issue && <p className="api-error" role="alert">Scan status may be out of date. {issue}</p>}
    {!target ? <p className="api-error" role="alert">This source scan link is invalid.</p> :
      !token ? <p className="panel section-note">Connect the API to open this source scan.</p> :
      issue && !loaded ? <p className="api-error" role="alert">{issue}</p> :
      !loaded || !job ? <p className="panel section-note" role="status">Loading source scan...</p> :
      <ScanDetail token={token} job={job} target={target.finding} assessment={loaded.assessment} pending={false} error={loaded.error} />}
  </main>;
}

export default function Page() {
  return <Authentication>{(browser, logout) => <SignedInPage key={browser.csrf_token} csrf={browser.csrf_token} logout={logout} />}</Authentication>;
}

function SignedInPage({ csrf, logout }: { csrf: string; logout: () => void }) {
  const [session, setSession] = useState(() => ({ token: createAPISession("", undefined, csrf), revision: 0 }));
  const revokeTimer = useRef<number | undefined>(undefined);
  useEffect(() => {
    // React Strict Mode replays effect cleanup/setup in development. Defer revocation
    // one task so the replayed setup can cancel it; a real unmount still revokes.
    if (revokeTimer.current !== undefined) window.clearTimeout(revokeTimer.current);
    revokeTimer.current = undefined;
    return () => {
      revokeTimer.current = window.setTimeout(() => {
        revokeAPISession(session.token);
        revokeTimer.current = undefined;
      }, 0);
    };
  }, [session.token]);
  function switchTenant(tenantId: string) {
    const next = createAPISession(session.token, tenantId);
    revokeAPISession(session.token);
    window.location.hash = "#dashboard";
    setSession(previous => ({ token: next, revision: previous.revision + 1 }));
  }
  return <WorkspaceApp key={session.revision} initialToken={session.token} loggedOut={logout} switchTenant={switchTenant} />;
}

function WorkspaceApp({ initialToken, loggedOut, switchTenant }: {
  initialToken: string; loggedOut: () => void; switchTenant: (tenantId: string) => void;
}) {
  const token = initialToken;
  const [liveJobs, setLiveJobs] = useState<Job[]>([]);
  const [hasOlder, setHasOlder] = useState(false);
  const [selectedId, setSelectedId] = useState(previewJobs[0].id);
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("all");
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(false);
  const [issue, setIssue] = useState("");
  const [pollIssue, setPollIssue] = useState("");
  const [lastStatusCheck, setLastStatusCheck] = useState<Date | null>(null);
  const [notice, setNotice] = useToastNotice();
  const [canManage, setCanManage] = useState(false);
  const [platformAdmin, setPlatformAdmin] = useState(false);
  const [canManageUsers, setCanManageUsers] = useState(false);
  const [canManageIntegrations, setCanManageIntegrations] = useState(false);
  const [canOnboard, setCanOnboard] = useState(false);
  const [endpointMenuOpen, setEndpointMenuOpen] = useState(true);
  const [route, setRoute] = useState<Route>({ view: "dashboard" });
  const [endpoints, setEndpoints] = useState<ScanTarget[]>([]);
  const [scanAction, setScanAction] = useState<ScanAction | null>(null);
  const [detail, setDetail] = useState<{ id: string; data: Assessment | null; error: string } | null>(null);
  const [assessmentRevision, setAssessmentRevision] = useState(0);
  const [profileRevision, setProfileRevision] = useState(0);
  const sidebar = useRef<HTMLElement>(null);
  const topbar = useRef<HTMLElement>(null);
  const listRequest = useRef<AbortController | null>(null);
  const live = token.length > 0;
  const sourceScanOpen = route.view === "source-scan";
  const scheduleHistoryOpen = route.view === "schedule-history";
  const view = sourceScanOpen ? "scan-history" : scheduleHistoryOpen ? "scan-schedules" : route.view;
  const canAccessSecurityModules = live && (canManageUsers || platformAdmin);
  const currentView = view === "platform-overview" && !platformAdmin ? "dashboard" :
    view === "users" && (!live || !canManageUsers) ? "dashboard" :
    view === "api-integration" && (!live || !canManageIntegrations) ? "access-denied" :
    (view === "dlp" || view === "audit-logs") && !canAccessSecurityModules ? "dashboard" :
    view === "endpoint-onboarding" && (!live || !canOnboard) ? "endpoints" : view;
  const findingsOpen = currentView === "alerts";
  const hostnames = new Map(endpoints.map(endpoint => [endpoint.id, endpoint.hostname]));
  const jobs = live ? liveJobs.map(job => ({ ...job, endpointLabel: hostnames.get(job.endpoint_id) })) : previewJobs;
  const query = search.trim().toLowerCase();
  const filtered = jobs.filter(job => (status === "all" || (status === "active" ? activeStatuses.includes(job.status) : status === job.status)) &&
    (!query || [job.id, job.endpoint_id, job.endpointLabel ?? "", scanTypeLabel(job.scan_type), label(job.status)].some(value => value.toLowerCase().includes(query))));
  const lastPage = Math.max(0, Math.ceil(filtered.length / pageSize) - 1);
  const currentPage = Math.min(page, lastPage);
  const items = filtered.slice(currentPage * pageSize, (currentPage + 1) * pageSize);
  const selected = items.find(job => job.id === selectedId) ?? items[0];
  const selectedJobId = selected?.id;
  const hasResult = terminalStatuses.includes(selected?.status ?? "");
  const scanHistoryOpen = currentView === "scan-history" && !sourceScanOpen;
  const activePageIds = items.filter(job => activeStatuses.includes(job.status)).map(job => job.id).join(",");
  const pollIds = live && scanHistoryOpen && !loading && !scanAction ? activePageIds : "";

  useEffect(() => {
    if (!live) { setPlatformAdmin(false); setCanManageUsers(false); setCanManageIntegrations(false); return; }
    const request = new AbortController();
    readAPI<{ platform_admin: boolean; can_manage_users: boolean; can_manage_integrations: boolean }>("session", token, request.signal)
      .then(data => { if (!request.signal.aborted) { setPlatformAdmin(data.platform_admin); setCanManageUsers(data.can_manage_users); setCanManageIntegrations(data.can_manage_integrations); } })
      .catch(() => { if (!request.signal.aborted) { setPlatformAdmin(false); setCanManageUsers(false); setCanManageIntegrations(false); } });
    return () => request.abort();
  }, [live, token]);

  useEffect(() => {
    const sidebarElement = sidebar.current;
    const topbarElement = topbar.current;
    if (!sidebarElement || !topbarElement) return;

    const updateOffset = () => {
      topbarElement.style.setProperty("--mobile-sidebar-height", `${sidebarElement.getBoundingClientRect().height}px`);
    };

    updateOffset();
    const observer = new ResizeObserver(updateOffset);
    observer.observe(sidebarElement, { box: "border-box" });
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (!token || !scanHistoryOpen || !selectedJobId || !hasResult) return;
    const request = new AbortController();
    readAPI<Assessment>(`scan-jobs/${encodeURIComponent(selectedJobId)}/assessment`, token, request.signal)
      .then(data => { if (!request.signal.aborted) setDetail({ id: selectedJobId, data, error: "" }); })
      .catch(error => { if (!request.signal.aborted) setDetail({ id: selectedJobId, data: null, error: error.message }); });
    return () => request.abort();
  }, [token, scanHistoryOpen, selectedJobId, hasResult, assessmentRevision]);

  useEffect(() => {
    if (!pollIds) return;
    const request = new AbortController();
    const ids = pollIds.split(",");
    let timer: number;
    function schedule() {
      timer = window.setTimeout(poll, scanPollIntervalMs);
    }
    async function poll() {
      if (document.hidden) { schedule(); return; }
      const results = await Promise.allSettled(ids.map(id =>
        readAPI<Job>(`scan-jobs/${encodeURIComponent(id)}`, token, request.signal)));
      if (request.signal.aborted) return;
      const statuses = new Map(results.flatMap(result =>
        result.status === "fulfilled" ? [[result.value.id, result.value.status] as const] : []));
      setLiveJobs(previous => previous.map(job => {
        const status = statuses.get(job.id);
        return status && status !== job.status ? { ...job, status } : job;
      }));
      const failure = results.find(result => result.status === "rejected");
      setPollIssue(failure ? (failure.reason instanceof Error ? failure.reason.message : "Try refreshing Scan history.") : "");
      if (!failure) setLastStatusCheck(new Date());
      schedule();
    }
    schedule();
    return () => { request.abort(); window.clearTimeout(timer); };
  }, [pollIds, token]);

  useEffect(() => () => listRequest.current?.abort(), []);

  useEffect(() => { if (initialToken) void loadJobs(initialToken, "refresh"); }, [initialToken]);



  useEffect(() => {
    function syncView() {
      const [id, query] = window.location.hash.slice(1).split("?", 2);
      if (id === "scan-history" && query !== undefined) {
        setNotice("");
        setRoute(previous => ({ view: "source-scan", query,
          keepFindings: previous.view === "alerts" || (previous.view === "source-scan" && previous.keepFindings) }));
        return;
      }
      if (id === "scan-schedules" && query !== undefined) {
        setRoute({ view: "schedule-history", scheduleId: new URLSearchParams(query).get("history") });
        return;
      }
      if (id === "findings" || id === "alerts") { setRoute({ view: "alerts" }); return; }
      if (id === "platform-overview") { setRoute({ view: "platform-overview" }); return; }
      const target = sections.find(section => section.id === id);
      if (target) setRoute({ view: target.id });
      else if (id === "scan-history" || id === "scan-detail") setRoute({ view: "scan-history" });
      else setRoute({ view: id === "endpoint-onboarding" || id === "scan-schedules" || id === "api-integration" || id === "profile" || id === "settings" || id === "dlp" || id === "audit-logs" ? id : "dashboard" });
    }
    syncView();
    window.addEventListener("hashchange", syncView);
    return () => window.removeEventListener("hashchange", syncView);
  }, []);

  async function loadJobs(accessToken: string, mode: "refresh" | "older") {
    listRequest.current?.abort();
    const request = new AbortController();
    listRequest.current = request;
    setLoading(true);
    setIssue("");
    try {
      const offset = mode === "older" ? liveJobs.length : 0;
      const [entries, targets] = await Promise.all([
        readAPI<Job[]>(`scan-jobs?limit=${batchSize}&offset=${offset}`, accessToken, request.signal),
        mode === "older" ? null : readAPI<ScanTargets>("scan-targets", accessToken, request.signal),
      ]);
      if (request.signal.aborted) return;
      if (targets) { setCanManage(targets.can_manage); setCanOnboard(targets.can_onboard); setEndpoints(targets.endpoints); }
      setLastStatusCheck(new Date());
      if (mode !== "older") setPollIssue("");
      setHasOlder(entries.length === batchSize);
      if (mode === "older") {
        setLiveJobs(previous => [...previous, ...entries.filter(entry => !previous.some(job => job.id === entry.id))]);
      } else {
        setLiveJobs(entries);
        setDetail(null);
        setAssessmentRevision(value => value + 1);
        setPage(0);
      }

    } catch (error) {
      if (!request.signal.aborted) {
        const message = error instanceof Error ? error.message : "Could not connect to the API.";
        setIssue(message);
      }
    } finally {
      if (!request.signal.aborted) setLoading(false);
    }
  }

  function disconnect() {
    listRequest.current?.abort();
    loggedOut();
  }

  function saveScan(job: Job, action: ScanAction) {
    listRequest.current?.abort();
    setLoading(false);
    const next = [job, ...liveJobs.filter(entry => entry.id !== job.id)].sort((a, b) =>
      Date.parse(b.created_at) - Date.parse(a.created_at) || b.id.localeCompare(a.id));
    setLiveJobs(next);
    setSelectedId(job.id);
    setStatus("all"); setSearch("");
    setPage(Math.floor(next.findIndex(entry => entry.id === job.id) / pageSize));
    setScanAction(null); setIssue("");
    setNotice(action.kind === "cancel" ? `Scan #${shortId(job.id)} canceled.` :
      `Scan request accepted for #${shortId(job.id)}.`);
  }

  const stats = [
    { name: "Total scans", count: jobs.length, icon: Layers3, tone: "ink", caption: live ? "Loaded scan jobs" : "Scans in preview" },
    { name: "Completed", count: jobs.filter(job => job.status === "completed").length, icon: Check, tone: "green", caption: "Full collection" },
    { name: "In progress", count: jobs.filter(job => activeStatuses.includes(job.status)).length, icon: Activity, tone: "blue", caption: "Queued or running" },
    { name: "Coverage gaps", count: jobs.filter(job => job.status === "partial").length, icon: TriangleAlert, tone: "amber", caption: "Partial collection" },
  ];
  const assessment = !live && selected && hasResult ? previewAssessment(selected) : live && hasResult && detail?.id === selectedJobId ? detail?.data ?? null : null;

  return <div className={`shell ${currentView === "cases" ? "cases-shell" : ""}`}>
    <aside className="sidebar" ref={sidebar}>
      <a className="brand" href="#dashboard" onClick={() => setEndpointMenuOpen(false)}><span className="brand-mark"><ShieldCheck size={23} strokeWidth={2} /></span><span>PersistGuard</span></a>
      <div className="side-body">{live && platformAdmin && <><p className="nav-label">MSSP PLATFORM</p><nav aria-label="Platform administration">
        <a href="#platform-overview" onClick={() => setEndpointMenuOpen(false)} className={currentView === "platform-overview" ? "nav-current" : ""} aria-current={currentView === "platform-overview" ? "page" : undefined}><ShieldCheck size={18} />Platform overview</a>
      </nav></>}<p className="nav-label">OPERATIONS</p>
        <nav aria-label="Workspace">
          {sections.filter(entry => entry.id !== "users" || live && canManageUsers).map(({ id, label, icon: Icon }) => id === "endpoints" ? <div className="nav-group" key="endpoint-management">
            <button type="button" className={`nav-group-trigger ${currentView === "endpoints" || currentView === "endpoint-onboarding" ? "nav-current" : ""}`}
              aria-expanded={endpointMenuOpen} aria-controls="endpoint-management-links" onClick={() => setEndpointMenuOpen(open => !open)}>
              <Monitor size={18} /><span>Endpoint Management</span><ChevronDown size={15} className={endpointMenuOpen ? "nav-group-chevron is-open" : "nav-group-chevron"} />
            </button>
            {endpointMenuOpen && <div className="nav-subnav" id="endpoint-management-links">
              <a href="#endpoints" onClick={() => setEndpointMenuOpen(false)} className={currentView === "endpoints" ? "nav-current" : ""} aria-current={currentView === "endpoints" ? "page" : undefined}>Endpoints</a>
              {live && canOnboard && <a href="#endpoint-onboarding" onClick={() => setEndpointMenuOpen(false)} className={currentView === "endpoint-onboarding" ? "nav-current" : ""}
                aria-current={currentView === "endpoint-onboarding" ? "page" : undefined}>Endpoint onboarding</a>}
            </div>}
          </div> : <a key={id} href={`#${id}`} onClick={() => setEndpointMenuOpen(false)} className={currentView === id ? "nav-current" : ""}
            aria-current={currentView === id ? "page" : undefined}><Icon size={18} />{label}</a>)}
          {canAccessSecurityModules && <a className={currentView === "dlp" ? "nav-current" : ""} href="#dlp" onClick={() => setEndpointMenuOpen(false)} aria-current={currentView === "dlp" ? "page" : undefined}><ShieldCheck size={18} />DLP</a>}
          {live && canManageIntegrations && <a className={currentView === "api-integration" ? "nav-current" : ""} href="#api-integration" onClick={() => setEndpointMenuOpen(false)}
            aria-current={currentView === "api-integration" ? "page" : undefined}><Plug size={18} />API Integrations</a>}
          <a className={currentView === "scan-history" || currentView === "scan-schedules" ? "nav-current" : ""}
            href="#scan-history" onClick={() => setEndpointMenuOpen(false)} aria-current={currentView === "scan-history" ? "page" : undefined}>
            <Layers3 size={18} />Scan history</a>
          {canAccessSecurityModules && <a className={currentView === "audit-logs" ? "nav-current" : ""} href="#audit-logs" onClick={() => setEndpointMenuOpen(false)} aria-current={currentView === "audit-logs" ? "page" : undefined}><ClipboardList size={18} />Audit Logs</a>}
        </nav>
      </div>
      <div className="side-footer"><span className={`side-dot ${live ? "is-live" : ""}`} /><div><strong>{live ? "Signed-in workspace" : "Sign in required"}</strong><small>{live ? "Account access verified" : "PersistGuard"}</small></div></div>
    </aside>
    <div className="workspace">
      <header className="topbar" ref={topbar}>
        <span className="topbar-label">{currentView === "platform-overview" ? "MSSP Control Center" : "Operations"}</span>
        <SessionControls token={token} logout={disconnect} switchTenant={switchTenant} refresh={profileRevision} />
      </header>
      {(findingsOpen || (sourceScanOpen && route.keepFindings)) && <div hidden={!findingsOpen}>
        <WorkspaceSection key={`findings-${live}`} section="alerts" token={token} />
      </div>}
      {findingsOpen ? null : currentView === "access-denied" ? <main className="access-denied-page" role="alert"><div className="heading"><div><h1>Access denied</h1><p>API Integrations are available to administrators only.</p></div></div></main> : currentView === "dlp" ? <ModuleReadinessPage title="Data Loss Prevention" summary="DLP policy and endpoint telemetry are not enabled yet." /> : currentView === "audit-logs" ? <ModuleReadinessPage title="Audit Logs" summary="Audit events are recorded, but a searchable audit log API is not available yet." /> : currentView === "platform-overview" ? <PlatformOverview token={token} onNavigate={view => setRoute({ view })} /> : currentView === "api-integration" ?
        <APIIntegration token={token} /> : currentView === "profile" || currentView === "settings" ?
        <ProfileSettings key={currentView} mode={currentView} token={token} saved={() => setProfileRevision(value => value + 1)} /> : sourceScanOpen ?
        <SourceScan key={`${route.query}-${live}`} target={parseScanLink(route.query)} token={token} endpoints={endpoints} notice={notice}
          /> :
        scheduleHistoryOpen ? <ScanScheduleHistory key={`${route.scheduleId}-${live}`} token={token} scheduleId={route.scheduleId} /> :
        currentView === "scan-schedules" ? <ScanSchedules key={`scan-schedules-${live}`} token={token} canManage={canManage} /> :
        currentView === "endpoint-onboarding" ? <EndpointOnboarding token={token} /> : currentView !== "scan-history" ?
        <WorkspaceSection key={`${currentView}-${live}`} section={currentView} token={token} switchTenant={switchTenant} canQueueScan={live && canManage}
           onQueueScan={endpoint => { setNotice(""); setScanAction({ kind: "queue", target: endpoint }); }} /> : <main id="overview">
        <div className="heading"><div><h1>Scan history</h1><p>Review endpoint scans, findings, and collection coverage.</p></div>
          <div className="heading-actions">
            {live && <a className="button" href="#scan-schedules">Scan schedules</a>}
            <button className="button refresh" type="button" disabled={!live || loading} onClick={() => { setNotice(""); void loadJobs(token, "refresh"); }}><RefreshCw size={15} className={loading && live ? "spin" : ""} /> Refresh</button>
            {live && canManage && <button className="button primary" type="button" onClick={() => { setNotice(""); setScanAction({ kind: "queue" }); }}><Plus size={16} /> Queue scan</button>}
          </div>
        </div>
        <div className="stats" aria-label="Scan summary">{stats.map(({ name, count, icon: Icon, tone, caption }) =>
          <div className="stat panel" key={name}><div className="stat-line"><span>{name}</span><span className={`stat-icon ${tone}`}><Icon size={17} /></span></div><strong>{count}</strong><small>{caption}</small></div>
        )}</div>
        {issue && <p className="api-error" role="alert"><CircleAlert size={16} />{issue}</p>}
        {!issue && pollIssue && <p className="api-error" role="alert"><CircleAlert size={16} />Scan statuses may be out of date. {pollIssue}</p>}
        {notice && <p className="action-notice" role="status"><Check size={16} />{notice}</p>}
        <div className="content-grid" id="scan-history">
          <section className="jobs panel" aria-label="Inventory jobs">
            <div className="table-heading"><div><h2>Inventory jobs</h2><p>{live ? lastStatusCheck ?
              <>Last status check <time dateTime={lastStatusCheck.toISOString()}>{refreshTimeFormat.format(lastStatusCheck)}</time></> :
              "Scans in your organization" : "Showing sample scans. Connect API to view your scan history."}</p></div>
              <span className="jobs-count">{jobs.length} scans</span></div>
            <div className="filters"><label className="search"><Search size={17} /><input aria-label="Search scans or endpoints" placeholder="Search scans or endpoints" value={search} onChange={event => { setSearch(event.target.value); setPage(0); }} /></label>
              <label className="filter"><ListFilter size={16} /><select aria-label="Filter by status" value={status} onChange={event => { setStatus(event.target.value); setPage(0); }}>
                <option value="all">All statuses</option><option value="active">In progress</option>
                {['completed','partial','failed','canceled','queued'].map(name => <option key={name} value={name}>{label(name)}</option>)}
              </select><ChevronDown size={14} /></label></div>
            <div className="table-scroll"><table><thead><tr><th>Scan</th><th>Endpoint</th><th>Status</th><th>Created <ArrowDown size={12} /></th><th aria-label="Open details" /></tr></thead>
              <tbody>{items.map(job => <tr key={job.id} className={selected?.id === job.id ? "selected" : ""}>
                <td><button className="scan-button" type="button" aria-pressed={selected?.id === job.id} onClick={() => setSelectedId(job.id)}>
                  <strong>{scanTypeLabel(job.scan_type)}</strong><small className="mono">#{shortId(job.id)}</small>
                  {job.schedule_id && <small>Recurring schedule</small>}</button></td>
                <td><span className="endpoint" title={job.endpoint_id}><Monitor size={15} /><span className="mono">{job.endpointLabel ?? shortId(job.endpoint_id)}</span></span></td>
                <td><Badge status={job.status} /></td>
                <td><div className="scan-date">{dateFormat.format(new Date(job.created_at))}<small>{timeFormat.format(new Date(job.created_at))}</small></div></td>
                <td className="chevron"><ChevronRight size={15} /></td>
              </tr>)}</tbody></table>
              {!items.length && <div className="empty"><ClipboardList size={24} /><strong>{jobs.length ? "No matching scans" : "No scans yet"}</strong><p>{jobs.length ? "Try a different search or status filter." : "Queued scans will appear here."}</p></div>}
            </div>
            <footer className="pagination"><span>{items.length ? `${currentPage * pageSize + 1}\u2013${currentPage * pageSize + items.length} of ${filtered.length}` : "0 scans"}</span><div>
              {live && hasOlder && <button type="button" className="button" disabled={loading} onClick={() => void loadJobs(token, "older")}>Load older</button>}
              <button className="button icon-button" type="button" aria-label="Previous page" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}><ArrowLeft size={15} /></button>
              <button className="button icon-button" type="button" aria-label="Next page" disabled={currentPage === lastPage} onClick={() => setPage(currentPage + 1)}><ArrowRight size={15} /></button>
            </div></footer>
          </section>
          <ScanDetail token={token} key={selectedJobId} job={selected} assessment={assessment}
            pending={Boolean(live && selectedJobId && hasResult && detail?.id !== selectedJobId)} error={detail?.id === selectedJobId ? detail?.error ?? "" : ""}
            cancel={live && canManage && selected?.status === "queued" ? () => { setNotice(""); setScanAction({ kind: "cancel", job: selected }); } : undefined} />
        </div>
      </main>}
    </div>
    {scanAction && <ScanControlDialog action={scanAction} token={token} close={() => setScanAction(null)} onSaved={saveScan} />}

  </div>;
}

function ModuleReadinessPage({ title, summary }: { title: string; summary: string }) {
  return <main className="module-readiness">
    <div className="heading"><div><h1>{title}</h1><p>PersistGuard security capability</p></div></div>
    <section className="panel module-readiness-panel" role="status" aria-live="polite">
      <div className="module-readiness-icon"><ShieldCheck size={22} /></div>
      <div><h2>Feature implementation pending</h2><p>{summary}</p><span>Navigation is available; backend services, authorization contracts, and acceptance tests must be completed before this module is enabled.</span></div>
    </section>
  </main>;
}
