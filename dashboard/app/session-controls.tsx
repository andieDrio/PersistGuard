"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { Bell, ChevronDown, UserRound } from "lucide-react";
import { readAPI } from "./api";

export type Tenant = { id: string; name: string; status: string; revision: number; created_at: string; protected?: boolean };
type Profile = { id: string; email: string; display_name: string; role: string; revision: number; activity_timezone: string; notifications_enabled: boolean };
export type SessionInfo = { profile: Profile; tenant: Tenant; home_tenant_id: string; platform_admin: boolean; tenants: Tenant[] };
export type Activity = { id: string; kind: string; title: string; tenant: string; occurred_at: string; href: string; severity: string };
type Notifications = { items: Activity[]; unread: number; enabled: boolean; as_of: string; has_more: boolean; scope: string };
export const activityTime = (value: string, zone = "Asia/Singapore") => new Intl.DateTimeFormat("en-SG", {
  dateStyle: "medium", timeStyle: "short", timeZone: zone, timeZoneName: undefined,
}).format(new Date(value)) + ` ${zone === "UTC" ? "UTC" : zone === "Asia/Manila" ? "PHT" : "SGT"}`;

export function RecentActivity({ items, zone = "Asia/Singapore" }: { items: Activity[]; zone?: string }) {
  return items.length ? <ul className="activity-list">{items.map(item => <li key={item.id}>
    <div><a href={item.href}>{item.title}</a>{item.kind === "alert" && <span className={`severity ${item.severity}`}>{item.severity}</span>}</div>
    <small>{item.tenant} · {activityTime(item.occurred_at, zone)}</small>
  </li>)}</ul> : <p className="section-note">No recent activity.</p>;
}

export function SessionControls({ token, logout, switchTenant, refresh = 0 }: {
  token: string; logout: () => void; switchTenant: (id: string) => void; refresh?: number;
}) {
  const [session, setSession] = useState<SessionInfo>();
  const [feed, setFeed] = useState<Notifications>();
  const [error, setError] = useState("");
  const [feedError, setFeedError] = useState("");
  const [menu, setMenu] = useState<"notifications" | "profile" | null>(null);
  const [version, setVersion] = useState(0);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const container = useRef<HTMLDivElement>(null);
  const profileButton = useRef<HTMLButtonElement>(null);
  const bellButton = useRef<HTMLButtonElement>(null);
  const mutation = useRef<AbortController | null>(null);
  useEffect(() => () => mutation.current?.abort(), []);
  useEffect(() => {
    const updated = () => setVersion(value => value + 1);
    window.addEventListener("pg-tenants-updated", updated);
    return () => window.removeEventListener("pg-tenants-updated", updated);
  }, []);
  useEffect(() => {
    if (!token) return;
    const request = new AbortController();
    readAPI<SessionInfo>("session", token, request.signal).then(data => {
      if (!request.signal.aborted) { setSession(data); setError(""); }
    }).catch(cause => { if (!request.signal.aborted) setError(cause.message); });
    async function notifications() {
      if (document.hidden || request.signal.aborted) return;
      try {
        const data = await readAPI<Notifications>("notifications", token, request.signal);
        if (!request.signal.aborted) { setFeed(data); setFeedError(""); }
      } catch (cause) { if (!request.signal.aborted) setFeedError(cause instanceof Error ? cause.message : "Notifications unavailable."); }
    }
    void notifications();
    const timer = window.setInterval(() => void notifications(), 30000);
    return () => { request.abort(); window.clearInterval(timer); };
  }, [token, refresh, version]);
  useEffect(() => {
    function outside(event: PointerEvent) { if (!container.current?.contains(event.target as Node)) setMenu(null); }
    function escape(event: KeyboardEvent) {
      if (event.key === "Escape" && menu) {
        (menu === "profile" ? profileButton : bellButton).current?.focus(); setMenu(null);
      }
    }
    document.addEventListener("pointerdown", outside); document.addEventListener("keydown", escape);
    return () => { document.removeEventListener("pointerdown", outside); document.removeEventListener("keydown", escape); };
  }, [menu]);
  async function markRead() {
    if (!feed || busy) return;
    const request = new AbortController(); mutation.current = request; setBusy(true); setNotice("");
    try {
      await readAPI("notifications/read", token, request.signal, "POST", { as_of: feed.as_of });
      if (!request.signal.aborted) { setFeed({ ...feed, unread: 0 }); setNotice("Notifications marked read."); setVersion(value => value + 1); }
    } catch (cause) { if (!request.signal.aborted) setFeedError(cause instanceof Error ? cause.message : "Could not mark notifications read."); }
    finally { if (!request.signal.aborted) setBusy(false); }
  }
  const role = session?.platform_admin ? "Platform Admin" : session?.profile.role === "admin" ? "Tenant Admin" : session?.profile.role;
  return <div className="session-controls" ref={container}>
    {token && session && <label className="tenant-context"><span>Tenant</span><select aria-label="Current tenant" value={session.tenant.id}
      disabled={!session.platform_admin} onChange={event => { setMenu(null); switchTenant(event.target.value); }}>
      {session.tenants.map(tenant => <option key={tenant.id} value={tenant.id}>{tenant.name}</option>)}
      {!session.tenants.some(tenant => tenant.id === session.tenant.id) && <option value={session.tenant.id} disabled>{session.tenant.name} (Archived)</option>}
    </select></label>}
    <div className="topbar-menu-anchor"><button ref={bellButton} className="button" type="button" aria-label="Notifications" disabled={!token}
      aria-expanded={menu === "notifications"} aria-controls="notification-panel" onClick={() => { setMenu(menu === "notifications" ? null : "notifications"); setNotice(""); }}>
      <Bell size={18} />{feed?.enabled && feed.unread > 0 && <span className="notification-count" aria-label={`${feed.unread} recent unread`}>{feed.unread}{feed.has_more ? "+" : ""}</span>}</button>
      {menu === "notifications" && <section className="topbar-popover" id="notification-panel" aria-label="Notifications panel">
        <h2>Notifications</h2><p className="muted">{feed?.scope === "platform" ? "Recent platform activity across companies" : "Recent activity in your tenant"}</p>
        {feedError && <p role="alert" className="api-error">{feedError}</p>}
        {!feed && !feedError && <p role="status">Loading notifications...</p>}
        {feed && <>{!feed.enabled && <p>Notification badges are paused in Settings.</p>}<RecentActivity items={feed.items} zone={session?.profile.activity_timezone} />
          <button className="button" type="button" disabled={busy || !feed.unread} onClick={() => void markRead()}>Mark recent activity read</button></>}
        {notice && <p role="status">{notice}</p>}
        <button className="button" type="button" disabled={busy} onClick={() => setVersion(value => value + 1)}>Refresh notifications</button>
      </section>}
    </div>
    <div className="topbar-menu-anchor"><button ref={profileButton} className="button profile-menu-button" type="button" aria-label="User menu" disabled={!token}
      aria-expanded={menu === "profile"} aria-controls="profile-menu" onClick={() => setMenu(menu === "profile" ? null : "profile")}>
      <UserRound size={18} /><span>{role ?? "Account"}</span><ChevronDown size={14} /></button>
      {menu === "profile" && <section className="topbar-popover profile-popover" id="profile-menu" aria-label="User profile menu">
        {session && <><strong>{session.profile.display_name || session.profile.email}</strong><small>{role} · {session.tenant.name}</small></>}
        {error && <><p className="api-error" role="alert">{error}</p><button className="button" onClick={() => setVersion(value => value + 1)}>Retry account details</button></>}
        <a href="#profile" onClick={() => setMenu(null)}>User profile</a><a href="#settings" onClick={() => setMenu(null)}>Settings</a>
        <button className="button" type="button" onClick={() => { logout(); window.location.hash = "#dashboard"; }}>Log out</button>
      </section>}
    </div>
  </div>;
}

export function ProfileSettings({ token, mode, saved }: { token: string; mode: "profile" | "settings"; saved: () => void }) {
  const [session, setSession] = useState<SessionInfo>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [version, setVersion] = useState(0);
  const submission = useRef<AbortController | null>(null);
  useEffect(() => {
    if (!token) return;
    const request = new AbortController(); setSession(undefined); setError("");
    readAPI<SessionInfo>("session", token, request.signal).then(data => { if (!request.signal.aborted) setSession(data); })
      .catch(cause => { if (!request.signal.aborted) setError(cause.message); });
    return () => { request.abort(); submission.current?.abort(); };
  }, [token, version]);
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (!session || busy) return;
    const fields = new FormData(event.currentTarget);
    const request = new AbortController(); submission.current = request; setBusy(true); setError(""); setNotice("");
    try {
      const profile = await readAPI<Profile>("profile", token, request.signal, "PATCH", {
        revision: session.profile.revision, display_name: fields.get("display_name"), activity_timezone: fields.get("activity_timezone"),
        notifications_enabled: fields.get("notifications_enabled") === "on",
      });
      if (!request.signal.aborted) { setSession({ ...session, profile }); setNotice("Profile and preferences saved."); saved(); }
    } catch (cause) { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Profile unavailable."); }
    finally { if (!request.signal.aborted) setBusy(false); }
  }
  return <main><div className="heading"><h1>{mode === "profile" ? "User profile" : "Settings"}</h1></div>
    {!token ? <p className="panel section-note">Connect the API to manage your profile.</p> : <section className="panel integration-panel">
      {error && <p className="api-error" role="alert">{error}</p>}{notice && <p role="status">{notice}</p>}
      {!session && !error && <p role="status">Loading profile...</p>}
      {session && <form className="api-connection-form" key={session.profile.revision} onSubmit={save}>
        <p>{session.profile.email} · {session.platform_admin ? "Platform Admin" : session.profile.role}</p>
        <label htmlFor="profile-name">Display name</label><input id="profile-name" name="display_name" defaultValue={session.profile.display_name} maxLength={100} disabled={busy} />
        <label htmlFor="activity-zone">Activity timezone</label><select id="activity-zone" name="activity_timezone" defaultValue={session.profile.activity_timezone} disabled={busy}>
          <option value="Asia/Singapore">Singapore (SGT)</option><option value="Asia/Manila">Manila (PHT)</option><option value="UTC">UTC</option></select>
        <label className="vt-enable"><input name="notifications_enabled" type="checkbox" defaultChecked={session.profile.notifications_enabled} disabled={busy} />Show notification badges</label>
        <p>Your sign-in identity and role are managed by the administrator. These preferences apply to your own account.</p>
        <button className="button primary" disabled={busy}>Save profile and settings</button>
      </form>}
      <button className="button" type="button" disabled={busy} onClick={() => setVersion(value => value + 1)}>Refresh profile</button>
    </section>}
  </main>;
}
