"use client";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ShieldCheck } from "lucide-react";
import { APIError } from "./api";

type BrowserSession = { authenticated: true; csrf_token: string; expires_at: string };
async function authRequest(path: string, signal: AbortSignal, method = "GET", body?: Record<string, string>, csrf?: string) {
  const result = await fetch(`/pg-api/auth/${path}`, { method, signal, credentials: "same-origin", cache: "no-store", redirect: "error",
    headers: { ...(body && { "Content-Type": "application/json" }), ...(csrf && { "X-CSRF-Token": csrf }) }, body: body && JSON.stringify(body) });
  const data = await result.json().catch(() => null);
  if (!result.ok) throw new APIError(result.status, typeof data?.detail === "string" ? data.detail : "Sign-in service is unavailable. Please try again.");
  return data;
}

export function Authentication({ children }: { children: (session: BrowserSession, logout: () => void) => ReactNode }) {
  const [session, setSession] = useState<BrowserSession>();
  const [checking, setChecking] = useState(true);
  const [busy, setBusy] = useState(false);
  const [ending, setEnding] = useState(false);
  const [error, setError] = useState("");
  const [version, setVersion] = useState(0);
  const submission = useRef<AbortController | null>(null);
  const submitting = useRef(false);
  const channel = useRef<BroadcastChannel | null>(null);
  const current = useRef<BrowserSession | undefined>(undefined);
  const epoch = useRef(0);
  current.current = session;
  function accept(value: BrowserSession) {
    if (value?.authenticated !== true || !value.csrf_token || !(Date.parse(value.expires_at) > Date.now())) throw new Error("Sign-in service returned an invalid session.");
    setSession(value); setError("");
  }
  useEffect(() => {
    const request = new AbortController();
    async function check() {
      if (submitting.current) return;
      const generation = epoch.current;
      try { const data = await authRequest("session", request.signal); if (!request.signal.aborted && generation === epoch.current) accept(data); }
      catch (cause) {
        if (request.signal.aborted || generation !== epoch.current) return;
        if (cause instanceof APIError && (cause.status === 401 || cause.status === 403)) setSession(undefined);
        else if (!current.current) setError(cause instanceof Error ? cause.message : "Sign-in service is unavailable.");
      } finally { if (!request.signal.aborted && generation === epoch.current) setChecking(false); }
    }
    void check();
    const focus = () => {
      if (current.current && Date.parse(current.current.expires_at) <= Date.now()) setSession(undefined);
      else void check();
    };
    window.addEventListener("focus", focus);
    return () => { request.abort(); window.removeEventListener("focus", focus); };
  }, [version]);
  useEffect(() => {
    const expired = () => { epoch.current++; submission.current?.abort(); setSession(undefined); setEnding(false); setBusy(false); setChecking(false); setError("Your session has ended. Sign in to continue."); };
    window.addEventListener("pg-auth-expired", expired);
    const broadcast = new BroadcastChannel("persistguard-auth"); channel.current = broadcast;
    broadcast.onmessage = event => {
      if (event.data === "signed-out") expired();
      else if (event.data === "session-changed") { epoch.current++; submission.current?.abort(); setSession(undefined); setChecking(true); setVersion(value => value + 1); }
    };
    return () => { window.removeEventListener("pg-auth-expired", expired); broadcast.close(); submission.current?.abort(); };
  }, []);
  useEffect(() => {
    if (!session) return;
    const timer = window.setTimeout(() => { setSession(undefined); setError("Your session has ended. Sign in to continue."); }, Math.max(0, Date.parse(session.expires_at) - Date.now()));
    return () => window.clearTimeout(timer);
  }, [session]);
  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (submitting.current) return;
    const form = event.currentTarget, fields = new FormData(form);
    const username = String(fields.get("username") ?? "").trim(), password = String(fields.get("password") ?? "");
    (form.elements.namedItem("password") as HTMLInputElement).value = "";
    epoch.current++;
    const request = new AbortController(); submission.current = request; submitting.current = true; setBusy(true); setError("");
    try { const data = await authRequest("login", request.signal, "POST", { username, password }); if (!request.signal.aborted) { accept(data); channel.current?.postMessage("session-changed"); } }
    catch (cause) { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Sign-in failed. Please try again."); }
    finally { submitting.current = false; if (!request.signal.aborted) setBusy(false); }
  }
  async function logout() {
    if (submitting.current || !session) return;
    epoch.current++;
    const request = new AbortController(); submission.current = request; submitting.current = true; setEnding(true); setError("");
    try {
      try { await authRequest("logout", request.signal, "POST", undefined, session.csrf_token); }
      catch (cause) {
        // The server revokes sessions even when logout audit logging returns 503.
        if (!(cause instanceof APIError && cause.status === 401)) {
          const probe = await authRequest("session", request.signal).then(() => true).catch(error => { if (error instanceof APIError && error.status === 401) return false; throw error; });
          if (probe) throw cause;
        }
      }
      if (!request.signal.aborted) { setSession(undefined); setEnding(false); channel.current?.postMessage("signed-out"); }
    } catch (cause) { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Sign-out could not be confirmed. Please retry."); }
    finally { submitting.current = false; }
  }
  if (session && !ending && !checking) return children(session, () => void logout());
  return <main className="sign-in-page"><div className="sign-in-brand"><span className="brand-mark"><ShieldCheck size={26} /></span><strong>PersistGuard</strong></div>
    <section className="panel sign-in-panel" aria-labelledby="sign-in-title">
      <h1 id="sign-in-title">{ending ? "Signing out" : checking ? "Checking your session" : "Sign in to PersistGuard"}</h1>
      {error && <p className="api-error" role="alert">{error}</p>}
      {checking ? <p role="status">Restoring your account session…</p> : ending ? <>
        <p role="status">{error ? "Sign-out could not be confirmed." : "Ending your session…"}</p>
        {error && <button className="button" onClick={() => void logout()}>Retry sign out</button>}
      </> : <>
        <p>Use your PersistGuard account to access your workspace. External provider API keys are managed after sign-in.</p>
        <form className="indicator-form" onSubmit={login}>
          <label>Username<input type="text" name="username" autoComplete="username" required minLength={3} maxLength={64} disabled={busy} autoFocus /></label>
          <label>Password<input type="password" name="password" autoComplete="current-password" required maxLength={128} disabled={busy} /></label>
          <button className="button primary" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
        </form>
        <p className="muted-help">Your session stays signed in for up to 8 hours, including page refreshes. Only your administrator can provision or reset account access.</p>
        {error && <button className="button" disabled={busy} onClick={() => { setChecking(true); setError(""); setVersion(value => value + 1); }}>Retry session check</button>}
      </>}
    </section>
  </main>;
}
