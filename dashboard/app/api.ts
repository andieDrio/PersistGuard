export class APIError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

// Immutable, memory-only request contexts. Old callbacks cannot acquire a newly
// selected tenant after the workspace has switched or logged out.
const sessions = new Map<string, { bearer: string; csrf?: string; tenant?: string; lifetime: AbortController }>();
export function createAPISession(value: string, tenant?: string, csrf?: string) {
  const previous = sessions.get(value);
  if (value.startsWith("pg-session:") && !previous) throw new APIError(401, "Browser session ended. Reconnect the API.");
  const handle = `pg-session:${crypto.randomUUID()}`;
  sessions.set(handle, { bearer: previous?.bearer ?? value, csrf: previous?.csrf ?? csrf, tenant, lifetime: new AbortController() });
  return handle;
}
export function revokeAPISession(handle: string) {
  sessions.get(handle)?.lifetime.abort();
  sessions.delete(handle);
}

export function pollWhileVisible(check: (signal: AbortSignal) => Promise<boolean>) {
  const request = new AbortController();
  let timer: number;

  function schedule() {
    timer = window.setTimeout(() => {
      if (document.hidden) schedule();
      else void poll();
    }, 5000);
  }

  async function poll() {
    if (await check(request.signal) && !request.signal.aborted) schedule();
  }

  void poll();
  return () => { request.abort(); window.clearTimeout(timer); };
}

export async function readAPI<T>(path: string, token: string, signal: AbortSignal, method = "GET", body?: Record<string, unknown>): Promise<T> {
  const session = sessions.get(token);
  if (token.startsWith("pg-session:") && !session) throw new DOMException("Browser session ended", "AbortError");
  const response = await fetch(`/pg-api/${path}`, {
    method, credentials: "same-origin", headers: { ...((session?.bearer ?? token) && { Authorization: `Bearer ${session?.bearer ?? token}` }),
      ...(session?.csrf && !["GET", "HEAD", "OPTIONS"].includes(method) && { "X-CSRF-Token": session.csrf }),
      ...(session?.tenant && { "X-PersistGuard-Tenant": session.tenant }),
      ...(body && { "Content-Type": "application/json" }) },
    body: body && JSON.stringify(body), cache: "no-store", redirect: "error", signal: session ? AbortSignal.any([signal, session.lifetime.signal]) : signal,
  });
  if (!response.ok) {
    const apiError = (message: string) => new APIError(response.status, message);
    if (response.status === 401) {
      if (session?.csrf && !session.lifetime.signal.aborted) window.dispatchEvent(new Event("pg-auth-expired"));
      throw apiError("Your session has ended. Sign in to continue.");
    }
    if (response.status === 403) throw apiError("Access denied. Your account does not have permission for this action.");
    if (path.startsWith("integrations/") || /^(session|profile|tenants|managed-users|users|blocklist|notifications|iocs|alerts|platform)(\/|\?|$)/.test(path) || /^scan-jobs\/[^/]+\/virustotal/.test(path)) {
      const info = await response.json().catch(() => null);
      throw apiError(typeof info?.detail === "string" ? info.detail : "The integration request failed. Refresh and try again.");
    }
    if ((path.startsWith("workspace/") || path.startsWith("detection-rules") || path.startsWith("attack-coverage/") ||
         path.startsWith("scan-schedules") ||
         (path.startsWith("endpoints/") && (path.endsWith("/revoke") || path.endsWith("/scan-jobs")))) && [404, 409, 422].includes(response.status)) {
      const info = await response.json().catch(() => null);
      throw apiError(typeof info?.detail === "string" ? info.detail : "Check the form and try again.");
    }
    if (response.status === 404) throw apiError("This endpoint, scan, or assessment is unavailable.");
    if (response.status === 409) {
      if (path.endsWith("/cancel")) throw apiError("This scan is no longer queued. Refresh to see its current status.");
      if (path.endsWith("/client-certificate")) throw apiError("This device has no current certificate or pending approval.");
      throw apiError("This endpoint is no longer eligible for a scan.");
    }
    throw apiError("The PersistGuard API did not return a result. Check that the backend is running.");
  }
  const data = await response.json() as T;
  if (session?.lifetime.signal.aborted) throw new DOMException("Browser session ended", "AbortError");
  return data;
}
