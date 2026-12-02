"use client";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { readAPI } from "./api";
import { useToastNotice } from "./toast";

type Integration = { id: string; platform_name: string; revision: number; key_configured: boolean; adapter_available: boolean };
type Result = { integrations: Integration[]; can_manage: boolean };

export function CustomIntegrations({ token, virusTotalSaved }: { token: string; virusTotalSaved: () => void }) {
  const [data, setData] = useState<Result>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useToastNotice();
  const [busy, setBusy] = useState(false);
  const [version, setVersion] = useState(0);
  const [editing, setEditing] = useState<Integration | null>(null);
  const submission = useRef<AbortController | null>(null);
  useEffect(() => {
    const request = new AbortController();
    readAPI<Result>("integrations/custom", token, request.signal).then(result => {
      if (!request.signal.aborted) { setData(result); setError(""); }
    }).catch(cause => { if (!request.signal.aborted) setError(cause.message); });
    return () => { request.abort(); submission.current?.abort(); };
  }, [token, version]);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (busy || !data?.can_manage) return;
    const form = event.currentTarget;
    const fields = new FormData(form);
    const name = String(fields.get("platform_name") ?? "").trim();
    const key = String(fields.get("api_key") ?? "");
    (form.elements.namedItem("api_key") as HTMLInputElement).value = "";
    const request = new AbortController(); submission.current = request;
    setBusy(true); setError(""); setNotice("");
    try {
      if (!editing && name.toLowerCase() === "virustotal") {
        const config = await readAPI<{ revision: number }>("integrations/virustotal", token, request.signal);
        await readAPI("integrations/virustotal", token, request.signal, "PUT", { revision: config.revision, enabled: true, api_key: key });
        if (!request.signal.aborted) {
          virusTotalSaved(); setNotice("VirusTotal key saved. Use its Test connection button below to verify access.");
        }
      } else {
        await readAPI(editing ? `integrations/custom/${editing.id}` : "integrations/custom", token, request.signal, editing ? "PATCH" : "POST", {
          platform_name: name, ...(editing && { revision: editing.revision }), ...(key && { api_key: key }),
        });
        if (!request.signal.aborted) setNotice("Platform credentials saved encrypted. This custom platform has no connector adapter yet.");
      }
      if (!request.signal.aborted) { form.reset(); setEditing(null); setVersion(value => value + 1); }
    } catch (cause) { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Could not save the integration."); }
    finally { if (!request.signal.aborted) setBusy(false); }
  }
  async function remove(row: Integration) {
    if (busy || !window.confirm(`Remove the saved API credentials for ${row.platform_name}?`)) return;
    const request = new AbortController(); submission.current = request; setBusy(true); setError(""); setNotice("");
    try {
      await readAPI(`integrations/custom/${row.id}`, token, request.signal, "DELETE", { revision: row.revision });
      if (!request.signal.aborted) { setNotice("Custom API credentials removed."); setEditing(null); setVersion(value => value + 1); }
    } catch (cause) { if (!request.signal.aborted) setError(cause instanceof Error ? cause.message : "Could not remove credentials."); }
    finally { if (!request.signal.aborted) setBusy(false); }
  }
  return <section className="panel integration-panel" aria-label="Custom API integrations"><h2>API platforms</h2>
    <p>Add a platform name and API key. VirusTotal uses the supported hash-reputation adapter; other platforms save encrypted credentials until an adapter is available.</p>
    {error && <p className="api-error" role="alert">{error}</p>}{notice && <p role="status">{notice}</p>}
    {!data && !error && <p role="status">Loading API platforms...</p>}
    {data?.can_manage && <form className="api-connection-form" key={editing?.id ?? "new"} onSubmit={save}>
      <label htmlFor="custom-platform-name">Platform name</label><input id="custom-platform-name" name="platform_name" required maxLength={160} defaultValue={editing?.platform_name ?? ""} disabled={busy} />
      <label htmlFor="custom-api-key">{editing ? "Replacement API key" : "Platform API key"}</label>
      <input id="custom-api-key" name="api_key" type="password" required={!editing} maxLength={4096} autoComplete="off" disabled={busy} />
      <p>{editing ? "Leave the key blank to keep the encrypted saved key." : "Keys are never returned by the API or saved in browser storage."}</p>
      <div className="heading-actions"><button className="button primary" disabled={busy}>{editing ? "Save API platform" : "Add API integration"}</button>
        {editing && <button className="button" type="button" disabled={busy} onClick={() => setEditing(null)}>Cancel API edit</button>}</div>
    </form>}
    {data && <div className="custom-api-list">{!data.integrations.length && <p>No custom API credentials saved.</p>}
      {data.integrations.map(row => <article key={row.id} className="integration-empty"><strong>{row.platform_name}</strong>
        <p>Credentials saved · Adapter unavailable</p><small>No platform request or connection verification has been performed.</small>
        {data.can_manage && <div className="heading-actions"><button className="button" type="button" disabled={busy} onClick={() => setEditing(row)}>Edit API platform</button>
          <button className="button" type="button" disabled={busy} onClick={() => void remove(row)}>Remove API platform</button></div>}
      </article>)}
    </div>}
    <button className="button" type="button" disabled={busy} onClick={() => { setEditing(null); setVersion(value => value + 1); }}>Refresh API platforms</button>
  </section>;
}
