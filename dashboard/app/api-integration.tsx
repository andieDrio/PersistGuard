"use client";

import { useState, type FormEvent } from "react";
import { Plug, Unplug } from "lucide-react";
import { VirusTotalIntegration } from "./virustotal";
import { CustomIntegrations } from "./custom-integrations";

export function APIIntegration({ token, connected, busy, error, connect, disconnect, cancel }: {
  token: string; connected: boolean; busy: boolean; error: string;
  connect: (event: FormEvent<HTMLFormElement>) => void;
  disconnect: () => void; cancel: () => void;
}) {
  const [providerRevision, setProviderRevision] = useState(0);
  return <main id="api-integration">
    <div className="heading"><div><h1>API Integration</h1><p>Manage connections for your workspace.</p></div></div>
    <section className="panel integration-panel" aria-labelledby="persistguard-api-title">
      <div className="integration-heading"><div><h2 id="persistguard-api-title">PersistGuard API</h2>
        <p>Connect this browser session to your organization&apos;s PersistGuard data.</p></div>
        <span className={`badge ${connected ? "green" : "neutral"}`}><span />{connected ? "Connected" : "Disconnected"}</span></div>
      {connected ? <div className="integration-session">
        <p role="status">Connected to PersistGuard API.</p>
        <p>The connection lasts for this browser session. Reconnect after reloading the page.</p>
        <button className="button" type="button" onClick={disconnect}><Unplug size={16} />Disconnect</button>
      </div> : <form className="api-connection-form" onSubmit={connect}>
        <label htmlFor="api-token">Access token</label>
        <input id="api-token" type="password" name="token" required autoComplete="off" disabled={busy} aria-describedby="api-token-help" />
        <p id="api-token-help">Use your linked account&apos;s PersistGuard access token. It is not saved in browser storage.</p>
        {error && <p role="alert" className="api-error">{error}</p>}
        {busy && <p role="status">Connecting to PersistGuard API...</p>}
        <div className="heading-actions">
          <button type="submit" className="button primary" disabled={busy}><Plug size={16} />{busy ? "Connecting..." : "Connect API"}</button>
          {busy && <button type="button" className="button" onClick={cancel}>Cancel connection</button>}
        </div>
      </form>}
    </section>
    {connected ? <><CustomIntegrations token={token} virusTotalSaved={() => setProviderRevision(value => value + 1)} />
      <VirusTotalIntegration key={providerRevision} token={token} /></> : <section className="panel integration-panel"><h2>API platforms</h2><p>Connect the PersistGuard API to manage your organization&apos;s encrypted API integrations.</p></section>}
  </main>;
}
