"use client";
import { useState } from "react";
import { VirusTotalIntegration } from "./virustotal";
import { CustomIntegrations } from "./custom-integrations";

export function APIIntegration({ token }: { token: string }) {
  const [providerRevision, setProviderRevision] = useState(0);
  return <main id="api-integration">
    <div className="heading"><div><h1>API Integrations</h1><p>Manage external threat intelligence providers and supported log-source connections.</p></div></div>
    <p className="panel section-note">Your PersistGuard account already provides access to your workspace. External API keys are optional and do not control access to tenant data.</p>
    <CustomIntegrations token={token} virusTotalSaved={() => setProviderRevision(value => value + 1)} />
    <VirusTotalIntegration key={providerRevision} token={token} />
  </main>;
}
