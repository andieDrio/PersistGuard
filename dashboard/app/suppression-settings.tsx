"use client";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { X } from "lucide-react";
import { APIError, readAPI } from "./api";
import { useToastNotice } from "./toast";

type Policy = { enabled: boolean; cooldown_hours: number; revision: number; can_manage: boolean };

export function SuppressionSettings({ token, close }: { token: string; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const pending = useRef<AbortController | null>(null);
  const submitting = useRef(false);
  const [policy, setPolicy] = useState<Policy>();
  const [enabled, setEnabled] = useState(true);
  const [hours, setHours] = useState("24");
  const [reload, setReload] = useState(0);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [conflict, setConflict] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useToastNotice();
  useEffect(() => { dialog.current?.showModal(); return () => pending.current?.abort(); }, []);
  // Only opening or explicitly reloading replaces the draft. Queue polling must
  // never replace unsaved settings, including after a revision conflict.
  useEffect(() => {
    const request = new AbortController(); setLoading(true); setError("");
    readAPI<Policy>("alerts/suppression-settings", token, request.signal).then(result => {
      if (request.signal.aborted) return;
      setPolicy(result); setEnabled(result.enabled); setHours(String(result.cooldown_hours)); setConflict(false);
    }).catch(cause => { if (!request.signal.aborted) setError(cause.message); })
      .finally(() => { if (!request.signal.aborted) setLoading(false); });
    return () => request.abort();
  }, [token, reload]);
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (submitting.current || loading || conflict || !policy?.can_manage) return;
    if (!/^\d+$/.test(hours) || Number(hours) < 1 || Number(hours) > 72) {
      setError("Enter a whole number from 1 to 72 hours."); return;
    }
    submitting.current = true; setBusy(true); setError(""); setNotice("");
    const request = new AbortController(); pending.current = request;
    try {
      const result = await readAPI<Policy>("alerts/suppression-settings", token, request.signal, "PATCH", {
        enabled, cooldown_hours: Number(hours), revision: policy.revision,
      });
      if (!request.signal.aborted) { setPolicy(result); setEnabled(result.enabled); setHours(String(result.cooldown_hours)); setNotice("Suppression settings saved."); }
    } catch (cause) {
      if (!request.signal.aborted) {
        setConflict(cause instanceof APIError && cause.status === 409);
        setError(cause instanceof Error ? cause.message : "Settings could not be saved.");
      }
    } finally { submitting.current = false; if (!request.signal.aborted) setBusy(false); }
  }
  function dismiss() {
    pending.current?.abort();
    dialog.current?.close();
    close();
  }
  const editable = Boolean(policy?.can_manage) && !loading && !busy && !conflict;
  return <dialog ref={dialog} className="indicator-dialog" aria-labelledby="suppression-title" onCancel={event => {
    event.preventDefault();
    dismiss();
  }} onKeyDown={event => {
    if (event.key !== "Tab") return;
    const controls = Array.from(event.currentTarget.querySelectorAll<HTMLElement>("button:not(:disabled), input:not(:disabled), [tabindex='0']"));
    const first = controls[0], last = controls[controls.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus(); }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus(); }
  }}>
    <div className="dialog-title"><h2 id="suppression-title">Suppression settings</h2><button className="button icon-button" aria-label="Close suppression settings" onClick={dismiss}><X size={18} /></button></div>
    <p>Unchanged, noncritical detections share a fixed cooldown window. Default: 24 hours. Critical and changed evidence still generate alerts.</p>
    {loading && <p role="status">Loading suppression settings…</p>}
    {error && <p className="api-error" role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {policy && !loading && <form className="indicator-form" onSubmit={submit} noValidate>
      {!policy.can_manage && <p className="muted-help">Read-only. Only tenant administrators can configure suppression.</p>}
      <label className="checkbox-label"><input type="checkbox" checked={enabled} disabled={!editable} onChange={event => { setEnabled(event.target.checked); setNotice(""); }} />Enable suppression</label>
      <label>Cooldown (hours)<input type="number" min="1" max="72" step="1" required value={hours} disabled={!editable} aria-describedby="suppression-hours-help" onChange={event => { setHours(event.target.value); setNotice(""); }} /></label>
      <small id="suppression-hours-help" className="muted-help">Whole hours, 1–72. Disabling suppression retains historical counts and evidence.</small>
      {policy.can_manage && <button className="button primary" disabled={!editable}>{busy ? "Saving…" : "Save suppression settings"}</button>}
    </form>}
    {conflict && <p role="status">Your draft is retained. Reload settings to discard it and load the latest revision before saving again.</p>}
    {(conflict || (!loading && !policy)) && <button className="button" disabled={loading || busy} onClick={() => { setNotice(""); setReload(value => value + 1); }}>{conflict ? "Reload settings" : "Retry suppression settings"}</button>}
  </dialog>;
}
