"use client";

import { useEffect, useRef, useState } from "react";
import { CheckCircle2, Info, TriangleAlert, X } from "lucide-react";

type ToastKind = "success" | "error" | "info";
type ToastMessage = { id: number; message: string; kind: ToastKind };
let nextToastId = 0;

export function notify(message: string, kind: ToastKind = "success") {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent("pg-toast", { detail: { message, kind } }));
}

export function useToastNotice(): [string, (message: string) => void] {
  return ["", message => { if (message) notify(message); }];
}

export function ToastViewport() {
  const viewport = useRef<HTMLDivElement>(null);
  const [items, setItems] = useState<ToastMessage[]>([]);
  const dismissers = useRef(new Map<number, () => void>());
  useEffect(() => {
    const element = viewport.current;
    if (element && !element.matches(":popover-open")) element.showPopover();
    const timers = new Map<number, number>();
    const active = new Map<string, number>();
    const keys = new Map<number, string>();
    function dismiss(id: number) {
      setItems(current => current.filter(item => item.id !== id));
      const key = keys.get(id);
      if (key && active.get(key) === id) active.delete(key);
      keys.delete(id);
      dismissers.current.delete(id);
      const timer = timers.get(id);
      if (timer !== undefined) window.clearTimeout(timer);
      timers.delete(id);
    }
    function receive(event: Event) {
      const detail = (event as CustomEvent<{ message?: string; kind?: ToastKind }>).detail;
      if (!detail?.message) return;
      const kind = detail.kind ?? "success";
      const key = `${kind}::${detail.message}`;
      const existing = active.get(key);
      if (existing !== undefined) {
        const timer = timers.get(existing);
        if (timer !== undefined) window.clearTimeout(timer);
        timers.set(existing, window.setTimeout(() => dismiss(existing), 5000));
        return;
      }
      const id = ++nextToastId;
      active.set(key, id);
      keys.set(id, key);
      dismissers.current.set(id, () => dismiss(id));
      setItems(current => [...current.slice(-3), { id, message: detail.message!, kind }]);
      timers.set(id, window.setTimeout(() => dismiss(id), 5000));
    }
    window.addEventListener("pg-toast", receive);
    return () => {
      window.removeEventListener("pg-toast", receive);
      timers.forEach(timer => window.clearTimeout(timer));
      dismissers.current.clear();
      if (element?.matches(":popover-open")) element.hidePopover();
    };
  }, []);
  return <div ref={viewport} popover="manual" className="toast-viewport" aria-label="Notifications">
    {items.map(item => <div key={item.id} className={`toast toast-${item.kind}`} role={item.kind === "error" ? "alert" : "status"}>
      {item.kind === "error" ? <TriangleAlert size={18} /> : item.kind === "info" ? <Info size={18} /> : <CheckCircle2 size={18} />}
      <span>{item.message}</span>
      <button type="button" aria-label="Dismiss notification" onClick={() => dismissers.current.get(item.id)?.()}><X size={16} /></button>
    </div>)}
  </div>;
}
