"use client";

import { AlertCircle, CheckCircle2, Info, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";

type Tone = "success" | "error" | "info";
type Toast = { id: number; message: string; tone: Tone };
const eventName = "surfacewatch:toast";
let nextId = 0;

export function notify(message: string, tone: Tone = "success") {
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent<Toast>(eventName, { detail: { id: ++nextId, message, tone } }));
  }
}

export function ToastViewport() {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const timers = useRef(new Map<number, ReturnType<typeof setTimeout>>());

  function dismiss(id: number) {
    clearTimeout(timers.current.get(id));
    timers.current.delete(id);
    setToasts((previous) => previous.filter((toast) => toast.id !== id));
  }

  useEffect(() => {
    const pending = timers.current;
    function receive(event: Event) {
      const toast = (event as CustomEvent<Toast>).detail;
      setToasts((previous) => [...previous, toast]);
      if (toast.tone !== "error") pending.set(toast.id, setTimeout(() => dismiss(toast.id), 6500));
    }
    window.addEventListener(eventName, receive);
    return () => {
      window.removeEventListener(eventName, receive);
      pending.forEach(clearTimeout);
      pending.clear();
    };
  }, []);

  return (
    <div className="pointer-events-none fixed bottom-4 right-4 z-[110] flex w-[min(24rem,calc(100%-2rem))] flex-col gap-3 sm:bottom-6 sm:right-6" aria-live="polite" aria-relevant="additions">
      {toasts.map(({ id, message, tone }) => {
        const Icon = tone === "success" ? CheckCircle2 : tone === "error" ? AlertCircle : Info;
        return (
          <div key={id} role={tone === "error" ? "alert" : "status"} className="pointer-events-auto popover-enter flex items-start gap-3 rounded-xl border border-white/15 bg-surface-900 p-4 shadow-xl shadow-black/15">
            <Icon size={20} className={tone === "success" ? "shrink-0 text-emerald-200" : tone === "error" ? "shrink-0 text-red-200" : "shrink-0 text-cyan-200"} />
            <p className="flex-1 text-sm font-medium leading-5 text-white">{message}</p>
            <button type="button" aria-label="Dismiss notification" onClick={() => dismiss(id)} className="rounded p-1 text-slate-400 hover:text-white"><X size={16} /></button>
          </div>
        );
      })}
    </div>
  );
}
