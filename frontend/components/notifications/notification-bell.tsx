"use client";

import { useEffect, useState } from "react";
import { Bell } from "lucide-react";
import Link from "next/link";
import { apiFetch, type Notification } from "@/lib/api";

export const notificationChanged = "surfacewatch:notifications-changed";

export function NotificationBell() {
  const [count, setCount] = useState<number | null>(null);

  useEffect(() => {
    let active = true;
    let request = 0;
    async function refresh() {
      if (document.visibilityState === "hidden") return;
      const generation = ++request;
      try {
        const rows = await apiFetch<Notification[]>("/notifications");
        if (active && generation === request) setCount(rows.filter((row) => !row.is_read).length);
      } catch {
        // The inbox provides the actionable API error state.
      }
    }
    refresh();
    const interval = window.setInterval(refresh, 30000);
    window.addEventListener(notificationChanged, refresh);
    window.addEventListener("focus", refresh);
    return () => {
      active = false;
      window.clearInterval(interval);
      window.removeEventListener(notificationChanged, refresh);
      window.removeEventListener("focus", refresh);
    };
  }, []);

  return (
    <Link href="/notifications" aria-label={count === null ? "Notifications" : `Notifications, ${count} unread`} title="Notifications" className="relative grid h-10 w-10 shrink-0 place-items-center rounded-lg border border-white/10 text-slate-300 hover:border-cyan-300/40 hover:text-cyan-200">
      <Bell size={18} />
      {count !== null && count > 0 && <span className="absolute -right-1 -top-1 grid min-w-5 place-items-center rounded-full border-2 border-surface-900 bg-cyan-300 px-1 text-[length:calc(0.625rem*var(--font-scale))] font-bold leading-4 text-slate-950">{count > 99 ? "99+" : count}</span>}
    </Link>
  );
}
