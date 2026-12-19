"use client";

import { useCallback, useEffect, useState } from "react";
import { Bell, Check, CheckCircle2, CircleAlert, Filter, RefreshCw, ShieldAlert, ScanLine } from "lucide-react";
import Link from "next/link";
import { Card } from "@/components/ui/card";
import { InlineLoader, PageLoader } from "@/components/ui/page-loader";
import { notify } from "@/components/ui/toast";
import { notificationChanged } from "@/components/notifications/notification-bell";
import { apiFetch, formatApiDateTime, type Notification } from "@/lib/api";
import { cn } from "@/lib/utils";

function notificationStyle(type: string) {
  if (type === "high_finding") return { Icon: ShieldAlert, color: "bg-red-500/12 text-red-200", label: "High-priority finding" };
  if (type === "scan_failed") return { Icon: CircleAlert, color: "bg-amber-500/12 text-amber-200", label: "Scan failed" };
  if (type === "scan_completed") return { Icon: CheckCircle2, color: "bg-emerald-500/12 text-emerald-200", label: "Scan completed" };
  if (type === "scan_cancelled") return { Icon: ScanLine, color: "bg-white/8 text-slate-300", label: "Scan cancelled" };
  return { Icon: Bell, color: "bg-cyan-300/10 text-cyan-200", label: "Notification" };
}

export function NotificationsClient() {
  const [notifications, setNotifications] = useState<Notification[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState<"all" | "unread">("all");
  const [pending, setPending] = useState<Set<string>>(new Set());

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setNotifications(await apiFetch<Notification[]>("/notifications"));
      window.dispatchEvent(new Event(notificationChanged));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load notifications.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  async function markRead(id: string) {
    setPending((current) => new Set(current).add(id));
    try {
      const updated = await apiFetch<Notification>(`/notifications/${id}/read`, { method: "PATCH" });
      setNotifications((current) => current.map((item) => item.id === id ? updated : item));
      window.dispatchEvent(new Event(notificationChanged));
      notify("Notification marked as read.");
    } catch (err) {
      notify(err instanceof Error ? err.message : "Could not mark notification as read.", "error");
    } finally {
      setPending((current) => { const next = new Set(current); next.delete(id); return next; });
    }
  }

  const unread = notifications.filter((item) => !item.is_read).length;
  const rows = filter === "unread" ? notifications.filter((item) => !item.is_read) : notifications;

  if (loading && !notifications.length) return <PageLoader title="Loading notification inbox" detail="Checking recent notifications and unread messages." />;

  return (
    <div className="space-y-[var(--workspace-gap)]">
      <div className="grid gap-4 sm:grid-cols-3">
        <Card><p className="text-sm text-slate-400">Recent notifications</p><p className="mt-2 text-3xl font-semibold tabular-nums text-white">{notifications.length}</p></Card>
        <Card className="border-cyan-300/20"><p className="text-sm text-cyan-200">Unread</p><p className="mt-2 text-3xl font-semibold tabular-nums text-white">{unread}</p></Card>
        <Card><p className="text-sm text-slate-400">Read</p><p className="mt-2 text-3xl font-semibold tabular-nums text-white">{notifications.length - unread}</p></Card>
      </div>
      <Card className="p-0">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 px-4 py-4 sm:px-5">
          <div className="flex items-center gap-2"><Filter size={17} className="text-slate-400" /><div className="flex rounded-lg bg-surface-950 p-1" role="group" aria-label="Notification filter">
            {(["all", "unread"] as const).map((value) => <button key={value} type="button" aria-pressed={filter === value} onClick={() => setFilter(value)} className={cn("rounded-md px-3 py-1.5 text-sm font-medium capitalize", filter === value ? "bg-surface-800 text-white" : "text-slate-400 hover:text-white")}>{value}</button>)}
          </div></div>
          <button type="button" onClick={load} disabled={loading || pending.size > 0} className="flex items-center gap-2 rounded-lg border border-white/10 px-3 py-2 text-sm text-slate-300 hover:text-white disabled:opacity-60"><RefreshCw size={15} className={loading ? "animate-spin" : ""} />Refresh</button>
        </div>
        {loading && <div className="p-5"><InlineLoader label="Loading notifications" /></div>}
        {error && <div className="p-5 text-sm text-red-200" role="alert">{error}</div>}
        {!loading && !error && <div className="divide-y divide-white/10">
          {rows.map((item) => {
            const { Icon, color, label } = notificationStyle(item.notification_type);
            return (
              <article key={item.id} className={cn("flex flex-wrap items-start gap-3 px-4 py-[var(--list-item-padding)] transition-colors sm:flex-nowrap sm:px-5", !item.is_read && "bg-cyan-300/[0.035]")}>
                <span className={`grid h-11 w-11 shrink-0 place-items-center rounded-xl ${color}`}><Icon size={20} /></span>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2"><span className="text-xs font-medium text-slate-400">{label}</span>{!item.is_read && <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-200"><span className="h-1.5 w-1.5 rounded-full bg-cyan-300" />Unread</span>}</div>
                  <h2 className="mt-1 text-base font-semibold text-white">{item.title}</h2>
                  <p className="mt-1 break-words text-sm leading-6 text-slate-300">{item.message}</p>
                  <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500"><span>{formatApiDateTime(item.created_at)}</span>{item.project_id && <Link href={`/projects/${item.project_id}`} className="font-semibold text-cyan-200 hover:underline">Open project</Link>}</div>
                </div>
                <div className="ml-auto">
                  {item.is_read ? <span className="flex items-center gap-1.5 py-2 text-xs text-slate-400"><Check size={15} />Read</span> : <button type="button" onClick={() => markRead(item.id)} disabled={pending.has(item.id)} className="flex items-center gap-1.5 rounded-lg border border-white/15 px-3 py-2 text-xs font-medium text-slate-300 hover:border-cyan-300/40 hover:text-cyan-200 disabled:opacity-60"><Check size={15} />{pending.has(item.id) ? "Saving…" : "Mark read"}</button>}
                </div>
              </article>
            );
          })}
          {!rows.length && <div className="py-14 text-center"><Bell className="mx-auto text-cyan-200" size={30} /><h2 className="mt-4 font-semibold text-white">{filter === "unread" ? "All caught up" : "No notifications yet"}</h2><p className="mt-2 text-sm text-slate-400">{filter === "unread" ? "Read messages are available in All." : "Scan updates and important findings will appear here."}</p></div>}
        </div>}
      </Card>
    </div>
  );
}
