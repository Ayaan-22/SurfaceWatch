import { ArrowUpRight, type LucideIcon } from "lucide-react";
import Link from "next/link";
import { Card } from "@/components/ui/card";

export function StatCard({ label, value, delta, href, icon: Icon, tone = "default" }: { label: string; value: string; delta: string; href?: string; icon: LucideIcon; tone?: "default" | "warning" | "danger" }) {
  const iconTone = tone === "danger" ? "bg-red-500/12 text-red-200" : tone === "warning" ? "bg-amber-500/12 text-amber-200" : "bg-cyan-300/10 text-cyan-200";
  const content = (
    <Card className={`h-full p-[var(--stat-padding)] sm:p-[var(--panel-padding)] ${href ? "interactive-panel group" : ""}`}>
      <div className="flex items-center justify-between gap-2">
        <span className={`grid h-10 w-10 place-items-center rounded-lg ${iconTone}`}><Icon size={20} /></span>
        {href && <ArrowUpRight size={17} className="text-slate-500 transition group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-cyan-200" />}
      </div>
      <p className="mt-4 text-xs sm:mt-5 sm:text-sm font-medium text-slate-400">{label}</p>
      <p className="mt-1 text-3xl font-semibold sm:text-4xl tracking-tight tabular-nums text-white">{value}</p>
      <p className="mt-2 text-xs text-slate-400">{delta}</p>
    </Card>
  );
  return href ? <Link href={href} aria-label={`Open ${label}`} className="block rounded-xl">{content}</Link> : content;
}
