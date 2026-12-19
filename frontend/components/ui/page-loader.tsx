"use client";

import { Radar } from "lucide-react";
import { Card } from "@/components/ui/card";
import { cn } from "@/lib/utils";

export function LoadingMark({ className }: { className?: string }) {
  return (
    <div aria-hidden="true" className={cn("relative grid h-16 w-16 shrink-0 place-items-center", className)}>
      <span className="absolute inset-0 rounded-full border border-cyan-300/20 bg-cyan-300/5" />
      <span className="absolute inset-1 rounded-full border-2 border-cyan-300/65 border-b-transparent animate-spin" />
      <span className="grid h-3/5 w-3/5 place-items-center rounded-xl bg-cyan-300/10 text-cyan-200"><Radar className="h-3/5 w-3/5" /></span>
    </div>
  );
}

export function PageLoader({ title = "Loading workspace", detail = "Preparing live project data." }: { title?: string; detail?: string }) {
  return (
    <Card className="overflow-hidden" >
      <div role="status" className="flex min-h-[290px] items-center justify-center">
        <div className="w-full max-w-sm text-center">
          <LoadingMark className="mx-auto" />
          <h2 className="mt-5 text-xl font-semibold text-white">{title}</h2>
          <p className="mt-2 text-sm text-slate-400">{detail}</p>
          <div className="mx-auto mt-6 h-1.5 w-44 overflow-hidden rounded-full bg-surface-800"><div className="route-progress h-full w-1/3 rounded-full bg-cyan-300" /></div>
        </div>
      </div>
    </Card>
  );
}

export function InlineLoader({ label = "Loading data" }: { label?: string }) {
  return <div role="status" className="mb-4 flex items-center gap-3 rounded-lg border border-cyan-300/15 bg-cyan-300/8 px-4 py-3 text-sm font-medium text-cyan-100"><LoadingMark className="h-8 w-8" /><span>{label}</span></div>;
}
