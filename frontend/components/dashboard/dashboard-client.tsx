"use client";

import { useEffect, useMemo, useState } from "react";
import { Activity, AlertTriangle, ArrowRight, ChevronRight, Clock, Globe2, Network, ShieldCheck, ShieldAlert, Radar } from "lucide-react";
import Link from "next/link";
import { riskMeterTone } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { PageLoader } from "@/components/ui/page-loader";
import { StatCard } from "@/components/dashboard/stat-card";
import { RiskTrendChart, SeverityChart, type RiskTrendPoint, type SeverityPoint } from "@/components/dashboard/charts";
import { apiDateMs, apiFetch, formatApiDate, formatApiDateTime, type DashboardSummary, type Project } from "@/lib/api";

const severityOrder = ["critical", "high", "medium", "low", "info"];
const severityLabels: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

export function DashboardClient() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    apiFetch<Project[]>("/projects").then((rows) => {
      if (!active) return;
      setProjects(rows);
      setSelectedProjectId((current) => rows.some((project) => project.id === current) ? current : rows[0]?.id ?? "");
      if (!rows.length) setLoading(false);
    }).catch((err) => {
      if (active) { setError(err instanceof Error ? err.message : "Could not load projects."); setLoading(false); }
    });
    return () => { active = false; };
  }, [retry]);

  useEffect(() => {
    if (!selectedProjectId) return;
    let active = true;
    setLoading(true);
    setError(null);
    setSummary(null);
    apiFetch<DashboardSummary>(`/projects/${selectedProjectId}/dashboard`).then((data) => {
      if (active) setSummary(data);
    }).catch((err) => {
      if (active) setError(err instanceof Error ? err.message : "Could not load dashboard.");
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, [selectedProjectId, retry]);

  const riskTrendData = useMemo<RiskTrendPoint[]>(() => {
    if (!summary) return [];
    const points = summary.recent_scans.filter((scan) => scan.started_at && ["completed", "partial"].includes(scan.status)).slice()
      .sort((a, b) => apiDateMs(a.started_at ?? "") - apiDateMs(b.started_at ?? ""))
      .map((scan) => ({ date: formatApiDate(scan.started_at ?? ""), score: scan.risk_score }));
    return points.length ? points : [{ date: "Current", score: summary.project.risk_score }];
  }, [summary]);

  const severityData = useMemo<SeverityPoint[]>(() => severityOrder.map((severity) => ({
    name: severityLabels[severity], value: summary?.severity_counts[severity] ?? summary?.severity_counts[severityLabels[severity]] ?? 0
  })), [summary]);

  const selectedProject = projects.find((project) => project.id === selectedProjectId);

  return (
    <div className="space-y-[var(--workspace-gap)]">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-3xl font-semibold text-white sm:text-[length:calc(2.125rem*var(--font-scale))]">Exposure overview</h1>
          <p className="mt-2 text-sm text-slate-400">Monitor your external assets, findings and scan activity.</p>
        </div>
        {projects.length > 0 && <div className="flex flex-wrap items-center gap-2">
          <label className="sr-only" htmlFor="dashboard-project">Select project</label>
          <select id="dashboard-project" value={selectedProjectId} onChange={(event) => { setLoading(true); setSummary(null); setSelectedProjectId(event.target.value); }} className="h-10 max-w-full rounded-lg border border-white/15 bg-surface-900 px-3 text-sm font-medium text-white focus:border-cyan-300">
            {projects.map((project) => <option key={project.id} value={project.id}>{project.company_name}</option>)}
          </select>
          {selectedProject && <Button href={`/projects/${selectedProject.id}`} variant="secondary">Project details <ChevronRight size={15} /></Button>}
        </div>}
      </div>
      {loading && <PageLoader title="Loading dashboard" detail="Fetching project metrics, scan history, and finding severity." />}
      {!loading && error && <Card><p role="alert" className="text-red-200">{error}</p><button onClick={() => setRetry((value) => value + 1)} className="mt-4 rounded-lg border border-white/10 px-4 py-2 text-sm font-semibold">Try again</button></Card>}
      {!loading && !error && !summary && <Card className="py-12 text-center"><Radar className="mx-auto text-cyan-200" size={33} /><h2 className="mt-4 text-xl font-semibold text-white">No projects yet</h2><p className="mt-2 text-slate-400">Create an authorized project to populate the dashboard.</p><Button href="/projects/new" className="mt-5">Create project</Button></Card>}
      {!loading && !error && summary && (
        <div key={summary.project.id} className="page-enter space-y-[var(--workspace-gap)]">
          <Card className="relative overflow-hidden border-cyan-300/20 p-0">
            <div aria-hidden="true" className="surface-grid pointer-events-none absolute inset-0 opacity-50" />
            <div className="relative flex flex-wrap items-center justify-between gap-6 bg-gradient-to-r from-surface-900 via-surface-900/90 to-cyan-300/5 p-[var(--panel-padding)]">
              <div className="flex min-w-0 items-center gap-4">
                <div className="grid h-12 w-12 sm:h-[68px] sm:w-[68px] shrink-0 place-items-center rounded-xl border border-cyan-300/25 bg-cyan-300/10 text-cyan-200">
                  <Globe2 size={30} strokeWidth={1.6} />
                </div>
                <div className="min-w-0">
                  <p className="mb-1 text-xs font-semibold uppercase tracking-wider text-cyan-200">Selected project</p>
                  <h2 className="break-words text-xl font-semibold text-white sm:text-2xl">{summary.project.company_name}</h2>
                  <p className="mt-1 break-all text-sm text-slate-400">{summary.project.main_domain}</p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-5">
                <div className="text-right"><p className="text-xs font-medium text-slate-400">Project risk score</p><p className="mt-1 text-3xl font-semibold tabular-nums text-white">{summary.project.risk_score}<span className="ml-1 text-base text-slate-400">/100</span></p></div>
                <Badge tone={summary.project.risk_level}>{summary.project.risk_level} risk</Badge>
              </div>
            </div>
            <div className="h-1 bg-surface-800"><div className={`h-full rounded-r-full ${riskMeterTone(summary.project.risk_level)} transition-[width] duration-700`} style={{ width: `${Math.min(100, Math.max(0, summary.project.risk_score))}%` }} /></div>
          </Card>
          <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
            <div className="reveal"><StatCard label="Total assets" value={String(summary.total_assets)} delta={`${summary.active_subdomains} active assets`} href={`/projects/${summary.project.id}/assets`} icon={Globe2} /></div>
            <div className="reveal [--reveal-delay:55ms]"><StatCard label="Open ports" value={String(summary.open_ports)} delta="Public services observed" href={`/projects/${summary.project.id}/assets`} icon={Network} /></div>
            <div className="reveal [--reveal-delay:110ms]"><StatCard label="Critical / high" value={String(summary.critical_high_findings)} delta="Open high-priority findings" href={`/projects/${summary.project.id}/findings`} icon={ShieldAlert} tone="danger" /></div>
            <div className="reveal [--reveal-delay:165ms]"><StatCard label="Missing headers" value={String(summary.missing_security_headers)} delta="Missing security controls" href={`/projects/${summary.project.id}/findings`} icon={ShieldCheck} tone="warning" /></div>
          </div>
          <div className="grid gap-[var(--workspace-gap)] xl:grid-cols-[1.3fr_0.7fr]">
            <Card><div className="mb-5 flex flex-wrap items-start justify-between gap-2"><div><h2 className="flex items-center gap-2 text-lg font-semibold text-white"><Activity size={18} className="text-cyan-200" /> Risk trend</h2><p className="mt-1 text-xs text-slate-400">{riskTrendData[0]?.date === "Current" ? "Current project score" : "Recent completed or partial scan scores"}</p></div><span className="rounded-md bg-cyan-300/10 px-2.5 py-1.5 text-xs font-medium text-cyan-200">Scale 0–100</span></div><RiskTrendChart data={riskTrendData} /></Card>
            <Card><h2 className="text-lg font-semibold text-white">Finding severity</h2><p className="mb-5 mt-1 text-xs text-slate-400">Distribution by risk level</p><SeverityChart data={severityData} /></Card>
          </div>
          <div className="grid gap-[var(--workspace-gap)] xl:grid-cols-2">
            <Card>
              <div className="mb-4 flex items-center justify-between"><h2 className="flex items-center gap-2 text-lg font-semibold text-white"><AlertTriangle size={18} className="text-amber-200" /> Risky changes</h2><span className="shrink-0 text-xs text-slate-400">{summary.recent_changes.length} recent</span></div>
              <div className="divide-y divide-white/10">
                {summary.recent_changes.map((change) => <div key={change.id} className="flex items-start justify-between gap-3 py-[var(--list-row-padding)]"><div className="min-w-0"><p className="font-medium capitalize text-white">{change.change_type.replaceAll("_", " ")}</p><p className="mt-1 break-words text-sm text-slate-400">{change.new_value ?? change.old_value ?? "Change detected"}</p><p className="mt-1 text-xs text-slate-500">{formatApiDateTime(change.detected_at)}</p></div><Badge tone={change.severity}>{change.severity}</Badge></div>)}
                {!summary.recent_changes.length && <p className="py-8 text-center text-sm text-slate-400">No changes recorded yet.</p>}
              </div>
            </Card>
            <Card>
              <div className="mb-4 flex items-center justify-between gap-2"><h2 className="flex items-center gap-2 text-lg font-semibold text-white"><Clock size={18} className="text-cyan-200" /> Recent scans</h2><Link href={`/projects/${summary.project.id}/scans`} className="flex items-center gap-1 text-xs font-semibold text-cyan-200">View all <ArrowRight size={14} /></Link></div>
              <div className="divide-y divide-white/10">
                {summary.recent_scans.map((scan) => <Link key={scan.id} href={`/scans/${scan.id}`} className="group flex items-center justify-between gap-3 rounded-lg px-2 py-[var(--list-row-padding)] hover:bg-white/6"><div className="min-w-0"><p className="truncate text-sm font-semibold text-white group-hover:text-cyan-200">Scan {scan.id.slice(0, 8)}</p><p className="mt-1 text-xs text-slate-400">{scan.started_at ? formatApiDateTime(scan.started_at) : "Not started"}</p></div><div className="text-right"><Badge tone={scan.status === "failed" ? "high" : scan.status === "partial" ? "medium" : ["queued", "pending", "claimed", "running"].includes(scan.status) ? "info" : "low"}>{scan.status}</Badge><p className="mt-1 text-xs text-slate-500">Risk {scan.risk_score}</p></div><ChevronRight size={16} className="shrink-0 text-slate-500" /></Link>)}
                {!summary.recent_scans.length && <p className="py-8 text-center text-sm text-slate-400">No scans recorded yet.</p>}
              </div>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
