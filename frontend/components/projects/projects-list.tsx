"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowUpRight, Globe2, Plus, Search } from "lucide-react";
import { riskMeterTone } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { PageLoader } from "@/components/ui/page-loader";
import { apiFetch, formatApiDate, type Project } from "@/lib/api";

export function ProjectsList() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [riskFilter, setRiskFilter] = useState("");
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    apiFetch<Project[]>("/projects")
      .then((rows) => { if (active) setProjects(rows); })
      .catch((err) => { if (active) setError(err instanceof Error ? err.message : "Could not load projects."); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [retry]);

  if (loading) return <PageLoader title="Loading projects" detail="Collecting authorized scopes and risk summaries." />;
  if (error) return <Card><p role="alert" className="text-red-200">{error}</p><button onClick={() => setRetry((value) => value + 1)} className="mt-4 rounded-lg border border-white/10 px-4 py-2 text-sm font-medium">Try again</button></Card>;
  if (!projects.length) return <Card className="py-12 text-center"><Globe2 className="mx-auto mb-4 text-cyan-200" size={32} /><h2 className="text-xl font-semibold text-white">No projects yet</h2><p className="mt-2 text-slate-400">Create an authorized domain scope before running scans.</p><Button href="/projects/new" className="mt-5"><Plus size={17} />New project</Button></Card>;

  const filtered = projects.filter((item) => `${item.company_name} ${item.main_domain}`.toLowerCase().includes(query.trim().toLowerCase()) && (!riskFilter || item.risk_level === riskFilter));
  return (
    <div className="space-y-[var(--workspace-gap)]">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-slate-400">{filtered.length} of {projects.length} projects</p>
        <div className="flex w-full flex-wrap gap-2 sm:w-auto">
          <label className="relative flex-1"><Search size={17} className="absolute left-3 top-3 text-slate-500" /><input value={query} onChange={(event) => setQuery(event.target.value)} aria-label="Search projects" placeholder="Search projects" className="h-10 w-full rounded-lg border border-white/15 bg-surface-900 pl-9 pr-3 text-sm sm:w-56" /></label>
          <select value={riskFilter} onChange={(event) => setRiskFilter(event.target.value)} aria-label="Filter projects by risk" className="h-10 rounded-lg border border-white/15 bg-surface-900 px-3 text-sm text-slate-300"><option value="">All risk levels</option>{Array.from(new Set(projects.map((item) => item.risk_level))).map((risk) => <option key={risk} value={risk}>{risk}</option>)}</select>
        </div>
      </div>
      <div className="grid gap-[var(--workspace-gap)] md:grid-cols-2 xl:grid-cols-3">
        {filtered.map((item, index) => (
          <div key={item.id} className="reveal" style={{ animationDelay: `${Math.min(index, 5) * 55}ms` }}>
            <Link href={`/projects/${item.id}`} className="group block h-full rounded-xl">
              <Card className="interactive-panel h-full">
                <div className="mb-5 flex items-center justify-between gap-3"><span className="grid h-12 w-12 place-items-center rounded-xl border border-cyan-300/15 bg-cyan-300/10 text-cyan-200"><Globe2 size={23} /></span><Badge tone={item.risk_level}>{item.risk_level} risk</Badge></div>
                <h2 className="break-words text-xl font-semibold text-white">{item.company_name}</h2><p className="mt-1 break-all text-sm text-slate-400">{item.main_domain}</p>
                <div className="my-5 rounded-lg border border-white/10 bg-surface-950 p-3.5">
                  <div className="flex items-center justify-between text-sm"><span className="text-slate-400">Risk score</span><span className="font-semibold tabular-nums text-white">{item.risk_score}<span className="font-normal text-slate-500"> / 100</span></span></div>
                  <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-surface-700"><div className={`h-full rounded-full ${riskMeterTone(item.risk_level)}`} style={{ width: `${Math.max(0,Math.min(100,item.risk_score))}%` }} /></div>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs"><span className="capitalize text-slate-400">{item.scan_frequency} scans</span><span className="text-slate-400">{item.last_scan_at ? `Last scan ${formatApiDate(item.last_scan_at)}` : "No scans yet"}</span></div>
                <div className="mt-4 flex items-center justify-between border-t border-white/10 pt-4 text-sm font-semibold text-cyan-200">Open project <ArrowUpRight size={17} className="transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" /></div>
              </Card>
            </Link>
          </div>
        ))}
      </div>
      {!filtered.length && <Card className="py-10 text-center"><p className="font-semibold text-white">No matching projects</p><button type="button" onClick={() => { setQuery(""); setRiskFilter(""); }} className="mt-3 text-sm text-cyan-200 hover:underline">Reset filters</button></Card>}
    </div>
  );
}
