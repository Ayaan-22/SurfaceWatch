"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { PageLoader } from "@/components/ui/page-loader";
import { apiDateMs, apiFetch, formatApiDateTime, type Scan } from "@/lib/api";
import { scans as demoScans } from "@/lib/demo-data";
import { SCAN_COVERAGE_HEADINGS } from "@/lib/scan-coverage-presentation";

export function ScansTable({ projectId }: { projectId?: string }) {
  const [apiScans, setApiScans] = useState<Scan[] | null>(null);
  const [loading, setLoading] = useState(Boolean(projectId));
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!projectId) return;
    apiFetch<Scan[]>(`/projects/${projectId}/scans`)
      .then(setApiScans)
      .catch((err) => setError(err instanceof Error ? err.message : "Could not load scans."))
      .finally(() => setLoading(false));
  }, [projectId]);

  if (loading) return <PageLoader title="Loading scan history" detail="Collecting recorded scans and coverage." />;

  const rows = apiScans
    ? apiScans.map((scan) => ({
        id: scan.id,
        status: scan.status,
        started: scan.started_at ? formatApiDateTime(scan.started_at) : "Queued",
        duration: scan.finished_at && scan.started_at ? `${Math.max(1, Math.round((apiDateMs(scan.finished_at) - apiDateMs(scan.started_at)) / 1000))}s` : "-",
        resolved: scan.targets_resolved,
        unresolved: scan.targets_unresolved,
        assessed: scan.targets_assessed,
        findings: scan.findings_created,
        score: scan.risk_score,
        profile: scan.scan_profile
      }))
    : projectId ? [] : demoScans;

  return (
    <Card>
      {error ? <p className="mb-4 rounded-md border border-red-400/30 bg-red-500/10 p-3 text-sm text-red-100">{error}</p> : null}
      <div className="overflow-x-auto">
        <table className="w-full min-w-[920px] text-left text-sm">
          <thead className="text-slate-400">
            <tr className="border-b border-white/10">
              {["Scan ID", "Start time", "Duration", "Status", "Profile", ...SCAN_COVERAGE_HEADINGS, "Findings", "Scan risk"].map((heading) => <th key={heading} className="py-3 pr-4 font-medium">{heading}</th>)}
            </tr>
          </thead>
          <tbody>
            {rows.map((scan) => (
              <tr key={scan.id} className="border-b border-white/6 text-slate-200">
                <td className="py-4 pr-4 font-medium text-white"><Link className="text-cyan-100 hover:text-cyan-200" href={`/scans/${scan.id}`}>{scan.id}</Link></td>
                <td className="py-4 pr-4">{scan.started}</td>
                <td className="py-4 pr-4">{scan.duration}</td>
                <td className="py-4 pr-4"><Badge tone={scan.status === "failed" ? "high" : scan.status === "partial" ? "medium" : ["queued", "pending", "claimed", "running"].includes(scan.status) ? "info" : "low"}>{scan.status}</Badge></td>
                <td className="py-4 pr-4 capitalize">{scan.profile}</td>
                <td className="py-4 pr-4">{scan.resolved}</td>
                <td className="py-4 pr-4">{scan.unresolved}</td>
                <td className="py-4 pr-4">{scan.assessed}</td>
                <td className="py-4 pr-4">{scan.findings}</td>
                <td className="py-4 pr-4">{scan.score}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!loading && !rows.length ? <p className="py-6 text-slate-400">No scans yet. Start one from the project overview.</p> : null}
      </div>
    </Card>
  );
}
