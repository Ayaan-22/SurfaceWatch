"use client";

import Link from "next/link";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ChevronRight, RefreshCw, RotateCcw, Search, StopCircle } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { notify } from "@/components/ui/toast";
import { Card } from "@/components/ui/card";
import { PageLoader } from "@/components/ui/page-loader";
import {
  apiDateMs,
  apiFetch,
  formatApiDateTime,
  type Asset,
  type Change,
  type Scan,
  type ScanAssetResult,
  type ScanLog
} from "@/lib/api";
import {
  checkStageCoverage,
  coveragePercent,
  diagnosticEventCount,
  formatCoveragePercent,
  groupDiagnosticRecords,
  scanLimitationsTitle,
  summarizeCheckStages,
  summarizeDiagnosticSeverities,
  type CheckStageSummary,
  type DiagnosticSeveritySummary
} from "@/lib/scan-detail-presentation";

type JsonRecord = Record<string, unknown>;
type TargetStatusFilter = "all" | "assessed" | "completed" | "partial" | "failed" | "blocked" | "unresolved" | "findings" | "diagnostics";
type TargetRiskFilter = "all" | "critical" | "high" | "medium" | "low" | "info" | "unknown";
type TargetSort = "priority" | "findings" | "diagnostics" | "hostname";

type DiscoverySourceHealth = {
  name: string;
  status: string;
  count: number | null;
  durationMs: number | null;
  errorType: string | null;
  attempts: number | null;
  error: string | null;
};

const OBSERVATION_GROUPS: { key: keyof ScanAssetResult; label: string }[] = [
  { key: "http_observations", label: "HTTP observations" },
  { key: "tls_observations", label: "TLS observations" },
  { key: "port_observations", label: "Port observations" },
  { key: "header_observations", label: "Header observations" },
  { key: "technology_observations", label: "Technology observations" },
  { key: "exposure_observations", label: "Exposure observations" },
  { key: "finding_observations", label: "Finding observations" }
];

function formatElapsed(ms: number) {
  const totalSeconds = Math.max(0, Math.floor(ms / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  if (minutes >= 60) {
    const hours = Math.floor(minutes / 60);
    const remainingMinutes = minutes % 60;
    return `${hours}h ${remainingMinutes}m ${seconds}s`;
  }
  return `${minutes}m ${seconds}s`;
}

function isActiveScan(status: string) {
  return status === "pending" || status === "queued" || status === "claimed" || status === "running";
}

function asRecord(value: unknown): JsonRecord | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as JsonRecord : null;
}

function firstDisplayValue(record: JsonRecord | null, keys: string[]) {
  if (!record) return null;
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string" && value.trim()) return value;
    if (typeof value === "number" || typeof value === "boolean") return String(value);
  }
  return null;
}

function prettyJson(value: unknown) {
  try {
    return JSON.stringify(value, null, 2) ?? String(value);
  } catch {
    return String(value);
  }
}

function asFiniteNumber(value: unknown) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

const DIAGNOSTIC_KIND_LABELS: Record<string, string> = {
  scanner: "Scanner failure",
  scanner_failure: "Scanner failure",
  network_timeout: "Network timeout",
  network_unreachable: "Network unreachable",
  tls_validation: "TLS validation",
  policy: "Policy event",
  policy_event: "Policy event",
  unresolved: "Target unresolved",
  target_unresolved: "Target unresolved",
  observation: "Observation"
};

function humanizeDiagnosticValue(value: string) {
  const normalized = value.trim().toLowerCase().replaceAll("-", "_");
  const knownLabel = DIAGNOSTIC_KIND_LABELS[normalized];
  if (knownLabel) return knownLabel;
  return normalized
    .split("_")
    .filter(Boolean)
    .map((part) => `${part.charAt(0).toUpperCase()}${part.slice(1)}`)
    .join(" ");
}

function diagnosticTone(severity: string | null) {
  const normalized = severity?.toLowerCase();
  if (normalized === "error" || normalized === "critical" || normalized === "high") return "high";
  if (normalized === "warning" || normalized === "medium") return "medium";
  if (normalized === "low") return "low";
  return "info";
}

function diagnosticCountTone(summary: DiagnosticSeveritySummary) {
  if (summary.error) return "text-red-200";
  if (summary.warning) return "text-amber-200";
  if (summary.info) return "text-slate-200";
  return "text-slate-400";
}

function sourceHealthRows(metadata: Scan["discovery_metadata"]): DiscoverySourceHealth[] {
  const metadataRecord = asRecord(metadata);
  const sourceContainer = asRecord(metadataRecord?.sources) ?? asRecord(metadataRecord?.providers);

  if (sourceContainer) {
    return Object.entries(sourceContainer).map(([name, value]) => {
      const record = asRecord(value);
      const error = firstDisplayValue(record, ["error", "message", "detail"]);
      const explicitErrorType = firstDisplayValue(record, ["error_type", "errorType"]);
      return {
        name,
        status: firstDisplayValue(record, ["status", "state"]) ?? "unknown",
        count: asFiniteNumber(record?.count ?? record?.results ?? record?.result_count),
        durationMs: asFiniteNumber(record?.duration_ms ?? record?.durationMs ?? record?.latency_ms),
        errorType: explicitErrorType ?? (error?.includes(":") ? error.split(":", 1)[0] : null),
        attempts: asFiniteNumber(record?.attempts ?? record?.attempt_count ?? record?.retries),
        error
      };
    });
  }

  if (Array.isArray(metadata)) {
    return metadata.flatMap((value, index) => {
      const record = asRecord(value);
      if (!record) return [];
      const error = firstDisplayValue(record, ["error", "message", "detail"]);
      const explicitErrorType = firstDisplayValue(record, ["error_type", "errorType"]);
      return [{
        name: firstDisplayValue(record, ["source", "provider", "name"]) ?? `source ${index + 1}`,
        status: firstDisplayValue(record, ["status", "state"]) ?? "unknown",
        count: asFiniteNumber(record.count ?? record.results ?? record.result_count),
        durationMs: asFiniteNumber(record.duration_ms ?? record.durationMs ?? record.latency_ms),
        errorType: explicitErrorType ?? (error?.includes(":") ? error.split(":", 1)[0] : null),
        attempts: asFiniteNumber(record.attempts ?? record.attempt_count ?? record.retries),
        error
      }];
    });
  }

  return [];
}

function metadataSummary(metadata: Scan["discovery_metadata"]) {
  const record = asRecord(metadata);
  if (!record) return [];
  const fields = [
    ["total_candidates", "Candidates collected"],
    ["returned_candidates", "Candidates retained"],
    ["truncated", "Candidate limit reached"],
    ["complete", "All sources completed"],
    ["aggressive_dns_enabled", "Aggressive DNS"],
  ] as const;
  return fields.flatMap(([key, label]) => {
    if (!(key in record)) return [];
    const value = record[key];
    if (typeof value === "boolean") return [{ label, value: value ? "Yes" : "No" }];
    if (typeof value === "string" || typeof value === "number") return [{ label, value: String(value) }];
    return [];
  });
}

function formatDuration(durationMs: number | null) {
  if (durationMs === null) return "Not recorded";
  if (durationMs < 1000) return `${Math.round(durationMs)} ms`;
  return `${(durationMs / 1000).toFixed(durationMs < 10000 ? 1 : 0)} s`;
}

function targetIsResolved(result: ScanAssetResult) {
  return result.ip_addresses.length > 0;
}

function discoveryOnlyAddresses(result: ScanAssetResult) {
  if (result.ip_addresses.length) return [];
  const dnsCheck = asRecord(result.checks.dns);
  const addresses = dnsCheck?.discovery_addresses;
  return Array.isArray(addresses)
    ? addresses.filter((value): value is string => typeof value === "string" && Boolean(value))
    : [];
}

function targetIsAssessed(result: ScanAssetResult) {
  const status = result.scan_status.toLowerCase();
  return targetIsResolved(result) && (status === "completed" || status === "partial");
}

const RISK_PRIORITY: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
  unknown: 0
};

function scanRiskLevel(score: number) {
  if (score <= 20) return "low";
  if (score <= 50) return "medium";
  if (score <= 75) return "high";
  return "critical";
}

function statusTone(status: string) {
  const normalized = status.toLowerCase();
  if (normalized.includes("fail") || normalized.includes("error") || normalized.includes("timed_out") || normalized.includes("not_scanned")) return "high";
  if (isActiveScan(normalized) || normalized.includes("blocked") || normalized.includes("partial") || normalized.includes("skip") || normalized.includes("unresolved") || normalized.includes("cancel")) return "medium";
  return "low";
}

const SOURCE_LABELS: Record<string, string> = {
  certificate_transparency: "Certificate transparency",
  passive_seed_dns: "Passive DNS seed",
  aggressive_dns: "Aggressive DNS",
  dns_resolution: "DNS resolution",
  certspotter: "CertSpotter",
  crtsh: "crt.sh",
  hostsearch: "HackerTarget host search",
  rapiddns: "RapidDNS"
};

function sourceLabel(source: string | null) {
  if (!source) return "Source not recorded";
  return SOURCE_LABELS[source.toLowerCase()] ?? humanizeDiagnosticValue(source);
}

function assessmentLabel(result: ScanAssetResult) {
  const status = result.scan_status.toLowerCase();
  if (status === "completed") return "completed";
  if (status === "partial") return "partial";
  if (status === "blocked") return "blocked by scope";
  if (status === "unresolved") return "unresolved";
  if (!targetIsResolved(result)) return humanizeDiagnosticValue(status || "not_assessed");
  return humanizeDiagnosticValue(status);
}

function hasMetadata(value: Scan["discovery_metadata"]) {
  if (Array.isArray(value)) return value.length > 0;
  return Boolean(value && Object.keys(value).length > 0);
}

function MetricCard({ label, value, detail, tone = "info" }: { label: string; value: string | number; detail: string; tone?: string }) {
  return (
    <Card>
      <p className="text-sm text-slate-400">{label}</p>
      <div className="mt-3 flex items-center gap-3">
        <p className="text-3xl font-semibold text-white">{value}</p>
        <Badge tone={tone}>{detail}</Badge>
      </div>
    </Card>
  );
}

function CoverageBar({ label, percent, summary, detail, tone = "bg-cyan-300" }: { label: string; percent: number | null; summary: string; detail: string; tone?: string }) {
  const percentText = formatCoveragePercent(percent);
  return (
    <section className="rounded-md border border-white/10 bg-surface-950 p-4">
      <div className="flex items-end justify-between gap-3">
        <div>
          <p className="text-sm text-slate-400">{label}</p>
          <p className="mt-2 text-2xl font-semibold text-white">{percentText}</p>
        </div>
        <p className="text-right text-sm text-slate-300">{summary}</p>
      </div>
      {percent !== null ? (
        <div
          aria-label={label}
          aria-valuemax={100}
          aria-valuemin={0}
          aria-valuenow={percent}
          aria-valuetext={percentText}
          className="mt-3 h-2 overflow-hidden rounded-full bg-surface-700"
          role="progressbar"
        >
          <div className={`h-full rounded-full transition-[width] duration-500 ${tone}`} style={{ width: `${percent}%` }} />
        </div>
      ) : null}
      <p className="mt-3 text-xs leading-5 text-slate-400">{detail}</p>
    </section>
  );
}

function RawJsonDisclosure({ label, value }: { label: ReactNode; value: unknown }) {
  const [open, setOpen] = useState(false);
  return (
    <details open={open} onToggle={(event) => setOpen(event.currentTarget.open)} className="group/raw rounded-md border border-white/10 bg-black/20">
      <summary className="flex cursor-pointer list-none items-center gap-2 rounded-md px-3 py-2 text-xs font-medium text-slate-300 outline-none hover:bg-white/[0.03] focus-visible:ring-2 focus-visible:ring-cyan-300/70">
        <ChevronRight aria-hidden="true" className={`h-3.5 w-3.5 shrink-0 transition-transform ${open ? "rotate-90" : ""}`} />
        {label}
      </summary>
      {open ? <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-words border-t border-white/10 p-3 text-xs leading-5 text-slate-300">{prettyJson(value)}</pre> : null}
    </details>
  );
}

function observationDescriptor(label: string, item: unknown, index: number) {
  const record = asRecord(item);
  if (!record) return `${label.replace(/ observations$/i, "")} record ${index + 1}`;
  const ipAddress = firstDisplayValue(record, ["ip_address", "ip"]);
  const status = firstDisplayValue(record, ["status_code", "status", "state", "result"]);
  const port = firstDisplayValue(record, ["port"]);
  const service = firstDisplayValue(record, ["service_guess", "service"]);
  const endpoint = firstDisplayValue(record, ["requested_url", "url", "endpoint", "path"]);
  const name = firstDisplayValue(record, ["title", "name", "header", "subject_common_name", "technology"]);
  const primary = port ? `Port ${port}${service ? ` (${service})` : ""}` : endpoint ?? name ?? `${label.replace(/ observations$/i, "")} record ${index + 1}`;
  return [primary, status, ipAddress].filter(Boolean).join(" · ");
}

function observationRollup(items: unknown[]) {
  const statuses = new Map<string, number>();
  const ips = new Set<string>();
  items.forEach((item) => {
    const record = asRecord(item);
    const status = firstDisplayValue(record, ["status", "status_code", "state", "result"]);
    const ip = firstDisplayValue(record, ["ip_address", "ip"]);
    if (status) statuses.set(status, (statuses.get(status) ?? 0) + 1);
    if (ip) ips.add(ip);
  });
  const statusText = [...statuses.entries()]
    .sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]))
    .slice(0, 4)
    .map(([status, count]) => `${count} ${status}`)
    .join(" · ");
  const ipText = ips.size ? `${ips.size} IP${ips.size === 1 ? "" : "s"}` : "";
  return [statusText, ipText].filter(Boolean).join(" · ");
}

function ObservationGroup({ label, items }: { label: string; items: unknown[] }) {
  const [open, setOpen] = useState(false);
  const rollup = observationRollup(items);
  return (
    <details open={open} onToggle={(event) => setOpen(event.currentTarget.open)} className="group/observations rounded-md border border-white/10 bg-surface-950 xl:col-span-2">
      <summary className="flex cursor-pointer list-none flex-wrap items-center justify-between gap-3 rounded-md p-3 outline-none hover:bg-white/[0.02] focus-visible:ring-2 focus-visible:ring-cyan-300/70">
        <span className="flex min-w-0 items-center gap-2">
          <ChevronRight aria-hidden="true" className={`h-4 w-4 shrink-0 text-slate-400 transition-transform ${open ? "rotate-90" : ""}`} />
          <span className="font-medium text-white">{label}</span>
          <Badge tone="info">{items.length} records</Badge>
        </span>
        {rollup ? <span className="text-xs text-slate-400">{rollup}</span> : null}
      </summary>
      {open ? (
        <div className="space-y-2 border-t border-white/10 p-3">
          <p className="text-xs leading-5 text-slate-400">Summary counts are shown above. Every immutable record remains available below.</p>
          {label === "Port observations" ? (
            <p className="rounded border border-cyan-300/15 bg-cyan-300/5 px-3 py-2 text-xs leading-5 text-cyan-50/80">
              TCP results describe reachability at the assessed IP. On shared hosting or CDN infrastructure, a service guess or open port does not prove that the service belongs to this hostname unless hostname-bound protocol evidence confirms it.
            </p>
          ) : null}
          {items.map((item, index) => (
            <RawJsonDisclosure key={index} label={observationDescriptor(label, item, index)} value={item} />
          ))}
        </div>
      ) : null}
    </details>
  );
}

function ScannerDiagnostics({ items }: { items: unknown[] }) {
  const groups = groupDiagnosticRecords(items);
  const summary = summarizeDiagnosticSeverities(items);
  const eventCount = groups.reduce((total, group) => total + group.count, 0);

  return (
    <section className="rounded-md border border-white/10 bg-surface-950 p-3 xl:col-span-2">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h4 className="font-medium text-white">Scanner diagnostics</h4>
          <p className="mt-1 text-xs leading-5 text-slate-400">Operational outcomes, retry guidance, policy events, and execution limitations persisted for this target.</p>
        </div>
        <span className="text-xs text-slate-400">{groups.length} unique issue{groups.length === 1 ? "" : "s"} · {eventCount} event{eventCount === 1 ? "" : "s"}</span>
      </div>
      {items.length ? (
        <>
          <div className="mt-3 flex flex-wrap gap-2">
            {summary.error ? <Badge tone="high">{summary.error} error event{summary.error === 1 ? "" : "s"}</Badge> : null}
            {summary.warning ? <Badge tone="medium">{summary.warning} warning event{summary.warning === 1 ? "" : "s"}</Badge> : null}
            {summary.info ? <Badge tone="info">{summary.info} informational event{summary.info === 1 ? "" : "s"}</Badge> : null}
            {summary.unknown ? <Badge tone="info">{summary.unknown} unclassified event{summary.unknown === 1 ? "" : "s"}</Badge> : null}
          </div>
          <div className="mt-3 space-y-2">
            {groups.map((group) => {
              const diagnostic = group.diagnostic;
              return (
              <details key={group.key} className="rounded-md border border-white/10 bg-black/20 p-3">
                <summary className="cursor-pointer list-none rounded outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <p className="break-words text-sm font-medium text-slate-100">{diagnostic.message}</p>
                      <p className="mt-1 text-xs text-slate-400">One operational issue grouped from {group.count} immutable event{group.count === 1 ? "" : "s"}.</p>
                    </div>
                    <span className="flex flex-wrap justify-end gap-2">
                      {group.count > 1 ? <Badge tone="medium">{group.count} occurrences</Badge> : null}
                      {diagnostic.kind ? <Badge tone="info">{humanizeDiagnosticValue(diagnostic.kind)}</Badge> : null}
                      {diagnostic.severity ? <Badge tone={diagnosticTone(diagnostic.severity)}>{diagnostic.severity}</Badge> : null}
                      {diagnostic.retryable !== null ? (
                        <Badge tone={diagnostic.retryable ? "medium" : "info"}>{diagnostic.retryable ? "retryable" : "not retryable"}</Badge>
                      ) : null}
                    </span>
                  </div>
                </summary>
                <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 border-t border-white/10 pt-3 text-xs text-slate-400">
                  {diagnostic.stage ? <span>Stage: <strong className="font-medium text-slate-200">{humanizeDiagnosticValue(diagnostic.stage)}</strong></span> : null}
                  {diagnostic.errorType ? <span>Type: <strong className="font-medium text-slate-200">{humanizeDiagnosticValue(diagnostic.errorType)}</strong></span> : null}
                  {diagnostic.attempts !== null ? <span>Attempts: <strong className="font-medium text-slate-200">{diagnostic.attempts}</strong></span> : null}
                </div>
                <div className="mt-3">
                  <RawJsonDisclosure label={`Raw occurrence record${group.count === 1 ? "" : "s"} (${group.count})`} value={group.count === 1 ? group.records[0] : group.records} />
                </div>
              </details>
              );
            })}
          </div>
        </>
      ) : (
        <p className="mt-3 text-sm text-slate-500">No scanner diagnostics were recorded for this target.</p>
      )}
    </section>
  );
}

function CheckOutcomes({ checks }: { checks: Record<string, unknown> }) {
  const summary = summarizeCheckStages(checks);
  if (!summary.total) return <p className="text-sm text-slate-400">No check-stage outcomes were recorded.</p>;
  return (
    <section className="rounded-md border border-white/10 bg-black/20 p-3 xl:col-span-2">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h4 className="font-medium text-white">Check-stage outcomes</h4>
          <p className="mt-1 text-xs text-slate-400">Stage completion is shown explicitly; a planned stage is not presented as executed.</p>
        </div>
        <Badge tone={summary.failed ? "high" : summary.skipped || summary.partial ? "medium" : "low"}>{summary.completed} of {summary.total} completed</Badge>
      </div>
      <div className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
        {summary.stages.map((stage) => {
          const counts = [
            stage.planned !== null ? `${stage.planned} planned` : null,
            stage.completed !== null ? `${stage.completed} completed` : null,
            stage.failed ? `${stage.failed} failed` : null,
            stage.skipped ? `${stage.skipped} skipped` : null
          ].filter(Boolean).join(" · ");
          return (
            <div key={stage.name} className="flex items-center justify-between gap-3 rounded border border-white/10 bg-surface-950 p-2.5">
              <div className="min-w-0">
                <p className="truncate text-sm font-medium text-slate-100">{humanizeDiagnosticValue(stage.name)}</p>
                {counts ? <p className="mt-0.5 truncate text-[length:calc(0.6875rem*var(--font-scale))] text-slate-400">{counts}</p> : null}
              </div>
              <Badge tone={statusTone(stage.status)}>{stage.status}</Badge>
            </div>
          );
        })}
      </div>
      <div className="mt-3"><RawJsonDisclosure label="Raw check-stage record" value={checks} /></div>
    </section>
  );
}

function checkStageInlineSummary(summary: CheckStageSummary) {
  const details = [
    summary.completed ? `${summary.completed} completed` : null,
    summary.partial ? `${summary.partial} partial` : null,
    summary.failed ? `${summary.failed} failed` : null,
    summary.skipped ? `${summary.skipped} skipped` : null,
    summary.unknown ? `${summary.unknown} unknown` : null
  ].filter(Boolean);
  return details.join(" · ") || "No outcomes";
}

function TargetEvidence({ result }: { result: ScanAssetResult }) {
  const [open, setOpen] = useState(false);
  const stageSummary = summarizeCheckStages(result.checks);
  const diagnosticGroups = groupDiagnosticRecords(result.errors);
  const diagnosticEventCount = diagnosticGroups.reduce((total, group) => total + group.count, 0);
  const populatedObservationGroups = OBSERVATION_GROUPS.filter(({ key }) => (result[key] as unknown[]).length > 0);
  return (
    <details
      id={`target-evidence-${result.id}`}
      open={open}
      onToggle={(event) => setOpen(event.currentTarget.open)}
      className="group scroll-mt-24 rounded-md border border-white/10 bg-surface-950 p-4"
    >
      <summary className="flex cursor-pointer list-none flex-wrap items-center justify-between gap-3 rounded outline-none focus-visible:ring-2 focus-visible:ring-cyan-300/70">
        <span className="flex min-w-0 items-center gap-2 font-medium text-white">
          <ChevronRight aria-hidden="true" className={`h-4 w-4 shrink-0 text-slate-400 transition-transform ${open ? "rotate-90" : ""}`} />
          <span className="break-all">{result.hostname}</span>
        </span>
        <span className="flex flex-wrap gap-2 text-xs text-slate-400">
          <span>{checkStageInlineSummary(stageSummary)}</span>
          <span>{result.finding_observations.length} findings</span>
          <span>{diagnosticGroups.length} diagnostic issue{diagnosticGroups.length === 1 ? "" : "s"} / {diagnosticEventCount} events</span>
        </span>
      </summary>
      {open ? (
        <div className="mt-4 grid gap-4 xl:grid-cols-2">
          <CheckOutcomes checks={result.checks} />
          {populatedObservationGroups.map(({ key, label }) => (
            <ObservationGroup key={key} label={label} items={result[key] as unknown[]} />
          ))}
          {!populatedObservationGroups.length ? <p className="text-sm text-slate-400 xl:col-span-2">No network evidence records were collected for this target.</p> : null}
          <ScannerDiagnostics items={result.errors} />
        </div>
      ) : null}
    </details>
  );
}

type LimitationTargetGroup = { label: string; targets: ScanAssetResult[]; explanation: string };

function ScanLimitations({
  status,
  reason,
  discoveryDegraded,
  discoveryCompleted,
  discoveryTotal,
  targetsAssessed,
  targetsResolved,
  checksFailed,
  checksSkipped,
  groups
}: {
  status: string;
  reason: string | null | undefined;
  discoveryDegraded: boolean;
  discoveryCompleted: number;
  discoveryTotal: number;
  targetsAssessed: number;
  targetsResolved: number;
  checksFailed: number;
  checksSkipped: number;
  groups: LimitationTargetGroup[];
}) {
  const visibleGroups = groups.filter((group) => group.targets.length > 0);
  const unassessed = Math.max(0, targetsResolved - targetsAssessed);
  return (
    <section aria-labelledby="scan-limitations-title" className="rounded-md border border-amber-300/30 bg-amber-400/10 p-4 text-sm text-amber-50" role="status">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="scan-limitations-title" className="font-semibold">{scanLimitationsTitle(status, discoveryDegraded)}</h2>
          <p className="mt-1 max-w-5xl leading-6 text-amber-100/85">
            {targetsResolved ? `${targetsAssessed} of ${targetsResolved} resolved targets were assessed.` : "No resolved-target assessments were recorded."}
          </p>
        </div>
        <Badge tone="medium">review required</Badge>
      </div>
      <div className="mt-3 flex flex-wrap gap-2">
        {unassessed ? <Badge tone="medium">{unassessed} resolved not assessed</Badge> : null}
        {checksFailed ? <Badge tone="high">{checksFailed} incomplete check stage{checksFailed === 1 ? "" : "s"}</Badge> : null}
        {checksSkipped ? <Badge tone="medium">{checksSkipped} skipped check outcome{checksSkipped === 1 ? "" : "s"}</Badge> : null}
        {discoveryTotal ? <Badge tone={discoveryDegraded ? "medium" : "low"}>{discoveryCompleted}/{discoveryTotal} discovery sources completed</Badge> : null}
      </div>
      {(visibleGroups.length || reason) ? (
        <details className="mt-3 rounded-md border border-amber-200/20 bg-black/10">
          <summary className="flex cursor-pointer list-none items-center gap-2 rounded-md px-3 py-2 font-medium outline-none hover:bg-white/[0.03] focus-visible:ring-2 focus-visible:ring-amber-200/80">
            <ChevronRight aria-hidden="true" className="h-4 w-4 shrink-0 text-amber-100" />
            Affected targets and original scanner detail
          </summary>
          <div className="space-y-3 border-t border-amber-200/20 p-3 text-xs leading-5 text-amber-50/90">
            {visibleGroups.map((group) => (
              <div key={group.label}>
                <p className="font-semibold">{group.label} ({group.targets.length})</p>
                <p className="text-amber-100/75">{group.explanation}</p>
                <p className="mt-1 break-words">
                  {group.targets.slice(0, 12).map((target) => target.hostname).join(", ")}
                  {group.targets.length > 12 ? `, and ${group.targets.length - 12} more (use the target table filter to review all)` : ""}
                </p>
              </div>
            ))}
            {reason ? (
              <div>
                <p className="font-semibold">Original scanner reason</p>
                <p className="mt-1 break-words whitespace-pre-wrap text-amber-100/80">{reason}</p>
              </div>
            ) : null}
          </div>
        </details>
      ) : null}
    </section>
  );
}

export function ScanDetailClient({ scanId }: { scanId: string }) {
  const [scan, setScan] = useState<Scan | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [results, setResults] = useState<ScanAssetResult[]>([]);
  const [logs, setLogs] = useState<ScanLog[]>([]);
  const [changes, setChanges] = useState<Change[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [cancelling, setCancelling] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [targetQuery, setTargetQuery] = useState("");
  const [targetStatusFilter, setTargetStatusFilter] = useState<TargetStatusFilter>("all");
  const [targetRiskFilter, setTargetRiskFilter] = useState<TargetRiskFilter>("all");
  const [targetSort, setTargetSort] = useState<TargetSort>("priority");
  const [visibleEvidenceCount, setVisibleEvidenceCount] = useState(12);
  const [visibleFindingCount, setVisibleFindingCount] = useState(25);

  const refreshGeneration = useRef(0);
  const [requestedGeneration, setRequestedGeneration] = useState(0);

  useEffect(() => {
    let active = true;
    let inFlight = false;
    let status: string | undefined;
    const isCurrent = () => active && refreshGeneration.current === requestedGeneration;

    async function load() {
      if (inFlight || !isCurrent()) return;
      inFlight = true;
      try {
        const scanData = await apiFetch<Scan>(`/scans/${scanId}`);
        if (!isCurrent()) return;
        const [logData, assetData, resultData, changeData] = await Promise.all([
          apiFetch<ScanLog[]>(`/scans/${scanId}/logs`),
          apiFetch<Asset[]>(`/projects/${scanData.project_id}/assets`),
          apiFetch<ScanAssetResult[]>(`/scans/${scanId}/results`),
          apiFetch<Change[]>(`/scans/${scanId}/changes`)
        ]);
        if (isCurrent()) {
          status = scanData.status;
          setScan(scanData);
          setAssets(assetData);
          setResults(resultData);
          setLogs(logData);
          setChanges(changeData);
          setError(null);
        }
      } catch (err) {
        if (isCurrent()) {
          setError(err instanceof Error ? err.message : "Could not load scan results.");
        }
      } finally {
        inFlight = false;
        if (isCurrent()) {
          setLoading(false);
        }
      }
    }

    load();

    const intervalId = setInterval(() => {
      if (!status || isActiveScan(status)) load();
    }, 3000);

    return () => {
      active = false;
      clearInterval(intervalId);
    };
  }, [scanId, requestedGeneration]);

  useEffect(() => {
    if (!scan || !isActiveScan(scan.status)) return;
    setNowMs(Date.now());
    const intervalId = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(intervalId);
  }, [scan]);

  const filteredResults = useMemo(() => {
    const query = targetQuery.trim().toLowerCase();
    return results
      .filter((result) => {
        const matchesQuery = !query || [result.hostname, result.source ?? "", ...result.ip_addresses]
          .some((value) => value.toLowerCase().includes(query));
        if (!matchesQuery) return false;

        const assessed = targetIsAssessed(result);
        const scanStatus = result.scan_status.toLowerCase();
        const matchesStatus = targetStatusFilter === "all"
          || (targetStatusFilter === "assessed" && assessed)
          || (targetStatusFilter === "completed" && scanStatus === "completed")
          || (targetStatusFilter === "partial" && scanStatus === "partial")
          || (targetStatusFilter === "failed" && ["failed", "error", "timed_out", "not_scanned"].includes(scanStatus))
          || (targetStatusFilter === "blocked" && scanStatus === "blocked")
          || (targetStatusFilter === "unresolved" && scanStatus === "unresolved")
          || (targetStatusFilter === "findings" && result.finding_observations.length > 0)
          || (targetStatusFilter === "diagnostics" && result.errors.length > 0);
        if (!matchesStatus) return false;

        return targetRiskFilter === "all" || result.risk_level.toLowerCase() === targetRiskFilter;
      })
      .sort((left, right) => {
        if (targetSort === "hostname") return left.hostname.localeCompare(right.hostname);
        if (targetSort === "findings") {
          return right.finding_observations.length - left.finding_observations.length
            || (RISK_PRIORITY[right.risk_level.toLowerCase()] ?? 0) - (RISK_PRIORITY[left.risk_level.toLowerCase()] ?? 0)
            || left.hostname.localeCompare(right.hostname);
        }
        if (targetSort === "diagnostics") {
          return diagnosticEventCount(right.errors) - diagnosticEventCount(left.errors)
            || right.finding_observations.length - left.finding_observations.length
            || left.hostname.localeCompare(right.hostname);
        }
        return (RISK_PRIORITY[right.risk_level.toLowerCase()] ?? 0) - (RISK_PRIORITY[left.risk_level.toLowerCase()] ?? 0)
          || right.finding_observations.length - left.finding_observations.length
          || diagnosticEventCount(right.errors) - diagnosticEventCount(left.errors)
          || left.hostname.localeCompare(right.hostname);
      });
  }, [results, targetQuery, targetRiskFilter, targetSort, targetStatusFilter]);

  async function cancelScan() {
    setError(null);
    setCancelling(true);
    try {
      const cancelledScan = await apiFetch<Scan>(`/scans/${scanId}/cancel`, { method: "POST" });
      refreshGeneration.current += 1;
      setScan(cancelledScan);
      notify("Scan cancellation recorded.");
      setRequestedGeneration(refreshGeneration.current);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not cancel scan.");
    } finally {
      setCancelling(false);
    }
  }

  if (loading) return <PageLoader title="Loading scan" detail="Gathering immutable target results, coverage, changes, and diagnostics." />;
  if (error && !scan) return <Card><p className="text-red-100">{error}</p></Card>;
  if (!scan) return null;

  const activeScan = isActiveScan(scan.status);
  const activeScanLabel = scan.status === "queued" || scan.status === "pending"
    ? "Scan queued"
    : scan.status === "claimed"
      ? "Worker claimed scan"
      : "Scanning in progress";
  const elapsedStart = scan.started_at ?? scan.created_at;
  const elapsedMs = activeScan ? nowMs - apiDateMs(elapsedStart) : 0;
  const assetsDiscovered = scan.assets_discovered ?? results.length;
  const candidateOutcomes = scan.assets_scanned ?? results.filter((result) => result.scan_status !== "pending").length;
  const targetsResolved = scan.targets_resolved ?? results.filter(targetIsResolved).length;
  const targetsUnresolved = scan.targets_unresolved ?? Math.max(0, assetsDiscovered - targetsResolved);
  const targetsAssessed = scan.targets_assessed ?? results.filter(targetIsAssessed).length;
  const assetsFailed = scan.assets_failed ?? results.filter((result) => statusTone(result.scan_status) === "high").length;
  const checksCompleted = scan.checks_completed ?? 0;
  const checksFailed = scan.checks_failed ?? 0;
  const checksSkipped = scan.checks_skipped ?? 0;
  const candidateOutcomePercent = coveragePercent(candidateOutcomes, assetsDiscovered);
  const resolutionPercent = coveragePercent(targetsResolved, assetsDiscovered);
  const assessmentPercent = coveragePercent(targetsAssessed, targetsResolved);
  const stages = checkStageCoverage(scan.scan_profile, assetsDiscovered, checksCompleted, checksSkipped, checksFailed);
  const stageOutcomeDifference = stages.planned - stages.recorded;
  const stageOutcomeDetails = [`${checksSkipped} skipped`, `${checksFailed} incomplete`];
  if (stages.planned > 0 && stageOutcomeDifference !== 0) {
    const difference = Math.abs(stageOutcomeDifference);
    stageOutcomeDetails.push(`${difference} ${stageOutcomeDifference > 0 ? "fewer" : "more"} recorded than planned`);
  }
  const riskLevel = scanRiskLevel(scan.risk_score);
  const findingObservations = results.flatMap((result) =>
    result.finding_observations.map((observation, index) => ({ result, observation, index }))
  );
  const findingSeverityCounts = findingObservations.reduce<Record<string, number>>((counts, item) => {
    const severity = firstDisplayValue(asRecord(item.observation), ["severity", "risk_level", "level"])?.toLowerCase() ?? "info";
    counts[severity] = (counts[severity] ?? 0) + 1;
    return counts;
  }, {});
  const riskSummary = ["critical", "high", "medium", "low"]
    .filter((severity) => findingSeverityCounts[severity])
    .map((severity) => `${findingSeverityCounts[severity]} ${severity}`)
    .join(" · ") || riskLevel;
  const discoverySources = sourceHealthRows(scan.discovery_metadata);
  const discoverySummary = metadataSummary(scan.discovery_metadata);
  const completedDiscoverySources = discoverySources.filter((source) => source.status.toLowerCase() === "completed").length;
  const outcomeReason = scan.partial_reason ?? scan.error_message;
  const discoveryDegraded = discoverySources.some((source) => ["failed", "error", "timeout"].includes(source.status.toLowerCase()))
    || Boolean(outcomeReason?.toLowerCase().includes("discovery"));
  const hasLimitations = !activeScan && (
    Boolean(outcomeReason) || discoveryDegraded || assetsFailed > 0 || checksFailed > 0
    || ["partial", "failed", "cancelled"].includes(scan.status)
  );
  const blockedTargets = results.filter((result) => result.scan_status.toLowerCase() === "blocked");
  const partialTargets = results.filter((result) => result.scan_status.toLowerCase() === "partial");
  const failedTargets = results.filter((result) => ["failed", "error", "timed_out", "not_scanned"].includes(result.scan_status.toLowerCase()));
  const failedStageTargets = results.filter((result) => {
    const summary = summarizeCheckStages(result.checks);
    return summary.failed > 0 || summary.partial > 0;
  });
  const unresolvedTargets = results.filter((result) => result.scan_status.toLowerCase() === "unresolved");
  const limitationGroups: LimitationTargetGroup[] = [
    { label: "Blocked by public-scope policy", targets: blockedTargets, explanation: "These names resolved only to private or otherwise disallowed addresses, so network probes were intentionally not sent." },
    { label: "Partially assessed", targets: partialTargets, explanation: "At least one assessment stage completed and at least one stage did not complete." },
    { label: "Target assessment failed", targets: failedTargets, explanation: "No complete target assessment was recorded." },
    { label: "Targets with an incomplete check stage", targets: failedStageTargets, explanation: "One or more modules encountered a timeout, endpoint failure, or configured coverage limit; completed evidence remains retained." },
    { label: "Unresolved candidates", targets: unresolvedTargets, explanation: "The hostname was discovered but did not resolve during this scan, so network assessment was not applicable." }
  ];
  const visibleEvidenceResults = filteredResults.slice(0, visibleEvidenceCount);
  const visibleFindingObservations = findingObservations.slice(0, visibleFindingCount);
  const filtersActive = Boolean(targetQuery.trim()) || targetStatusFilter !== "all" || targetRiskFilter !== "all" || targetSort !== "priority";

  function resetTargetControls() {
    setTargetQuery("");
    setTargetStatusFilter("all");
    setTargetRiskFilter("all");
    setTargetSort("priority");
    setVisibleEvidenceCount(12);
  }

  return (
    <div className="space-y-[var(--workspace-gap)]">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <Link href={`/projects/${scan.project_id}/scans`} className="inline-flex items-center gap-1 text-sm font-medium text-cyan-200 hover:underline">Scan history / Detail</Link>
          <h1 className="break-all text-3xl font-semibold text-white">{scan.id}</h1>
          <p className="mt-2 text-sm capitalize text-slate-400">
            {scan.scan_profile} profile · {scan.trigger} trigger · attempt {scan.attempt_count} · {scan.started_at ? `started ${formatApiDateTime(scan.started_at)}` : "not started"}
          </p>
          {scan.heartbeat_at ? <p className="mt-1 text-xs text-slate-500">Last worker heartbeat: {formatApiDateTime(scan.heartbeat_at)}</p> : null}
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {activeScan ? (
            <div className="inline-flex h-10 items-center gap-2 rounded-md border border-cyan-300/30 bg-cyan-300/10 px-3 text-sm font-medium text-cyan-100">
              <span className="h-2 w-2 animate-pulse rounded-full bg-cyan-300" />
              <RefreshCw className="h-4 w-4 animate-spin" />
              <span>{activeScanLabel}</span>
              <span className="text-slate-300">Elapsed: {formatElapsed(elapsedMs)}</span>
            </div>
          ) : null}
          {activeScan ? (
            <button
              disabled={cancelling}
              onClick={cancelScan}
              className="inline-flex h-10 items-center justify-center gap-2 rounded-md border border-red-400/40 bg-red-500/14 px-4 text-sm font-semibold text-red-100 transition hover:bg-red-500/20 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {cancelling ? <RefreshCw className="h-4 w-4 animate-spin" /> : <StopCircle className="h-4 w-4" />}
              {cancelling ? "Cancelling..." : "Cancel scan"}
            </button>
          ) : null}
          <Badge tone={statusTone(scan.status)}>{scan.status}</Badge>
        </div>
      </div>

      {error ? <p className="rounded-md border border-red-400/30 bg-red-500/10 p-3 text-sm text-red-100">{error}</p> : null}
      {hasLimitations ? (
        <ScanLimitations
          status={scan.status}
          reason={outcomeReason}
          discoveryDegraded={discoveryDegraded}
          discoveryCompleted={completedDiscoverySources}
          discoveryTotal={discoverySources.length}
          targetsAssessed={targetsAssessed}
          targetsResolved={targetsResolved}
          checksFailed={checksFailed}
          checksSkipped={checksSkipped}
          groups={limitationGroups}
        />
      ) : null}

      <Card>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-white">Scan execution coverage</h2>
            <p className="mt-1 text-sm text-slate-400">Separate discovery resolution, network assessment, and check outcomes.</p>
          </div>
          <Badge tone={hasLimitations || activeScan ? "medium" : "low"}>
            {activeScan ? "in progress" : discoveryDegraded ? "degraded discovery" : hasLimitations ? "limited" : "recorded"}
          </Badge>
        </div>
        <div className="mt-4 grid gap-4 lg:grid-cols-3">
          <CoverageBar
            label="Candidate resolution"
            percent={resolutionPercent}
            summary={assetsDiscovered ? `${targetsResolved} resolved / ${assetsDiscovered} collected` : "No candidates recorded"}
            detail={`${targetsUnresolved} candidate${targetsUnresolved === 1 ? "" : "s"} did not resolve and did not receive network checks.`}
            tone="bg-cyan-300"
          />
          <CoverageBar
            label="Resolved-target assessment"
            percent={assessmentPercent}
            summary={targetsResolved ? `${targetsAssessed} assessed / ${targetsResolved} resolved` : "No resolved targets recorded"}
            detail="Network assessment of the candidates that resolved during this scan."
            tone="bg-emerald-300"
          />
          <CoverageBar
            label="Check-stage completion"
            percent={stages.percent}
            summary={stages.planned ? `${checksCompleted} completed / ${stages.planned} planned` : "No planned stages recorded"}
            detail={stageOutcomeDetails.join(" · ")}
            tone={checksFailed ? "bg-amber-300" : "bg-violet-300"}
          />
        </div>
        <p className="mt-4 text-xs text-slate-500">Candidate outcomes recorded: {candidateOutcomes}/{assetsDiscovered}{candidateOutcomePercent === null ? "" : ` (${formatCoveragePercent(candidateOutcomePercent)})`}.</p>
      </Card>

      <div className="grid gap-[var(--workspace-gap)] sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard label="Candidate hostnames" value={assetsDiscovered} detail="collected" />
        <MetricCard label="Targets resolved" value={targetsResolved} detail={resolutionPercent === null ? "coverage unavailable" : `${formatCoveragePercent(resolutionPercent)} of candidates`} tone={targetsResolved ? "low" : "medium"} />
        <MetricCard label="Targets unresolved" value={targetsUnresolved} detail="not network-scanned" tone={targetsUnresolved ? "medium" : "low"} />
        <MetricCard label="Targets assessed" value={targetsAssessed} detail={assessmentPercent === null ? "coverage unavailable" : `${formatCoveragePercent(assessmentPercent)} of resolved`} tone={targetsAssessed < targetsResolved ? "medium" : "low"} />
        <MetricCard label="Candidate outcomes recorded" value={candidateOutcomes} detail="processed" tone={candidateOutcomes < assetsDiscovered ? "medium" : "low"} />
        <MetricCard
          label="Resolved targets not assessed"
          value={Math.max(0, targetsResolved - targetsAssessed)}
          detail={blockedTargets.length ? `${blockedTargets.length} blocked by scope` : "recorded limitations"}
          tone={targetsAssessed < targetsResolved ? "medium" : "low"}
        />
        <MetricCard label="Known project assets" value={assets.length} detail="current inventory" />
        <MetricCard label="Check stages completed" value={checksCompleted} detail="completed outcomes" tone="low" />
        <MetricCard label="Checks skipped" value={checksSkipped} detail="not executed" tone={checksSkipped ? "medium" : "low"} />
        <MetricCard label="Check stages incomplete" value={checksFailed} detail="failed or limited" tone={checksFailed ? "high" : "low"} />
        <MetricCard label="Finding observations" value={findingObservations.length} detail="this scan" tone={findingObservations.length ? "medium" : "low"} />
        <MetricCard label="Scan risk score" value={scan.risk_score} detail={riskSummary} tone={riskLevel} />
      </div>

      <Card>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-white">Discovery provider health</h2>
            <p className="mt-1 text-sm text-slate-400">Completion applies to the configured sources. Multiple sources can report the same hostname.</p>
          </div>
          <Badge tone={discoverySources.length && completedDiscoverySources < discoverySources.length ? "medium" : hasMetadata(scan.discovery_metadata) ? "low" : "medium"}>
            {discoverySources.length ? `${completedDiscoverySources}/${discoverySources.length} completed` : hasMetadata(scan.discovery_metadata) ? "summary recorded" : "not recorded"}
          </Badge>
        </div>
        {discoverySummary.length ? (
          <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
            {discoverySummary.map((item) => (
              <div key={item.label} className="rounded-md border border-white/10 bg-surface-950 p-3">
                <p className="text-xs text-slate-500">{item.label}</p>
                <p className="mt-1 font-medium text-white">{item.value}</p>
              </div>
            ))}
          </div>
        ) : null}
        {discoverySources.length ? (
          <div className="mt-4 overflow-x-auto rounded-md border border-white/10">
            <table className="w-full min-w-[860px] text-left text-sm">
              <thead className="bg-surface-950 text-slate-400">
                <tr>
                  {['Provider', 'Status', 'Results', 'Duration', 'Attempts', 'Error type', 'Detail'].map((heading) => (
                    <th key={heading} className="px-3 py-3 font-medium">{heading}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {discoverySources.map((source) => (
                  <tr key={source.name} className="border-t border-white/10 text-slate-200">
                    <td className="px-3 py-3 font-medium text-white">{source.name}</td>
                    <td className="px-3 py-3"><Badge tone={statusTone(source.status)}>{source.status}</Badge></td>
                    <td className="px-3 py-3">{source.count ?? "—"}</td>
                    <td className="px-3 py-3 whitespace-nowrap">{formatDuration(source.durationMs)}</td>
                    <td className="px-3 py-3">{source.attempts ?? "—"}</td>
                    <td className="px-3 py-3">{source.errorType ?? "—"}</td>
                    <td className="max-w-md px-3 py-3 text-xs leading-5 text-slate-400">{source.error ?? "No error recorded"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : hasMetadata(scan.discovery_metadata) ? (
          <p className="mt-4 rounded-md border border-white/10 bg-surface-950 p-4 text-sm text-slate-400">Discovery summary was persisted, but this historical record has no per-provider health entries.</p>
        ) : (
          <p className="mt-4 text-sm text-slate-500">No discovery metadata was persisted for this scan.</p>
        )}
      </Card>

      <Card>
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-white">Per-target scan results</h2>
            <p className="mt-1 text-sm text-slate-400">Resolved targets and actionable outcomes are prioritized ahead of unresolved candidates.</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="info">{filteredResults.length} of {results.length} shown</Badge>
            {filtersActive ? (
              <button
                type="button"
                onClick={resetTargetControls}
                className="inline-flex h-8 items-center gap-1.5 rounded-md border border-white/15 px-2.5 text-xs font-medium text-slate-200 outline-none hover:bg-white/5 focus-visible:ring-2 focus-visible:ring-cyan-300/70"
              >
                <RotateCcw aria-hidden="true" className="h-3.5 w-3.5" />
                Reset filters
              </button>
            ) : null}
          </div>
        </div>
        <div className="mb-5 grid gap-3 rounded-md border border-white/10 bg-surface-950 p-4 md:grid-cols-2 xl:grid-cols-4">
          <label className="text-xs text-slate-400">
            Search target
            <span className="relative mt-2 block">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
              <input
                type="search"
                value={targetQuery}
                onChange={(event) => setTargetQuery(event.target.value)}
                placeholder="Hostname, IP, or source"
                className="h-10 w-full rounded-md border border-white/10 bg-black/25 pl-9 pr-3 text-sm text-white outline-none placeholder:text-slate-500 focus:border-cyan-300/60 focus-visible:ring-2 focus-visible:ring-cyan-300/50"
              />
            </span>
          </label>
          <label className="text-xs text-slate-400">
            Assessment outcome
            <select
              value={targetStatusFilter}
              onChange={(event) => setTargetStatusFilter(event.target.value as TargetStatusFilter)}
              className="mt-2 h-10 w-full rounded-md border border-white/10 bg-black/25 px-3 text-sm text-white outline-none focus:border-cyan-300/60 focus-visible:ring-2 focus-visible:ring-cyan-300/50"
            >
              <option value="all">All outcomes</option>
              <option value="assessed">Network assessed</option>
              <option value="completed">Assessment completed</option>
              <option value="partial">Partial assessment</option>
              <option value="failed">Operational failure</option>
              <option value="blocked">Blocked by scope policy</option>
              <option value="unresolved">Unresolved candidate</option>
              <option value="findings">Has security findings</option>
              <option value="diagnostics">Has scanner diagnostics</option>
            </select>
          </label>
          <label className="text-xs text-slate-400">
            Risk level
            <select
              value={targetRiskFilter}
              onChange={(event) => setTargetRiskFilter(event.target.value as TargetRiskFilter)}
              className="mt-2 h-10 w-full rounded-md border border-white/10 bg-black/25 px-3 text-sm text-white outline-none focus:border-cyan-300/60 focus-visible:ring-2 focus-visible:ring-cyan-300/50"
            >
              <option value="all">All risk levels</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Informational</option>
              <option value="unknown">Unknown</option>
            </select>
          </label>
          <label className="text-xs text-slate-400">
            Sort by
            <select
              value={targetSort}
              onChange={(event) => setTargetSort(event.target.value as TargetSort)}
              className="mt-2 h-10 w-full rounded-md border border-white/10 bg-black/25 px-3 text-sm text-white outline-none focus:border-cyan-300/60 focus-visible:ring-2 focus-visible:ring-cyan-300/50"
            >
              <option value="priority">Risk, then findings</option>
              <option value="findings">Most findings</option>
              <option value="diagnostics">Most diagnostics</option>
              <option value="hostname">Hostname A–Z</option>
            </select>
          </label>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[1120px] text-left text-sm">
            <caption className="sr-only">Per-target resolution, assessment, stage execution, evidence, findings, diagnostic, and risk outcomes</caption>
            <thead className="sticky top-0 z-10 bg-surface-900 text-slate-400">
              <tr className="border-b border-white/10">
                {['Target', 'IP addresses', 'Resolution', 'Assessment', 'Check stages', 'Evidence records', 'Findings', 'Diagnostic issues', 'Risk'].map((heading) => (
                  <th key={heading} scope="col" className="py-3 pr-4 font-medium">{heading}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filteredResults.map((result) => {
                const observations = result.http_observations.length
                  + result.tls_observations.length
                  + result.port_observations.length
                  + result.header_observations.length
                  + result.technology_observations.length
                  + result.exposure_observations.length;
                const diagnosticSummary = summarizeDiagnosticSeverities(result.errors);
                const diagnosticGroups = groupDiagnosticRecords(result.errors);
                const diagnosticEvents = diagnosticEventCount(result.errors);
                const stageSummary = summarizeCheckStages(result.checks);
                const resolved = targetIsResolved(result);
                return (
                  <tr key={result.id} className="border-b border-white/6 text-slate-200">
                    <td className="py-4 pr-4">
                      <p className="font-medium text-white">{result.hostname}</p>
                      <p className="mt-1 text-xs text-slate-400" title={result.source ?? undefined}>{sourceLabel(result.source)}</p>
                    </td>
                    <td className="max-w-56 py-4 pr-4 text-xs leading-5">
                      {result.ip_addresses.join(", ") || discoveryOnlyAddresses(result).join(", ") || "—"}
                      {!result.ip_addresses.length && discoveryOnlyAddresses(result).length ? <p className="mt-1 text-[length:calc(0.6875rem*var(--font-scale))] text-amber-200">Discovery-time answer; absent during assessment</p> : null}
                    </td>
                    <td className="py-4 pr-4"><Badge tone={resolved ? "low" : "medium"}>{resolved ? "resolved" : discoveryOnlyAddresses(result).length ? "changed" : "unresolved"}</Badge></td>
                    <td className="py-4 pr-4"><Badge tone={statusTone(result.scan_status)}>{assessmentLabel(result)}</Badge></td>
                    <td className="py-4 pr-4">
                      <span className="font-medium text-slate-100">{stageSummary.completed}/{stageSummary.total}</span>
                      <p className="mt-1 max-w-44 text-[length:calc(0.6875rem*var(--font-scale))] leading-4 text-slate-400">{checkStageInlineSummary(stageSummary)}</p>
                    </td>
                    <td className="py-4 pr-4">{observations}</td>
                    <td className="py-4 pr-4">{result.finding_observations.length}</td>
                    <td className="py-4 pr-4">
                      <span className={result.errors.length ? `font-semibold ${diagnosticCountTone(diagnosticSummary)}` : "text-slate-400"}>{diagnosticGroups.length}</span>
                      {diagnosticEvents ? <p className="mt-1 whitespace-nowrap text-[length:calc(0.6875rem*var(--font-scale))] text-slate-400">{diagnosticEvents} event{diagnosticEvents === 1 ? "" : "s"}</p> : null}
                      {diagnosticSummary.error ? <p className="mt-1 whitespace-nowrap text-[length:calc(0.6875rem*var(--font-scale))] text-red-200">{diagnosticSummary.error} error severity</p> : null}
                      {!diagnosticSummary.error && diagnosticSummary.warning ? <p className="mt-1 whitespace-nowrap text-[length:calc(0.6875rem*var(--font-scale))] text-amber-200">{diagnosticSummary.warning} warning</p> : null}
                    </td>
                    <td className="py-4 pr-4"><Badge tone={result.risk_level}>{result.risk_level}</Badge></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {!results.length ? <p className="py-6 text-slate-400">No target results have been persisted for this scan yet.</p> : null}
          {results.length && !filteredResults.length ? <p className="py-6 text-slate-400">No targets match the selected search and filters.</p> : null}
        </div>
      </Card>

      <Card>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-white">Target evidence and diagnostics</h2>
            <p className="mt-1 text-sm text-slate-400">Targets are rendered in priority-sized batches for browser performance. Expand one target, then an evidence category, to inspect every immutable record.</p>
          </div>
          <Badge tone="info">{visibleEvidenceResults.length} of {filteredResults.length} rendered</Badge>
        </div>
        <div className="mt-4 space-y-3">
          {visibleEvidenceResults.map((result) => <TargetEvidence key={result.id} result={result} />)}
          {!results.length ? <p className="text-sm text-slate-500">Target diagnostics will appear as the scanner persists results.</p> : null}
          {results.length && !filteredResults.length ? <p className="text-sm text-slate-500">No diagnostics match the target filters above.</p> : null}
          {visibleEvidenceResults.length < filteredResults.length ? (
            <button
              type="button"
              onClick={() => setVisibleEvidenceCount((count) => Math.min(filteredResults.length, count + 12))}
              className="flex h-10 w-full items-center justify-center rounded-md border border-white/15 text-sm font-medium text-slate-200 outline-none hover:bg-white/5 focus-visible:ring-2 focus-visible:ring-cyan-300/70"
            >
              Render {Math.min(12, filteredResults.length - visibleEvidenceResults.length)} more targets
            </button>
          ) : null}
        </div>
      </Card>

      <Card>
        <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-white">Findings observed in this scan</h2>
            <p className="mt-1 text-sm text-slate-400">These are immutable finding observations from the selected scan, not the project&apos;s current finding backlog.</p>
          </div>
          <Badge tone={findingObservations.length ? "medium" : "low"}>{findingObservations.length} recorded</Badge>
        </div>
        <div className="space-y-2">
          {visibleFindingObservations.map(({ result, observation, index }) => {
            const record = asRecord(observation);
            const title = firstDisplayValue(record, ["title", "name", "finding", "message"]) ?? `Finding observation ${index + 1}`;
            const severity = firstDisplayValue(record, ["severity", "risk_level", "level"]) ?? "info";
            const category = firstDisplayValue(record, ["category", "check", "type"]) ?? "Uncategorized";
            return (
              <details key={`${result.id}-${index}`} className="rounded-md border border-white/10 bg-surface-950 p-3 text-sm">
                <summary className="flex cursor-pointer list-none flex-wrap items-center justify-between gap-3">
                  <div>
                    <p className="font-medium text-white">{title}</p>
                    <p className="mt-1 text-slate-400">{result.hostname} · {category}</p>
                  </div>
                  <Badge tone={severity}>{severity}</Badge>
                </summary>
                <div className="mt-3"><RawJsonDisclosure label="Raw finding evidence" value={observation} /></div>
              </details>
            );
          })}
          {!findingObservations.length ? <p className="text-slate-400">No finding observations were recorded for this scan.</p> : null}
          {visibleFindingObservations.length < findingObservations.length ? (
            <button
              type="button"
              onClick={() => setVisibleFindingCount((count) => Math.min(findingObservations.length, count + 25))}
              className="flex h-10 w-full items-center justify-center rounded-md border border-white/15 text-sm font-medium text-slate-200 outline-none hover:bg-white/5 focus-visible:ring-2 focus-visible:ring-cyan-300/70"
            >
              Show {Math.min(25, findingObservations.length - visibleFindingObservations.length)} more findings
            </button>
          ) : null}
        </div>
      </Card>

      <Card>
        <h2 className="mb-4 text-lg font-semibold text-white">Changes from this scan</h2>
        <div className="space-y-2">
          {changes.map((change) => (
            <div key={change.id} className="flex items-center justify-between rounded-md border border-white/10 bg-surface-950 p-3 text-sm">
              <div>
                <p className="font-medium text-white">{change.change_type.replaceAll("_", " ")}</p>
                <p className="text-slate-400">{change.old_value ?? "-"} {"->"} {change.new_value ?? "-"}</p>
              </div>
              <Badge tone={change.severity}>{change.severity}</Badge>
            </div>
          ))}
          {!changes.length ? <p className="text-slate-400">No changes recorded for this scan.</p> : null}
        </div>
      </Card>

      <Card>
        <h2 className="mb-4 text-lg font-semibold text-white">Logs</h2>
        <div className="space-y-2">
          {logs.map((log) => (
            <div key={log.id} className="rounded-md border border-white/10 bg-surface-950 p-3 text-sm">
              <span className="mr-3 text-slate-500">{formatApiDateTime(log.created_at)}</span>
              <span className={log.level === "error" ? "text-red-200" : log.level === "warning" ? "text-amber-200" : "text-cyan-100"}>{log.level}</span>
              <span className="ml-3 text-slate-300">{log.message}</span>
            </div>
          ))}
          {!logs.length ? <p className="text-slate-400">No logs recorded yet.</p> : null}
        </div>
      </Card>
    </div>
  );
}
