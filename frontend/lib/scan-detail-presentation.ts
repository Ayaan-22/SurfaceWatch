export type PresentableDiagnostic = {
  raw: unknown;
  message: string;
  stage: string | null;
  kind: string | null;
  errorType: string | null;
  severity: string | null;
  retryable: boolean | null;
  attempts: number | null;
  occurrences: number;
};

export type DiagnosticSeveritySummary = {
  error: number;
  warning: number;
  info: number;
  unknown: number;
};

export type DiagnosticGroup = {
  key: string;
  diagnostic: PresentableDiagnostic;
  count: number;
  records: unknown[];
};

export type CheckStageSummary = {
  total: number;
  completed: number;
  failed: number;
  skipped: number;
  partial: number;
  unknown: number;
  stages: { name: string; status: string; planned: number | null; completed: number | null; failed: number | null; skipped: number | null }[];
};

type JsonRecord = Record<string, unknown>;

function asRecord(value: unknown): JsonRecord | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as JsonRecord : null;
}

function firstDisplayValue(record: JsonRecord | null, keys: string[]) {
  if (!record) return null;
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string" && value.trim()) return value.trim();
    if (typeof value === "number" || typeof value === "boolean") return String(value);
  }
  return null;
}

function asFiniteNumber(value: unknown) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

export function presentDiagnostic(item: unknown, index: number): PresentableDiagnostic {
  const record = asRecord(item);
  const policyEvent = firstDisplayValue(record, ["policy_event", "policyEvent"]);
  const rawMessage = firstDisplayValue(record, ["error", "message", "detail", "reason"])
    ?? policyEvent
    ?? (typeof item === "string" && item.trim() ? item.trim() : null);
  const retryableValue = record?.retryable;

  return {
    raw: item,
    message: rawMessage ?? `Diagnostic ${index + 1}`,
    stage: firstDisplayValue(record, ["stage", "check", "source"]),
    kind: firstDisplayValue(record, ["kind", "diagnostic_kind", "diagnosticKind"])
      ?? (policyEvent ? "policy_event" : null),
    errorType: firstDisplayValue(record, ["error_type", "errorType"]),
    severity: firstDisplayValue(record, ["severity", "diagnostic_severity", "diagnosticSeverity"]),
    retryable: typeof retryableValue === "boolean" ? retryableValue : null,
    attempts: asFiniteNumber(record?.attempts ?? record?.attempt_count ?? record?.attemptCount),
    occurrences: Math.max(1, asFiniteNumber(record?.occurrences) ?? 1)
  };
}

function normalizedGroupValue(value: string | null) {
  return value?.trim().replace(/\s+/g, " ").toLowerCase() ?? "";
}

export function groupDiagnosticRecords(items: unknown[]): DiagnosticGroup[] {
  const groups = new Map<string, DiagnosticGroup>();

  items.forEach((item, index) => {
    const diagnostic = presentDiagnostic(item, index);
    const key = [
      diagnostic.kind,
      diagnostic.stage,
      diagnostic.errorType,
      diagnostic.severity,
      diagnostic.retryable === null ? null : String(diagnostic.retryable),
      diagnostic.message
    ].map(normalizedGroupValue).join("|");
    const existing = groups.get(key);
    if (existing) {
      existing.count += diagnostic.occurrences;
      existing.records.push(item);
      return;
    }
    groups.set(key, { key, diagnostic, count: diagnostic.occurrences, records: [item] });
  });

  return [...groups.values()].sort((left, right) => right.count - left.count || left.diagnostic.message.localeCompare(right.diagnostic.message));
}

export function summarizeDiagnosticSeverities(items: unknown[]): DiagnosticSeveritySummary {
  return items.reduce<DiagnosticSeveritySummary>((summary, item, index) => {
    const diagnostic = presentDiagnostic(item, index);
    const severity = diagnostic.severity?.toLowerCase();
    if (["error", "critical", "high"].includes(severity ?? "")) summary.error += diagnostic.occurrences;
    else if (["warning", "medium"].includes(severity ?? "")) summary.warning += diagnostic.occurrences;
    else if (["info", "low"].includes(severity ?? "")) summary.info += diagnostic.occurrences;
    else summary.unknown += diagnostic.occurrences;
    return summary;
  }, { error: 0, warning: 0, info: 0, unknown: 0 });
}

export function diagnosticEventCount(items: unknown[]) {
  return items.reduce<number>((total, item, index) => total + presentDiagnostic(item, index).occurrences, 0);
}

export function coveragePercent(count: number, total: number) {
  if (total <= 0 || count < 0 || count > total) return null;
  return (count / total) * 100;
}

export function formatCoveragePercent(percent: number | null) {
  if (percent === null) return "—";
  if (percent > 0 && percent < 0.05) return "<0.1%";
  if (percent >= 99.95 && percent < 100) return ">99.9%";
  return `${percent.toFixed(1)}%`;
}

export function checkStageCoverage(
  profile: string,
  candidates: number,
  completed: number,
  skipped: number,
  incomplete: number
) {
  const planned = candidates * (profile === "aggressive" ? 5 : 4);
  const recorded = completed + skipped + incomplete;
  return { planned, recorded, percent: coveragePercent(completed, planned) };
}

export function scanLimitationsTitle(status: string, discoveryDegraded: boolean) {
  if (status === "cancelled") return "Scan cancelled";
  if (status === "failed") return "Scan failed";
  if (discoveryDegraded) return "Discovery coverage is degraded";
  if (status === "completed") return "Scan completed with recorded limitations";
  return "Scan results are partial";
}

function normalizeCheckStatus(value: string | null) {
  const status = value?.toLowerCase().replaceAll("-", "_") ?? "unknown";
  if (["completed", "complete", "success", "successful"].includes(status)) return "completed";
  if (["failed", "failure", "error", "timeout"].includes(status)) return "failed";
  if (["skipped", "not_scanned", "not_attempted", "blocked"].includes(status)) return "skipped";
  if (["partial", "limited"].includes(status)) return "partial";
  return "unknown";
}

export function summarizeCheckStages(checks: Record<string, unknown>): CheckStageSummary {
  const summary: CheckStageSummary = {
    total: 0,
    completed: 0,
    failed: 0,
    skipped: 0,
    partial: 0,
    unknown: 0,
    stages: []
  };

  Object.entries(checks).forEach(([name, value]) => {
    const record = asRecord(value);
    const rawStatus = firstDisplayValue(record, ["status", "state", "outcome"]);
    const status = normalizeCheckStatus(rawStatus);
    summary.total += 1;
    summary[status] += 1;
    summary.stages.push({
      name,
      status,
      planned: asFiniteNumber(record?.planned),
      completed: asFiniteNumber(record?.completed),
      failed: asFiniteNumber(record?.failed),
      skipped: asFiniteNumber(record?.skipped)
    });
  });

  return summary;
}
