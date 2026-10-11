import type { Scan } from "./api";

type ScanCoverage = Pick<
  Scan,
  "targets_resolved" | "targets_unresolved" | "targets_assessed"
>;

export const SCAN_COVERAGE_HEADINGS = ["Targets resolved", "Targets unresolved", "Targets assessed"] as const;

export function formatScanCoverageSummary(scan: ScanCoverage) {
  return `${scan.targets_resolved} resolved · ${scan.targets_unresolved} unresolved · ${scan.targets_assessed} assessed`;
}

export function formatReportCoverageSummary(
  scan: ScanCoverage & Pick<Scan, "id" | "findings_created" | "coverage_percent">
) {
  return `Exports will use scan ${scan.id}: ${formatScanCoverageSummary(scan)}, ${scan.findings_created} findings, and ${scan.coverage_percent}% planned-check coverage.`;
}
