import { describe, expect, it } from "vitest";

import {
  checkStageCoverage,
  coveragePercent,
  diagnosticEventCount,
  formatCoveragePercent,
  groupDiagnosticRecords,
  scanLimitationsTitle,
  summarizeCheckStages,
  summarizeDiagnosticSeverities
} from "./scan-detail-presentation";

describe("scan detail presentation", () => {
  it("calculates stage completion against the profile plan even when recorded outcomes differ", () => {
    const partial = checkStageCoverage("aggressive", 124, 383, 214, 20);
    expect(partial).toMatchObject({ planned: 620, recorded: 617 });
    expect(formatCoveragePercent(partial.percent)).toBe("61.8%");

    const supplementary = checkStageCoverage("safe", 2, 5, 3, 1);
    expect(supplementary).toMatchObject({ planned: 8, recorded: 9, percent: 62.5 });
  });

  it("distinguishes unavailable coverage and rounded values from zero or full coverage", () => {
    expect(checkStageCoverage("safe", 0, 0, 0, 0).percent).toBeNull();
    expect(formatCoveragePercent(coveragePercent(0, 0))).toBe("—");
    expect(formatCoveragePercent(coveragePercent(0, 10))).toBe("0.0%");
    expect(formatCoveragePercent(coveragePercent(1, 10_000))).toBe("<0.1%");
    expect(formatCoveragePercent(coveragePercent(9_999, 10_000))).toBe(">99.9%");
    expect(formatCoveragePercent(coveragePercent(10, 10))).toBe("100.0%");
    expect(coveragePercent(11, 10)).toBeNull();
  });

  it("identifies cancellation and failure even with degraded discovery", () => {
    expect(scanLimitationsTitle("cancelled", true)).toBe("Scan cancelled");
    expect(scanLimitationsTitle("failed", true)).toBe("Scan failed");
    expect(scanLimitationsTitle("partial", false)).toBe("Scan results are partial");
    expect(scanLimitationsTitle("partial", true)).toBe("Discovery coverage is degraded");
  });

  it("groups repeated diagnostics without dropping immutable records", () => {
    const repeated = {
      kind: "tls_validation",
      stage: "http",
      severity: "warning",
      error_type: "tls_verification_failed",
      retryable: false,
      error: "Hostname mismatch"
    };
    const records = [repeated, { ...repeated }, { ...repeated }, {
      kind: "network_timeout",
      stage: "ports",
      severity: "error",
      error: "Timed out"
    }];

    const groups = groupDiagnosticRecords(records);

    expect(groups).toHaveLength(2);
    expect(groups[0].count).toBe(3);
    expect(groups[0].records).toHaveLength(3);
    expect(summarizeDiagnosticSeverities(records)).toEqual({ error: 1, warning: 3, info: 0, unknown: 0 });
  });

  it("preserves occurrence counts from backend-aggregated diagnostics", () => {
    const records = [{
      kind: "tls_validation",
      stage: "tls",
      severity: "warning",
      error_type: "tls_verification_failed",
      retryable: false,
      error: "Hostname mismatch",
      occurrences: 32
    }];

    const groups = groupDiagnosticRecords(records);

    expect(groups).toHaveLength(1);
    expect(groups[0].count).toBe(32);
    expect(groups[0].records).toHaveLength(1);
    expect(diagnosticEventCount(records)).toBe(32);
    expect(summarizeDiagnosticSeverities(records)).toEqual({ error: 0, warning: 32, info: 0, unknown: 0 });
  });

  it("distinguishes completed, failed, skipped, and partial check stages", () => {
    const summary = summarizeCheckStages({
      dns: { status: "completed", completed: 1 },
      ports: { status: "failed", failed: 1 },
      http: { status: "skipped", skipped: 1 },
      tls: { status: "partial", completed: 1, failed: 1 },
      exposure: { status: "not_scanned" }
    });

    expect(summary).toMatchObject({ total: 5, completed: 1, failed: 1, skipped: 2, partial: 1, unknown: 0 });
  });
});
