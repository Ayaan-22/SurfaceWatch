import { describe, expect, it } from "vitest";

import {
  diagnosticEventCount,
  groupDiagnosticRecords,
  summarizeCheckStages,
  summarizeDiagnosticSeverities
} from "./scan-detail-presentation";

describe("scan detail presentation", () => {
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
