import { describe, expect, it } from "vitest";

import {
  formatReportCoverageSummary,
  formatScanCoverageSummary,
  SCAN_COVERAGE_HEADINGS
} from "./scan-coverage-presentation";

const coverage = {
  targets_resolved: 7,
  targets_unresolved: 3,
  targets_assessed: 5
};

describe("truthful scan coverage wording", () => {
  it("labels table coverage using the API's resolved, unresolved, and assessed counters", () => {
    expect(SCAN_COVERAGE_HEADINGS).toEqual(["Targets resolved", "Targets unresolved", "Targets assessed"]);
    expect(formatScanCoverageSummary(coverage)).toBe("7 resolved · 3 unresolved · 5 assessed");
  });

  it("does not present terminal candidate outcomes as processed or assessed targets", () => {
    const scan = {
      ...coverage,
      id: "scan-123",
      findings_created: 4,
      coverage_percent: 82,
      // This compatibility field deliberately disagrees with targets_assessed.
      assets_scanned: 99
    };
    const summary = formatReportCoverageSummary(scan);

    expect(summary).toBe(
      "Exports will use scan scan-123: 7 resolved · 3 unresolved · 5 assessed, 4 findings, and 82% planned-check coverage."
    );
    expect(summary).not.toMatch(/99|processed targets|assets scanned/i);
  });
});
