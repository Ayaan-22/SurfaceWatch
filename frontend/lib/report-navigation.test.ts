import { describe, expect, it } from "vitest";
import { selectReportProjectId } from "./report-navigation";

describe("workspace Reports navigation", () => {
  it("has no destination when no projects have generated reports", () => {
    expect(selectReportProjectId(null, [])).toBeNull();
    expect(selectReportProjectId("project-a", [])).toBeNull();
  });

  it("opens the current project when it has reports", () => {
    expect(selectReportProjectId("project-b", ["project-a", "project-b"])).toBe("project-b");
  });

  it("opens a project with reports when the current project has none", () => {
    expect(selectReportProjectId("project-c", ["project-b"])).toBe("project-b");
  });
});
