// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Scan, ScanAssetResult } from "@/lib/api";
import { ScanDetailClient } from "./scan-detail-client";

const { fetchFixture } = vi.hoisted(() => ({ fetchFixture: vi.fn() }));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  apiFetch: fetchFixture
}));

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.resetAllMocks();
});

it("refreshes cancellation evidence and ignores an older in-flight poll", async () => {
  vi.useFakeTimers();
  const now = new Date().toISOString();
  const running = {
    id: "scan-a",
    project_id: "project-a",
    scan_profile: "aggressive",
    status: "running",
    trigger: "manual",
    created_at: now,
    started_at: now,
    attempt_count: 1,
    risk_score: 0
  } as Scan;
  const cancelled = { ...running, status: "cancelled", assets_discovered: 1, checks_skipped: 5 };
  const result = {
    id: "target-a",
    hostname: "cancelled.example.test",
    ip_addresses: [],
    checks: {},
    scan_status: "cancelled",
    discovery_status: "unknown",
    risk_level: "unknown",
    http_observations: [],
    tls_observations: [],
    port_observations: [],
    header_observations: [],
    technology_observations: [],
    exposure_observations: [],
    finding_observations: [],
    errors: []
  } as unknown as ScanAssetResult;
  let completeStalePoll!: (scan: Scan) => void;
  const stalePoll = new Promise<Scan>((resolve) => { completeStalePoll = resolve; });
  let detailReads = 0;
  let didCancel = false;

  fetchFixture.mockImplementation(async (path: string) => {
    if (path === "/scans/scan-a/cancel") {
      didCancel = true;
      return cancelled;
    }
    if (path === "/scans/scan-a") {
      detailReads += 1;
      if (detailReads === 2) return stalePoll;
      return didCancel ? cancelled : running;
    }
    if (path === "/scans/scan-a/results") return didCancel ? [result] : [];
    return [];
  });

  await act(async () => { render(<ScanDetailClient scanId="scan-a" />); });
  await act(async () => { await vi.advanceTimersByTimeAsync(6_000); });
  expect(detailReads).toBe(2);
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Cancel scan" })); });
  expect(screen.getByRole("heading", { name: "Scan cancelled" })).toBeTruthy();
  expect(screen.getByRole("cell", { name: /cancelled\.example\.test/ })).toBeTruthy();

  await act(async () => { completeStalePoll(running); });
  expect(screen.queryByRole("button", { name: "Cancel scan" })).toBeNull();
  expect(screen.getByRole("heading", { name: "Scan cancelled" })).toBeTruthy();
  expect(detailReads).toBe(3);
});
