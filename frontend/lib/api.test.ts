import { afterEach, describe, expect, it, vi } from "vitest";

import { apiDateMs, apiFetch } from "./api";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("api date parsing", () => {
  it("treats timezone-less API timestamps as UTC", () => {
    expect(apiDateMs("2026-07-03T10:09:38")).toBe(Date.parse("2026-07-03T10:09:38Z"));
  });

  it("preserves timestamps that already include a timezone", () => {
    expect(apiDateMs("2026-07-03T10:09:38+05:00")).toBe(Date.parse("2026-07-03T10:09:38+05:00"));
  });
});

describe("API availability recovery", () => {
  it("retries safe requests with backoff after gateway errors", async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response("starting", { status: 503 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ status: "ok" }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    const result = apiFetch<{ status: string }>("/health");
    await vi.advanceTimersByTimeAsync(500);

    await expect(result).resolves.toEqual({ status: "ok" });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("does not retry state-changing requests", async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ status: "ok" }), { status: 200 }))
      .mockResolvedValueOnce(new Response("unavailable", { status: 503 }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(apiFetch("/projects", { method: "POST", body: "{}" })).rejects.toThrow(
      "Request failed with status 503",
    );
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0][0]).toContain("/health/ready");
    expect(fetchMock.mock.calls[1][1].method).toBe("POST");
  });
});
