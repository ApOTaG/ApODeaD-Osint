// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { describe, expect, it } from "vitest";
import {
  canOfferRetry, easeOutCubic, formatCount, providerLabel, ringProgress, sortProviders, statusAnnouncements, tickValue,
} from "./format";
import type { ProviderUiState } from "@/lib/stores/graph-store.types";

const p = (over: Partial<ProviderUiState>): ProviderUiState => ({
  id: "doh", status: "queued", done: 0, total: 0, found: 0, ...over,
});

describe("ringProgress", () => {
  it("is indeterminate only while running with unknown total", () => {
    expect(ringProgress(p({ status: "running", total: 0 }))).toEqual({ fraction: 0, indeterminate: true });
    expect(ringProgress(p({ status: "queued", total: 0 })).indeterminate).toBe(false);
  });
  it("computes and clamps the fraction", () => {
    expect(ringProgress(p({ status: "running", done: 3, total: 4 })).fraction).toBe(0.75);
    expect(ringProgress(p({ status: "running", done: 9, total: 4 })).fraction).toBe(1);
  });
  it("shows a full ring when done", () => {
    expect(ringProgress(p({ status: "done", done: 0, total: 0 }))).toEqual({ fraction: 1, indeterminate: false });
  });
});

describe("canOfferRetry", () => {
  it("offers retry for failed and rate limited only", () => {
    expect(canOfferRetry(p({ status: "failed" }))).toBe(true);
    expect(canOfferRetry(p({ status: "rate_limited", retryable: true }))).toBe(true);
    expect(canOfferRetry(p({ status: "running" }))).toBe(false);
    expect(canOfferRetry(p({ status: "done" }))).toBe(false);
  });
  it("respects retryable=false", () => {
    expect(canOfferRetry(p({ status: "failed", retryable: false }))).toBe(false);
  });
});

describe("formatting", () => {
  it("compacts counts", () => {
    expect(formatCount(0)).toBe("0");
    expect(formatCount(999)).toBe("999");
    expect(formatCount(1200)).toBe("1.2K");
    expect(formatCount(-3)).toBe("0");
    expect(formatCount(Number.NaN)).toBe("0");
  });
  it("labels providers", () => {
    expect(providerLabel("crtsh")).toBe("crt.sh");
    expect(providerLabel("custom")).toBe("custom");
  });
  it("sorts providers by id", () => {
    const sorted = sortProviders({ b: p({ id: "b" }), a: p({ id: "a" }) });
    expect(sorted.map((x) => x.id)).toEqual(["a", "b"]);
  });
});

describe("tick-up", () => {
  it("eases between bounds", () => {
    expect(easeOutCubic(0)).toBe(0);
    expect(easeOutCubic(1)).toBe(1);
    expect(easeOutCubic(2)).toBe(1);
    expect(tickValue(10, 20, 0)).toBe(10);
    expect(tickValue(10, 20, 1)).toBe(20);
    expect(tickValue(10, 20, 0.5)).toBeGreaterThan(15);
  });
});

describe("statusAnnouncements", () => {
  const rec = (...ps: ProviderUiState[]) => Object.fromEntries(ps.map((x) => [x.id, x]));
  it("stays silent on the initial load", () => {
    expect(statusAnnouncements({}, rec(p({ id: "doh", status: "running" })))).toEqual([]);
  });
  it("announces real transitions only, in provider order", () => {
    const prev = rec(p({ id: "rdap", status: "running" }), p({ id: "doh", status: "running" }), p({ id: "crtsh", status: "queued" }));
    const next = rec(
      p({ id: "rdap", status: "done" }),
      p({ id: "doh", status: "running", found: 3 }),
      p({ id: "crtsh", status: "rate_limited" }),
    );
    expect(statusAnnouncements(prev, next)).toEqual(["crt.sh: Rate limited", "RDAP: Done"]);
  });
  it("ignores providers that appear later", () => {
    const prev = rec(p({ id: "doh", status: "done" }));
    expect(statusAnnouncements(prev, rec(p({ id: "doh", status: "done" }), p({ id: "otx", status: "running" })))).toEqual([]);
  });
});
