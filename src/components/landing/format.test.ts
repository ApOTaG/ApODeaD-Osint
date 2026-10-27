// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { describe, expect, it } from "vitest";
import { InvestigationStatusSchema } from "@/server/core/types";
import { formatUtc, pluralize, STATUS_LABEL } from "./format";

describe("formatUtc", () => {
  it("renders minutes-resolution UTC", () => {
    expect(formatUtc("2026-01-02T03:04:05.000Z")).toBe("2026-01-02 03:04Z");
  });
  it("normalizes offsets to UTC", () => {
    expect(formatUtc("2026-01-02T03:04:05+02:00")).toBe("2026-01-02 01:04Z");
  });
  it("does not throw on garbage", () => {
    expect(formatUtc("not a date")).toBe("unknown time");
  });
});

describe("pluralize", () => {
  it("handles singular, plural and thousands", () => {
    expect(pluralize(1, "node")).toBe("1 node");
    expect(pluralize(0, "node")).toBe("0 nodes");
    expect(pluralize(1500, "edge")).toBe("1,500 edges");
  });
});

describe("STATUS_LABEL", () => {
  it("has a label for every status", () => {
    for (const status of InvestigationStatusSchema.options) expect(STATUS_LABEL[status]).toBeTruthy();
  });
});
