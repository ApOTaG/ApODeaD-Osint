// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import { GraphSnapshotSchema, InvestigationRecordSchema } from "@/server/core/types";
import { EXPORT_SCHEMA_VERSION, toJson } from "./json";
import { makeRecord, makeSnapshot } from "./__fixtures__/snapshot";

describe("toJson", () => {
  it("contains schemaVersion, generatedAt, record and snapshot that re-validate", () => {
    const now = new Date("2026-02-03T04:05:06.000Z");
    const parsed = JSON.parse(toJson(makeRecord(), makeSnapshot(), now)) as Record<string, unknown>;
    expect(parsed.schemaVersion).toBe(EXPORT_SCHEMA_VERSION);
    expect(parsed.generatedAt).toBe("2026-02-03T04:05:06.000Z");
    expect(InvestigationRecordSchema.parse(parsed.investigation).id).toBe("inv_1");
    expect(GraphSnapshotSchema.parse(parsed.snapshot).nodes).toHaveLength(7);
  });
});
