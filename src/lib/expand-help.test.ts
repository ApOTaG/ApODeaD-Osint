import { describe, expect, it } from "vitest";
import { NODE_TYPES } from "@/server/core/types";
import { getProviders } from "@/server/providers/registry";
import { EXPAND_PROVIDERS, describeExpand } from "./expand-help";

// @fix U-12 | author: fixer-01
describe("expand help", () => {
  it("matches the providers that really support each node type", () => {
    for (const type of NODE_TYPES) {
      expect([...EXPAND_PROVIDERS[type]].sort(), type).toEqual(getProviders().filter((p) => p.supports(type)).map((p) => p.id).sort());
    }
  });

  it("explains in plain words, with an explicit statement when no source exists", () => {
    const label = (id: string) => id.toUpperCase();
    expect(describeExpand("subdomain", label)).toBe(
      "Expand asks DOH, OTX about this subdomain and adds whatever is new to the graph. Sources that already answered for it are skipped.",
    );
    expect(describeExpand("certificate", label)).toMatch(/nothing to do for a certificate: no data source can look it up/);
  });
});
