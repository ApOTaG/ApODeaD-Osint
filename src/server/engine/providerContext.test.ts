// @fix U-10 | author: lead
import { describe, expect, it } from "vitest";
import { HttpError } from "../core/http";
import type { Provider } from "../providers/types";
import { createProviderHttpFactory } from "./providerContext";

describe("createProviderHttpFactory", () => {
  it("gives a provider without allowed hosts (local tools) a client that refuses every request", async () => {
    const local = { id: "localbin", allowedHosts: [] } as unknown as Provider;
    const http = createProviderHttpFactory()(local);
    const error = await http.get("https://example.com/").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(HttpError);
    expect((error as HttpError).kind).toBe("blocked");
  });

  it("still builds a normal client for providers with an allowlist", () => {
    const provider = {
      id: "crtsh",
      allowedHosts: ["crt.sh"],
      rateLimit: { requests: 1, perMs: 1000, burst: 1 },
      ttlMs: 1000,
    } as unknown as Provider;
    expect(() => createProviderHttpFactory()(provider)).not.toThrow();
  });
});
