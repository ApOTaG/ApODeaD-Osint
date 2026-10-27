// @part E2E and ambient types (provenance header added in F1) | author: fixer-01
import { expect, test } from "@playwright/test";

const BODY = JSON.stringify({
  seed: "acme-demo.example",
  scope: { basis: "own_asset", statement: "Registrant of acme-demo.example", confirmed: true },
});

test.describe("security headers and request guards (production build)", () => {
  test("every document has a fresh CSP nonce that the inline scripts carry; no unsafe-eval", async ({ request }) => {
    const nonces = new Set<string>();
    for (let i = 0; i < 3; i += 1) {
      const res = await request.get("/");
      expect(res.status()).toBe(200);
      const csp = res.headers()["content-security-policy"] ?? "";
      expect(csp).not.toContain("unsafe-eval");
      expect(csp).not.toMatch(/script-src[^;]*'unsafe-inline'/);
      expect(csp).toContain("'strict-dynamic'");
      expect(csp).toContain("object-src 'none'");
      expect(csp).toContain("frame-ancestors 'none'");
      const nonce = /'nonce-([^']+)'/.exec(csp)?.[1];
      expect(nonce).toBeTruthy();
      nonces.add(nonce ?? "");
      const html = await res.text();
      const scripts = html.match(/<script\b[^>]*>/g) ?? [];
      expect(scripts.length).toBeGreaterThan(0);
      for (const tag of scripts) expect(tag).toContain(`nonce="${nonce}"`);
      const headers = res.headers();
      expect(headers["x-content-type-options"]).toBe("nosniff");
      expect(headers["x-frame-options"]).toBe("DENY");
      expect(headers["referrer-policy"]).toBe("no-referrer");
    }
    expect(nonces.size).toBe(3);
  });

  test("health and providers endpoints never leak key values", async ({ request }) => {
    const health = await request.get("/api/health");
    expect(await health.json()).toMatchObject({ ok: true, demo: true });
    const res = await request.get("/api/providers");
    const body = (await res.json()) as { items: Array<Record<string, unknown>> };
    expect(body.items).toHaveLength(12);
    for (const item of body.items) {
      expect(Object.keys(item).sort()).toEqual(["attribution", "id", "keyConfigured", "label", "rateLimit", "status", "ttlMs"]);
    }
  });

  test("cross-site and non-JSON POSTs are rejected; foreign Host headers get 421", async ({ request }) => {
    const crossSite = await request.post("/api/investigations", {
      headers: { Origin: "https://evil.example", "Content-Type": "text/plain" },
      data: BODY,
    });
    expect(crossSite.status()).toBe(403);
    const crossSiteJson = await request.post("/api/investigations", {
      headers: { Origin: "https://evil.example", "Content-Type": "application/json" },
      data: BODY,
    });
    expect(crossSiteJson.status()).toBe(403);
    const textPlain = await request.post("/api/investigations", { headers: { "Content-Type": "text/plain" }, data: BODY });
    expect(textPlain.status()).toBe(415);

    // Node's fetch refuses to override Host, so go through a raw socket-level request.
    const { request: raw } = await import("node:http");
    const status = await new Promise<number>((resolve, reject) => {
      const url = new URL(test.info().project.use.baseURL ?? "http://localhost:3100");
      const req = raw({ host: url.hostname, port: url.port, path: "/api/health", headers: { Host: "evil.example" } }, (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      });
      req.on("error", reject);
      req.end();
    });
    expect(status).toBe(421);
  });
});
