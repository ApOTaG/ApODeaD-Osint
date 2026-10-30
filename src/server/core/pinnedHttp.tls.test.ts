// @part A2 Net primitives and findings types | author: writer-A2
// Real-socket checks of the node:https transport against a local TLS server on 127.0.0.1 (random port, loopback only;
// the name "verify.example" never reaches DNS because the connection is pinned). No external host is contacted.
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { makeSelfSignedCert } from "./__fixtures__/selfSignedCert";
import { VERIFY_PATH } from "./pinnedHttp";
import { createTestTransport, type PinnedTransportRequest } from "./pinnedHttp.testing";

const HOST = "verify.example";
const good = makeSelfSignedCert([HOST]);
const other = makeSelfSignedCert(["other.example"]);

interface Seen {
  host: string | undefined;
  path: string | undefined;
  method: string | undefined;
  userAgent: string | undefined;
  accept: string | undefined;
}

function listen(cert: { key: string; cert: string }, handler: Parameters<typeof createServer>[1]): Promise<{ server: Server; port: number }> {
  return new Promise((resolve) => {
    const server = createServer({ key: cert.key, cert: cert.cert }, handler);
    server.listen(0, "127.0.0.1", () => resolve({ server, port: (server.address() as AddressInfo).port }));
  });
}

const servers: Server[] = [];
afterAll(() => {
  for (const s of servers) s.closeAllConnections();
  return Promise.all(servers.map((s) => new Promise((r) => s.close(r))));
});

async function start(handler: Parameters<typeof createServer>[1], cert = good) {
  const s = await listen(cert, handler);
  servers.push(s.server);
  return s;
}

const base = (over: Partial<PinnedTransportRequest> = {}): PinnedTransportRequest => ({
  hostname: HOST,
  ip: "127.0.0.1",
  path: VERIFY_PATH,
  userAgent: "TestUA/1",
  maxHeaderBytes: 8192,
  maxBodyBytes: 1024,
  signal: AbortSignal.timeout(4000),
  ...over,
});

describe("createTestTransport against a local TLS server", () => {
  let seen: Seen[] = [];
  let sni: string[] = [];
  let main!: { server: Server; port: number };

  beforeAll(async () => {
    main = await start((req, res) => {
      seen.push({ host: req.headers.host, path: req.url, method: req.method, userAgent: req.headers["user-agent"], accept: req.headers.accept });
      if (req.url !== VERIFY_PATH) {
        res.writeHead(404).end();
      } else {
        res.writeHead(200, { "content-type": "text/plain" }).end("apodead-verify=real\n");
      }
    });
    main.server.on("secureConnection", (tls) => sni.push((tls as unknown as { servername?: string }).servername ?? ""));
  });

  it("completes a pinned request: SNI and Host are the hostname, fixed path/method/headers, certificate validated", async () => {
    seen = [];
    sni = [];
    const t = createTestTransport({ port: main.port, ca: good.cert });
    const out = await t.get(base());
    expect(out).toEqual({ status: 200, body: "apodead-verify=real\n", bodyTruncated: false });
    expect(seen).toEqual([{ host: HOST, path: VERIFY_PATH, method: "GET", userAgent: "TestUA/1", accept: "text/plain" }]);
    expect(sni).toEqual([HOST]);
  });

  it("rejects an untrusted certificate (default trust store) as tls_error", async () => {
    await expect(createTestTransport({ port: main.port }).get(base())).rejects.toMatchObject({ code: "tls_error" });
  });

  it("rejects a certificate for another name as tls_error even if it is trusted", async () => {
    const s = await start((_req, res) => res.writeHead(200).end("x"), other);
    await expect(createTestTransport({ port: s.port, ca: other.cert }).get(base())).rejects.toMatchObject({ code: "tls_error" });
  });

  it("returns a redirect as a plain status and does not follow it", async () => {
    let hits = 0;
    const s = await start((_req, res) => {
      hits++;
      res.writeHead(302, { location: `https://${HOST}:1/elsewhere` }).end("moved");
    });
    const out = await createTestTransport({ port: s.port, ca: good.cert }).get(base());
    expect(out).toEqual({ status: 302, body: "", bodyTruncated: false });
    await new Promise((r) => setTimeout(r, 30));
    expect(hits).toBe(1);
  });

  it("stops reading at the body cap", async () => {
    const s = await start((_req, res) => {
      res.writeHead(200);
      res.write("a".repeat(4000));
      res.end("b".repeat(4000));
    });
    const out = await createTestTransport({ port: s.port, ca: good.cert }).get(base());
    expect(out.bodyTruncated).toBe(true);
    expect(out.body.length).toBeLessThanOrEqual(1024);
    expect(out.body).toMatch(/^a+$/);
  });

  it("refuses an oversized header block", async () => {
    const s = await start((_req, res) => {
      res.writeHead(200, { "x-big": "z".repeat(20_000) }).end("ok");
    });
    await expect(createTestTransport({ port: s.port, ca: good.cert }).get(base())).rejects.toMatchObject({ code: "network_error" });
  });

  it("times out when the server never answers", async () => {
    const s = await start(() => undefined);
    const started = Date.now();
    await expect(createTestTransport({ port: s.port, ca: good.cert }).get(base({ signal: AbortSignal.timeout(150) }))).rejects.toMatchObject({ code: "timeout" });
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it("reports a refused connection as network_error", async () => {
    const dead = await start((_req, res) => res.end());
    const port = dead.port;
    await new Promise((r) => dead.server.close(r));
    await expect(createTestTransport({ port, ca: good.cert }).get(base())).rejects.toMatchObject({ code: "network_error" });
  });
});
