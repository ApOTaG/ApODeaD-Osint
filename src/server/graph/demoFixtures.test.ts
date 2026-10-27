// @part W05 Graph model, merge, algorithms, demo data | author: writer-05
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildDemoFixtures,
  buildManifest,
  DEMO_PROVIDER_SUPPORT,
  DEMO_REFERENCE_DATE,
  DEMO_SEED_DOMAIN,
  PERF_NODE_COUNT,
  renderDemoFile,
  renderPerfSnapshot,
} from "../../../scripts/gen-demo-fixtures";
import {
  EDGE_TYPES,
  GraphSnapshotSchema,
  NODE_TYPES,
  ProviderOutputSchema,
  edgeKey,
  nodeKey,
  normalizeValue,
  type EntityRef,
  type GraphSnapshot,
  type ProviderOutput,
} from "../core/types";
import { stableId } from "./ids";
import { GraphStore } from "./merge";
import { buildObservations } from "./observations";
import { degreeMap, groupByAsn } from "@/shared/graph/snapshotUtils";

const ROOT = resolve(import.meta.dirname, "../../..");
const DEMO_DIR = join(ROOT, "fixtures", "demo");
const REF = new Date(DEMO_REFERENCE_DATE);
const sanitize = (v: string) => v.toLowerCase().replace(/[^a-z0-9.-]/g, "_");

function listFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? listFiles(join(dir, e.name)) : [join(dir, e.name)]));
}
const posixRel = (p: string) => relative(DEMO_DIR, p).replace(/\\/g, "/");

function loadFixture(provider: string, ref: EntityRef): ProviderOutput[] | null {
  const file = join(DEMO_DIR, provider, `${ref.type}__${sanitize(normalizeValue(ref.type, ref.value))}.json`);
  if (!existsSync(file)) return null;
  return JSON.parse(readFileSync(file, "utf8")) as ProviderOutput[];
}

/** Minimal BFS engine over the committed fixtures, mirroring the documented engine behaviour (waves, depth, providers). */
function runDemo(maxDepth: number) {
  const store = new GraphStore({ now: () => REF });
  const seed: EntityRef = { type: "domain", value: DEMO_SEED_DOMAIN };
  store.ingest({ entities: [{ ...seed, confidence: 1 }] }, { provider: "seed", parent: null, depth: 0 });
  const expanded = new Set<string>();
  let frontier: EntityRef[] = [seed];
  for (let depth = 0; depth < maxDepth && frontier.length > 0; depth++) {
    const next: EntityRef[] = [];
    for (const entity of frontier) {
      if (expanded.has(nodeKey(entity))) continue;
      expanded.add(nodeKey(entity));
      for (const [provider, types] of Object.entries(DEMO_PROVIDER_SUPPORT)) {
        if (!types.includes(entity.type)) continue;
        for (const out of loadFixture(provider, entity) ?? []) {
          const r = store.ingest(out, { provider, parent: entity, depth: depth + 1 });
          for (const n of r.addedNodes) next.push({ type: n.type, value: n.value });
        }
      }
    }
    frontier = next;
  }
  return store;
}

describe("demo fixtures on disk", () => {
  const files = listFiles(DEMO_DIR).filter((f) => !f.endsWith("manifest.json"));

  it("every file is a ProviderOutput[] named <type>__<sanitized value>.json under a known provider", () => {
    expect(files.length).toBeGreaterThan(100);
    for (const f of files) {
      const rel = posixRel(f);
      const [provider, name] = rel.split("/");
      expect(Object.keys(DEMO_PROVIDER_SUPPORT)).toContain(provider);
      expect(name).toMatch(/^[a-z]+__[a-z0-9._-]+\.json$/);
      const type = (name as string).split("__")[0] as string;
      expect(DEMO_PROVIDER_SUPPORT[provider as string]).toContain(type);
      const parsed = ProviderOutputSchema.array().safeParse(JSON.parse(readFileSync(f, "utf8")));
      expect(parsed.success, rel).toBe(true);
    }
  });

  it("evidence in every file points at an entity or edge of the same file", () => {
    for (const f of files) {
      const outputs = ProviderOutputSchema.array().parse(JSON.parse(readFileSync(f, "utf8")));
      const keys = new Set<string>();
      for (const o of outputs) {
        for (const e of o.entities) keys.add(nodeKey(e));
        for (const e of o.edges) keys.add(edgeKey(e.type, e.from, e.to));
      }
      const covered = new Set<string>();
      for (const o of outputs) for (const ev of o.evidence) for (const a of ev.about) covered.add(a);
      for (const k of keys) expect(covered.has(k), `${posixRel(f)} lacks evidence for ${k}`).toBe(true);
      for (const k of covered) expect(keys.has(k), `${posixRel(f)} has stray evidence ${k}`).toBe(true);
    }
  });

  it("matches a fresh run of the generator byte for byte (deterministic, no stale files)", () => {
    const fresh = buildDemoFixtures();
    expect(fresh.map((f) => f.path)).toEqual(files.map(posixRel).sort());
    for (const f of fresh) expect(readFileSync(join(DEMO_DIR, f.path), "utf8")).toBe(renderDemoFile(f));
    expect(JSON.stringify(buildDemoFixtures())).toBe(JSON.stringify(fresh));
    expect(readFileSync(join(DEMO_DIR, "manifest.json"), "utf8")).toBe(`${JSON.stringify(buildManifest(fresh.length), null, 2)}\n`);
  });

  it("uses only reserved or private-use values in every entity", () => {
    const hostLike = new Set(["domain", "subdomain", "nameserver", "mailserver"]);
    let checked = 0;
    for (const f of files) {
      for (const o of ProviderOutputSchema.array().parse(JSON.parse(readFileSync(f, "utf8")))) {
        const refs = [...o.entities, ...o.edges.flatMap((e) => [e.from, e.to])];
        for (const r of refs) {
          checked++;
          const v = normalizeValue(r.type, r.value);
          if (hostLike.has(r.type)) expect(v.endsWith(".example"), v).toBe(true);
          if (r.type === "url") expect(new URL(v).hostname.endsWith(".example"), v).toBe(true);
          if (r.type === "ip") expect(v, v).toMatch(/^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:db8:)/);
          if (r.type === "netblock") expect(v, v).toMatch(/^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:db8:)/);
          if (r.type === "asn") {
            const asn = Number(v.slice(2));
            expect(asn >= 64496 && asn <= 64511, v).toBe(true);
          }
        }
      }
    }
    expect(checked).toBeGreaterThan(1000);
  });
});

describe("demo graph (BFS over fixtures, depth 3)", () => {
  const store = runDemo(3);
  const snapshot = store.snapshot();

  it("is a valid snapshot of roughly 150 nodes spanning all 12 node types and all 11 edge types", () => {
    expect(GraphSnapshotSchema.safeParse(snapshot).success).toBe(true);
    expect(snapshot.nodes.length).toBeGreaterThanOrEqual(120);
    expect(snapshot.nodes.length).toBeLessThanOrEqual(200);
    expect(new Set(snapshot.nodes.map((n) => n.type))).toEqual(new Set(NODE_TYPES));
    expect(new Set(snapshot.edges.map((e) => e.type))).toEqual(new Set(EDGE_TYPES));
  });

  it("has evidence for every node and every edge", () => {
    expect(snapshot.nodes.filter((n) => n.evidenceCount === 0).map((n) => n.key)).toEqual([]);
    const withEvidence = new Set(snapshot.evidence.flatMap((e) => e.about));
    expect(snapshot.edges.filter((e) => !withEvidence.has(e.key)).map((e) => e.key)).toEqual([]);
  });

  it("has no stub-only nodes: everything referenced was observed", () => {
    expect(snapshot.nodes.filter((n) => n.confidence === 0.3).map((n) => n.key)).toEqual([]);
  });

  it("shows multi-provider overlap that lifts confidence above any single provider", () => {
    const multi = snapshot.nodes.filter((n) => n.sources.length >= 3);
    expect(multi.length).toBeGreaterThanOrEqual(15);
    expect(multi.some((n) => n.confidence >= 0.97)).toBe(true);
    const www = store.getNodeByKey("subdomain:www.acme-demo.example")!;
    expect(www.sources).toEqual(expect.arrayContaining(["doh", "crtsh", "otx", "urlscan", "wayback"]));
    expect(www.confidence).toBeGreaterThan(0.95);
    expect(snapshot.nodes.filter((n) => n.depth === 0).map((n) => n.value)).toEqual([DEMO_SEED_DOMAIN]);
    expect(Math.max(...snapshot.nodes.map((n) => n.depth))).toBeLessThanOrEqual(3);
  });

  it("is internally consistent (edges reference nodes, ids are stable hashes)", () => {
    const ids = new Set(snapshot.nodes.map((n) => n.id));
    for (const n of snapshot.nodes) expect(n.id).toBe(stableId(n.key));
    for (const e of snapshot.edges) {
      expect(ids.has(e.source) && ids.has(e.target), e.key).toBe(true);
      expect(e.id).toBe(stableId(e.key));
    }
    expect(Object.values(degreeMap(snapshot)).filter((d) => d === 0)).toEqual([]);
  });

  it("clusters hosting by ASN", () => {
    const groups = groupByAsn(snapshot);
    const cdn = store.getNodeByKey("asn:AS64502")!;
    expect(groups[cdn.id]!.length).toBeGreaterThan(8);
    expect(Object.keys(groups).length).toBeGreaterThanOrEqual(6);
  });

  it("makes every observation kind fire at the reference date", () => {
    const obs = buildObservations(snapshot, REF);
    const kinds = new Set(obs.map((o) => o.kind));
    expect([...kinds].sort()).toEqual(["dangling_cname", "expiring_cert", "open_ports", "shared_infra", "stale_asset", "unusual_hosting", "wildcard"]);
    for (const o of obs) {
      expect(o.evidenceIds.length, `${o.kind} ${o.title}`).toBeGreaterThan(0);
      for (const id of o.evidenceIds) expect(snapshot.evidence.some((e) => e.id === id)).toBe(true);
    }
    const byKind = (k: string) => obs.filter((o) => o.kind === k);
    expect(byKind("dangling_cname")).toHaveLength(1);
    expect(byKind("dangling_cname")[0]!.title).toContain("old-shop.acme-demo.example");
    const certs = byKind("expiring_cert");
    expect(certs.map((c) => c.severity).sort()).toEqual(["high", "medium"]);
    expect(certs.find((c) => c.severity === "medium")!.detail).toContain("vpn.acme-demo.example");
    expect(byKind("open_ports")[0]).toMatchObject({ severity: "high" });
    expect(byKind("open_ports")[0]!.title).toContain("198.51.100.44");
    expect(byKind("shared_infra")[0]!.title).toContain("Demo CDN");
    expect(byKind("wildcard")[0]!.title).toContain("preview.acme-demo.example");
    expect(byKind("unusual_hosting")[0]!.title).toContain("acme-demo.example");
  });
});

describe("perf snapshot fixtures/perf/graph-5k.json", () => {
  const path = join(ROOT, "fixtures", "perf", "graph-5k.json");
  const raw = readFileSync(path, "utf8");
  const parsed = GraphSnapshotSchema.safeParse(JSON.parse(raw));

  it("is a valid GraphSnapshot with exactly 5000 nodes and ~7000 edges under 4 MB", () => {
    expect(parsed.success).toBe(true);
    const snap = parsed.data as GraphSnapshot;
    expect(snap.nodes).toHaveLength(PERF_NODE_COUNT);
    expect(snap.edges.length).toBeGreaterThan(6500);
    expect(snap.edges.length).toBeLessThan(7500);
    expect(statSync(path).size).toBeLessThan(4 * 1024 * 1024);
  });

  it("is consistent, with hubs, ASN clusters and every node type", () => {
    const snap = parsed.data as GraphSnapshot;
    const ids = new Set(snap.nodes.map((n) => n.id));
    expect(ids.size).toBe(snap.nodes.length);
    expect(new Set(snap.nodes.map((n) => n.key)).size).toBe(snap.nodes.length);
    expect(new Set(snap.edges.map((e) => e.key)).size).toBe(snap.edges.length);
    for (const n of snap.nodes) expect(n.id).toBe(stableId(n.key));
    for (const e of snap.edges) expect(ids.has(e.source) && ids.has(e.target)).toBe(true);
    expect(new Set(snap.nodes.map((n) => n.type))).toEqual(new Set(NODE_TYPES));
    expect(new Set(snap.edges.map((e) => e.type))).toEqual(new Set(EDGE_TYPES));
    const degrees = Object.values(degreeMap(snap));
    expect(Math.max(...degrees)).toBeGreaterThan(100);
    expect(degrees.filter((d) => d === 0)).toHaveLength(0);
    const groups = groupByAsn(snap);
    expect(Object.keys(groups).length).toBeGreaterThanOrEqual(30);
    const evidenceIds = new Set(snap.evidence.map((e) => e.id));
    expect(evidenceIds.size).toBe(snap.evidence.length);
    expect(snap.nodes.filter((n) => n.evidenceCount > 0)).toHaveLength(snap.evidence.length);
  });

  it("is loadable into a GraphStore and analysed quickly", () => {
    const snap = parsed.data as GraphSnapshot;
    const started = Date.now();
    const store = GraphStore.fromSnapshot(snap);
    expect(store.nodeCount()).toBe(PERF_NODE_COUNT);
    const obs = buildObservations(snap, REF);
    expect(obs.length).toBeGreaterThan(0);
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it("matches a fresh run of the generator byte for byte", () => {
    expect(renderPerfSnapshot()).toBe(raw);
  });
});
