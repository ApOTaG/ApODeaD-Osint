// @part W10 export/report/diff/security headers | author: writer-10
import { NODE_TYPES, type GraphNode, type GraphSnapshot, type InvestigationRecord, type NodeType } from "@/server/core/types";
import { buildObservations, type Observation } from "@/server/graph/observations";
import { groupByAsn } from "@/shared/graph/snapshotUtils";
import { clean, escapeHtml, escapeMarkdown, truncate } from "@/server/export/text";

export interface ReportDeps {
  buildObservations: (snapshot: GraphSnapshot, now?: Date) => Observation[];
  groupByAsn: (snapshot: GraphSnapshot) => Record<string, string[]>;
}

const DEFAULT_DEPS: ReportDeps = { buildObservations, groupByAsn };

export interface SourceInfo {
  name: string;
  url?: string;
}

/** Static provider id -> public attribution. Only these URLs are ever rendered as links. */
export const PROVIDER_ATTRIBUTION: Readonly<Record<string, SourceInfo>> = {
  doh: { name: "DNS over HTTPS public resolvers", url: "https://datatracker.ietf.org/doc/html/rfc8484" },
  crtsh: { name: "crt.sh Certificate Transparency search", url: "https://crt.sh" },
  certspotter: { name: "Cert Spotter (SSLMate)", url: "https://sslmate.com/certspotter/" },
  rdap: { name: "RDAP registration data", url: "https://about.rdap.org/" },
  ripestat: { name: "RIPEstat Data API", url: "https://stat.ripe.net/" },
  bgpview: { name: "BGPView", url: "https://bgpview.io/" },
  internetdb: { name: "Shodan InternetDB", url: "https://internetdb.shodan.io/" },
  localbin: { name: "Local passive tooling" },
  urlscan: { name: "urlscan.io", url: "https://urlscan.io/" },
  otx: { name: "AlienVault OTX", url: "https://otx.alienvault.com/" },
  wayback: { name: "Internet Archive Wayback Machine", url: "https://web.archive.org/" },
  github: { name: "GitHub public code search", url: "https://github.com/" },
};

const SEVERITY_ORDER: Record<Observation["severity"], number> = { high: 0, medium: 1, low: 2, info: 3 };
const TOP_ITEMS = 5;
const MAX_ASN_ROWS = 15;
const MAX_OBS_NODES = 10;
const MAX_OBS_EVIDENCE = 3;
const SNIPPET_MAX = 280;

// ---- model ----
interface InventoryRow {
  type: NodeType;
  count: number;
  top: { label: string; value: string; confidence: number }[];
}
interface HostingRow {
  asn: string;
  holder: string | null;
  total: number;
  breakdown: { type: NodeType; count: number }[];
  sample: string[];
}
interface ObservationRow {
  severity: Observation["severity"];
  kind: Observation["kind"];
  title: string;
  detail: string;
  confidence: number;
  nodes: string[];
  moreNodes: number;
  evidence: { source: string; observedAt: string; snippet: string }[];
}
interface SourceRow extends SourceInfo {
  id: string;
  nodes: number;
  edges: number;
}
interface ReportModel {
  generatedAt: string;
  record: InvestigationRecord;
  counts: { nodes: number; edges: number; evidence: number };
  inventory: InventoryRow[];
  /** @fix Q1-1 | author: fixer-01 Hosts found only through shared infrastructure: listed apart, never inventoried. */
  coTenants: number;
  hosting: { rows: HostingRow[]; asnTotal: number; unattributedIps: number };
  observations: ObservationRow[];
  sources: SourceRow[];
}

const isoOrRaw = (v: string): string => {
  const t = Date.parse(v);
  return Number.isNaN(t) ? v : new Date(t).toISOString();
};

const nodeName = (n: GraphNode): string => clean(n.label || n.value);

/**
 * @fix Q1-1 | author: fixer-01
 * A host reached only through a shared address (CDN / cloud edge) says nothing about the investigated organization.
 * It stays in the graph for transparency but is not an asset of the target until a non-shared lookup confirms it.
 */
const isCoTenant = (n: GraphNode): boolean => n.tags.includes("via-shared") && !n.tags.includes("via-shared-confirmed");

function buildInventory(snapshot: GraphSnapshot): InventoryRow[] {
  const degree = new Map<string, number>();
  for (const e of snapshot.edges) {
    degree.set(e.source, (degree.get(e.source) ?? 0) + 1);
    degree.set(e.target, (degree.get(e.target) ?? 0) + 1);
  }
  const byType = new Map<NodeType, GraphNode[]>();
  for (const n of snapshot.nodes) if (!isCoTenant(n)) byType.set(n.type, [...(byType.get(n.type) ?? []), n]);
  const rows: InventoryRow[] = [];
  for (const type of NODE_TYPES) {
    const nodes = byType.get(type);
    if (!nodes?.length) continue;
    const top = [...nodes]
      .sort(
        (a, b) =>
          (degree.get(b.id) ?? 0) - (degree.get(a.id) ?? 0) ||
          b.confidence - a.confidence ||
          nodeName(a).localeCompare(nodeName(b)),
      )
      .slice(0, TOP_ITEMS)
      .map((n) => ({ label: nodeName(n), value: clean(n.value), confidence: n.confidence }));
    rows.push({ type, count: nodes.length, top });
  }
  return rows;
}

function buildHosting(snapshot: GraphSnapshot, deps: ReportDeps): ReportModel["hosting"] {
  const byId = new Map(snapshot.nodes.map((n) => [n.id, n] as const));
  const groups = deps.groupByAsn(snapshot);
  const attributed = new Set<string>();
  const rows: HostingRow[] = [];
  for (const [asnId, memberIds] of Object.entries(groups)) {
    const members = memberIds.map((id) => byId.get(id)).filter((n): n is GraphNode => n !== undefined);
    members.forEach((m) => attributed.add(m.id));
    const asnNode = byId.get(asnId);
    const counts = new Map<NodeType, number>();
    for (const m of members) counts.set(m.type, (counts.get(m.type) ?? 0) + 1);
    const holder = asnNode ? ["holder", "name", "org"].map((k) => asnNode.attrs[k]).find((v) => typeof v === "string") : undefined;
    rows.push({
      asn: asnNode ? nodeName(asnNode) : asnId,
      holder: typeof holder === "string" ? clean(holder) : null,
      total: members.length,
      breakdown: NODE_TYPES.filter((t) => counts.has(t)).map((type) => ({ type, count: counts.get(type) ?? 0 })),
      sample: members.slice(0, 3).map(nodeName),
    });
  }
  rows.sort((a, b) => b.total - a.total || a.asn.localeCompare(b.asn));
  const unattributedIps = snapshot.nodes.filter((n) => n.type === "ip" && !attributed.has(n.id)).length;
  return { rows: rows.slice(0, MAX_ASN_ROWS), asnTotal: rows.length, unattributedIps };
}

function buildObservationRows(snapshot: GraphSnapshot, now: Date, deps: ReportDeps): ObservationRow[] {
  const byId = new Map(snapshot.nodes.map((n) => [n.id, n] as const));
  const evidenceById = new Map(snapshot.evidence.map((e) => [e.id, e] as const));
  return deps
    .buildObservations(snapshot, now)
    .slice()
    .sort(
      (a, b) =>
        SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
        b.confidence - a.confidence ||
        a.title.localeCompare(b.title),
    )
    .map((o) => {
      const nodes = o.nodeIds.map((id) => byId.get(id)).filter((n): n is GraphNode => n !== undefined).map(nodeName);
      return {
        severity: o.severity,
        kind: o.kind,
        title: clean(o.title),
        detail: clean(o.detail),
        confidence: o.confidence,
        nodes: nodes.slice(0, MAX_OBS_NODES),
        moreNodes: Math.max(0, nodes.length - MAX_OBS_NODES),
        evidence: o.evidenceIds
          .map((id) => evidenceById.get(id))
          .filter((e): e is NonNullable<typeof e> => e !== undefined)
          .slice(0, MAX_OBS_EVIDENCE)
          .map((e) => ({ source: e.source, observedAt: isoOrRaw(e.observedAt), snippet: truncate(clean(e.snippet), SNIPPET_MAX) })),
      };
    });
}

function buildSources(snapshot: GraphSnapshot): SourceRow[] {
  const tally = new Map<string, { nodes: number; edges: number }>();
  const touch = (id: string) => {
    const entry = tally.get(id) ?? { nodes: 0, edges: 0 };
    tally.set(id, entry);
    return entry;
  };
  for (const n of snapshot.nodes) for (const s of new Set(n.sources)) touch(s).nodes += 1;
  for (const e of snapshot.edges) for (const s of new Set(e.sources)) touch(s).edges += 1;
  for (const ev of snapshot.evidence) touch(ev.source);
  return [...tally.entries()]
    .map(([id, t]) => {
      const known = Object.hasOwn(PROVIDER_ATTRIBUTION, id) ? PROVIDER_ATTRIBUTION[id] : undefined;
      return { id: clean(id), name: known?.name ?? clean(id), url: known?.url, ...t };
    })
    .sort((a, b) => b.nodes - a.nodes || a.id.localeCompare(b.id));
}

function buildModel(record: InvestigationRecord, snapshot: GraphSnapshot, now: Date, deps: ReportDeps): ReportModel {
  return {
    generatedAt: now.toISOString(),
    record,
    counts: { nodes: snapshot.nodes.length, edges: snapshot.edges.length, evidence: snapshot.evidence.length },
    inventory: buildInventory(snapshot),
    coTenants: snapshot.nodes.filter(isCoTenant).length,
    hosting: buildHosting(snapshot, deps),
    observations: buildObservationRows(snapshot, now, deps),
    sources: buildSources(snapshot),
  };
}

const METHODOLOGY =
  "This assessment is passive only. Data was gathered exclusively from public third-party sources " +
  "(certificate transparency logs, public DNS resolvers, registration data, routing registries and similar " +
  "services) and no request was sent to the target's own infrastructure. Findings are indicators with the " +
  "stated confidence, not verified vulnerabilities; confirm them before acting. Scope: organisation and " +
  "network infrastructure only.";

const plural = (n: number, word: string): string => `${n} ${word}${n === 1 ? "" : "s"}`;
const pct = (c: number): string => `${Math.round(c * 100)}%`;
const dateOrDash = (v: string | null): string => (v ? isoOrRaw(v) : "—");

// ---- Markdown ----
function renderMarkdown(m: ReportModel): string {
  const { record: r } = m;
  const out: string[] = [];
  out.push(`# ApODeaD Osint report: ${escapeMarkdown(r.seed)}`, "");
  out.push("## Summary", "");
  out.push(
    `- **Seed:** ${escapeMarkdown(r.seed)} (${r.seedType})`,
    `- **Status:** ${r.status}`,
    `- **Started:** ${isoOrRaw(r.createdAt)}`,
    `- **Finished:** ${dateOrDash(r.finishedAt)}`,
    `- **Report generated:** ${m.generatedAt}`,
    `- **Assets:** ${plural(m.counts.nodes, "node")}, ${plural(m.counts.edges, "relationship")}, ${plural(m.counts.evidence, "evidence record")}`,
    `- **Limits:** depth ${r.config.maxDepth}, up to ${r.config.maxNodes} nodes`,
    "",
  );

  out.push("## Asset inventory", "");
  if (m.inventory.length === 0) out.push("No assets were discovered.", "");
  else {
    out.push("| Type | Count | Top items |", "| --- | ---: | --- |");
    for (const row of m.inventory) {
      out.push(`| ${row.type} | ${row.count} | ${row.top.map((t) => escapeMarkdown(t.label)).join("; ")} |`);
    }
    out.push("");
  }
  if (m.coTenants > 0) {
    out.push(`${plural(m.coTenants, "host")} found only through shared infrastructure ${m.coTenants === 1 ? "is" : "are"} not counted as assets of the target.`, "");
  }

  out.push("## Hosting and ASN breakdown", "");
  if (m.hosting.rows.length === 0) out.push("No ASN attribution is available for this graph.", "");
  else {
    out.push("| ASN | Holder | Assets | Breakdown | Examples |", "| --- | --- | ---: | --- | --- |");
    for (const h of m.hosting.rows) {
      out.push(
        `| ${escapeMarkdown(h.asn)} | ${h.holder ? escapeMarkdown(h.holder) : "—"} | ${h.total} | ` +
          `${h.breakdown.map((b) => `${b.type} ${b.count}`).join(", ")} | ${h.sample.map(escapeMarkdown).join("; ")} |`,
      );
    }
    out.push("");
    if (m.hosting.asnTotal > m.hosting.rows.length) out.push(`Showing ${m.hosting.rows.length} of ${m.hosting.asnTotal} ASNs.`, "");
  }
  if (m.hosting.unattributedIps > 0) out.push(`${m.hosting.unattributedIps} IP address(es) have no ASN attribution.`, "");

  out.push("## Notable observations", "");
  if (m.observations.length === 0) out.push("No notable observations.", "");
  for (const o of m.observations) {
    out.push(`### [${o.severity.toUpperCase()}] ${escapeMarkdown(o.title)}`, "");
    out.push(`${escapeMarkdown(o.detail)}`, "");
    out.push(`- **Kind:** ${o.kind}`, `- **Confidence:** ${pct(o.confidence)}`);
    if (o.nodes.length > 0) {
      out.push(`- **Affected:** ${o.nodes.map(escapeMarkdown).join(", ")}${o.moreNodes > 0 ? ` (+${o.moreNodes} more)` : ""}`);
    }
    for (const ev of o.evidence) out.push(`- **Evidence** (${escapeMarkdown(ev.source)}, ${ev.observedAt}): ${escapeMarkdown(ev.snippet)}`);
    out.push("");
  }

  out.push("## Data sources", "");
  if (m.sources.length === 0) out.push("No data sources contributed to this graph.", "");
  for (const s of m.sources) {
    const name = s.url ? `[${escapeMarkdown(s.name)}](${s.url})` : escapeMarkdown(s.name);
    out.push(`- ${name} (\`${s.id.replace(/[^\w.-]/g, "_")}\`): ${plural(s.nodes, "node")}, ${plural(s.edges, "relationship")}`);
  }
  if (m.sources.length > 0) out.push("");

  out.push("## Methodology", "", METHODOLOGY, "");
  return out.join("\n");
}

// ---- HTML ----
const CSS = `
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0a0405;color:#f6eceb;font:16px/1.55 ui-sans-serif,system-ui,"Segoe UI",Roboto,Arial,sans-serif}
main{max-width:960px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:1.75rem;margin:0 0 4px;color:#fff;overflow-wrap:anywhere}
h2{font-size:1.25rem;margin:40px 0 12px;padding-bottom:8px;border-bottom:1px solid #5a2630;color:#ff3a4a}
h3{font-size:1.05rem;margin:0 0 6px}
p{margin:0 0 12px}
a{color:#ff7a8a}
.muted{color:#bfa5a8}
dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 20px;margin:0}
dt{color:#bfa5a8}dd{margin:0;overflow-wrap:anywhere}
.wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.92rem}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #3a1b21;vertical-align:top;overflow-wrap:anywhere}
th{background:#1b0b0e;color:#f6eceb;font-weight:600}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
code{font:.88em ui-monospace,"Cascadia Code",Consolas,monospace;background:#261014;padding:1px 5px;border-radius:4px}
.obs{background:#130709;border:1px solid #3a1b21;border-left-width:4px;border-radius:8px;padding:14px 16px;margin:0 0 14px}
.obs.high{border-left-color:#ff4d5e}.obs.medium{border-left-color:#ffb020}.obs.low{border-left-color:#5fb6ff}.obs.info{border-left-color:#a38b8f}
.sev{display:inline-block;font-size:.72rem;font-weight:700;letter-spacing:.06em;padding:2px 8px;border-radius:999px;border:1px solid currentColor;margin-right:8px;vertical-align:middle}
.sev.high{color:#ff4d5e}.sev.medium{color:#ffb020}.sev.low{color:#5fb6ff}.sev.info{color:#bfa5a8}
.obs ul{margin:8px 0 0;padding-left:20px}
.snip{margin:6px 0 0;padding:6px 10px;border-left:2px solid #5a2630;background:#1b0b0e;color:#e8d6d4;font:.86rem ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
footer{margin-top:48px;color:#a38b8f;font-size:.85rem}
@media print{body{background:#fff;color:#111}h1,h2,a{color:#8a0f1a}th{background:#eee;color:#111}.obs,.snip,code{background:#f6f6f6;color:#111}.muted,dt,footer,.sev.info{color:#444}.sev.high{color:#a00}.sev.medium{color:#8a5a00}.sev.low{color:#005a9c}}
`;

function renderHtml(m: ReportModel): string {
  const { record: r } = m;
  const e = escapeHtml;
  const h: string[] = [];
  h.push(
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">`,
    '<meta name="referrer" content="no-referrer">',
    `<title>ApODeaD Osint report - ${e(clean(r.seed))}</title>`,
    `<style>${CSS}</style>`,
    "</head>",
    "<body>",
    "<main>",
    `<h1>ApODeaD Osint report</h1>`,
    `<p class="muted">${e(clean(r.seed))}</p>`,
  );

  h.push("<section><h2>Summary</h2><dl>");
  const dl: [string, string][] = [
    ["Seed", `${clean(r.seed)} (${r.seedType})`],
    ["Status", r.status],
    ["Started", isoOrRaw(r.createdAt)],
    ["Finished", dateOrDash(r.finishedAt)],
    ["Report generated", m.generatedAt],
    ["Assets", `${plural(m.counts.nodes, "node")}, ${plural(m.counts.edges, "relationship")}, ${plural(m.counts.evidence, "evidence record")}`],
    ["Limits", `depth ${r.config.maxDepth}, up to ${r.config.maxNodes} nodes`],
  ];
  for (const [k, v] of dl) h.push(`<dt>${e(k)}</dt><dd>${e(v)}</dd>`);
  h.push("</dl></section>");

  h.push("<section><h2>Asset inventory</h2>");
  if (m.inventory.length === 0) h.push("<p>No assets were discovered.</p>");
  else {
    h.push('<div class="wrap"><table><thead><tr><th>Type</th><th class="num">Count</th><th>Top items</th></tr></thead><tbody>');
    for (const row of m.inventory) {
      h.push(`<tr><td>${e(row.type)}</td><td class="num">${row.count}</td><td>${row.top.map((t) => e(t.label)).join("; ")}</td></tr>`);
    }
    h.push("</tbody></table></div>");
  }
  if (m.coTenants > 0) {
    h.push(`<p class="muted">${e(`${plural(m.coTenants, "host")} found only through shared infrastructure ${m.coTenants === 1 ? "is" : "are"} not counted as assets of the target.`)}</p>`);
  }
  h.push("</section>");

  h.push("<section><h2>Hosting and ASN breakdown</h2>");
  if (m.hosting.rows.length === 0) h.push("<p>No ASN attribution is available for this graph.</p>");
  else {
    h.push(
      '<div class="wrap"><table><thead><tr><th>ASN</th><th>Holder</th><th class="num">Assets</th><th>Breakdown</th><th>Examples</th></tr></thead><tbody>',
    );
    for (const x of m.hosting.rows) {
      h.push(
        `<tr><td>${e(x.asn)}</td><td>${x.holder ? e(x.holder) : "&mdash;"}</td><td class="num">${x.total}</td>` +
          `<td>${e(x.breakdown.map((b) => `${b.type} ${b.count}`).join(", "))}</td><td>${e(x.sample.join("; "))}</td></tr>`,
      );
    }
    h.push("</tbody></table></div>");
    if (m.hosting.asnTotal > m.hosting.rows.length) h.push(`<p class="muted">Showing ${m.hosting.rows.length} of ${m.hosting.asnTotal} ASNs.</p>`);
  }
  if (m.hosting.unattributedIps > 0) h.push(`<p class="muted">${m.hosting.unattributedIps} IP address(es) have no ASN attribution.</p>`);
  h.push("</section>");

  h.push("<section><h2>Notable observations</h2>");
  if (m.observations.length === 0) h.push("<p>No notable observations.</p>");
  for (const o of m.observations) {
    h.push(
      `<article class="obs ${o.severity}">`,
      `<h3><span class="sev ${o.severity}">${o.severity.toUpperCase()}</span>${e(o.title)}</h3>`,
      `<p>${e(o.detail)}</p>`,
      `<p class="muted">Kind: ${e(o.kind)} &middot; Confidence: ${pct(o.confidence)}</p>`,
    );
    if (o.nodes.length > 0) {
      h.push(`<p><strong>Affected:</strong> ${e(o.nodes.join(", "))}${o.moreNodes > 0 ? ` (+${o.moreNodes} more)` : ""}</p>`);
    }
    for (const ev of o.evidence) {
      h.push(`<div class="snip"><span class="muted">${e(ev.source)} &middot; ${e(ev.observedAt)}</span><br>${e(ev.snippet)}</div>`);
    }
    h.push("</article>");
  }
  h.push("</section>");

  h.push("<section><h2>Data sources</h2>");
  if (m.sources.length === 0) h.push("<p>No data sources contributed to this graph.</p>");
  else {
    h.push("<ul>");
    for (const s of m.sources) {
      const name = s.url ? `<a href="${e(s.url)}" rel="noopener noreferrer">${e(s.name)}</a>` : e(s.name);
      h.push(`<li>${name} (<code>${e(s.id)}</code>): ${plural(s.nodes, "node")}, ${plural(s.edges, "relationship")}</li>`);
    }
    h.push("</ul>");
  }
  h.push("</section>");

  h.push("<section><h2>Methodology</h2>", `<p>${e(METHODOLOGY)}</p>`, "</section>");
  h.push(`<footer>Generated ${e(m.generatedAt)} by ApODeaD Osint. This file is self-contained and makes no network requests.</footer>`);
  h.push("</main>", "</body>", "</html>", "");
  return h.join("\n");
}

/**
 * Builds the investigation report in Markdown and as a self-contained HTML document
 * (inline CSS, no scripts, no external requests, every dynamic value escaped).
 */
export function buildReport(
  record: InvestigationRecord,
  snapshot: GraphSnapshot,
  now: Date = new Date(),
  deps: Partial<ReportDeps> = {},
): { markdown: string; html: string } {
  const model = buildModel(record, snapshot, now, { ...DEFAULT_DEPS, ...deps });
  return { markdown: renderMarkdown(model), html: renderHtml(model) };
}
