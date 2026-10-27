// @part W10 export/report/diff/security headers | author: writer-10
import type { GraphSnapshot } from "@/server/core/types";

/** Anything outside the XML 1.0 `Char` production (incl. lone surrogates) is dropped. */
const ILLEGAL_XML_CHARS = /[^\u0009\u000A\u000D -퟿-�\u{10000}-\u{10FFFF}]/gu;

export function escapeXml(input: string): string {
  return input
    .replace(ILLEGAL_XML_CHARS, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

interface KeyDef {
  id: string;
  domain: "node" | "edge";
  name: string;
  type: "string" | "double";
}

const KEYS: readonly KeyDef[] = [
  { id: "n_type", domain: "node", name: "type", type: "string" },
  { id: "n_label", domain: "node", name: "label", type: "string" },
  { id: "n_value", domain: "node", name: "value", type: "string" },
  { id: "n_confidence", domain: "node", name: "confidence", type: "double" },
  { id: "n_firstSeen", domain: "node", name: "firstSeen", type: "string" },
  { id: "n_lastSeen", domain: "node", name: "lastSeen", type: "string" },
  { id: "n_sources", domain: "node", name: "sources", type: "string" },
  { id: "n_tags", domain: "node", name: "tags", type: "string" },
  { id: "e_type", domain: "edge", name: "type", type: "string" },
  { id: "e_confidence", domain: "edge", name: "confidence", type: "double" },
  { id: "e_firstSeen", domain: "edge", name: "firstSeen", type: "string" },
  { id: "e_lastSeen", domain: "edge", name: "lastSeen", type: "string" },
  { id: "e_sources", domain: "edge", name: "sources", type: "string" },
];

const data = (key: string, value: string): string => `      <data key="${key}">${escapeXml(value)}</data>`;

/** GraphML 1.0 export. Edges whose endpoints are missing from the node list are skipped (invalid GraphML otherwise). */
export function toGraphML(snapshot: GraphSnapshot): string {
  const nodeIds = new Set(snapshot.nodes.map((n) => n.id));
  const lines: string[] = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
    ...KEYS.map(
      (k) => `  <key id="${k.id}" for="${k.domain}" attr.name="${k.name}" attr.type="${k.type}"/>`,
    ),
    '  <graph id="G" edgedefault="directed">',
  ];
  for (const n of snapshot.nodes) {
    lines.push(
      `    <node id="${escapeXml(n.id)}">`,
      data("n_type", n.type),
      data("n_label", n.label),
      data("n_value", n.value),
      data("n_confidence", String(n.confidence)),
      data("n_firstSeen", n.firstSeen),
      data("n_lastSeen", n.lastSeen),
      data("n_sources", n.sources.join(";")),
      data("n_tags", n.tags.join(";")),
      "    </node>",
    );
  }
  for (const e of snapshot.edges) {
    if (!nodeIds.has(e.source) || !nodeIds.has(e.target)) continue;
    lines.push(
      `    <edge id="${escapeXml(e.id)}" source="${escapeXml(e.source)}" target="${escapeXml(e.target)}">`,
      data("e_type", e.type),
      data("e_confidence", String(e.confidence)),
      data("e_firstSeen", e.firstSeen),
      data("e_lastSeen", e.lastSeen),
      data("e_sources", e.sources.join(";")),
      "    </edge>",
    );
  }
  lines.push("  </graph>", "</graphml>", "");
  return lines.join("\n");
}
