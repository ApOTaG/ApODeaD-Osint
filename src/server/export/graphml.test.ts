// @part W10 export/report/diff/security headers | author: writer-10
import { describe, expect, it } from "vitest";
import { escapeXml, toGraphML } from "./graphml";
import { makeEdge, makeNode, makeSnapshot } from "./__fixtures__/snapshot";

describe("escapeXml", () => {
  it("escapes the five predefined entities", () => {
    expect(escapeXml(`<a href="x">&'</a>`)).toBe("&lt;a href=&quot;x&quot;&gt;&amp;&apos;&lt;/a&gt;");
  });
  it("strips characters that are illegal in XML 1.0 but keeps tab/newline and astral chars", () => {
    expect(escapeXml("a\u0000b\u0008c\u000bd\ufffee\ud800f\tg\nh\u{1F600}")).toBe("abcdef\tg\nh\u{1F600}");
  });
});

describe("toGraphML", () => {
  const snap = makeSnapshot();
  const xml = toGraphML(snap);

  it("is well-formed at the structural level and declares keys for every attribute", () => {
    expect(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
    for (const name of ["type", "label", "value", "confidence", "firstSeen", "lastSeen", "sources", "tags"]) {
      expect(xml).toMatch(new RegExp(`<key id="n_${name}" for="node" attr\.name="${name}"`));
    }
    expect(xml.match(/<graphml\b/g)).toHaveLength(1);
    expect(xml.match(/<\/graphml>/g)).toHaveLength(1);
  });

  it("parses back to the same node and edge counts", () => {
    expect(xml.match(/<node id="/g)).toHaveLength(snap.nodes.length);
    expect(xml.match(/<edge id="/g)).toHaveLength(snap.edges.length);
    const edgeSources = [...xml.matchAll(/<edge id="[^"]*" source="([^"]*)" target="([^"]*)"/g)].map((m) => [m[1], m[2]]);
    expect(edgeSources).toContainEqual(["s1", "d1"]);
  });

  it("round-trips hostile text without breaking the document", () => {
    const hostile = makeSnapshot({
      nodes: [makeNode({ id: 'n"1', type: "url", value: `</data><script>alert(1)</script>`, label: "a&b \u0000 'q' \"d\"", sources: ["x<y"] })],
      edges: [],
      evidence: [],
    });
    const out = toGraphML(hostile);
    expect(out).not.toContain("<script>");
    expect(out).not.toContain("\u0000");
    expect(out).toContain('<node id="n&quot;1">');
    expect(out).toContain("a&amp;b  &apos;q&apos; &quot;d&quot;");
    expect(out.match(/<data /g)).toHaveLength(8);
  });

  it("skips edges whose endpoints are not nodes", () => {
    const s = makeSnapshot({ edges: [makeEdge({ id: "bad", type: "references", source: "ghost", target: "d1" })] });
    expect(toGraphML(s).match(/<edge /g)).toBeNull();
  });
});
