// @part W07 Design system, landing, scope gate, shell | author: writer-07 | integrated: I2
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { compile } from "@tailwindcss/node";
import postcss, { type AtRule, type Container, type Rule } from "postcss";
import { beforeAll, describe, expect, it } from "vitest";

/**
 * Regression guard for the "dialog never became a fixed modal" bug: an UNLAYERED component rule
 * (`.panel-top-glow { position: relative }`) out-ranks every rule in Tailwind's layered `utilities`, so it silently
 * defeated `.fixed` on the same element. This compiles the real CSS (globals + tokens + app.css) with the classes the
 * W07 sources use and checks the cascade, not just the text.
 */
const SRC = resolve(import.meta.dirname, "..");
const read = (rel: string) => readFileSync(join(SRC, rel), "utf8");

function sourceFiles(dir: string): string[] {
  return readdirSync(join(SRC, dir), { recursive: true, withFileTypes: false })
    .map(String)
    .filter((f) => /\.tsx$/.test(f) && !f.endsWith(".test.tsx"))
    .map((f) => join(dir, f));
}

const FILES = [
  ...["components/ui", "components/brand", "components/landing", "components/attribution"].flatMap(sourceFiles),
  "app/page.tsx", "app/layout.tsx", "app/not-found.tsx", "app/error.tsx", "app/global-error.tsx",
  "components/graph/SigmaCanvas.tsx", "components/drawer/NodeDrawer.tsx",
];

/** The class tokens of the element a component renders, read from the string literals between two markers in its source. */
function classTokensBetween(file: string, startMarker: string, endMarker: string): string[] {
  const source = read(file);
  const start = source.indexOf(startMarker);
  const end = source.indexOf(endMarker, start);
  expect(start, `${startMarker} in ${file}`).toBeGreaterThanOrEqual(0);
  expect(end, `${endMarker} in ${file}`).toBeGreaterThan(start);
  const tokens: string[] = [];
  for (const m of source.slice(start, end).matchAll(/"([^"\n]*)"/g)) {
    tokens.push(...(m[1] ?? "").split(/\s+/).filter(Boolean));
  }
  return tokens;
}

/** Specificity of a simple selector as classes + pseudo-classes (enough for the flat rules in app.css / globals.css). */
function specificity(selector: string): number {
  return (selector.match(/\.[\w-]+|(?<!:):[\w-]+/g) ?? []).length;
}

function candidates(): Set<string> {
  const out = new Set<string>();
  for (const file of FILES) {
    for (const m of read(file).matchAll(/"([^"\n]*)"|`([^`]*)`/g)) {
      for (const token of (m[1] ?? m[2] ?? "").split(/\s+/)) if (token) out.add(token);
    }
  }
  return out;
}

interface Flat {
  selector: string;
  /** null = unlayered. */
  layer: string | null;
  order: number;
  decls: Map<string, string>;
}

const rules: Flat[] = [];
let layerOrder: string[] = [];

beforeAll(async () => {
  const tokens = read("styles/tokens.css");
  const globals = read("app/globals.css").replace('@import "../styles/tokens.css";', tokens);
  const css = `${globals}\n${read("styles/app.css")}`;
  const compiler = await compile(css, { base: join(SRC, "app"), onDependency: () => undefined });
  const built = compiler.build([...candidates(), "block", "absolute"]);
  const root = postcss.parse(built);

  const order = root.nodes.find((n): n is AtRule => n.type === "atrule" && n.name === "layer" && !n.nodes && n.params.includes("utilities"));
  layerOrder = order ? order.params.split(",").map((p) => p.trim()) : [];

  let counter = 0;
  root.walkRules((rule: Rule) => {
    let layer: string | null = null;
    for (let p: Container | undefined = rule.parent; p; p = p.parent as Container | undefined) {
      if (p.type === "atrule" && (p as AtRule).name === "layer" && (p as AtRule).params) layer = (p as AtRule).params.trim();
    }
    if (rule.parent?.type === "atrule" && ["keyframes", "-webkit-keyframes"].includes((rule.parent as AtRule).name)) return;
    const decls = new Map<string, string>();
    rule.walkDecls((d) => {
      decls.set(d.prop, d.value);
    });
    rules.push({ selector: rule.selector, layer, order: counter++, decls });
  });
});

/** Which value of `prop` wins for an element carrying exactly `classes` (single-class selectors, normal declarations). */
function winner(classes: readonly string[], prop: string): string | undefined {
  const matching = rules
    .filter((r) => classes.some((c) => r.selector === `.${c.replace(/([^a-zA-Z0-9_-])/g, "\\$1")}`) && r.decls.has(prop))
    .sort((a, b) => rank(a) - rank(b) || a.order - b.order);
  return matching.at(-1)?.decls.get(prop);
}

/** Unlayered rules beat every layer; later layers beat earlier ones. */
function rank(r: Flat): number {
  return r.layer === null ? 1000 : Math.max(layerOrder.indexOf(r.layer), 0);
}

describe("CSS cascade layers (components vs Tailwind utilities)", () => {
  it("declares the layer order with components before utilities", () => {
    expect(layerOrder.indexOf("components")).toBeGreaterThanOrEqual(0);
    expect(layerOrder.indexOf("components")).toBeLessThan(layerOrder.indexOf("utilities"));
  });

  it("only a short, reviewed allowlist of class rules is unlayered", () => {
    const unlayered = rules.filter((r) => r.layer === null && /\./.test(r.selector)).map((r) => r.selector);
    const allowed = new Set([
      ".cmd-input:focus-visible",
      ".focus-own:focus-visible",
      ".skip-link",
      ".skip-link:focus",
      ".skip-link:focus-visible",
    ]);
    expect(unlayered.filter((s) => !allowed.has(s))).toEqual([]);
  });

  it("no unlayered class rule sets layout properties, except the utility-free skip link", () => {
    const layoutProps = ["position", "display", "inset", "top", "left", "right", "bottom", "z-index", "overflow", "width", "height"];
    const offenders = rules
      .filter((r) => r.layer === null && /\./.test(r.selector) && !r.selector.startsWith(".skip-link"))
      .flatMap((r) => layoutProps.filter((p) => r.decls.has(p)).map((p) => `${r.selector} sets ${p}`));
    expect(offenders).toEqual([]);
  });

  it("puts the component classes in the components layer", () => {
    for (const cls of [".panel-top-glow", ".ambient", ".cmd-shell", ".rise", ".logo-wrap", ".ui-dialog"]) {
      const found = rules.filter((r) => r.selector.startsWith(cls));
      expect(found.length, cls).toBeGreaterThan(0);
      expect(found.every((r) => r.layer === "components"), cls).toBe(true);
    }
  });

  it("the Radix dialog content element resolves to position: fixed", () => {
    // The real class list of DialogContent, parsed from ui/dialog.tsx: a custom class added there is seen here too.
    const classes = classTokensBetween("components/ui/dialog.tsx", "export function DialogContent", "{...props}");
    expect(classes).toEqual(expect.arrayContaining(["ui-dialog", "panel-top-glow", "fixed", "inset-0", "m-auto"]));
    expect(winner(classes, "position")).toBe("fixed");
    expect(winner(classes, "display")).toBe("flex");
    expect(winner(classes, "z-index")).toBe("50");
    // No unlayered class rule may touch a property the dialog's own utilities set.
    const unlayeredProps = new Set(
      rules.filter((r) => r.layer === null && classes.some((c) => r.selector === `.${c}`)).flatMap((r) => [...r.decls.keys()]),
    );
    expect([...unlayeredProps]).toEqual([]);
  });

  it("focus-own beats the global :focus-visible outline wherever the component sources use it", () => {
    const global = rules.find((r) => r.selector === ":focus-visible" && r.layer === null && r.decls.has("outline"));
    const own = rules.find((r) => r.selector === ".focus-own:focus-visible");
    expect(global, "globals.css :focus-visible").toBeDefined();
    expect(own?.layer).toBeNull();
    expect(own?.decls.get("outline")).toBe("none");
    expect(specificity(".focus-own:focus-visible")).toBeGreaterThan(specificity(":focus-visible"));
    // The elements that rely on it: the graph host (draws its own ring), main landmarks, dialog title, drawer heading.
    for (const file of [
      "components/graph/SigmaCanvas.tsx",
      "app/page.tsx",
      "app/not-found.tsx",
      "app/error.tsx",
      "components/landing/ScopeDialog.tsx",
      "components/drawer/NodeDrawer.tsx",
    ]) {
      expect(read(file), file).toMatch(/className="[^"]*focus-own/);
    }
    // The Tailwind outline-none utility is layered, so it can never replace the opt-out class on these elements.
    expect(read("components/graph/SigmaCanvas.tsx")).not.toContain("outline-none");
  });

  it("the ambient backdrop and overlay stay fixed", () => {
    expect(winner(["ambient"], "position")).toBe("fixed");
    expect(winner(["fixed", "inset-0", "z-50", "ui-overlay"], "position")).toBe("fixed");
  });

  it("the shell, logo and card combine with utilities without losing them", () => {
    // .logo-wrap is display:inline-flex; a utility on the same element must be able to override it.
    expect(winner(["logo-wrap", "block"], "display")).toBe("block");
    // .panel-top-glow is position:relative by default but a positioning utility wins on Card-like elements.
    expect(winner(["panel-top-glow", "absolute"], "position")).toBe("absolute");
  });
});
