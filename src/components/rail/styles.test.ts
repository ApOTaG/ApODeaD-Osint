// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09 | integrated: I2
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { compile } from "@tailwindcss/node";
import { describe, expect, it } from "vitest";

const ROOT = resolve(import.meta.dirname, "../../..");
const SRC = join(ROOT, "src");
const tokensCss = readFileSync(join(SRC, "styles/tokens.css"), "utf8");

// ---------------------------------------------------------------------------------------------
// Contrast (WCAG 2.x) for the real token pairs used by the rail, drawer, timeline and palette
// ---------------------------------------------------------------------------------------------

interface Rgba { r: number; g: number; b: number; a: number }

function parseColor(value: string): Rgba {
  const hex = /^#([0-9a-f]{6})$/i.exec(value.trim());
  if (hex?.[1]) {
    const n = parseInt(hex[1], 16);
    return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255, a: 1 };
  }
  const rgba = /^rgba?\(\s*(\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\s*\)$/i.exec(value.trim());
  if (rgba) return { r: Number(rgba[1]), g: Number(rgba[2]), b: Number(rgba[3]), a: rgba[4] === undefined ? 1 : Number(rgba[4]) };
  throw new Error(`Unsupported color: ${value}`);
}

function token(name: string): Rgba {
  const m = new RegExp(`--${name}:\\s*([^;]+);`).exec(tokensCss);
  if (!m?.[1]) throw new Error(`Missing token --${name}`);
  return parseColor(m[1].replace(/\/\*.*?\*\//g, ""));
}

/** `top` drawn over an opaque `base` (also how `color-mix(in srgb, top p%, transparent)` over base looks). */
function over(top: Rgba, base: Rgba, alpha = top.a): Rgba {
  const mix = (t: number, b: number) => Math.round(t * alpha + b * (1 - alpha));
  return { r: mix(top.r, base.r), g: mix(top.g, base.g), b: mix(top.b, base.b), a: 1 };
}

function luminance(c: Rgba): number {
  const lin = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b);
}

function ratio(a: Rgba, b: Rgba): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

const AA = 4.5;
const surfaces = ["bg", "surface", "surface-2", "surface-3"] as const;

describe("text contrast on the token surfaces (WCAG AA 4.5:1)", () => {
  for (const fg of ["fg", "fg-muted", "fg-faint"]) {
    for (const bg of surfaces) {
      it(`--${fg} on --${bg}`, () => {
        expect(ratio(token(fg), token(bg))).toBeGreaterThanOrEqual(AA);
      });
    }
  }
  for (const fg of ["primary-hover", "info", "danger", "ok"]) {
    for (const bg of ["surface", "surface-2"] as const) {
      it(`--${fg} on --${bg}`, () => {
        expect(ratio(token(fg), token(bg))).toBeGreaterThanOrEqual(AA);
      });
    }
  }
  it("--primary-fg on --primary (primary buttons, active speed)", () => {
    expect(ratio(token("primary-fg"), token("primary"))).toBeGreaterThanOrEqual(AA);
  });
  it("--fg on --primary-soft over the surfaces (path prompt, active Live button)", () => {
    for (const bg of ["surface", "surface-2"] as const) {
      expect(ratio(token("fg"), over(token("primary-soft"), token(bg)))).toBeGreaterThanOrEqual(AA);
    }
  });
  it("--fg-muted on --primary-soft (muted text next to the active Live button)", () => {
    expect(ratio(token("fg-muted"), over(token("primary-soft"), token("surface")))).toBeGreaterThanOrEqual(AA);
  });
});

describe("status chips: color text over its own 12% tint on --surface-2", () => {
  const statuses: Record<string, string> = {
    queued: "fg-muted", running: "primary-hover", rate_limited: "warn", failed: "danger", done: "ok", skipped: "fg-muted",
  };
  for (const [status, name] of Object.entries(statuses)) {
    it(status, () => {
      const base = token("surface-2");
      const tint = over(token(name), base, 0.12);
      expect(ratio(token(name), tint)).toBeGreaterThanOrEqual(AA);
    });
  }
});

describe("node type kickers on --surface", () => {
  for (const type of ["domain", "subdomain", "ip", "netblock", "asn", "certificate", "nameserver", "mailserver", "organization", "technology", "repository", "url"]) {
    it(type, () => {
      expect(ratio(token(`n-${type}`), token("surface"))).toBeGreaterThanOrEqual(AA);
    });
  }
});

// ---------------------------------------------------------------------------------------------
// Every Tailwind utility used by these components must really generate CSS
// ---------------------------------------------------------------------------------------------

/** Single-word utilities; other bare words in cn() arguments are comparison operands, not classes. */
const SINGLE_WORD_UTILITIES = new Set([
  "flex", "grid", "block", "hidden", "relative", "absolute", "fixed", "truncate", "rounded", "border", "shadow",
  "uppercase", "underline", "transition", "contents", "inline-block",
]);

const DIRS = ["rail", "drawer", "timeline", "palette"].map((d) => join(SRC, "components", d));

function tsxFiles(): string[] {
  return DIRS.flatMap((dir) => readdirSync(dir).filter((f) => f.endsWith(".tsx")).map((f) => join(dir, f)));
}

const STRING = /"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|`((?:\\.|[^`\\])*)`/g;

function literalsIn(source: string): string[] {
  return [...source.matchAll(STRING)].map((m) => m[1] ?? m[2] ?? m[3] ?? "");
}

/** Class strings: className="...", className={`...`}, cn(...) arguments and *_CLASS constants. */
function classLiterals(source: string): string[] {
  const out: string[] = [];
  for (const m of source.matchAll(/className=(?:"([^"]*)"|\{`([^`]*)`\})/g)) out.push(m[1] ?? m[2] ?? "");
  for (const m of source.matchAll(/\bcn\(/g)) {
    let depth = 1;
    let i = (m.index ?? 0) + m[0].length;
    const start = i;
    while (i < source.length && depth > 0) {
      const ch = source[i];
      if (ch === "(") depth++;
      else if (ch === ")") depth--;
      i++;
    }
    out.push(...literalsIn(source.slice(start, i - 1)));
  }
  for (const m of source.matchAll(/\bconst \w*CLASS =([\s\S]*?);/g)) out.push(...literalsIn(m[1] ?? ""));
  return out;
}

describe("Tailwind utilities generate CSS", () => {
  it("compiles every class used by the W09 components", async () => {
    let css = readFileSync(join(SRC, "app/globals.css"), "utf8");
    css = css.replace('@import "../styles/tokens.css";', tokensCss);
    // app.css supplies the component classes (such as focus-own) that sit next to the utilities in these components.
    css += `
${readFileSync(join(SRC, "styles/app.css"), "utf8")}`;
    const compiler = await compile(css, { base: join(SRC, "app"), onDependency: () => undefined });

    const used = new Set<string>();
    for (const file of tsxFiles()) {
      for (const literal of classLiterals(readFileSync(file, "utf8"))) {
        for (const t of literal.split(/\s+/)) if (t && (/[-:[\]/]/.test(t) || SINGLE_WORD_UTILITIES.has(t))) used.add(t);
      }
    }
    expect(used.size).toBeGreaterThan(100);

    const built = compiler.build([...used]);
    const escape = (t: string) => t.replace(/([^a-zA-Z0-9_-])/g, "\\$1");
    // Markers without a stylesheet rule are fine: they only exist for `group-*`/selector use.
    const missing = [...used].filter((t) => !built.includes(`.${escape(t)}`));
    expect(missing).toEqual([]);
  });
});

// @fix U-11 | author: fixer-01
describe("themed scrollbar", () => {
  const appCss = readFileSync(join(SRC, "styles/app.css"), "utf8");
  const layerStart = appCss.indexOf("@layer components {");

  it("is defined for WebKit/Blink with a hover state and for Firefox with the standard properties, inside the component layer", () => {
    const at = appCss.indexOf(".scroll-themed::-webkit-scrollbar-thumb:hover");
    expect(at).toBeGreaterThan(layerStart);
    expect(appCss).toMatch(/\.scroll-themed::-webkit-scrollbar-thumb\s*\{[^}]*var\(--border-strong\)/);
    expect(appCss).toMatch(/\.scroll-themed::-webkit-scrollbar-thumb:hover\s*\{[^}]*var\(--primary-hover\)/);
    expect(appCss).toMatch(/@supports \(-moz-appearance: none\)\s*\{\s*\.scroll-themed\s*\{\s*scrollbar-width: thin;\s*scrollbar-color: var\(--border-strong\) var\(--surface-2\)/);
  });

  it("thumb and hover thumb are visible against the track (WCAG 1.4.11, 3:1)", () => {
    expect(ratio(token("border-strong"), token("surface-2"))).toBeGreaterThanOrEqual(3);
    expect(ratio(token("primary-hover"), token("surface-2"))).toBeGreaterThanOrEqual(3);
  });

  it("is applied to the scroll areas it was written for", () => {
    for (const file of ["components/rail/ProviderRail.tsx", "components/drawer/NodeDrawer.tsx", "components/palette/CommandPalette.tsx"]) {
      expect(readFileSync(join(SRC, file), "utf8"), file).toContain("scroll-themed");
    }
  });
});
