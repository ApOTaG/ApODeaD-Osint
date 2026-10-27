// @part I2 frontend integration | author: integrator-02
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * Source-level guards for the shared page shell: language, skip-link target, one main landmark per page, and page
 * titles that go through the root template (which appends the brand) instead of repeating it.
 */
const APP = resolve(import.meta.dirname);
const read = (rel: string) => readFileSync(join(APP, rel), "utf8");

const PAGES = ["page.tsx", "not-found.tsx", "error.tsx", "investigations/[id]/diff/page.tsx"] as const;
/** Pages whose main landmark lives in a client component (the page file only mounts it). */
const MAIN_IN_COMPONENT = { "investigations/[id]/page.tsx": "../components/investigation/InvestigationView.tsx" } as const;

describe("app shell", () => {
  it("declares the document language and a skip link to #main in the root layout", () => {
    const layout = read("layout.tsx");
    expect(layout).toContain('<html lang="en">');
    expect(layout).toMatch(/<a href="#main" className="skip-link">/);
  });

  it("uses a title template that appends the brand once", () => {
    expect(read("layout.tsx")).toContain('template: "%s | ApODeaD Osint"');
  });

  it.each(PAGES)("%s has one main landmark that the skip link can focus", (page) => {
    const source = read(page);
    expect(source.match(/<main\b/g)).toHaveLength(1);
    expect(source).toMatch(/<main id="main" tabIndex=\{-1\} className="[^"]*\bfocus-own\b/);
  });

  it("the graph route's main landmark is in the investigation view and equally focusable", () => {
    for (const [page, component] of Object.entries(MAIN_IN_COMPONENT)) {
      expect(read(page)).not.toContain("<main");
      const source = read(component);
      expect(source.match(/<main\b/g)).toHaveLength(1);
      expect(source).toMatch(/<main id="main" tabIndex=\{-1\} className="[^"]*\bfocus-own\b/);
    }
  });

  it("page titles do not repeat the brand that the template adds", () => {
    for (const page of [...PAGES, "investigations/[id]/page.tsx"]) {
      const titles = [...read(page).matchAll(/title:\s*(?:"([^"]*)"|`([^`]*)`)/g)].map((m) => m[1] ?? m[2] ?? "");
      for (const title of titles) expect(title, page).not.toMatch(/ApODeaD/i);
    }
  });

  it("the global error boundary renders its own html, language and main landmark", () => {
    const source = read("global-error.tsx");
    expect(source).toContain('<html lang="en">');
    expect(source.match(/<main\b/g)).toHaveLength(1);
  });

  it("animations go through the lazy `m` runtime under MotionConfig reducedMotion=\"user\"", () => {
    expect(read("providers.tsx")).toMatch(/<MotionConfig reducedMotion="user">/);
    const components = resolve(APP, "..", "components");
    const offenders = readdirSync(components, { recursive: true, withFileTypes: false })
      .map(String)
      .filter((f) => /\.tsx$/.test(f) && !/\.test\./.test(f))
      .filter((f) => /import\s*\{[^}]*\bmotion\b[^}]*\}\s*from "framer-motion"/.test(readFileSync(join(components, f), "utf8")));
    expect(offenders).toEqual([]);
  });

  it("keeps the unavoidable color literals of the shell in sync with tokens.css", () => {
    const tokens = readFileSync(join(APP, "..", "styles", "tokens.css"), "utf8");
    const token = (name: string) => new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{6})`).exec(tokens)?.[1]?.toLowerCase();
    const layout = read("layout.tsx");
    expect(layout).toContain(`themeColor: "${token("bg")}"`);
    const literals = new Set([...layout.matchAll(/#[0-9a-fA-F]{6}/g)].map((m) => m[0].toLowerCase()));
    expect([...literals].sort()).toEqual([token("bg"), token("primary"), token("primary-hover")].sort());
  });

  it("components take colors from tokens: no hex literals outside the graph's documented fallback palette", () => {
    const components = resolve(APP, "..", "components");
    const offenders = readdirSync(components, { recursive: true, withFileTypes: false })
      .map(String)
      .map((f) => f.replaceAll("\\", "/"))
      .filter((f) => /\.tsx?$/.test(f) && !/\.test\./.test(f) && f !== "graph/palette.ts")
      .filter((f) => /#[0-9a-fA-F]{3,8}/.test(readFileSync(join(components, f), "utf8")));
    expect(offenders).toEqual([]);
  });
});
