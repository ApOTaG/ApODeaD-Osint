// @part W08 Graph view | author: writer-08
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NODE_TYPES } from "@/server/core/types";
import { FALLBACK_PALETTE, readPalette, resetPaletteCache } from "./palette";

function stubStyle(values: Record<string, string>) {
  const getComputedStyle = vi.fn(() => ({ getPropertyValue: (name: string) => values[name] ?? "" }));
  vi.stubGlobal("document", { documentElement: {} });
  vi.stubGlobal("getComputedStyle", getComputedStyle);
  return getComputedStyle;
}

afterEach(() => {
  vi.unstubAllGlobals();
  resetPaletteCache();
});

describe("readPalette", () => {
  it("returns the fallbacks outside a browser", () => {
    expect(readPalette()).toBe(FALLBACK_PALETTE);
  });

  it("does not cache the fallbacks when the stylesheet has not been applied yet", () => {
    const spy = stubStyle({});
    expect(readPalette().bg).toBe(FALLBACK_PALETTE.bg);
    expect(readPalette().bg).toBe(FALLBACK_PALETTE.bg);
    expect(spy).toHaveBeenCalledTimes(2); // retried instead of remembering the fallbacks
  });

  it("reads the tokens once they exist and then caches them", () => {
    const spy = stubStyle({ "--bg": "#010203", "--n-domain": "#aabbcc", "--fg-faint": "#a38b8f" });
    const palette = readPalette();
    expect(palette.bg).toBe("#010203");
    expect(palette.nodes.domain).toBe("#aabbcc");
    expect(palette.nodes.ip).toBe(FALLBACK_PALETTE.nodes.ip); // missing tokens fall back per entry
    expect(palette.fgFaint).toBe("#a38b8f");
    readPalette();
    expect(spy).toHaveBeenCalledTimes(1);
  });
});

describe("FALLBACK_PALETTE mirrors src/styles/tokens.css", () => {
  const css = readFileSync(resolve(import.meta.dirname, "../../styles/tokens.css"), "utf8");
  const token = (name: string): string => {
    const match = new RegExp(`${name}:[ ]*(#[0-9a-fA-F]{3,8})[ ]*;`).exec(css);
    if (!match) throw new Error(`token ${name} not found in tokens.css`);
    return (match[1] as string).toLowerCase();
  };

  it.each([
    ["--bg", FALLBACK_PALETTE.bg],
    ["--surface", FALLBACK_PALETTE.surface],
    ["--fg", FALLBACK_PALETTE.fg],
    ["--fg-muted", FALLBACK_PALETTE.fgMuted],
    ["--fg-faint", FALLBACK_PALETTE.fgFaint],
    ["--border", FALLBACK_PALETTE.border],
    ["--border-strong", FALLBACK_PALETTE.borderStrong],
    ["--primary", FALLBACK_PALETTE.primary],
    ["--primary-hover", FALLBACK_PALETTE.primaryHover],
  ])("%s", (name, fallback) => {
    expect(fallback.toLowerCase()).toBe(token(name));
  });

  it("matches every node type colour", () => {
    for (const t of NODE_TYPES) expect(FALLBACK_PALETTE.nodes[t].toLowerCase()).toBe(token(`--n-${t}`));
  });
});
