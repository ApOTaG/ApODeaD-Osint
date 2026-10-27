// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

/** Reads the real token files so a token edit that breaks WCAG contrast fails here. */
const css = [resolve(import.meta.dirname, "tokens.css"), resolve(import.meta.dirname, "app.css")]
  .map((file) => readFileSync(file, "utf8"))
  .join("\n");

function token(name: string): string {
  const match = new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{6})`).exec(css);
  if (!match?.[1]) throw new Error(`token --${name} is not a hex colour in tokens.css/app.css`);
  return match[1];
}

function luminance(hex: string): number {
  const channels = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const [r = 0, g = 0, b = 0] = channels.map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function ratio(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return ((hi ?? 0) + 0.05) / ((lo ?? 0) + 0.05);
}

const SURFACES = ["bg", "surface", "surface-2", "surface-3"] as const;

describe("design token contrast (WCAG AA)", () => {
  it.each(SURFACES)("control boundaries (--border-strong) reach 3:1 on --%s (1.4.11)", (surface) => {
    expect(ratio(token("border-strong"), token(surface))).toBeGreaterThanOrEqual(3);
  });

  it.each(SURFACES)("hovered control boundaries (--border-hover) reach 3:1 on --%s", (surface) => {
    expect(ratio(token("border-hover"), token(surface))).toBeGreaterThanOrEqual(3);
  });

  it.each(SURFACES)("body and secondary text reach 4.5:1 on --%s", (surface) => {
    for (const text of ["fg", "fg-muted", "fg-faint", "primary-hover", "danger", "warn", "ok", "info"]) {
      expect(ratio(token(text), token(surface)), `--${text} on --${surface}`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it("white text on the primary fill and on its hover fill reaches 4.5:1", () => {
    expect(ratio(token("primary-fg"), token("primary"))).toBeGreaterThanOrEqual(4.5);
    expect(ratio(token("primary-fg"), token("primary-pressed"))).toBeGreaterThanOrEqual(4.5);
  });
});
