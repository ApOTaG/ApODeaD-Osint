// @part W08 Graph view | author: writer-08
import { NODE_TYPES, type NodeType } from "@/server/core/types";

export interface GraphPalette {
  nodes: Record<NodeType, string>;
  bg: string;
  surface: string;
  fg: string;
  fgMuted: string;
  fgFaint: string;
  border: string;
  borderStrong: string;
  primary: string;
  primaryHover: string;
}

/** Mirrors src/styles/tokens.css; used when CSS variables cannot be read (tests, SSR, missing stylesheet). */
export const FALLBACK_PALETTE: GraphPalette = {
  nodes: {
    domain: "#ff3a4a",
    subdomain: "#ff7a5c",
    ip: "#ffb020",
    netblock: "#d98b2b",
    asn: "#ff5fa2",
    certificate: "#c58cff",
    nameserver: "#5fb6ff",
    mailserver: "#3ddc97",
    organization: "#f6eceb",
    technology: "#7be0d6",
    repository: "#a3e635",
    url: "#9aa4b2",
  },
  bg: "#0a0405",
  surface: "#130709",
  fg: "#f6eceb",
  fgMuted: "#bfa5a8",
  fgFaint: "#a38b8f",
  border: "#3a1b21",
  borderStrong: "#94505a",
  primary: "#e5202f",
  primaryHover: "#ff3a4a",
};

const HEX = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i;

export function parseHex(color: string): [number, number, number] | null {
  const m = HEX.exec(color.trim());
  if (!m) return null;
  const h = m[1] as string;
  const full =
    h.length === 3
      ? h
          .split("")
          .map((c) => c + c)
          .join("")
      : h;
  return [parseInt(full.slice(0, 2), 16), parseInt(full.slice(2, 4), 16), parseInt(full.slice(4, 6), 16)];
}

/** `#rrggbb` + alpha -> `rgba(...)`; returns the input unchanged when it is not a hex color. */
export function withAlpha(color: string, alpha: number): string {
  const rgb = parseHex(color);
  if (!rgb) return color;
  return `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${Math.min(1, Math.max(0, alpha))})`;
}

function readVar(style: CSSStyleDeclaration, name: string, fallback: string): string {
  const v = style.getPropertyValue(name).trim();
  return v.length > 0 ? v : fallback;
}

let cached: GraphPalette | null = null;

/** Forgets the cached palette (tests, or after the theme tokens changed). */
export function resetPaletteCache(): void {
  cached = null;
}

/**
 * Reads the design tokens via getComputedStyle. The result is cached only when the tokens were really
 * present: reading before the stylesheet is applied returns the fallbacks, which must not stick.
 */
export function readPalette(root?: Element): GraphPalette {
  if (cached) return cached;
  if (typeof document === "undefined") return FALLBACK_PALETTE;
  const style = getComputedStyle(root ?? document.documentElement);
  const nodes = {} as Record<NodeType, string>;
  for (const t of NODE_TYPES) nodes[t] = readVar(style, `--n-${t}`, FALLBACK_PALETTE.nodes[t]);
  const resolved = style.getPropertyValue("--bg").trim().length > 0;
  const palette: GraphPalette = {
    nodes,
    bg: readVar(style, "--bg", FALLBACK_PALETTE.bg),
    surface: readVar(style, "--surface", FALLBACK_PALETTE.surface),
    fg: readVar(style, "--fg", FALLBACK_PALETTE.fg),
    fgMuted: readVar(style, "--fg-muted", FALLBACK_PALETTE.fgMuted),
    fgFaint: readVar(style, "--fg-faint", FALLBACK_PALETTE.fgFaint),
    border: readVar(style, "--border", FALLBACK_PALETTE.border),
    borderStrong: readVar(style, "--border-strong", FALLBACK_PALETTE.borderStrong),
    primary: readVar(style, "--primary", FALLBACK_PALETTE.primary),
    primaryHover: readVar(style, "--primary-hover", FALLBACK_PALETTE.primaryHover),
  };
  if (resolved) cached = palette;
  return palette;
}
