// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import type { ProviderStatus, ToolStatus } from "@/server/core/types";
import type { ProviderUiState } from "@/lib/stores/graph-store.types";

/** Static presentation metadata for each provider status (icon is resolved in the component). */
export interface StatusMeta {
  label: string;
  /** CSS custom property that carries the status color (a token, never a raw hex). */
  colorVar: string;
}

export const STATUS_META: Record<ProviderStatus, StatusMeta> = {
  queued: { label: "Queued", colorVar: "--fg-muted" },
  running: { label: "Running", colorVar: "--primary-hover" },
  rate_limited: { label: "Rate limited", colorVar: "--warn" },
  failed: { label: "Failed", colorVar: "--danger" },
  done: { label: "Done", colorVar: "--ok" },
  skipped: { label: "Skipped", colorVar: "--fg-muted" },
};

/** @fix U-11 | author: fixer-01 Presentation of a per-tool state (color tokens only). */
export const TOOL_STATE_META: Record<ToolStatus["state"], StatusMeta> = {
  waiting: { label: "Waiting", colorVar: "--fg-muted" },
  running: { label: "Running", colorVar: "--primary-hover" },
  done: { label: "Done", colorVar: "--ok" },
  failed: { label: "Failed", colorVar: "--danger" },
  skipped: { label: "Skipped", colorVar: "--fg-muted" },
};

/** "850 ms", "12.3 s", "2 min 5 s". */
export function formatDuration(ms: number): string {
  if (ms < 1000) return `${Math.max(0, Math.round(ms))} ms`;
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  return `${Math.floor(seconds / 60)} min ${Math.round(seconds % 60)} s`;
}

const PROVIDER_LABELS: Readonly<Record<string, string>> = {
  doh: "DNS over HTTPS",
  crtsh: "crt.sh",
  certspotter: "Certspotter",
  rdap: "RDAP",
  ripestat: "RIPEstat",
  bgpview: "BGPView",
  internetdb: "Shodan InternetDB",
  localbin: "Local tools",
  urlscan: "urlscan.io",
  otx: "AlienVault OTX",
  wayback: "Wayback Machine",
  github: "GitHub",
};

/** Human label for a provider id; unknown ids are shown as-is. */
export function providerLabel(id: string): string {
  return PROVIDER_LABELS[id] ?? id;
}

export interface RingProgress {
  /** 0..1 completed fraction (meaningful only when not indeterminate). */
  fraction: number;
  /** True while the provider runs but has not reported a total yet. */
  indeterminate: boolean;
}

export function ringProgress(p: Pick<ProviderUiState, "status" | "done" | "total">): RingProgress {
  if (p.status === "done") return { fraction: 1, indeterminate: false };
  if (p.total <= 0) return { fraction: 0, indeterminate: p.status === "running" };
  const fraction = Math.min(1, Math.max(0, p.done / p.total));
  return { fraction, indeterminate: false };
}

/** Retry is offered for failed or rate-limited providers whose error is retryable. */
export function canOfferRetry(p: Pick<ProviderUiState, "status" | "retryable">): boolean {
  return (p.status === "failed" || p.status === "rate_limited") && p.retryable !== false;
}

/** Providers sorted by id so cards never jump around while statuses change. */
export function sortProviders(providers: Readonly<Record<string, ProviderUiState>>): ProviderUiState[] {
  return Object.values(providers).sort((a, b) => a.id.localeCompare(b.id));
}

const COMPACT = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

/** 1234 -> "1.2K"; small numbers are shown verbatim. */
export function formatCount(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "0";
  return n < 1000 ? String(Math.round(n)) : COMPACT.format(n);
}

export function easeOutCubic(t: number): number {
  const c = Math.min(1, Math.max(0, t));
  return 1 - Math.pow(1 - c, 3);
}

/** Interpolated integer for the tick-up counter. */
export function tickValue(from: number, to: number, t: number): number {
  return Math.round(from + (to - from) * easeOutCubic(t));
}

/**
 * Screen-reader messages for providers whose status changed between two snapshots. Providers that
 * appear for the first time (initial load) are not announced, so only real transitions are spoken.
 */
export function statusAnnouncements(
  prev: Readonly<Record<string, ProviderUiState>>,
  next: Readonly<Record<string, ProviderUiState>>,
): string[] {
  if (Object.keys(prev).length === 0) return [];
  const out: string[] = [];
  for (const p of sortProviders(next)) {
    const before = prev[p.id];
    if (before && before.status !== p.status) out.push(`${providerLabel(p.id)}: ${STATUS_META[p.status].label}`);
  }
  return out;
}
