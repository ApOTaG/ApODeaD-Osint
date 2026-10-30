// @part A2 Net primitives and findings types | author: writer-A2
/**
 * Risk score (design section E4) - a documented stub that the findings core (A7) may extend, not replace: the formula is
 * deliberately simple so customers can argue with it, and it is printed in the report.
 *
 *   w(sev)    = { critical: 0.60, high: 0.35, medium: 0.15, low: 0.05, info: 0 }
 *   conf(c)   = { high: 1.0, medium: 0.75, low: 0.4 }
 *   f_i       = w(sev_i) * conf(c_i) * (confirmed by an active check ? 1.0 : 0.6)
 *   assetRisk = round(100 * (1 - PROD_i(1 - f_i)))                        diminishing returns, 0..100
 *   investigationRisk = round(0.6 * max(assetRisk) + 0.4 * mean(top 5 assetRisk))
 *   grade     = A < 10, B < 25, C < 45, D < 70, F otherwise                shown with the number, never alone
 *
 * A finding with several assets counts once for each of them. Left out of the score: accepted risk, false positive,
 * fixed, and findings whose snooze has not expired (they count again afterwards). Findings without a triage state are
 * open. Pure; the clock is a parameter.
 */
import {
  type Confidence,
  type Finding,
  type FindingState,
  type RiskGrade,
  type RiskScore,
  type Severity,
} from "./types";

export const SEVERITY_WEIGHT: Readonly<Record<Severity, number>> = { critical: 0.6, high: 0.35, medium: 0.15, low: 0.05, info: 0 };
export const CONFIDENCE_FACTOR: Readonly<Record<Confidence, number>> = { high: 1, medium: 0.75, low: 0.4 };
/** Multiplier for findings that no active check confirmed (passive-derived or third-party data). */
export const UNCONFIRMED_FACTOR = 0.6;
export const TOP_ASSETS = 5;
export const MAX_WEIGHT = 0.6;
export const MEAN_WEIGHT = 0.4;

/** Upper bounds (exclusive) of grades A..D; everything from 70 up is F. */
export const GRADE_BOUNDS: readonly (readonly [RiskGrade, number])[] = [
  ["A", 10],
  ["B", 25],
  ["C", 45],
  ["D", 70],
];

export function gradeFor(score: number): RiskGrade {
  for (const [grade, bound] of GRADE_BOUNDS) if (score < bound) return grade;
  return "F";
}

/** Contribution `f_i` of one finding, in [0, 0.6]. */
export function findingFactor(f: Pick<Finding, "severity" | "confidence" | "source">): number {
  return SEVERITY_WEIGHT[f.severity] * CONFIDENCE_FACTOR[f.confidence] * (f.source.mode === "active" ? 1 : UNCONFIRMED_FACTOR);
}

/** True when the finding takes part in the score at `now`. */
export function countsTowardScore(state: FindingState | undefined, now: Date): boolean {
  if (!state) return true;
  if (state.status === "accepted_risk" || state.status === "false_positive" || state.status === "fixed") return false;
  if (state.snoozeUntil !== null && Date.parse(state.snoozeUntil) > now.getTime()) return false;
  return true;
}

/** `round(100 * (1 - PROD(1 - f_i)))` over the given factors. */
export function assetRiskFromFactors(factors: readonly number[]): number {
  const survive = factors.reduce((acc, f) => acc * (1 - f), 1);
  return Math.round(100 * (1 - survive));
}

export function computeRiskScore(
  findings: readonly Finding[],
  states: ReadonlyMap<string, FindingState> | Readonly<Record<string, FindingState>> = new Map(),
  now: Date = new Date(),
): RiskScore {
  const stateOf = (id: string): FindingState | undefined => (states instanceof Map ? states.get(id) : (states as Readonly<Record<string, FindingState>>)[id]);
  const byAsset = new Map<string, number[]>();
  let counted = 0;
  let excluded = 0;
  for (const f of findings) {
    if (!countsTowardScore(stateOf(f.id), now)) {
      excluded++;
      continue;
    }
    counted++;
    const factor = findingFactor(f);
    for (const key of new Set(f.assets.map((a) => a.key))) {
      const list = byAsset.get(key) ?? [];
      list.push(factor);
      byAsset.set(key, list);
    }
  }
  const assets = [...byAsset.entries()]
    .map(([key, factors]) => ({ key, score: assetRiskFromFactors(factors), findings: factors.length }))
    .sort((a, b) => b.score - a.score || a.key.localeCompare(b.key));
  const top = assets.slice(0, TOP_ASSETS);
  const max = assets[0]?.score ?? 0;
  const mean = top.length === 0 ? 0 : top.reduce((s, a) => s + a.score, 0) / top.length;
  const score = Math.min(100, Math.max(0, Math.round(MAX_WEIGHT * max + MEAN_WEIGHT * mean)));
  return { score, grade: gradeFor(score), assets, counted, excluded, formulaVersion: 1 };
}
