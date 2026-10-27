// @part W05 Graph model, merge, algorithms, demo data | author: writer-05

/** Confidence never reaches certainty: passive data is always a claim, not proof. */
export const MAX_CONFIDENCE = 0.99;

const round4 = (n: number) => Math.round(n * 10_000) / 10_000;

/**
 * Noisy-OR over independent confidences: 1 - prod(1 - c_i), clamped to [0, 0.99] and rounded to 4 decimals.
 * Non-finite inputs are ignored and values are clamped to [0, 1]. The caller is responsible for passing at most one
 * value per independent source (the same provider must not be counted twice).
 */
export function combineConfidence(values: readonly number[]): number {
  let missing = 1;
  for (const v of values) {
    if (!Number.isFinite(v)) continue;
    missing *= 1 - Math.min(1, Math.max(0, v));
  }
  return Math.min(MAX_CONFIDENCE, round4(1 - missing));
}
