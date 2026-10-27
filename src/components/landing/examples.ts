// @part W07 Design system, landing, scope gate, shell | author: writer-07

/**
 * Example seeds. Every entry is accepted by the live server (classifySeed) and uses a well-known public target;
 * `seed-detect.agreement.test.ts` asserts that, so a rule change cannot silently turn an example into a 422.
 */
export const SEED_EXAMPLES = ["example.com", "9.9.9.0/24", "AS19281", "Acme Corp Ltd"] as const;

/**
 * In demo mode the engine only has fixtures for the fictional Acme Demo Corp, so that is the only seed offered:
 * anything else would produce an empty graph. (The classifier accepts `.example` domains.)
 */
export const DEMO_SEED = "acme-demo.example";
export const DEMO_SEED_EXAMPLES = [DEMO_SEED] as const;

export function examplesFor(demo: boolean): readonly string[] {
  return demo ? DEMO_SEED_EXAMPLES : SEED_EXAMPLES;
}
