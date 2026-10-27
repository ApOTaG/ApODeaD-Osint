// @part W07 Design system, landing, scope gate, shell | author: writer-07

/** Pure state machine for the rotating "typed" placeholder. No timers here: callers schedule `delayFor`. */
export type TypewriterPhase = "typing" | "holding" | "deleting" | "pausing";

export interface TypewriterState {
  index: number;
  length: number;
  phase: TypewriterPhase;
  /** Completed passes through the whole example list. */
  rounds: number;
}

export const INITIAL_TYPEWRITER: TypewriterState = { index: 0, length: 0, phase: "typing", rounds: 0 };

/** After this many full passes the animation stops on a static example (an idle page must not re-render forever). */
export const MAX_TYPEWRITER_ROUNDS = 2;

export const TYPEWRITER_DELAYS_MS: Readonly<Record<TypewriterPhase, number>> = {
  typing: 62,
  holding: 1700,
  deleting: 26,
  pausing: 340,
};

export function delayFor(state: TypewriterState): number {
  return TYPEWRITER_DELAYS_MS[state.phase];
}

export function isFinished(state: TypewriterState, maxRounds: number = MAX_TYPEWRITER_ROUNDS): boolean {
  return state.rounds >= maxRounds;
}

export function currentText(state: TypewriterState, examples: readonly string[]): string {
  const full = examples[state.index % Math.max(examples.length, 1)] ?? "";
  return full.slice(0, state.length);
}

export function stepTypewriter(state: TypewriterState, examples: readonly string[]): TypewriterState {
  if (examples.length === 0) return state;
  const index = state.index % examples.length;
  const full = examples[index] ?? "";
  switch (state.phase) {
    case "typing": {
      const length = Math.min(state.length + 1, full.length);
      return { ...state, index, length, phase: length >= full.length ? "holding" : "typing" };
    }
    case "holding":
      return { ...state, index, phase: "deleting" };
    case "deleting": {
      const length = Math.max(state.length - 1, 0);
      return { ...state, index, length, phase: length === 0 ? "pausing" : "deleting" };
    }
    case "pausing": {
      const next = (index + 1) % examples.length;
      return { index: next, length: 0, phase: "typing", rounds: next === 0 ? state.rounds + 1 : state.rounds };
    }
  }
}
