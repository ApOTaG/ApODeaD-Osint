// @part W07 Design system, landing, scope gate, shell | author: writer-07
import { describe, expect, it } from "vitest";
import { currentText, delayFor, INITIAL_TYPEWRITER, isFinished, stepTypewriter, type TypewriterState } from "./typewriter";

const examples = ["ab", "xyz"] as const;

function run(steps: number, from: TypewriterState = INITIAL_TYPEWRITER): TypewriterState {
  let s = from;
  for (let i = 0; i < steps; i++) s = stepTypewriter(s, examples);
  return s;
}

describe("typewriter state machine", () => {
  it("types one character at a time and then holds", () => {
    expect(currentText(run(1), examples)).toBe("a");
    const full = run(2);
    expect(currentText(full, examples)).toBe("ab");
    expect(full.phase).toBe("holding");
  });

  it("deletes after holding, pauses on empty, then advances to the next example", () => {
    const deleting = run(3);
    expect(deleting.phase).toBe("deleting");
    expect(currentText(deleting, examples)).toBe("ab");
    expect(currentText(run(4), examples)).toBe("a");
    const empty = run(5);
    expect(empty.phase).toBe("pausing");
    expect(currentText(empty, examples)).toBe("");
    expect(run(6)).toEqual({ index: 1, length: 0, phase: "typing", rounds: 0 });
  });

  it("counts a round when it wraps to the first example", () => {
    const last: TypewriterState = { index: 1, length: 0, phase: "pausing", rounds: 0 };
    expect(stepTypewriter(last, examples)).toEqual({ index: 0, length: 0, phase: "typing", rounds: 1 });
  });

  it("finishes after the configured number of rounds", () => {
    expect(isFinished({ ...INITIAL_TYPEWRITER, rounds: 1 })).toBe(false);
    expect(isFinished({ ...INITIAL_TYPEWRITER, rounds: 2 })).toBe(true);
    expect(isFinished({ ...INITIAL_TYPEWRITER, rounds: 1 }, 1)).toBe(true);
  });

  it("uses a longer delay for holding than for typing or deleting", () => {
    const base = INITIAL_TYPEWRITER;
    expect(delayFor({ ...base, phase: "holding" })).toBeGreaterThan(delayFor({ ...base, phase: "typing" }));
    expect(delayFor({ ...base, phase: "deleting" })).toBeLessThan(delayFor({ ...base, phase: "typing" }));
  });

  it("is a no-op for an empty example list", () => {
    expect(stepTypewriter(INITIAL_TYPEWRITER, [])).toEqual(INITIAL_TYPEWRITER);
    expect(currentText(INITIAL_TYPEWRITER, [])).toBe("");
  });
});
