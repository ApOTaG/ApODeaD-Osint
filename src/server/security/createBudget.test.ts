// @part Q1 fixes | author: fixer-01
import { describe, expect, it } from "vitest";
import { createCreateBudget } from "./createBudget";

// @fix F1-3 | author: fixer-01
describe("createCreateBudget", () => {
  it("only charges recorded creations, so checks alone never use the budget up", () => {
    const budget = createCreateBudget(5, () => 0);
    for (let i = 0; i < 50; i += 1) expect(budget.check("a").allowed).toBe(true);
    for (let i = 0; i < 5; i += 1) budget.record("a");
    const blocked = budget.check("a");
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSec).toBeGreaterThan(0);
    expect(budget.check("b").allowed).toBe(true);
  });

  it("recovers as the window moves on", () => {
    let t = 0;
    const budget = createCreateBudget(2, () => t);
    budget.record("a");
    budget.record("a");
    expect(budget.check("a").allowed).toBe(false);
    t = 130_000;
    expect(budget.check("a").allowed).toBe(true);
  });
});
