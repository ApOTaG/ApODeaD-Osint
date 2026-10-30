// @part A2 Net primitives and findings types | author: writer-A2
import { describe, expect, it } from "vitest";
import {
  assetRiskFromFactors,
  computeRiskScore,
  countsTowardScore,
  findingFactor,
  gradeFor,
  SEVERITY_WEIGHT,
} from "./score";
import {
  makeFinding,
  RiskScoreSchema,
  type Confidence,
  type Finding,
  type FindingState,
  type FindingStatus,
  type Severity,
} from "./types";

const NOW = new Date("2026-10-29T12:00:00.000Z");

function finding(over: { severity?: Severity; confidence?: Confidence; mode?: "active" | "passive"; assets?: string[]; rule?: string; disc?: string } = {}): Finding {
  const assets = over.assets ?? ["ip:93.184.216.34"];
  return makeFinding({
    scanId: null,
    ruleId: over.rule ?? "net.port.exposed",
    severity: over.severity ?? "high",
    category: "exposure",
    title: "t",
    description: "d",
    evidence: [],
    remediation: { summary: "s", steps: [], refs: [] },
    confidence: over.confidence ?? "high",
    assets: assets.map((key) => ({ key, type: key.split(":")[0] ?? "ip", label: key })),
    source: { tool: "x", mode: over.mode ?? "active" },
    firstSeenScan: null,
    observedAt: NOW.toISOString(),
    ...(over.disc ? { discriminator: over.disc } : {}),
  });
}

function state(f: Finding, status: FindingStatus, snoozeUntil: string | null = null): FindingState {
  return { fingerprint: f.id, status, note: null, updatedAt: NOW.toISOString(), snoozeUntil };
}

describe("score building blocks", () => {
  it("uses the design weights, confidence factors and the passive discount", () => {
    expect(SEVERITY_WEIGHT).toEqual({ critical: 0.6, high: 0.35, medium: 0.15, low: 0.05, info: 0 });
    expect(findingFactor(finding({ severity: "critical", confidence: "high", mode: "active" }))).toBeCloseTo(0.6);
    expect(findingFactor(finding({ severity: "critical", confidence: "high", mode: "passive" }))).toBeCloseTo(0.36);
    expect(findingFactor(finding({ severity: "high", confidence: "medium", mode: "active" }))).toBeCloseTo(0.2625);
    expect(findingFactor(finding({ severity: "medium", confidence: "low", mode: "passive" }))).toBeCloseTo(0.036);
    expect(findingFactor(finding({ severity: "info", confidence: "high" }))).toBe(0);
  });

  it("combines factors with diminishing returns and rounds", () => {
    expect(assetRiskFromFactors([])).toBe(0);
    expect(assetRiskFromFactors([0.6])).toBe(60);
    expect(assetRiskFromFactors([0.35, 0.35])).toBe(58);
    expect(assetRiskFromFactors([0.6, 0.6, 0.6])).toBe(94);
    expect(assetRiskFromFactors(new Array(100).fill(0.6))).toBe(100);
  });

  it("maps scores to grades at the documented boundaries", () => {
    const table: [number, string][] = [[0, "A"], [9, "A"], [10, "B"], [24, "B"], [25, "C"], [44, "C"], [45, "D"], [69, "D"], [70, "F"], [100, "F"]];
    for (const [score, grade] of table) expect(gradeFor(score), `score ${score}`).toBe(grade);
  });
});

describe("computeRiskScore", () => {
  it("is 0 / A for no findings", () => {
    const r = computeRiskScore([], new Map(), NOW);
    expect(r).toEqual({ score: 0, grade: "A", assets: [], counted: 0, excluded: 0, formulaVersion: 1 });
  });

  it("scores a single critical active finding: asset 60, investigation 60, grade D", () => {
    const r = computeRiskScore([finding({ severity: "critical" })], new Map(), NOW);
    expect(r.assets).toEqual([{ key: "ip:93.184.216.34", score: 60, findings: 1 }]);
    expect(r.score).toBe(60);
    expect(r.grade).toBe("D");
    expect(RiskScoreSchema.safeParse(r).success).toBe(true);
  });

  it("weights the worst asset 0.6 and the mean of the top five 0.4", () => {
    const fs = [
      finding({ severity: "critical", assets: ["ip:1.1.1.1"], rule: "a.one" }), // 60
      finding({ severity: "critical", mode: "passive", assets: ["ip:2.2.2.2"], rule: "a.two" }), // 36
      finding({ severity: "high", mode: "passive", confidence: "medium", assets: ["ip:3.3.3.3"], rule: "a.three" }), // 0.35*.75*.6=.1575 -> 16
      finding({ severity: "low", assets: ["ip:4.4.4.4"], rule: "a.four" }), // 5
      finding({ severity: "low", assets: ["ip:5.5.5.5"], rule: "a.five" }), // 5
      finding({ severity: "low", assets: ["ip:6.6.6.6"], rule: "a.six" }), // 5, outside the top 5
    ];
    const r = computeRiskScore(fs, new Map(), NOW);
    expect(r.assets.map((a) => a.score)).toEqual([60, 36, 16, 5, 5, 5]);
    // max 60; mean of top five = (60+36+16+5+5)/5 = 24.4; 0.6*60 + 0.4*24.4 = 45.76
    expect(r.score).toBe(46);
    expect(r.grade).toBe("D");
  });

  it("counts a multi-asset finding once per asset and never twice for the same asset", () => {
    const f = finding({ severity: "critical", assets: ["ip:1.1.1.1", "subdomain:a.example.com", "ip:1.1.1.1"] });
    const r = computeRiskScore([f], new Map(), NOW);
    expect(r.assets).toEqual([
      { key: "ip:1.1.1.1", score: 60, findings: 1 },
      { key: "subdomain:a.example.com", score: 60, findings: 1 },
    ]);
    expect(r.counted).toBe(1);
  });

  it("excludes accepted risk, false positive, fixed and unexpired snoozes; expired snoozes count again", () => {
    const fs = [1, 2, 3, 4, 5, 6].map((n) => finding({ severity: "critical", assets: [`ip:93.184.216.${n}`], rule: `r.n${n}` })) as [Finding, Finding, Finding, Finding, Finding, Finding];
    const states = new Map<string, FindingState>([
      [fs[0].id, state(fs[0], "accepted_risk")],
      [fs[1].id, state(fs[1], "false_positive")],
      [fs[2].id, state(fs[2], "fixed")],
      [fs[3].id, state(fs[3], "acknowledged", "2026-11-05T00:00:00.000Z")], // snoozed
      [fs[4].id, state(fs[4], "acknowledged", "2026-10-01T00:00:00.000Z")], // snooze expired
    ]);
    const r = computeRiskScore(fs, states, NOW);
    expect(r.counted).toBe(2);
    expect(r.excluded).toBe(4);
    expect(r.assets.map((x) => x.key).sort()).toEqual(["ip:93.184.216.5", "ip:93.184.216.6"]);
    expect(computeRiskScore(fs, states, new Date("2026-12-01T00:00:00.000Z")).counted).toBe(3);
  });

  it("accepts states as a plain record too and treats missing state as open", () => {
    const f = finding({ severity: "critical" });
    expect(computeRiskScore([f], { [f.id]: state(f, "fixed") }, NOW).score).toBe(0);
    expect(computeRiskScore([f], {}, NOW).score).toBe(60);
  });

  it("is order-independent and deterministic", () => {
    const fs = [finding({ assets: ["ip:1.1.1.1"], rule: "a.x" }), finding({ severity: "low", assets: ["ip:2.2.2.2"], rule: "a.y" }), finding({ severity: "medium", assets: ["ip:1.1.1.1"], rule: "a.z" })];
    expect(computeRiskScore([...fs].reverse(), new Map(), NOW)).toEqual(computeRiskScore(fs, new Map(), NOW));
  });

  it("never exceeds 100 and info findings add nothing", () => {
    const many = Array.from({ length: 50 }, (_, i) => finding({ severity: "critical", rule: `b.r${i}`, disc: String(i) }));
    expect(computeRiskScore(many, new Map(), NOW).score).toBeLessThanOrEqual(100);
    expect(computeRiskScore([finding({ severity: "info" })], new Map(), NOW).score).toBe(0);
  });

  it("countsTowardScore", () => {
    const f = finding();
    expect(countsTowardScore(undefined, NOW)).toBe(true);
    expect(countsTowardScore(state(f, "open"), NOW)).toBe(true);
    expect(countsTowardScore(state(f, "acknowledged"), NOW)).toBe(true);
    expect(countsTowardScore(state(f, "accepted_risk"), NOW)).toBe(false);
  });
});
