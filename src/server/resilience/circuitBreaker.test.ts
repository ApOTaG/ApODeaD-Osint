// @part W01 Security core + HTTP resilience | author: writer-01
import { describe, expect, it } from "vitest";
import { CircuitBreaker, CircuitOpenError } from "./circuitBreaker";

const fail = async (): Promise<never> => {
  throw new Error("down");
};
const succeed = async (): Promise<string> => "ok";

function make(extra: { isFailure?: (e: unknown) => boolean } = {}) {
  let t = 0;
  const breaker = new CircuitBreaker({ failureThreshold: 3, cooldownMs: 1000, now: () => t, ...extra });
  return { breaker, advance: (ms: number) => (t += ms) };
}

describe("CircuitBreaker", () => {
  it("stays closed below the threshold and resets on success", async () => {
    const { breaker } = make();
    await expect(breaker.exec(fail)).rejects.toThrow("down");
    await expect(breaker.exec(fail)).rejects.toThrow("down");
    expect(breaker.state).toBe("closed");
    await expect(breaker.exec(succeed)).resolves.toBe("ok");
    await expect(breaker.exec(fail)).rejects.toThrow("down");
    await expect(breaker.exec(fail)).rejects.toThrow("down");
    expect(breaker.state).toBe("closed");
  });

  it("opens after consecutive failures and fails fast without calling fn", async () => {
    const { breaker } = make();
    for (let i = 0; i < 3; i++) await expect(breaker.exec(fail)).rejects.toThrow("down");
    expect(breaker.state).toBe("open");
    let called = false;
    await expect(
      breaker.exec(async () => {
        called = true;
        return 1;
      }),
    ).rejects.toBeInstanceOf(CircuitOpenError);
    expect(called).toBe(false);
  });

  it("reports the remaining cooldown on CircuitOpenError", async () => {
    const { breaker, advance } = make();
    for (let i = 0; i < 3; i++) await expect(breaker.exec(fail)).rejects.toThrow("down");
    advance(400);
    await expect(breaker.exec(succeed)).rejects.toMatchObject({ retryAfterMs: 600 });
  });

  it("moves to half-open after the cooldown and closes on a successful probe", async () => {
    const { breaker, advance } = make();
    for (let i = 0; i < 3; i++) await expect(breaker.exec(fail)).rejects.toThrow("down");
    advance(999);
    expect(breaker.state).toBe("open");
    advance(1);
    expect(breaker.state).toBe("half-open");
    await expect(breaker.exec(succeed)).resolves.toBe("ok");
    expect(breaker.state).toBe("closed");
    // failure count was reset: two more failures do not re-open
    await expect(breaker.exec(fail)).rejects.toThrow("down");
    await expect(breaker.exec(fail)).rejects.toThrow("down");
    expect(breaker.state).toBe("closed");
  });

  it("re-opens immediately when the half-open probe fails", async () => {
    const { breaker, advance } = make();
    for (let i = 0; i < 3; i++) await expect(breaker.exec(fail)).rejects.toThrow("down");
    advance(1000);
    await expect(breaker.exec(fail)).rejects.toThrow("down");
    expect(breaker.state).toBe("open");
    advance(999);
    expect(breaker.state).toBe("open");
    advance(1);
    expect(breaker.state).toBe("half-open");
  });

  it("admits only one probe at a time in half-open", async () => {
    const { breaker, advance } = make();
    for (let i = 0; i < 3; i++) await expect(breaker.exec(fail)).rejects.toThrow("down");
    advance(1000);
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const probe = breaker.exec(async () => {
      await gate;
      return "probe";
    });
    await expect(breaker.exec(succeed)).rejects.toBeInstanceOf(CircuitOpenError);
    release();
    await expect(probe).resolves.toBe("probe");
    expect(breaker.state).toBe("closed");
  });

  it("ignores errors that isFailure rejects", async () => {
    const { breaker } = make({ isFailure: (e) => !(e instanceof TypeError) });
    for (let i = 0; i < 10; i++) {
      await expect(
        breaker.exec(async () => {
          throw new TypeError("client bug");
        }),
      ).rejects.toThrow(TypeError);
    }
    expect(breaker.state).toBe("closed");
  });

  it("an uncounted error during a half-open probe frees the slot without closing", async () => {
    const { breaker, advance } = make({ isFailure: (e) => !(e instanceof TypeError) });
    for (let i = 0; i < 3; i++) await expect(breaker.exec(fail)).rejects.toThrow("down");
    advance(1000);
    await expect(
      breaker.exec(async () => {
        throw new TypeError("neutral");
      }),
    ).rejects.toThrow(TypeError);
    expect(breaker.state).toBe("half-open");
    await expect(breaker.exec(succeed)).resolves.toBe("ok");
    expect(breaker.state).toBe("closed");
  });

  it("validates options", () => {
    expect(() => new CircuitBreaker({ failureThreshold: 0, cooldownMs: 1 })).toThrow(RangeError);
    expect(() => new CircuitBreaker({ failureThreshold: 1.5, cooldownMs: 1 })).toThrow(RangeError);
    expect(() => new CircuitBreaker({ failureThreshold: 1, cooldownMs: -1 })).toThrow(RangeError);
  });
});

describe("CircuitBreaker: per-call classifier and late outcomes", () => {
  it("a per-call isFailure overrides the instance classifier", async () => {
    const { breaker } = make();
    for (let i = 0; i < 10; i++) {
      await expect(breaker.exec(fail, () => false)).rejects.toThrow("down");
    }
    expect(breaker.state).toBe("closed");
    for (let i = 0; i < 3; i++) await expect(breaker.exec(fail, () => true)).rejects.toThrow("down");
    expect(breaker.state).toBe("open");
  });

  it("a late success from a request admitted before the circuit opened does not close it", async () => {
    const { breaker } = make();
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const slow = breaker.exec(async () => {
      await gate;
      return "late";
    });
    for (let i = 0; i < 3; i++) await expect(breaker.exec(fail)).rejects.toThrow("down");
    expect(breaker.state).toBe("open");
    release();
    await expect(slow).resolves.toBe("late");
    expect(breaker.state).toBe("open");
  });

  it("a late failure from before the circuit opened does not extend the cooldown", async () => {
    const { breaker, advance } = make();
    let rejectSlow: (e: Error) => void = () => undefined;
    const slow = breaker.exec(
      () =>
        new Promise<never>((_r, rej) => {
          rejectSlow = rej;
        }),
    );
    for (let i = 0; i < 3; i++) await expect(breaker.exec(fail)).rejects.toThrow("down");
    advance(900);
    rejectSlow(new Error("slow failure"));
    await expect(slow).rejects.toThrow("slow failure");
    advance(100);
    expect(breaker.state).toBe("half-open");
  });
});
