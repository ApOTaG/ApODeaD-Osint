// @vitest-environment jsdom
// @part I2 frontend integration | author: integrator-02
import "@/test-utils/dom";
import { act, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Profiler } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { InvestigationEvent } from "@/server/core/types";
import { resetGraphStore, useGraphStore } from "@/lib/stores/graph-store";
import { makeNode, seedStore } from "@/test-utils/fixtures";
import { Timeline } from "./Timeline";

/** Manual animation-frame clock: the coalescer, the replay loop and the store all schedule through rAF. */
class FakeFrames {
  private queue = new Map<number, FrameRequestCallback>();
  private next = 1;
  time = 0;
  install(): void {
    vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => {
      const id = this.next++;
      this.queue.set(id, cb);
      return id;
    });
    vi.stubGlobal("cancelAnimationFrame", (id: number) => void this.queue.delete(id));
    vi.spyOn(performance, "now").mockImplementation(() => this.time);
  }
  /** Runs the frames queued so far, advancing the clock by `dt` ms per round. */
  step(rounds = 1, dt = 16): void {
    for (let i = 0; i < rounds; i++) {
      this.time += dt;
      const due = [...this.queue.entries()];
      this.queue.clear();
      act(() => {
        for (const [, cb] of due) cb(this.time);
      });
    }
  }
}

const T0 = Date.parse("2026-01-01T00:00:00.000Z");
function ev(seq: number, type: string, extra: Record<string, unknown> = {}): InvestigationEvent {
  return { investigationId: "inv_1", seq, ts: new Date(T0 + seq * 1000).toISOString(), type, ...extra } as InvestigationEvent;
}
/** 1: investigation.started, 2: wave 1, 3-5: nodes, 6: edge, 7: wave done, 8: wave 2 */
function log(): InvestigationEvent[] {
  return [
    ev(1, "investigation.started"),
    ev(2, "wave.started", { wave: 1, frontier: 1 }),
    ev(3, "node.added", { node: makeNode("a") }),
    ev(4, "node.added", { node: makeNode("b") }),
    ev(5, "node.added", { node: makeNode("c") }),
    ev(6, "edge.added", { edge: { id: "e", key: "k", type: "resolves_to", source: "a", target: "b", firstSeen: "2026-01-01T00:00:00.000Z", lastSeen: "2026-01-01T00:00:00.000Z", sources: [], confidence: 1, attrs: {} } }),
    ev(7, "wave.finished", { wave: 1, nodes: 3, edges: 1 }),
    ev(8, "wave.started", { wave: 2, frontier: 2 }),
  ];
}

const slider = () => screen.getByRole("slider", { name: "Replay position" });
const liveButton = () => screen.getByRole("button", { name: /Live/ });
let frames: FakeFrames;

beforeEach(() => {
  frames = new FakeFrames();
  frames.install();
  seedStore({ events: log() });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  resetGraphStore();
});

describe("Timeline", () => {
  it("is disabled with an empty log", () => {
    seedStore();
    render(<Timeline />);
    expect(slider().getAttribute("aria-disabled")).toBe("true");
    expect(screen.getByText("No events yet")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Play replay" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("starts live at the last event with the totals and wave in its value text", () => {
    render(<Timeline />);
    expect(slider().getAttribute("aria-valuemin")).toBe("0");
    expect(slider().getAttribute("aria-valuemax")).toBe("8");
    expect(slider().getAttribute("aria-valuenow")).toBe("8");
    expect(slider().getAttribute("aria-valuetext")).toBe("Live, wave 2, 00:00:08 UTC, 3 nodes, 1 edges");
    expect(liveButton().getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByText("3 nodes, 1 edges, wave 2")).toBeTruthy();
  });

  it("steps through events with the arrow keys, Home and End, and returns to live at the end", async () => {
    const user = userEvent.setup();
    render(<Timeline />);
    slider().focus();

    await user.keyboard("{ArrowLeft}");
    frames.step();
    expect(useGraphStore.getState().replayCursor).toBe(7);
    expect(slider().getAttribute("aria-valuenow")).toBe("7");
    expect(slider().getAttribute("aria-valuetext")).toBe("Event 7 of 8, wave 1, 00:00:07 UTC, 3 nodes, 1 edges");
    expect(liveButton().getAttribute("aria-pressed")).toBe("false");

    await user.keyboard("{Home}");
    frames.step();
    expect(useGraphStore.getState().replayCursor).toBe(1);
    expect(slider().getAttribute("aria-valuetext")).toContain("0 nodes");

    await user.keyboard("{ArrowRight}");
    frames.step();
    await user.keyboard("{ArrowRight}");
    frames.step();
    expect(useGraphStore.getState().replayCursor).toBe(3);
    expect(slider().getAttribute("aria-valuenow")).toBe("3");

    await user.keyboard("{End}");
    frames.step();
    expect(useGraphStore.getState().replayCursor).toBeNull();
    expect(liveButton().getAttribute("aria-pressed")).toBe("true");
  });

  it("ignores keys it does not handle and modified keys", async () => {
    const user = userEvent.setup();
    render(<Timeline />);
    slider().focus();
    await user.keyboard("a");
    fireEvent.keyDown(slider(), { key: "ArrowLeft", ctrlKey: true });
    frames.step();
    expect(useGraphStore.getState().replayCursor).toBeNull();
  });

  it("the Live button leaves replay at once and drops a pending drag value", async () => {
    const user = userEvent.setup();
    render(<Timeline />);
    slider().focus();
    await user.keyboard("{Home}");
    frames.step();
    expect(useGraphStore.getState().replayCursor).toBe(1);

    await user.keyboard("{ArrowRight}"); // pending, not yet committed
    await user.click(liveButton());
    frames.step(2);
    expect(useGraphStore.getState().replayCursor).toBeNull();
    expect(liveButton().getAttribute("aria-pressed")).toBe("true");
  });

  it("dragging the track scrubs by position and releases pointer capture", () => {
    render(<Timeline />);
    const track = slider().firstElementChild as HTMLElement;
    vi.spyOn(track, "getBoundingClientRect").mockReturnValue({ left: 100, width: 800, top: 0, right: 900, bottom: 20, height: 20, x: 100, y: 0, toJSON: () => ({}) });

    fireEvent.pointerDown(slider(), { button: 0, clientX: 100, pointerId: 1 });
    frames.step();
    expect(useGraphStore.getState().replayCursor).toBe(1); // before the first event: snaps to it
    fireEvent.pointerMove(slider(), { clientX: 500, pointerId: 1 }); // halfway through seq 0..8 = 4
    frames.step();
    expect(useGraphStore.getState().replayCursor).toBe(4);
    fireEvent.pointerUp(slider(), { pointerId: 1 });
    fireEvent.pointerMove(slider(), { clientX: 900, pointerId: 1 }); // no longer dragging
    frames.step();
    expect(useGraphStore.getState().replayCursor).toBe(4);
  });

  it("plays from live at the first event, at the chosen speed, and returns to live when the log ends", async () => {
    const user = userEvent.setup();
    render(<Timeline />);
    await user.click(screen.getByRole("button", { name: "16x" }));
    expect(screen.getByRole("button", { name: "16x" }).getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByRole("button", { name: "1x" }).getAttribute("aria-pressed")).toBe("false");

    await user.click(screen.getByRole("button", { name: "Play replay" }));
    expect(screen.getByRole("button", { name: "Pause replay" })).toBeTruthy();
    expect(useGraphStore.getState().replayCursor).toBe(1);

    frames.step(2, 100);
    const mid = useGraphStore.getState().replayCursor;
    expect(mid).not.toBeNull();
    expect(mid as number).toBeGreaterThan(1);

    frames.step(40, 100); // far beyond the end
    expect(useGraphStore.getState().replayCursor).toBeNull();
    expect(screen.getByRole("button", { name: "Play replay" })).toBeTruthy();
    expect(liveButton().getAttribute("aria-pressed")).toBe("true");
  });

  it("Pause stops the clock where it is", async () => {
    const user = userEvent.setup();
    render(<Timeline />);
    await user.click(screen.getByRole("button", { name: "Play replay" }));
    frames.step(3, 100);
    await user.click(screen.getByRole("button", { name: "Pause replay" }));
    const paused = useGraphStore.getState().replayCursor;
    frames.step(10, 100);
    expect(useGraphStore.getState().replayCursor).toBe(paused);
  });

  it("keeps growing with the live log and shows a non-live connection state", () => {
    render(<Timeline />);
    act(() => {
      useGraphStore.setState((s) => ({ events: [...s.events, ev(9, "node.added", { node: makeNode("d") })], connection: "error" }));
    });
    expect(slider().getAttribute("aria-valuemax")).toBe("9");
    expect(slider().getAttribute("aria-valuenow")).toBe("9");
    expect(screen.getByText("Disconnected")).toBeTruthy();
  });
});

describe("Timeline render isolation", () => {
  it("does not re-render for hover, selection, filters or provider progress", () => {
    let commits = 0;
    render(
      <Profiler id="timeline" onRender={() => (commits += 1)}>
        <Timeline />
      </Profiler>,
    );
    const baseline = commits;
    act(() => {
      useGraphStore.getState().hover("a");
      useGraphStore.getState().select("b");
      useGraphStore.getState().setFilters({ hideShared: true });
      useGraphStore.setState({ providers: { doh: { id: "doh", status: "running", done: 1, total: 2, found: 1 } } });
      useGraphStore.setState((s) => ({ nodes: { ...s.nodes, z: makeNode("z") } }));
    });
    expect(commits).toBe(baseline);
  });
});
