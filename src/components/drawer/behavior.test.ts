// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09
import { describe, expect, it, vi } from "vitest";
import { copyText, legacyCopy } from "./clipboard";
import type { ClipboardEnv } from "./clipboard";
import {
  FOCUS_REQUEST_TTL_MS, consumeDrawerFocusRequest, requestDrawerFocus, subscribeDrawerFocusRequests,
} from "./focusChannel";
import {
  initialFocusMemory, isDrawerFocusShortcut, reduceFocus, selectionAnnouncement, shouldCloseOnEscape,
} from "./focusPolicy";
import { createMinuteTicker, minuteBucket } from "./ticker";

// ---- clipboard ----------------------------------------------------------------------------

interface FakeDoc {
  doc: Document;
  calls: string[];
  area: { value: string; focused: boolean; selected: boolean };
  previous: { focus: ReturnType<typeof vi.fn> };
}

function fakeDocument(execResult: boolean | "throw"): FakeDoc {
  const calls: string[] = [];
  const area = {
    value: "", focused: false, selected: false, style: {} as Record<string, string>,
    setAttribute: () => undefined,
    focus() { area.focused = true; calls.push("focus"); },
    select() { area.selected = true; calls.push("select"); },
    setSelectionRange: () => undefined,
  };
  const previous = { focus: vi.fn() };
  const doc = {
    activeElement: previous,
    createElement: () => area,
    body: {
      appendChild: () => { calls.push("append"); },
      removeChild: () => { calls.push("remove"); },
    },
    execCommand: (cmd: string) => {
      calls.push(`exec:${cmd}`);
      if (execResult === "throw") throw new Error("blocked");
      return execResult;
    },
  } as unknown as Document;
  return { doc, calls, area, previous };
}

describe("copyText", () => {
  it("uses the async Clipboard API when available", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    const env: ClipboardEnv = { clipboard: { writeText }, document: undefined };
    await expect(copyText("abc", env)).resolves.toBe(true);
    expect(writeText).toHaveBeenCalledWith("abc");
  });

  it("falls back to execCommand when navigator.clipboard is undefined (plain-http origins)", async () => {
    const f = fakeDocument(true);
    await expect(copyText("hello", { clipboard: undefined, document: f.doc })).resolves.toBe(true);
    expect(f.area.value).toBe("hello");
    expect(f.calls).toEqual(["append", "focus", "select", "exec:copy", "remove"]);
    expect(f.previous.focus).toHaveBeenCalledTimes(1);
  });

  it("runs the fallback synchronously so it stays inside the click gesture", () => {
    const f = fakeDocument(true);
    void copyText("sync", { clipboard: undefined, document: f.doc });
    expect(f.calls).toContain("exec:copy");
  });

  it("falls back when writeText rejects", async () => {
    const f = fakeDocument(true);
    const writeText = vi.fn().mockRejectedValue(new Error("denied"));
    await expect(copyText("x", { clipboard: { writeText }, document: f.doc })).resolves.toBe(true);
    expect(f.calls).toContain("exec:copy");
  });

  it("reports failure when execCommand refuses, throws, or nothing is available", async () => {
    const refuse = fakeDocument(false);
    await expect(copyText("x", { clipboard: undefined, document: refuse.doc })).resolves.toBe(false);
    const thrower = fakeDocument("throw");
    await expect(copyText("x", { clipboard: undefined, document: thrower.doc })).resolves.toBe(false);
    expect(thrower.calls).toContain("remove"); // the hidden textarea is always cleaned up
    await expect(copyText("x", { clipboard: undefined, document: undefined })).resolves.toBe(false);
  });

  it("legacyCopy tolerates a missing previously focused element", () => {
    const f = fakeDocument(true);
    (f.doc as unknown as { activeElement: unknown }).activeElement = null;
    expect(legacyCopy("x", f.doc)).toBe(true);
  });
});

// ---- focus policy --------------------------------------------------------------------------

describe("reduceFocus", () => {
  const empty = initialFocusMemory<string>();

  it("never takes focus on selection changes that come from outside the drawer", () => {
    expect(reduceFocus(empty, { type: "selection-changed", internal: false })).toEqual({ memory: empty, effect: "none" });
  });

  it("takes focus when the user navigated from a control inside the drawer", () => {
    const r = reduceFocus(empty, { type: "selection-changed", internal: true });
    expect(r.effect).toBe("focus-heading");
    expect(r.memory.movedIn).toBe(true);
  });

  it("remembers the opener on an explicit request and restores it on close", () => {
    const moved = reduceFocus(empty, { type: "explicit-request", active: "canvas" });
    expect(moved.effect).toBe("focus-heading");
    const again = reduceFocus(moved.memory, { type: "explicit-request", active: "heading" });
    expect(again.memory.returnTo).toBe("canvas"); // a second request must not overwrite the opener
    const closed = reduceFocus(again.memory, { type: "closed", focusInsideOrLost: true, returnToConnected: true });
    expect(closed.effect).toBe("restore");
    expect(closed.memory).toEqual(empty);
  });

  it("does not restore when focus already moved elsewhere, the opener is gone, or focus was never taken", () => {
    const moved = reduceFocus(empty, { type: "explicit-request", active: "canvas" }).memory;
    expect(reduceFocus(moved, { type: "closed", focusInsideOrLost: false, returnToConnected: true }).effect).toBe("none");
    expect(reduceFocus(moved, { type: "closed", focusInsideOrLost: true, returnToConnected: false }).effect).toBe("none");
    expect(reduceFocus(empty, { type: "closed", focusInsideOrLost: true, returnToConnected: true }).effect).toBe("none");
  });

  it("does not restore after an internal-only visit that has no opener", () => {
    const visited = reduceFocus(empty, { type: "selection-changed", internal: true }).memory;
    expect(reduceFocus(visited, { type: "closed", focusInsideOrLost: true, returnToConnected: true }).effect).toBe("none");
  });
});

describe("keyboard rules", () => {
  const key = (over: Partial<Parameters<typeof isDrawerFocusShortcut>[0]> = {}) => ({
    code: "KeyD", altKey: true, shiftKey: true, ctrlKey: false, metaKey: false, ...over,
  });
  it("recognises Alt+Shift+D only", () => {
    expect(isDrawerFocusShortcut(key())).toBe(true);
    expect(isDrawerFocusShortcut(key({ altKey: false }))).toBe(false);
    expect(isDrawerFocusShortcut(key({ shiftKey: false }))).toBe(false);
    expect(isDrawerFocusShortcut(key({ ctrlKey: true }))).toBe(false);
    expect(isDrawerFocusShortcut(key({ code: "KeyE" }))).toBe(false);
    expect(isDrawerFocusShortcut(key({ repeat: true }))).toBe(false);
    expect(isDrawerFocusShortcut(key({ isComposing: true }))).toBe(false);
  });

  const esc = (over: Partial<Parameters<typeof shouldCloseOnEscape>[0]> = {}) => ({
    key: "Escape", defaultPrevented: false, insideIgnored: false, paletteOpen: false, ...over,
  });
  it("closes on a plain Escape", () => {
    expect(shouldCloseOnEscape(esc())).toBe(true);
  });
  it("ignores other keys, prevented events, inputs/dialogs, the open palette and IME composition", () => {
    expect(shouldCloseOnEscape(esc({ key: "Enter" }))).toBe(false);
    expect(shouldCloseOnEscape(esc({ defaultPrevented: true }))).toBe(false);
    expect(shouldCloseOnEscape(esc({ insideIgnored: true }))).toBe(false);
    expect(shouldCloseOnEscape(esc({ paletteOpen: true }))).toBe(false);
    expect(shouldCloseOnEscape(esc({ isComposing: true }))).toBe(false);
  });

  it("announces a selection politely instead of moving focus", () => {
    expect(selectionAnnouncement(null)).toBe("");
    expect(selectionAnnouncement({ typeLabel: "Domain", label: "acme.example" }))
      .toBe("Selected Domain: acme.example. Press Alt+Shift+D to move to its details.");
  });
});

// ---- focus request channel -----------------------------------------------------------------

describe("focus request channel", () => {
  it("is consumed once and expires", () => {
    consumeDrawerFocusRequest(0);
    requestDrawerFocus(1000);
    expect(consumeDrawerFocusRequest(1000 + FOCUS_REQUEST_TTL_MS)).toBe(true);
    expect(consumeDrawerFocusRequest(1000)).toBe(false);
    requestDrawerFocus(1000);
    expect(consumeDrawerFocusRequest(1000 + FOCUS_REQUEST_TTL_MS + 1)).toBe(false);
  });
  it("notifies subscribers until they unsubscribe", () => {
    const listener = vi.fn();
    const off = subscribeDrawerFocusRequests(listener);
    requestDrawerFocus(5);
    expect(listener).toHaveBeenCalledTimes(1);
    off();
    requestDrawerFocus(6);
    expect(listener).toHaveBeenCalledTimes(1);
    consumeDrawerFocusRequest(6);
  });
});

// ---- minute ticker -------------------------------------------------------------------------

describe("createMinuteTicker", () => {
  it("rounds to the minute", () => {
    expect(minuteBucket(Date.parse("2026-10-26T12:03:41.500Z"))).toBe(Date.parse("2026-10-26T12:03:00.000Z"));
  });

  it("shares one interval and stops it when the last subscriber leaves", () => {
    let now = Date.parse("2026-10-26T12:00:10.000Z");
    const intervals: (() => void)[] = [];
    const clear = vi.fn();
    const ticker = createMinuteTicker({
      setInterval: (cb) => { intervals.push(cb); return intervals.length; },
      clearInterval: clear,
      now: () => now,
    });
    const a = vi.fn();
    const b = vi.fn();
    const offA = ticker.subscribe(a);
    const offB = ticker.subscribe(b);
    expect(intervals).toHaveLength(1);
    const before = ticker.getSnapshot();
    now += 70_000;
    intervals[0]?.();
    expect(a).toHaveBeenCalledTimes(1);
    expect(b).toHaveBeenCalledTimes(1);
    expect(ticker.getSnapshot()).toBeGreaterThan(before);
    offA();
    expect(clear).not.toHaveBeenCalled();
    offB();
    expect(clear).toHaveBeenCalledTimes(1);
    ticker.subscribe(a);
    expect(intervals).toHaveLength(2); // restarts after going idle
  });
});
