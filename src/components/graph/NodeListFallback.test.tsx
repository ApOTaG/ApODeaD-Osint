// @vitest-environment jsdom
// @part I2 frontend integration | author: integrator-02
import "@/test-utils/dom";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetGraphStore, useGraphStore } from "@/lib/stores/graph-store";
import { makeNode, seedStore } from "@/test-utils/fixtures";
import { NodeListFallback } from "./NodeListFallback";

const nodes = [
  makeNode("z", "ip", { label: "192.0.2.1", value: "192.0.2.1", confidence: 0.5 }),
  makeNode("b", "domain", { label: "b.example", confidence: 0.8 }),
  makeNode("a", "domain", { label: "a.example", confidence: 0.99 }),
  makeNode("x", "domain", { label: "<img src=x onerror=alert(1)>", value: "evil" }),
];

/** The sr-only live region (the visible summary is a plain paragraph). */
const live = () => screen.getByRole("status");

beforeEach(() => {
  seedStore({ nodes });
});
afterEach(() => {
  vi.useRealTimers();
  resetGraphStore();
});

describe("NodeListFallback", () => {
  it("lists the nodes sorted by type and then label with confidence", () => {
    render(<NodeListFallback />);
    const rows = screen.getAllByRole("row").slice(1);
    const cells = rows.map((r) => within(r).getAllByRole("cell").map((c) => c.textContent));
    expect(cells.filter((c) => c[1] !== "<img src=x onerror=alert(1)>")).toEqual([
      ["domain", "a.example", "99%"],
      ["domain", "b.example", "80%"],
      ["ip", "192.0.2.1", "50%"],
    ]);
    expect(cells).toHaveLength(4);
    expect(screen.getAllByText("Showing 4 nodes.").length).toBeGreaterThan(0);
  });

  it("renders node labels as text, never as markup", () => {
    render(<NodeListFallback />);
    expect(document.querySelector("img")).toBeNull();
    expect(screen.getByRole("button", { name: "<img src=x onerror=alert(1)>" })).toBeTruthy();
  });

  it("selecting a row selects the node in the store (which opens the drawer)", async () => {
    const user = userEvent.setup();
    render(<NodeListFallback />);
    await user.click(screen.getByRole("button", { name: "b.example" }));
    expect(useGraphStore.getState().selectedId).toBe("b");
  });

  it("filters by name, value or type and reports an empty result", async () => {
    const user = userEvent.setup();
    render(<NodeListFallback />);
    const box = screen.getByRole("searchbox", { name: "Search nodes" });
    await user.type(box, "example");
    expect(screen.getAllByRole("row")).toHaveLength(1 + 2);
    expect(screen.getAllByText("Showing 2 matching of 4 nodes.").length).toBeGreaterThan(0);

    await user.clear(box);
    await user.type(box, "ip");
    expect(screen.getAllByRole("button").map((b) => b.textContent)).toEqual(["192.0.2.1"]);

    await user.clear(box);
    await user.type(box, "nothing here");
    expect(screen.getAllByText("No nodes match this search.").length).toBeGreaterThan(0);
  });

  it("caps the table at 200 rows and says how many match", () => {
    const many = Array.from({ length: 250 }, (_, i) => makeNode(`n${i}`, "domain", { label: `h${String(i).padStart(3, "0")}.example` }));
    seedStore({ nodes: many });
    render(<NodeListFallback />);
    expect(screen.getAllByRole("row")).toHaveLength(201);
    expect(screen.getAllByText(/Showing the first 200 of 250\./).length).toBeGreaterThan(0);
  });

  it("tells the user when nothing was found yet", () => {
    seedStore();
    render(<NodeListFallback />);
    expect(screen.getByText("No nodes have been found yet.")).toBeTruthy();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("announces the result count only once typing has settled, not per keystroke", () => {
    vi.useFakeTimers();
    render(<NodeListFallback />);
    act(() => void vi.advanceTimersByTime(800));
    expect(live().textContent).toBe("Showing 4 nodes.");

    const box = screen.getByRole("searchbox", { name: "Search nodes" });
    fireEvent.change(box, { target: { value: "e" } });
    act(() => void vi.advanceTimersByTime(200));
    fireEvent.change(box, { target: { value: "ex" } });
    act(() => void vi.advanceTimersByTime(200));
    fireEvent.change(box, { target: { value: "exa" } });
    act(() => void vi.advanceTimersByTime(200));
    // the visible summary follows at once ...
    expect(screen.getAllByText("Showing 2 matching of 4 nodes.")).toHaveLength(1);
    // ... but the live region still says the old thing
    expect(live().textContent).toBe("Showing 4 nodes.");

    act(() => void vi.advanceTimersByTime(700));
    expect(live().textContent).toBe("Showing 2 matching of 4 nodes.");
  });
});
