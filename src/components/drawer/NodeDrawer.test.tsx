// @vitest-environment jsdom
// @part I2 frontend integration | author: integrator-02
import "@/test-utils/dom";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Profiler } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetGraphStore, useGraphStore } from "@/lib/stores/graph-store";
import { json, loadInvestigation } from "@/test-utils/api";
import { makeEdge, makeEvidence, makeNode, seedStore } from "@/test-utils/fixtures";
import { NodeDrawer } from "./NodeDrawer";

const nodes = [
  makeNode("a", "domain", { label: "a.example", value: "a.example", confidence: 0.82, sources: ["doh", "crtsh"], tags: ["wildcard"], attrs: { note: "hello" }, evidenceCount: 2 }),
  makeNode("b", "ip", { label: "192.0.2.10", value: "192.0.2.10" }),
  makeNode("c", "domain", { label: "c.example", value: "c.example" }),
];
const edges = [makeEdge("e1", "a", "b"), makeEdge("e2", "c", "a", { type: "subdomain_of", key: "subdomain_of:c>a" })];
const evidence = {
  a: [makeEvidence("ev1", "domain:a", "A record points at 192.0.2.10"), makeEvidence("ev2", "domain:a", "Certificate lists a.example")],
};

const drawer = () => screen.queryByRole("complementary", { name: "Node details" });

beforeEach(() => {
  seedStore({ nodes, edges, evidence });
});
afterEach(() => {
  vi.unstubAllGlobals();
  resetGraphStore();
});

describe("NodeDrawer content", () => {
  it("renders nothing until a node is selected, then shows its details", () => {
    render(<NodeDrawer />);
    expect(drawer()).toBeNull();

    act(() => useGraphStore.getState().select("a"));
    const panel = within(drawer() as HTMLElement);
    expect(panel.getByRole("heading", { level: 2, name: "a.example" })).toBeTruthy();
    expect(panel.getByText("a.example", { selector: "code" })).toBeTruthy();
    expect(panel.getAllByText("doh").length).toBeGreaterThan(0);
    expect(panel.getByText("crtsh")).toBeTruthy();
    expect(panel.getByText("wildcard")).toBeTruthy();
    expect(panel.getByText("Evidence (2)")).toBeTruthy();
    expect(panel.getByText("A record points at 192.0.2.10")).toBeTruthy();
    expect(panel.getByText("Certificate lists a.example")).toBeTruthy();
  });

  it("announces the selection politely without moving focus into the drawer", () => {
    render(<NodeDrawer />);
    const outside = document.createElement("button");
    document.body.appendChild(outside);
    outside.focus();
    act(() => useGraphStore.getState().select("a"));
    expect(screen.getAllByRole("status").some((s) => /Selected Domain: a\.example/.test(s.textContent ?? ""))).toBe(true);
    expect(document.activeElement).toBe(outside);
    outside.remove();
  });

  it("lists connected nodes with direction and navigates to a neighbour", async () => {
    const user = userEvent.setup();
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    const panel = within(drawer() as HTMLElement);
    expect(panel.getByRole("button", { name: /192\.0\.2\.10.*outgoing/ })).toBeTruthy();
    expect(panel.getByRole("button", { name: /c\.example.*incoming/ })).toBeTruthy();

    await user.click(panel.getByRole("button", { name: /192\.0\.2\.10/ }));
    expect(useGraphStore.getState().selectedId).toBe("b");
    expect(within(drawer() as HTMLElement).getByRole("heading", { level: 2, name: "192.0.2.10" })).toBeTruthy();
    // navigating from inside the drawer keeps keyboard focus in it (on the heading)
    await waitFor(() => expect(document.activeElement?.tagName).toBe("H2"));
  });

  it("toggles pin and hide through the store; hiding also deselects", async () => {
    const user = userEvent.setup();
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    const panel = within(drawer() as HTMLElement);

    const pin = panel.getByRole("button", { name: "Pin" });
    expect(pin.getAttribute("aria-pressed")).toBe("false");
    await user.click(pin);
    expect(useGraphStore.getState().pinnedIds).toEqual(["a"]);
    expect(panel.getByRole("button", { name: "Pin" }).getAttribute("aria-pressed")).toBe("true");

    await user.click(panel.getByRole("button", { name: "Hide" }));
    expect(useGraphStore.getState().hiddenIds).toEqual(["a"]);
    expect(useGraphStore.getState().selectedId).toBeNull();
    expect(drawer()).toBeNull();
  });

  it("Expand further calls the store action and reports a failure", async () => {
    const user = userEvent.setup();
    const expandNode = vi.fn(() => Promise.reject(new Error("503")));
    useGraphStore.setState({ expandNode });
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    await user.click(within(drawer() as HTMLElement).getByRole("button", { name: "Expand further" }));
    expect(expandNode).toHaveBeenCalledExactlyOnceWith("a");
    expect((await screen.findByRole("alert")).textContent).toContain("Could not start the expansion");
  });

  // @fix U-12 | author: fixer-01
  it("Expand further shows an immediate busy state, explains what it does, and reports the result", async () => {
    const user = userEvent.setup();
    let finish: (value: { started: boolean; providers: string[] }) => void = () => undefined;
    const expandNode = vi.fn(() => new Promise<{ started: boolean; providers: string[] }>((resolve) => (finish = resolve)));
    useGraphStore.setState({ expandNode });
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    const panel = within(drawer() as HTMLElement);
    expect(panel.getByTestId("expand-help").textContent).toMatch(/^Expand asks .* about this /);

    await user.click(panel.getByRole("button", { name: "Expand further" }));
    const busy = panel.getByRole("button", { name: "Expanding..." });
    expect(busy.getAttribute("aria-busy")).toBe("true");
    expect((busy as HTMLButtonElement).disabled).toBe(true);
    expect(panel.getByRole("progressbar", { name: /^Expanding / })).toBeTruthy();

    await act(async () => finish({ started: true, providers: ["doh"] }));
    // the run itself is reported by the store (finished event); simulate its outcome
    act(() =>
      useGraphStore.setState({
        expansion: { nodeId: "a", label: "a", status: "done", providers: ["doh"], message: "Expanded a: +2 nodes, +1 link from doh.", baseNodes: 1, baseEdges: 0, startSeq: 1, addedNodes: 2, addedEdges: 1, failures: [] },
      }),
    );
    expect(panel.getByTestId("expand-result").textContent).toBe("Expanded a: +2 nodes, +1 link from doh.");
    expect(panel.queryByRole("progressbar", { name: /^Expanding / })).toBeNull();
    expect(panel.getByRole("button", { name: "Expand further" })).toBeTruthy();
  });

  it("shows the reason when nothing was started, and the server's own sentence when the request is refused", async () => {
    const user = userEvent.setup();
    useGraphStore.setState({ expandNode: vi.fn(() => Promise.reject(new Error("This investigation reached its limit of 50 expansions. Start a new investigation instead."))) });
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    const panel = within(drawer() as HTMLElement);
    await user.click(panel.getByRole("button", { name: "Expand further" }));
    expect((await screen.findByRole("alert")).textContent).toContain("limit of 50 expansions");

    act(() =>
      useGraphStore.setState({
        expansion: { nodeId: "a", label: "a", status: "nothing", providers: [], message: "No data source supports certificate nodes, so there is nothing to expand for a.", baseNodes: 0, baseEdges: 0, startSeq: -1, addedNodes: 0, addedEdges: 0, failures: [] },
      }),
    );
    expect(panel.getByTestId("expand-result").textContent).toMatch(/^No data source supports/);
  });

  it("Focus asks the canvas to centre the node", async () => {
    const user = userEvent.setup();
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    const before = useGraphStore.getState().focusRequest.nonce;
    await user.click(within(drawer() as HTMLElement).getByRole("button", { name: "Focus" }));
    expect(useGraphStore.getState().focusRequest).toEqual({ id: "a", nonce: before + 1 });
  });
});

describe("NodeDrawer closing", () => {
  it("closes with the Close button", async () => {
    const user = userEvent.setup();
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    await user.click(within(drawer() as HTMLElement).getByRole("button", { name: "Close details" }));
    expect(useGraphStore.getState().selectedId).toBeNull();
  });

  it("closes on Escape from the page, but not from a text field, an open menu or while the palette is open", () => {
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));

    const input = document.createElement("input");
    document.body.appendChild(input);
    fireEvent.keyDown(input, { key: "Escape" });
    expect(useGraphStore.getState().selectedId).toBe("a");
    input.remove();

    const menu = document.createElement("div");
    menu.setAttribute("role", "menu");
    const item = document.createElement("a");
    menu.appendChild(item);
    document.body.appendChild(menu);
    fireEvent.keyDown(item, { key: "Escape" });
    expect(useGraphStore.getState().selectedId).toBe("a");
    menu.remove();

    act(() => useGraphStore.getState().setPaletteOpen(true));
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(useGraphStore.getState().selectedId).toBe("a");
    act(() => useGraphStore.getState().setPaletteOpen(false));

    fireEvent.keyDown(document.body, { key: "Escape", isComposing: true });
    expect(useGraphStore.getState().selectedId).toBe("a");

    fireEvent.keyDown(document.body, { key: "Enter" });
    expect(useGraphStore.getState().selectedId).toBe("a");

    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(useGraphStore.getState().selectedId).toBeNull();
    expect(drawer()).toBeNull();
  });

  it("ignores an Escape that another handler already consumed", () => {
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    const consume = (e: KeyboardEvent) => e.preventDefault();
    document.addEventListener("keydown", consume);
    fireEvent.keyDown(document.body, { key: "Escape" });
    document.removeEventListener("keydown", consume);
    expect(useGraphStore.getState().selectedId).toBe("a");
  });
});

describe("NodeDrawer focus", () => {
  it("Alt+Shift+D moves focus to the heading and closing returns it to where it was", async () => {
    render(<NodeDrawer />);
    const opener = document.createElement("button");
    document.body.appendChild(opener);
    opener.focus();
    act(() => useGraphStore.getState().select("a"));

    fireEvent.keyDown(window, { code: "KeyD", altKey: true, shiftKey: true });
    expect(document.activeElement?.tagName).toBe("H2");

    act(() => useGraphStore.getState().select(null));
    await waitFor(() => expect(document.activeElement).toBe(opener));
    opener.remove();
  });
});

describe("NodeDrawer copy", () => {
  it("uses the async clipboard API when it exists", async () => {
    const user = userEvent.setup(); // installs its own clipboard stub, so ours goes in afterwards
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    await user.click(within(drawer() as HTMLElement).getByRole("button", { name: "Copy domain value" }));
    expect(writeText).toHaveBeenCalledWith("a.example");
    expect(await screen.findByText("Copied to clipboard.")).toBeTruthy();
    Reflect.deleteProperty(navigator, "clipboard");
  });

  it("falls back to execCommand on a plain-http origin (no navigator.clipboard) and says so when that fails", async () => {
    const user = userEvent.setup();
    Reflect.deleteProperty(navigator, "clipboard");
    const copied: string[] = [];
    const execCommand = vi.fn((command: string) => {
      const active = document.activeElement;
      copied.push(command === "copy" && active instanceof HTMLTextAreaElement ? active.value : "");
      return execCommand.mock.calls.length === 1;
    });
    Object.defineProperty(document, "execCommand", { value: execCommand, configurable: true });
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    const panel = within(drawer() as HTMLElement);

    await user.click(panel.getByRole("button", { name: "Copy domain value" }));
    expect(copied).toEqual(["a.example"]);
    expect(await screen.findByText("Copied to clipboard.")).toBeTruthy();
    expect(document.querySelectorAll("textarea[aria-hidden='true']")).toHaveLength(0); // temporary field removed

    await user.click(panel.getByRole("button", { name: "Copy domain value" }));
    expect(await screen.findByText(/Copy failed\. Select the value above and copy it manually\./)).toBeTruthy();
    Reflect.deleteProperty(document, "execCommand");
  });
});

describe("NodeDrawer lazy evidence", () => {
  const lazyNodes = [makeNode("a", "domain", { evidenceCount: 3 }), makeNode("b", "domain", { evidenceCount: 0 })];
  const served = [makeEvidence("x1", "domain:a", "one"), makeEvidence("x2", "domain:a", "two"), makeEvidence("x3", "domain:a", "three")];

  it("fetches only the selected node's evidence when the drawer opens and shows it", async () => {
    const api = await loadInvestigation({
      nodes: lazyNodes,
      routes: { "/api/investigations/inv_1/nodes/a/evidence": () => json({ items: served }) },
    });
    render(<NodeDrawer />);
    expect(api.matching(/evidence/)).toHaveLength(0);

    act(() => useGraphStore.getState().select("a"));
    expect(screen.getByText("Loading evidence...")).toBeTruthy();
    expect(await screen.findByText("Evidence (3)")).toBeTruthy();
    expect(screen.getByText("two")).toBeTruthy();
    expect(api.matching(/evidence/)).toEqual(["GET /api/investigations/inv_1/nodes/a/evidence"]);
    expect(api.matching(/^GET \/api\/investigations\/inv_1$/)).toHaveLength(1); // the snapshot is not downloaded again

    // reopening does not refetch; a node without evidence never fetches
    act(() => useGraphStore.getState().select(null));
    act(() => useGraphStore.getState().select("a"));
    act(() => useGraphStore.getState().select("b"));
    expect(screen.getByText("No evidence recorded for this item.")).toBeTruthy();
    expect(api.matching(/evidence/)).toHaveLength(1);
  });

  it("shows an error with a working Retry when the request fails", async () => {
    let calls = 0;
    await loadInvestigation({
      nodes: lazyNodes,
      routes: {
        "/api/investigations/inv_1/nodes/a/evidence": () =>
          ++calls === 1 ? json({ error: { code: "internal", message: "boom" } }, 500) : json({ items: served }),
      },
    });
    const user = userEvent.setup();
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Evidence could not be loaded.");

    await user.click(within(alert).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Evidence (3)")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(calls).toBe(2);
  });

  it("refetches when a later wave raises the node's evidenceCount", async () => {
    let served2: typeof served = served.slice(0, 2);
    const api = await loadInvestigation({
      nodes: [makeNode("a", "domain", { evidenceCount: 2 })],
      routes: { "/api/investigations/inv_1/nodes/a/evidence": () => json({ items: served2 }) },
    });
    render(<NodeDrawer />);
    act(() => useGraphStore.getState().select("a"));
    expect(await screen.findByText("Evidence (2)")).toBeTruthy();

    served2 = served;
    act(() => useGraphStore.setState((s) => ({ nodes: { ...s.nodes, a: { ...s.nodes.a!, evidenceCount: 3 } } })));
    expect(await screen.findByText("Evidence (3)")).toBeTruthy();
    expect(api.matching(/evidence/)).toHaveLength(2);
  });
});

describe("NodeDrawer render isolation", () => {
  it("does not re-render while nodes stream in, another node is hovered or providers progress", () => {
    let commits = 0;
    render(
      <Profiler id="drawer" onRender={() => (commits += 1)}>
        <NodeDrawer />
      </Profiler>,
    );
    act(() => useGraphStore.getState().select("a"));
    const baseline = commits;

    act(() => {
      useGraphStore.setState((s) => ({ nodes: { ...s.nodes, z: makeNode("z") } }));
      useGraphStore.setState((s) => ({ edges: { ...s.edges, ez: makeEdge("ez", "z", "c") } }));
      useGraphStore.getState().hover("c");
      useGraphStore.getState().setFilters({ minConfidence: 0.2 });
      useGraphStore.setState({ providers: { doh: { id: "doh", status: "running", done: 1, total: 2, found: 0 } } });
      useGraphStore.setState((s) => ({ events: [...s.events] }));
    });
    expect(commits).toBe(baseline);

    // an edge touching the selected node does change its neighbour list
    act(() => useGraphStore.setState((s) => ({ edges: { ...s.edges, ez2: makeEdge("ez2", "a", "z") } })));
    expect(commits).toBeGreaterThan(baseline);
  });
});
