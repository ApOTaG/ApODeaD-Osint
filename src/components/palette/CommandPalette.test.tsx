// @vitest-environment jsdom
// @part I2 frontend integration | author: integrator-02
import "@/test-utils/dom";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Profiler } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetGraphStore, useGraphStore } from "@/lib/stores/graph-store";
import { makeEdge, makeNode, provider, seedStore } from "@/test-utils/fixtures";
import { CommandPalette } from "./CommandPalette";

const nodes = [
  makeNode("a", "domain", { label: "a.example", value: "a.example", confidence: 0.9 }),
  makeNode("b", "domain", { label: "mail.a.example", value: "mail.a.example", confidence: 0.7 }),
  makeNode("c", "ip", { label: "192.0.2.10", value: "192.0.2.10", confidence: 0.4 }),
  makeNode("d", "asn", { label: "AS64500", value: "64500", confidence: 0.95 }),
  makeNode("lonely", "domain", { label: "lonely.example", value: "lonely.example" }),
];
const edges = [makeEdge("e1", "a", "b"), makeEdge("e2", "b", "c"), makeEdge("e3", "c", "d")];

const dialog = () => screen.queryByRole("dialog", { name: "Command palette" });
const search = () => screen.getByRole("combobox");
const option = (name: RegExp | string) => screen.getByRole("option", { name });

beforeEach(() => {
  seedStore({ nodes, edges, providers: [provider("doh", { status: "done" }), provider("crtsh", { status: "done" })] });
});
afterEach(() => {
  vi.restoreAllMocks();
  resetGraphStore();
});

async function openPalette(user: ReturnType<typeof userEvent.setup>) {
  await user.keyboard("{Control>}k{/Control}");
  return screen.findByRole("dialog", { name: "Command palette" });
}

describe("CommandPalette open and close", () => {
  it("is closed by default, Ctrl+K opens it and Ctrl+K again closes it", async () => {
    const user = userEvent.setup();
    render(<CommandPalette />);
    expect(dialog()).toBeNull();

    await openPalette(user);
    expect(useGraphStore.getState().paletteOpen).toBe(true);
    await waitFor(() => expect(document.activeElement).toBe(search()));

    await user.keyboard("{Control>}k{/Control}");
    await waitFor(() => expect(dialog()).toBeNull());
    expect(useGraphStore.getState().paletteOpen).toBe(false);
  });

  it("also opens with Cmd+K, even while typing in another field, and ignores other combinations", async () => {
    const user = userEvent.setup();
    render(
      <>
        <input aria-label="other field" />
        <CommandPalette />
      </>,
    );
    await user.click(screen.getByLabelText("other field"));
    await user.keyboard("{Alt>}{Control>}k{/Control}{/Alt}");
    await user.keyboard("{Control>}{Shift>}k{/Shift}{/Control}");
    await user.keyboard("k");
    expect(dialog()).toBeNull();

    await user.keyboard("{Meta>}k{/Meta}");
    expect(await screen.findByRole("dialog", { name: "Command palette" })).toBeTruthy();
  });

  it("closes with Escape and with the Close button", async () => {
    const user = userEvent.setup();
    render(<CommandPalette />);
    await openPalette(user);
    await user.keyboard("{Escape}");
    await waitFor(() => expect(dialog()).toBeNull());

    await openPalette(user);
    await user.click(screen.getByRole("button", { name: "Close command palette" }));
    await waitFor(() => expect(dialog()).toBeNull());
  });

  it("can be opened from the store (the top bar button)", async () => {
    render(<CommandPalette />);
    act(() => useGraphStore.getState().setPaletteOpen(true));
    expect(await screen.findByRole("dialog", { name: "Command palette" })).toBeTruthy();
  });
});

describe("CommandPalette search and jump", () => {
  it("filters nodes by label or value, best match first, and shows type and confidence", async () => {
    const user = userEvent.setup();
    render(<CommandPalette />);
    await openPalette(user);
    await user.type(search(), "mail");
    const options = screen.getAllByRole("option").map((o) => o.textContent);
    expect(options[0]).toContain("mail.a.example");
    expect(options[0]).toContain("Domain");
    expect(options[0]).toContain("70%");
    expect(screen.queryByRole("option", { name: /lonely\.example/ })).toBeNull();

    await user.clear(search());
    await user.type(search(), "64500"); // matches the value of the ASN node
    expect(option(/AS64500/)).toBeTruthy();

    await user.clear(search());
    await user.type(search(), "zzzz-nothing");
    expect(screen.getByText("No matching nodes or commands.")).toBeTruthy();
  });

  it("Enter on a node selects it, asks the canvas to focus it and closes the palette", async () => {
    const user = userEvent.setup();
    render(<CommandPalette />);
    await openPalette(user);
    await user.type(search(), "192.0.2");
    await user.keyboard("{Enter}");
    await waitFor(() => expect(useGraphStore.getState().selectedId).toBe("c"));
    expect(useGraphStore.getState().focusRequest.id).toBe("c");
    expect(useGraphStore.getState().followCamera).toBe(false);
    await waitFor(() => expect(dialog()).toBeNull());
  });

  it("clicking a node row jumps to it", async () => {
    const user = userEvent.setup();
    render(<CommandPalette />);
    await openPalette(user);
    await user.click(option(/AS64500/));
    expect(useGraphStore.getState().selectedId).toBe("d");
  });
});

describe("CommandPalette commands", () => {
  it("filter commands update the store and keep the palette open for further toggles", async () => {
    const user = userEvent.setup();
    render(<CommandPalette />);
    await openPalette(user);
    await user.type(search(), "shared");
    await user.click(option(/Hide shared infrastructure/));
    expect(useGraphStore.getState().filters.hideShared).toBe(true);
    expect(dialog()).not.toBeNull();

    await user.clear(search());
    await user.type(search(), "80%");
    await user.click(option(/Minimum confidence: 80% or higher/));
    expect(useGraphStore.getState().filters.minConfidence).toBe(0.8);

    await user.clear(search());
    await user.type(search(), "crt");
    await user.click(option(/Source: crt\.sh/));
    expect(useGraphStore.getState().filters.sources).toEqual(["doh"]); // everything but crt.sh

    await user.clear(search());
    await user.type(search(), "clear");
    await user.click(option(/Clear filters/));
    expect(useGraphStore.getState().filters).toEqual({ types: null, sources: null, minConfidence: 0, hideShared: false });
    await waitFor(() => expect(dialog()).toBeNull()); // clearing is a one-shot action
  });

  it("selection actions are disabled without a selected node", async () => {
    const user = userEvent.setup();
    render(<CommandPalette />);
    await openPalette(user);
    await user.type(search(), "expand");
    expect(option(/Expand selected node/).getAttribute("aria-disabled")).toBe("true");
  });

  it("Expand selected node calls the store action for the selection and reports a failure", async () => {
    const expandNode = vi.fn(() => Promise.reject(new Error("503")));
    useGraphStore.setState({ expandNode, selectedId: "b" });
    const user = userEvent.setup();
    render(<CommandPalette />);
    await openPalette(user);
    await user.type(search(), "expand");
    await user.click(option(/Expand selected node/));
    expect(expandNode).toHaveBeenCalledExactlyOnceWith("b");
    expect((await screen.findByRole("alert")).textContent).toContain("Could not expand the node");
  });

  it("Fit graph and Toggle follow camera go through the store", async () => {
    const user = userEvent.setup();
    render(<CommandPalette />);
    await openPalette(user);
    await user.type(search(), "fit");
    await user.click(option(/Fit graph to view/));
    expect(useGraphStore.getState().fitNonce).toBe(1);

    await openPalette(user);
    await user.type(search(), "follow");
    await user.click(option(/Toggle follow camera/));
    expect(useGraphStore.getState().followCamera).toBe(false);
  });

  it("pin and hide act on the selected node", async () => {
    useGraphStore.setState({ selectedId: "a" });
    const user = userEvent.setup();
    render(<CommandPalette />);
    await openPalette(user);
    await user.type(search(), "pin");
    await user.click(option(/Pin selected node/));
    expect(useGraphStore.getState().pinnedIds).toEqual(["a"]);

    await openPalette(user);
    await user.type(search(), "hide selected");
    await user.click(option(/Hide selected node/));
    expect(useGraphStore.getState().hiddenIds).toEqual(["a"]);
  });
});

describe("CommandPalette shortest path", () => {
  async function startPath(user: ReturnType<typeof userEvent.setup>) {
    await openPalette(user);
    await user.type(search(), "shortest");
    await user.click(option(/Find shortest path between two nodes/));
  }

  it("picks a start and an end node, highlights the path and offers to clear it", async () => {
    const user = userEvent.setup();
    render(<CommandPalette />);
    await startPath(user);
    expect(screen.getByText("Path finding: choose the start node")).toBeTruthy();
    expect(dialog()).not.toBeNull();

    await user.type(search(), "a.example");
    await user.click(option(/^a\.example/));
    expect(screen.getByText("Path finding: choose the end node (start: a.example)")).toBeTruthy();

    await user.type(search(), "AS64500");
    await user.click(option(/AS64500/));
    expect(useGraphStore.getState().pathHighlight).toEqual(["a", "b", "c", "d"]);
    await waitFor(() => expect(dialog()).toBeNull());
    const notice = await screen.findByRole("status");
    expect(notice.textContent).toContain("3 hops between a.example and AS64500");

    await user.click(within(notice).getByRole("button", { name: "Clear path" }));
    expect(useGraphStore.getState().pathHighlight).toBeNull();
    await waitFor(() => expect(screen.queryByText(/3 hops/)).toBeNull());
  });

  it("offers the selected node as the start", async () => {
    useGraphStore.setState({ selectedId: "c" });
    const user = userEvent.setup();
    render(<CommandPalette />);
    await startPath(user);
    await user.click(option(/Use selected node as start/));
    expect(screen.getByText("Path finding: choose the end node (start: 192.0.2.10)")).toBeTruthy();
  });

  it("says so when there is no path, and when the endpoints are hidden away from it", async () => {
    const user = userEvent.setup();
    render(<CommandPalette />);
    await startPath(user);
    await user.type(search(), "lonely");
    await user.click(option(/lonely\.example/));
    await user.type(search(), "a.example");
    await user.click(option(/^a\.example/));
    expect(useGraphStore.getState().pathHighlight).toBeNull();
    expect((await screen.findByRole("status")).textContent).toBe("No path");
  });

  it("Escape cancels the pick first and only the second Escape closes the palette", async () => {
    const user = userEvent.setup();
    render(<CommandPalette />);
    await startPath(user);
    expect(screen.getByText("Path finding: choose the start node")).toBeTruthy();

    await user.keyboard("{Escape}");
    expect(screen.queryByText("Path finding: choose the start node")).toBeNull();
    expect(dialog()).not.toBeNull();

    await user.keyboard("{Escape}");
    await waitFor(() => expect(dialog()).toBeNull());
  });
});

describe("CommandPalette render isolation", () => {
  it("while closed it ignores the node stream; while open it only re-renders when the node count changes", async () => {
    const user = userEvent.setup();
    let commits = 0;
    render(
      <Profiler id="palette" onRender={() => (commits += 1)}>
        <CommandPalette />
      </Profiler>,
    );
    const closedBaseline = commits;
    act(() => {
      useGraphStore.setState((s) => ({ nodes: { ...s.nodes, x1: makeNode("x1") } }));
      useGraphStore.setState((s) => ({ edges: { ...s.edges, ex: makeEdge("ex", "a", "x1") } }));
      useGraphStore.setState((s) => ({ events: [...s.events] }));
    });
    expect(commits).toBe(closedBaseline);

    await openPalette(user);
    await act(async () => undefined);
    const openBaseline = commits;
    act(() => {
      useGraphStore.setState((s) => ({ nodes: { ...s.nodes } })); // same nodes, new record (a flush with updates only)
      useGraphStore.setState((s) => ({ edges: { ...s.edges } }));
      useGraphStore.getState().hover("a");
      useGraphStore.setState((s) => ({ events: [...s.events] }));
    });
    expect(commits).toBe(openBaseline);

    act(() => useGraphStore.setState((s) => ({ nodes: { ...s.nodes, x2: makeNode("x2", "domain", { label: "newcomer.example" }) } })));
    await user.type(search(), "newcomer");
    expect(option(/newcomer\.example/)).toBeTruthy();
    expect(commits).toBeGreaterThan(openBaseline);
  });

  it("keeps the shortcut registered only once per mounted palette", () => {
    const add = vi.spyOn(window, "addEventListener");
    const remove = vi.spyOn(window, "removeEventListener");
    const { unmount } = render(<CommandPalette />);
    const added = add.mock.calls.filter(([type]) => String(type) === "keydown").length;
    unmount();
    const removed = remove.mock.calls.filter(([type]) => String(type) === "keydown").length;
    expect(added).toBe(1);
    expect(removed).toBe(1);
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(useGraphStore.getState().paletteOpen).toBe(false);
  });
});
