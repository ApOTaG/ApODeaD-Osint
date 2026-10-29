// @vitest-environment jsdom
// @part I2 frontend integration | author: integrator-02
import "@/test-utils/dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetGraphStore, useGraphStore } from "@/lib/stores/graph-store";
import { json, openEventStream, stubApi } from "@/test-utils/api";
import { makeEdge, makeNode, makeRecord } from "@/test-utils/fixtures";
import { InvestigationView } from "./InvestigationView";

const reset = vi.fn();
// jsdom has no WebGL: the canvas is replaced by a focusable stand-in with the same role and name.
vi.mock("@/components/graph/SigmaCanvas", () => ({
  default: () => <div role="application" aria-label="Infrastructure graph" tabIndex={0} />,
}));
vi.mock("@/components/graph/controller", () => ({ graphController: { reset: () => reset() } }));

const nodes = [
  makeNode("a", "domain", { label: "a.example", value: "a.example" }),
  makeNode("b", "ip", { label: "192.0.2.10", value: "192.0.2.10" }),
];

function routes(overrides: Record<string, (url: URL) => Response | Promise<Response>> = {}) {
  return stubApi({
    "/api/investigations/inv_1": () =>
      json({
        investigation: makeRecord({ id: "inv_1", seed: "acme.example", nodeCount: 2, edgeCount: 1 }),
        snapshot: { nodes, edges: [makeEdge("e1", "a", "b")], evidence: [] },
      }),
    "/api/investigations/inv_1/events": () => openEventStream(),
    ...overrides,
  });
}

function renderView() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const user = userEvent.setup();
  const view = render(
    <QueryClientProvider client={client}>
      <a href="#main">Skip to content</a>
      <InvestigationView investigationId="inv_1" />
    </QueryClientProvider>,
  );
  return { user, ...view };
}

const loaded = () => screen.findByRole("heading", { level: 1, name: /acme\.example/ });
const drawer = () => screen.queryByRole("complementary", { name: "Node details" });
const palette = () => screen.queryByRole("dialog", { name: "Command palette" });

beforeEach(() => {
  reset.mockClear();
  document.title = "before";
});
afterEach(() => {
  vi.unstubAllGlobals();
  resetGraphStore();
});

describe("InvestigationView composition", () => {
  it("loads the investigation and composes top bar, provider rail, canvas, drawer slot, timeline and palette", async () => {
    const api = routes();
    renderView();
    await loaded();
    expect(api.matching(/^GET \/api\/investigations\/inv_1$/)).toHaveLength(1);
    expect(api.matching(/events\?after=0/)).toHaveLength(1);

    expect(screen.getByRole("heading", { level: 1 }).closest("header")).not.toBeNull(); // the top bar
    expect(screen.getByRole("complementary", { name: "Data providers" })).toBeTruthy();
    expect(screen.getByRole("heading", { level: 2, name: "Providers" })).toBeTruthy();
    expect(screen.getByRole("application", { name: "Infrastructure graph" })).toBeTruthy();
    expect(screen.getByRole("region", { name: "Replay timeline" })).toBeTruthy();
    expect(screen.getByRole("link", { name: /Compare/ }).getAttribute("href")).toBe("/investigations/inv_1/diff");
    expect(screen.getByRole("button", { name: /^Search/ })).toBeTruthy();
    expect(document.querySelector('button[aria-haspopup="menu"]')?.textContent).toContain("Export");
    expect(drawer()).toBeNull();
  });

  it("has exactly one main landmark and it is the skip link target", async () => {
    routes();
    renderView();
    await loaded();
    const mains = screen.getAllByRole("main");
    expect(mains).toHaveLength(1);
    expect(mains[0]?.id).toBe("main");
    expect(document.querySelector(screen.getByRole("link", { name: "Skip to content" }).getAttribute("href") as string)).toBe(mains[0]);
    expect(mains[0]?.getAttribute("tabindex")).toBe("-1"); // reachable by the skip link like on the other pages
    expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
  });

  it("names the page after the seed while it is open and restores the title when it closes", async () => {
    routes();
    const { unmount } = renderView();
    await loaded();
    expect(document.title).toBe("acme.example | ApODeaD Osint");
    unmount();
    expect(document.title).toBe("before");
  });

  it("drops the whole session on unmount", async () => {
    routes();
    const { unmount } = renderView();
    await loaded();
    expect(Object.keys(useGraphStore.getState().nodes)).toHaveLength(2);
    unmount();
    expect(Object.keys(useGraphStore.getState().nodes)).toHaveLength(0);
    expect(reset).toHaveBeenCalled();
  });

  it("shows a load error with a working Try again", async () => {
    let calls = 0;
    routes({
      "/api/investigations/inv_1": () =>
        ++calls === 1
          ? json({ error: { code: "not_found", message: "Investigation not found." } }, 404)
          : json({
              investigation: makeRecord({ id: "inv_1", seed: "acme.example" }),
              snapshot: { nodes, edges: [], evidence: [] },
            }),
    });
    const { user } = renderView();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not load this investigation");
    expect(alert.textContent).toContain("Investigation not found.");
    await user.click(within(alert).getByRole("button", { name: "Try again" }));
    await loaded();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(calls).toBe(2);
  });

  it("labels the palette shortcut for the platform", async () => {
    routes();
    const { unmount } = renderView();
    await loaded();
    const button = () => screen.getByRole("button", { name: /^Search/ });
    expect(button().textContent).toContain("Ctrl K");
    unmount();

    Object.defineProperty(navigator, "platform", { value: "MacIntel", configurable: true });
    try {
      routes();
      renderView();
      await loaded();
      expect(button().textContent).toContain("⌘ K");
    } finally {
      Reflect.deleteProperty(navigator, "platform");
    }
  });

  // @fix U-3 | author: fixer-01
  // @fix U-12 | author: fixer-01
  it("explains the run state in the top bar: a determinate overall bar while running, Finished afterwards, Expanding... during an expand", async () => {
    routes();
    renderView();
    await loaded();
    const provider = (id: string, status: "done" | "running" | "failed") => ({ id, status, done: 0, total: 0, found: 0 });
    act(() =>
      useGraphStore.setState({
        investigation: makeRecord({ status: "running" }),
        providers: { a: provider("a", "done"), b: provider("b", "running"), c: provider("c", "failed"), d: provider("d", "running") },
        wave: 2,
        connection: "live",
      }),
    );
    const bar = screen.getByRole("progressbar", { name: "Overall progress" });
    expect(bar.getAttribute("aria-valuenow")).toBe("2");
    expect(bar.getAttribute("aria-valuemax")).toBe("4");
    expect(bar.getAttribute("aria-valuetext")).toBe("2 of 4 providers finished so far, wave 2");
    expect(screen.getAllByRole("status").some((el) => el.textContent === "Live")).toBe(true);

    act(() => useGraphStore.setState({ investigation: makeRecord({ status: "finished" }), connection: "closed" }));
    expect(screen.queryByRole("progressbar", { name: "Overall progress" })).toBeNull();
    expect(screen.getAllByRole("status").some((el) => el.textContent === "Finished")).toBe(true);
    expect(screen.queryByText(/Stream closed/)).toBeNull();

    act(() =>
      useGraphStore.setState({
        expansion: { nodeId: "a", label: "a", status: "running", providers: ["doh"], message: "x", baseNodes: 1, baseEdges: 0, startSeq: 1, addedNodes: 0, addedEdges: 0, failures: [] },
      }),
    );
    expect(screen.getAllByRole("status").some((el) => el.textContent === "Expanding...")).toBe(true);
    expect(screen.getByRole("progressbar", { name: "Overall progress" })).toBeTruthy();
  });

  // @fix U-11 | author: fixer-01
  it("is a fixed-height full-screen shell that never adds document height", async () => {
    routes();
    renderView();
    await loaded();
    const shell = screen.getByTestId("investigation-shell");
    expect(shell.className).toContain("h-dvh");
    expect(shell.className).toContain("overflow-hidden");
  });

  it("shows the app's red mark as the home link and a labelled provider toggle (no anonymous icon box)", async () => {
    routes();
    renderView();
    await loaded();
    const home = screen.getByRole("link", { name: "Back to start" });
    expect(home.getAttribute("href")).toBe("/");
    expect(home.querySelector("svg.logo-glyph")).not.toBeNull();
    expect(screen.getByRole("button", { name: "Toggle provider panel" }).textContent).toContain("Providers");
  });

  it("the provider panel toggle reflects its state for small screens", async () => {
    routes();
    const { user } = renderView();
    await loaded();
    const toggle = screen.getByRole("button", { name: "Toggle provider panel" });
    expect(toggle.getAttribute("aria-pressed")).toBe("false");
    await user.click(toggle);
    expect(toggle.getAttribute("aria-pressed")).toBe("true");
  });
});

describe("InvestigationView keyboard shortcuts and Escape ordering", () => {
  it("Ctrl+K and the Search button both open the palette", async () => {
    routes();
    const { user } = renderView();
    await loaded();
    await user.keyboard("{Control>}k{/Control}");
    expect(await screen.findByRole("dialog", { name: "Command palette" })).toBeTruthy();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(palette()).toBeNull());

    await user.click(screen.getByRole("button", { name: /^Search/ }));
    expect(await screen.findByRole("dialog", { name: "Command palette" })).toBeTruthy();
  });

  it("selecting a node opens the drawer; Escape with the palette open closes only the palette, the next Escape the drawer", async () => {
    routes();
    const { user } = renderView();
    await loaded();
    act(() => useGraphStore.getState().select("a"));
    expect(drawer()).not.toBeNull();

    await user.keyboard("{Control>}k{/Control}");
    await screen.findByRole("dialog", { name: "Command palette" });
    await user.keyboard("{Escape}");
    await waitFor(() => expect(palette()).toBeNull());
    expect(drawer()).not.toBeNull();
    expect(useGraphStore.getState().selectedId).toBe("a");

    await user.keyboard("{Escape}");
    await waitFor(() => expect(drawer()).toBeNull());
    expect(useGraphStore.getState().selectedId).toBeNull();
  });

  it("Escape inside the export menu closes the menu and leaves the drawer open", async () => {
    routes();
    const { user } = renderView();
    await loaded();
    act(() => useGraphStore.getState().select("b"));
    const trigger = document.querySelector('button[aria-haspopup="menu"]') as HTMLButtonElement;
    await user.click(trigger);
    expect(trigger.getAttribute("aria-expanded")).toBe("true");

    await user.keyboard("{Escape}");
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(trigger);
    expect(drawer()).not.toBeNull();

    await user.keyboard("{Escape}"); // focus is on the trigger: now the drawer closes
    await waitFor(() => expect(drawer()).toBeNull());
  });

  it("Alt+Shift+D moves focus into the open drawer only", async () => {
    routes();
    renderView();
    await loaded();
    fireEvent.keyDown(window, { code: "KeyD", altKey: true, shiftKey: true });
    expect(drawer()).toBeNull();

    act(() => useGraphStore.getState().select("a"));
    fireEvent.keyDown(window, { code: "KeyD", altKey: true, shiftKey: true });
    expect(within(drawer() as HTMLElement).getByRole("heading", { level: 2, name: "a.example" })).toBe(document.activeElement);
  });

  it("opening the palette does not leave two competing shortcut handlers registered", async () => {
    routes();
    const { user } = renderView();
    await loaded();
    await user.keyboard("{Control>}k{/Control}");
    await screen.findByRole("dialog", { name: "Command palette" });
    await user.keyboard("{Control>}k{/Control}");
    await waitFor(() => expect(palette()).toBeNull());
    expect(useGraphStore.getState().paletteOpen).toBe(false);
  });
});
