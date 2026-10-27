// @vitest-environment jsdom
// @part I2 frontend integration | author: integrator-02
import "@/test-utils/dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { GraphDiff } from "@/shared/graph/diff";
import { json, stubApi } from "@/test-utils/api";
import { makeEdge, makeNode, makeRecord } from "@/test-utils/fixtures";
import { DiffView } from "./DiffView";

function renderDiff() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <DiffView investigationId="inv_2" seed="acme.example" />
    </QueryClientProvider>,
  );
}

const runs = [
  makeRecord({ id: "inv_1", status: "finished", createdAt: "2025-12-01T10:30:00.000Z", nodeCount: 5, edgeCount: 4 }),
  makeRecord({ id: "inv_0", status: "finished", createdAt: "2025-11-01T08:00:00.000Z", nodeCount: 3, edgeCount: 2 }),
];

const emptyDiff = (): GraphDiff => ({
  addedNodes: [],
  removedNodes: [],
  changedNodes: [],
  addedEdges: [],
  removedEdges: [],
  summary: { addedNodes: 0, removedNodes: 0, changedNodes: 0, addedEdges: 0, removedEdges: 0 },
});

const a = makeNode("a", "domain", { label: "new.acme.example", confidence: 0.9 });
const gone = makeNode("g", "ip", { label: "198.51.100.7", value: "198.51.100.7" });
const before = makeNode("c", "domain", { label: "www.acme.example", sources: ["doh"], confidence: 0.5 });
const after = { ...before, sources: ["doh", "crtsh"], confidence: 0.8 };
const populated = (): GraphDiff => ({
  addedNodes: [a],
  removedNodes: [gone],
  changedNodes: [{ before, after, fields: ["sources", "confidence"] }],
  addedEdges: [makeEdge("e1", "a", "c")],
  removedEdges: [makeEdge("e2", "g", "c")],
  summary: { addedNodes: 1, removedNodes: 1, changedNodes: 1, addedEdges: 1, removedEdges: 1 },
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("DiffView", () => {
  it("shows skeletons while loading and announces the loading state", async () => {
    stubApi({ "/api/investigations/inv_2/diff": () => new Promise<Response>(() => undefined) });
    renderDiff();
    expect(screen.getByText("Loading runs...")).toBeTruthy();
    expect(screen.getByText("Loading comparison")).toBeTruthy();
    expect(document.querySelector('[aria-busy="true"]')).not.toBeNull();
    expect((screen.getByLabelText(/Compare with an earlier run of acme\.example/) as HTMLSelectElement).disabled).toBe(true);
  });

  it("says so when there are no earlier runs", async () => {
    const api = stubApi({ "/api/investigations/inv_2/diff": () => json({ items: [] }) });
    renderDiff();
    expect(await screen.findByText("No earlier runs to compare")).toBeTruthy();
    expect(screen.getByRole("option", { name: "No earlier runs" })).toBeTruthy();
    expect(api.matching(/against=/)).toHaveLength(0);
  });

  it("compares with the newest earlier run by default and renders the added, removed and changed assets", async () => {
    const api = stubApi({
      "/api/investigations/inv_2/diff": (url) => (url.searchParams.has("against") ? json(populated()) : json({ items: runs })),
    });
    renderDiff();

    expect(await screen.findByRole("list", { name: "Change summary" })).toBeTruthy();
    expect(api.matching(/against=/)).toEqual(["GET /api/investigations/inv_2/diff?against=inv_1"]);

    const select = screen.getByLabelText(/Compare with an earlier run of acme\.example/) as HTMLSelectElement;
    expect(select.value).toBe("inv_1");
    expect(within(select).getAllByRole("option")).toHaveLength(2);
    expect(within(select).getAllByRole("option")[0]?.textContent).toBe("1 Dec 2025, 10:30 UTC · finished · 5 nodes, 4 edges");

    const summary = within(screen.getByRole("list", { name: "Change summary" }));
    expect(summary.getByText("Nodes added").previousElementSibling?.textContent).toBe("1");
    expect(summary.getByText("Edges removed").previousElementSibling?.textContent).toBe("1");

    const added = within(screen.getByRole("region", { name: /Added nodes/ }));
    expect(added.getByText("new.acme.example")).toBeTruthy();
    expect(added.getByText("90% confidence")).toBeTruthy();
    expect(within(screen.getByRole("region", { name: /Removed nodes/ })).getByText("198.51.100.7", { selector: "span.font-medium" })).toBeTruthy();

    const changed = within(screen.getByRole("region", { name: /Changed nodes/ }));
    expect(changed.getByText("www.acme.example")).toBeTruthy();
    expect(changed.getByText("+crtsh")).toBeTruthy();
    expect(changed.getByText("0.5 → 0.8")).toBeTruthy();

    const edges = within(screen.getByRole("region", { name: /Added edges/ }));
    expect(edges.getByText("new.acme.example")).toBeTruthy(); // endpoint ids resolved to labels
    expect(screen.getByRole("link", { name: "Summary (Markdown)" }).getAttribute("href")).toBe(
      "/api/investigations/inv_2/diff?against=inv_1&format=md",
    );
    expect(screen.getByText("5 changes found")).toBeTruthy();
  });

  it("switching the earlier run loads that comparison", async () => {
    const api = stubApi({
      "/api/investigations/inv_2/diff": (url) => {
        const against = url.searchParams.get("against");
        if (against === null) return json({ items: runs });
        return json(against === "inv_1" ? populated() : emptyDiff());
      },
    });
    const user = userEvent.setup();
    renderDiff();
    await screen.findByRole("list", { name: "Change summary" });

    await user.selectOptions(screen.getByLabelText(/Compare with an earlier run/), "inv_0");
    expect(await screen.findByText("No changes")).toBeTruthy();
    expect(screen.queryByRole("list", { name: "Change summary" })).toBeNull();
    expect(api.matching(/against=inv_0/)).toHaveLength(1);
  });

  it("shows the no-changes state for identical runs", async () => {
    stubApi({
      "/api/investigations/inv_2/diff": (url) => (url.searchParams.has("against") ? json(emptyDiff()) : json({ items: runs })),
    });
    renderDiff();
    expect(await screen.findByText("No changes")).toBeTruthy();
    expect(screen.getByText("Both runs found the same assets and relationships.")).toBeTruthy();
    expect(screen.getByText("0 changes found")).toBeTruthy();
  });

  it("shows the server's message when listing runs fails, and Retry loads them", async () => {
    let calls = 0;
    stubApi({
      "/api/investigations/inv_2/diff": (url) => {
        if (url.searchParams.has("against")) return json(emptyDiff());
        return ++calls === 1 ? json({ error: { code: "internal", message: "Database is busy." } }, 500) : json({ items: runs });
      },
    });
    const user = userEvent.setup();
    renderDiff();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Database is busy.");
    await user.click(within(alert).getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("No changes")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("rejects a malformed diff payload instead of rendering it", async () => {
    stubApi({
      "/api/investigations/inv_2/diff": (url) => (url.searchParams.has("against") ? json({ addedNodes: "nope" }) : json({ items: runs })),
    });
    renderDiff();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent?.length).toBeGreaterThan(0);
    expect(screen.queryByRole("list", { name: "Change summary" })).toBeNull();
    await waitFor(() => expect(screen.queryByText("Loading comparison")).toBeNull());
  });

  it("pages long groups: 50 rows first, the rest on request", async () => {
    const many = Array.from({ length: 60 }, (_, i) => makeNode(`n${i}`, "domain", { label: `h${i}.acme.example` }));
    stubApi({
      "/api/investigations/inv_2/diff": (url) =>
        url.searchParams.has("against")
          ? json({ ...emptyDiff(), addedNodes: many, summary: { ...emptyDiff().summary, addedNodes: 60 } })
          : json({ items: runs }),
    });
    const user = userEvent.setup();
    renderDiff();
    const group = within(await screen.findByRole("region", { name: /Added nodes/ }));
    expect(group.getAllByRole("listitem")).toHaveLength(50);
    await user.click(group.getByRole("button", { name: "Show 10 more" }));
    expect(group.getAllByRole("listitem")).toHaveLength(60);
  });
});
