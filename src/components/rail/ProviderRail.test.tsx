// @vitest-environment jsdom
// @part I2 frontend integration | author: integrator-02
import "@/test-utils/dom";
import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Profiler } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { useGraphStore } from "@/lib/stores/graph-store";
import { makeNode, provider, seedStore } from "@/test-utils/fixtures";
import { ProviderRail } from "./ProviderRail";

const card = (id: string) => document.querySelector<HTMLElement>(`[data-provider="${id}"]`) as HTMLElement;

beforeEach(() => {
  seedStore({
    providers: [
      provider("doh", { status: "done", done: 4, total: 4, found: 12 }),
      provider("crtsh", { status: "running", done: 1, total: 4, found: 3 }),
      provider("urlscan", { status: "rate_limited", found: 0, lastError: "429 from upstream", retryable: true }),
      provider("github", { status: "failed", lastError: "boom", retryable: true }),
      provider("otx", { status: "failed", lastError: "needs a key", retryable: false }),
      provider("rdap"),
    ],
  });
});

describe("ProviderRail", () => {
  it("shows skeletons and a waiting label before any provider reports", () => {
    seedStore();
    render(<ProviderRail />);
    expect(screen.getByText("Waiting")).toBeTruthy();
    expect(screen.getByRole("list", { name: "Provider status" }).getAttribute("aria-busy")).toBe("true");
    expect(screen.queryAllByRole("heading", { level: 3 })).toHaveLength(0);
  });

  // @fix U-11 | author: fixer-01
  it("expands the local tools card into one row per tool, operable with the keyboard", async () => {
    seedStore({
      providers: [
        provider("localbin", {
          status: "done",
          found: 7,
          tools: [
            { id: "subfinder", label: "subfinder", state: "done", found: 5, durationMs: 12_345, duplicateRatio: 0.2 },
            { id: "amass", label: "OWASP Amass", state: "done", found: 6, durationMs: 130_000, duplicateRatio: 1, redundant: true },
            { id: "theharvester", label: "theHarvester", state: "failed", reason: "stopped at its time or size limit before printing any hostname" },
            { id: "spiderfoot", label: "SpiderFoot", state: "skipped", reason: "no virtualenv for SpiderFoot in the tools directory" },
          ],
        }),
      ],
    });
    const user = userEvent.setup();
    render(<ProviderRail />);
    const toggle = within(card("localbin")).getByRole("button", { name: /Local tools/ });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(within(card("localbin")).queryByText("subfinder")).toBeNull();
    expect(within(card("localbin")).getByText("2 of 4 tools done")).toBeTruthy();

    toggle.focus();
    await user.keyboard("{Enter}");
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    const list = within(card("localbin")).getByRole("list", { name: "Local tools details" });
    expect(toggle.getAttribute("aria-controls")).toBe(list.id);
    const rows = within(list).getAllByRole("listitem");
    expect(rows.map((r) => r.getAttribute("data-state"))).toEqual(["done", "done", "failed", "skipped"]);
    expect(within(rows[0] as HTMLElement).getByText("5 found")).toBeTruthy();
    expect(within(rows[0] as HTMLElement).getByText("12.3 s")).toBeTruthy();
    expect(within(rows[0] as HTMLElement).getByText("duplicateRatio 0.20")).toBeTruthy();
    expect(within(rows[1] as HTMLElement).getByText("mostly redundant (duplicateRatio 1.00)")).toBeTruthy();
    expect(within(rows[1] as HTMLElement).getByText("2 min 10 s")).toBeTruthy();
    expect(within(rows[2] as HTMLElement).getByText(/time or size limit/)).toBeTruthy();
    expect(within(rows[3] as HTMLElement).getByText(/no virtualenv/)).toBeTruthy();

    await user.keyboard(" ");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(within(card("localbin")).queryByRole("list", { name: "Local tools details" })).toBeNull();
  });

  it("has no toggle on providers without per-tool states", () => {
    render(<ProviderRail />);
    expect(within(card("doh")).queryByRole("button", { name: /DNS over HTTPS/ })).toBeNull();
  });

  // @fix U-12 | author: fixer-01
  it("draws lookups as a determinate bar, and a shimmer while the total is still unknown", () => {
    seedStore({
      providers: [
        provider("crtsh", { status: "running", done: 5, total: 8 }),
        provider("doh", { status: "running", done: 0, total: 0 }),
      ],
    });
    render(<ProviderRail />);
    const bar = within(card("crtsh")).getByRole("progressbar", { name: "crt.sh lookups" });
    expect(bar.getAttribute("aria-valuenow")).toBe("5");
    expect(bar.getAttribute("aria-valuemax")).toBe("8");
    const unknown = within(card("doh")).getByRole("progressbar", { name: "DNS over HTTPS lookups" });
    expect(unknown.getAttribute("aria-valuenow")).toBeNull();
    expect(unknown.querySelector(".progress-shimmer")).not.toBeNull();
  });

  it("shows elapsed time against the time budget for a running tool", async () => {
    const startedAt = new Date(Date.now() - 30_000).toISOString();
    seedStore({
      providers: [
        provider("localbin", {
          status: "running",
          tools: [
            { id: "amass", label: "OWASP Amass", state: "running", startedAt, budgetMs: 240_000 },
            { id: "subfinder", label: "subfinder", state: "done", found: 3, durationMs: 4000 },
          ],
        }),
      ],
    });
    const user = userEvent.setup();
    render(<ProviderRail />);
    await user.click(within(card("localbin")).getByRole("button", { name: /Local tools/ }));
    const bar = within(card("localbin")).getByRole("progressbar", { name: "OWASP Amass time used" });
    expect(Number(bar.getAttribute("aria-valuenow"))).toBeGreaterThanOrEqual(29_000);
    expect(bar.getAttribute("aria-valuemax")).toBe("240000");
    expect(within(card("localbin")).getByText(/of 4 min 0 s time budget/)).toBeTruthy();
    // finished tools have no bar
    expect(within(card("localbin")).queryByRole("progressbar", { name: "subfinder time used" })).toBeNull();
  });

  // @fix U-9 | author: fixer-01
  it("explains why a provider was skipped on its card", () => {
    seedStore({
      providers: [provider("localbin", { status: "skipped", lastError: "Skipped: no local tool was found in the tools directory (tools_bin) or on PATH", retryable: false })],
    });
    render(<ProviderRail />);
    expect(within(card("localbin")).getByText("Skipped")).toBeTruthy();
    expect(within(card("localbin")).getByText(/no local tool was found in the tools directory/)).toBeTruthy();
  });

  it("renders one card per provider with its status chip and found count, sorted by id", () => {
    render(<ProviderRail />);
    const headings = screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent);
    expect(headings).toEqual(["crt.sh", "DNS over HTTPS", "GitHub", "AlienVault OTX", "RDAP", "urlscan.io"]);
    expect(within(card("doh")).getByText("Done")).toBeTruthy();
    expect(within(card("crtsh")).getByText("Running")).toBeTruthy();
    expect(within(card("crtsh")).getByText("1 / 4 lookups")).toBeTruthy();
    expect(within(card("urlscan")).getByText("Rate limited")).toBeTruthy();
    expect(within(card("github")).getByText("Failed")).toBeTruthy();
    expect(within(card("rdap")).getByText("Queued")).toBeTruthy();
    expect(within(card("doh")).getByText("12")).toBeTruthy();
    expect(within(card("urlscan")).getByText("429 from upstream")).toBeTruthy();
    // doh done + github failed + otx failed = 3 settled of 6
    expect(screen.getByText("3/6 settled")).toBeTruthy();
  });

  it("offers retry only for retryable failed or rate-limited providers", () => {
    render(<ProviderRail />);
    expect(within(card("github")).getByRole("button", { name: "Retry GitHub" })).toBeTruthy();
    expect(within(card("urlscan")).getByRole("button", { name: "Retry urlscan.io" })).toBeTruthy();
    expect(within(card("otx")).queryByRole("button")).toBeNull(); // retryable: false
    expect(within(card("doh")).queryByRole("button")).toBeNull();
    expect(within(card("crtsh")).queryByRole("button")).toBeNull();
  });

  it("the retry button calls the store action with the provider id and is disabled while the request runs", async () => {
    let finish: () => void = () => undefined;
    const retryProvider = vi.fn(() => new Promise<void>((resolve) => (finish = resolve)));
    useGraphStore.setState({ retryProvider });
    const user = userEvent.setup();
    render(<ProviderRail />);

    const button = within(card("github")).getByRole("button", { name: "Retry GitHub" }) as HTMLButtonElement;
    await user.click(button);
    expect(retryProvider).toHaveBeenCalledExactlyOnceWith("github");
    expect(button.disabled).toBe(true);
    await act(async () => finish());
    expect(button.disabled).toBe(false);
  });

  it("tells the user when the retry could not be started", async () => {
    useGraphStore.setState({ retryProvider: vi.fn(() => Promise.reject(new Error("503"))) });
    const user = userEvent.setup();
    render(<ProviderRail />);
    await user.click(within(card("urlscan")).getByRole("button", { name: "Retry urlscan.io" }));
    expect((await within(card("urlscan")).findByRole("alert")).textContent).toBe("Retry could not be started.");
  });

  it("announces a real status transition once, and stays silent while a replay is shown", () => {
    render(<ProviderRail />);
    const status = () => screen.getAllByRole("status")[0] as HTMLElement;
    expect(status().textContent).toBe("");

    act(() => {
      useGraphStore.setState((s) => ({ providers: { ...s.providers, rdap: provider("rdap", { status: "done", found: 2 }) } }));
    });
    expect(status().textContent).toContain("RDAP");

    act(() => {
      useGraphStore.setState((s) => ({
        replayCursor: 3,
        providers: { ...s.providers, rdap: provider("rdap", { status: "failed", lastError: "x", retryable: true }) },
      }));
    });
    expect(status().textContent).not.toContain("failed");
  });
});

describe("ProviderRail render isolation", () => {
  it("does not re-render when nodes stream in, a node is hovered or selected, or filters change", () => {
    let commits = 0;
    render(
      <Profiler id="rail" onRender={() => (commits += 1)}>
        <ProviderRail />
      </Profiler>,
    );
    const baseline = commits;

    act(() => {
      useGraphStore.setState((s) => ({ nodes: { ...s.nodes, a: makeNode("a") } }));
      useGraphStore.setState((s) => ({ nodes: { ...s.nodes, b: makeNode("b") } }));
      useGraphStore.getState().hover("a");
      useGraphStore.getState().select("b");
      useGraphStore.getState().setFilters({ minConfidence: 0.5 });
      useGraphStore.setState((s) => ({ events: [...s.events] }));
    });
    expect(commits).toBe(baseline);

    act(() => {
      useGraphStore.setState((s) => ({ providers: { ...s.providers, crtsh: { ...s.providers.crtsh!, done: 2 } } }));
    });
    expect(commits).toBeGreaterThan(baseline);
  });
});
