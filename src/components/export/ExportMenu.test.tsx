// @vitest-environment jsdom
// @part I2 frontend integration | author: integrator-02
import "@/test-utils/dom";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ExportMenu } from "./ExportMenu";

const exportGraphPng = vi.fn<() => Promise<Blob>>();
const exportGraphSvg = vi.fn<() => string>();
vi.mock("@/components/graph/snapshot", () => ({
  exportGraphPng: () => exportGraphPng(),
  exportGraphSvg: () => exportGraphSvg(),
}));

const trigger = () => document.querySelector<HTMLButtonElement>('button[aria-haspopup="menu"]') as HTMLButtonElement;
const menu = () => document.querySelector<HTMLElement>('[role="menu"]') as HTMLElement;
const items = () => within(menu()).getAllByRole("menuitem", { hidden: true });
const item = (name: RegExp | string) => within(menu()).getByRole("menuitem", { name });

type User = ReturnType<typeof userEvent.setup>;
const user = (): User => userEvent.setup();

/** jsdom cannot navigate: swallow anchor activation but keep a record of it. */
const clicked: HTMLAnchorElement[] = [];
const onClick = (e: MouseEvent) => {
  const a = (e.target as Element).closest("a");
  if (a) {
    clicked.push(a);
    e.preventDefault();
  }
};

beforeEach(() => {
  clicked.length = 0;
  document.addEventListener("click", onClick);
  exportGraphPng.mockReset();
  exportGraphSvg.mockReset();
});
afterEach(() => {
  document.removeEventListener("click", onClick);
  vi.restoreAllMocks();
});

describe("ExportMenu", () => {
  it("is a closed menu button until activated", () => {
    render(<ExportMenu investigationId="inv_1" />);
    expect(trigger().getAttribute("aria-haspopup")).toBe("menu");
    expect(trigger().getAttribute("aria-expanded")).toBe("false");
    expect(menu().hidden).toBe(true);
  });

  it("opens on click with focus on the first item and lists every export", async () => {
    const u = user();
    render(<ExportMenu investigationId="inv_1" />);
    await u.click(trigger());
    expect(trigger().getAttribute("aria-expanded")).toBe("true");
    expect(menu().hidden).toBe(false);
    expect(document.activeElement).toBe(items()[0]);
    expect(items().map((i) => within(i).getAllByText(/./)[0]?.textContent)).toEqual([
      "JSON",
      "CSV - nodes",
      "CSV - edges",
      "GraphML",
      "PNG snapshot",
      "SVG snapshot",
      "Report (Markdown)",
      "Report (HTML)",
      "Compare with earlier run",
    ]);
  });

  it("points every download at the matching API URL for this investigation (id is URL-encoded)", async () => {
    const u = user();
    render(<ExportMenu investigationId="inv 1/x" />);
    await u.click(trigger());
    const hrefs = items()
      .map((i) => i.getAttribute("href"))
      .filter((h): h is string => h !== null);
    expect(hrefs).toEqual([
      "/api/investigations/inv%201%2Fx/export?format=json",
      "/api/investigations/inv%201%2Fx/export?format=nodes.csv",
      "/api/investigations/inv%201%2Fx/export?format=edges.csv",
      "/api/investigations/inv%201%2Fx/export?format=graphml",
      "/api/investigations/inv%201%2Fx/report?format=md",
      "/api/investigations/inv%201%2Fx/report?format=html",
      "/investigations/inv%201%2Fx/diff",
    ]);
    for (const a of items().filter((i) => i.getAttribute("href")?.startsWith("/api/"))) {
      expect(a.hasAttribute("download")).toBe(true);
    }
  });

  it("activating a download item closes the menu and returns focus to the trigger", async () => {
    const u = user();
    render(<ExportMenu investigationId="inv_1" />);
    await u.click(trigger());
    await u.click(item(/^JSON/));
    expect(clicked.map((a) => a.getAttribute("href"))).toEqual(["/api/investigations/inv_1/export?format=json"]);
    expect(trigger().getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(trigger());
  });

  it("opens with ArrowDown on the first item and ArrowUp on the last", async () => {
    const u = user();
    render(<ExportMenu investigationId="inv_1" />);
    trigger().focus();
    await u.keyboard("{ArrowDown}");
    expect(document.activeElement).toBe(items()[0]);
    await u.keyboard("{Escape}");
    expect(document.activeElement).toBe(trigger());
    await u.keyboard("{ArrowUp}");
    expect(document.activeElement).toBe(items()[8]);
  });

  it("moves with the arrow keys, wraps around, and supports Home, End and type-ahead", async () => {
    const u = user();
    render(<ExportMenu investigationId="inv_1" />);
    await u.click(trigger());
    await u.keyboard("{ArrowDown}{ArrowDown}");
    expect(document.activeElement).toBe(items()[2]);
    await u.keyboard("{End}");
    expect(document.activeElement).toBe(items()[8]);
    await u.keyboard("{ArrowDown}");
    expect(document.activeElement).toBe(items()[0]); // wraps
    await u.keyboard("{ArrowUp}");
    expect(document.activeElement).toBe(items()[8]);
    await u.keyboard("{Home}");
    expect(document.activeElement).toBe(items()[0]);
    await u.keyboard("g");
    expect(document.activeElement).toBe(items()[3]); // GraphML
    await u.keyboard("r");
    expect(document.activeElement).toBe(items()[6]); // Report (Markdown)
    await u.keyboard("r");
    expect(document.activeElement).toBe(items()[7]); // next label starting with r
  });

  it("Space activates a link item like Enter", async () => {
    const u = user();
    render(<ExportMenu investigationId="inv_1" />);
    await u.click(trigger());
    await u.keyboard("{ArrowDown}{ArrowDown}");
    await u.keyboard(" ");
    expect(clicked.map((a) => a.getAttribute("href"))).toEqual(["/api/investigations/inv_1/export?format=edges.csv"]);
    expect(menu().hidden).toBe(true);
  });

  it("Escape closes and keeps the event from reaching page-level handlers; Tab closes and keeps focus on the trigger", async () => {
    const u = user();
    const pageHandler = vi.fn();
    window.addEventListener("keydown", pageHandler);
    render(<ExportMenu investigationId="inv_1" />);
    await u.click(trigger());
    pageHandler.mockClear();
    fireEvent.keyDown(document.activeElement as Element, { key: "Escape" });
    expect(menu().hidden).toBe(true);
    expect(document.activeElement).toBe(trigger());
    expect(pageHandler).not.toHaveBeenCalled();

    await u.click(trigger());
    await u.tab();
    expect(menu().hidden).toBe(true);
    expect(document.activeElement).toBe(trigger());
    window.removeEventListener("keydown", pageHandler);
  });

  it("closes on a press outside, not on a press inside", async () => {
    const u = user();
    render(
      <>
        <ExportMenu investigationId="inv_1" />
        <button>elsewhere</button>
      </>,
    );
    await u.click(trigger());
    fireEvent.pointerDown(menu());
    expect(menu().hidden).toBe(false);
    fireEvent.pointerDown(screen.getByRole("button", { name: "elsewhere" }));
    expect(menu().hidden).toBe(true);
  });

  it("the trigger toggles the menu", async () => {
    const u = user();
    render(<ExportMenu investigationId="inv_1" />);
    await u.click(trigger());
    await u.click(trigger());
    expect(menu().hidden).toBe(true);
  });
});

describe("ExportMenu graph snapshots", () => {
  let created: Blob[];
  beforeEach(() => {
    created = [];
    vi.stubGlobal("URL", Object.assign(URL, {
      createObjectURL: (b: Blob) => {
        created.push(b);
        return "blob:fake";
      },
      revokeObjectURL: () => undefined,
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it("PNG: builds the snapshot, downloads it under a stable file name and restores the trigger", async () => {
    exportGraphPng.mockResolvedValue(new Blob(["png"], { type: "image/png" }));
    const u = user();
    render(<ExportMenu investigationId="inv_abcdefghijklmnop" />);
    await u.click(trigger());
    await u.click(item(/^PNG snapshot/));
    await waitFor(() => expect(clicked).toHaveLength(1));
    expect(clicked[0]?.download).toBe("apodead-inv_abcdefgh-graph.png");
    expect(clicked[0]?.getAttribute("href")).toBe("blob:fake");
    expect(created[0]?.type).toBe("image/png");
    await waitFor(() => expect(trigger().getAttribute("aria-busy")).toBe("false"));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("SVG: wraps the markup in an image/svg+xml blob", async () => {
    exportGraphSvg.mockReturnValue("<svg xmlns='http://www.w3.org/2000/svg'/>");
    const u = user();
    render(<ExportMenu investigationId="inv_1" />);
    await u.click(trigger());
    await u.click(item(/^SVG snapshot/));
    await waitFor(() => expect(clicked).toHaveLength(1));
    expect(clicked[0]?.download).toBe("apodead-inv_1-graph.svg");
    expect(created[0]?.type).toBe("image/svg+xml");
  });

  it("shows busy state while preparing and disables the other graph item", async () => {
    let finish: (b: Blob) => void = () => undefined;
    exportGraphPng.mockReturnValue(new Promise<Blob>((resolve) => (finish = resolve)));
    const u = user();
    render(<ExportMenu investigationId="inv_1" />);
    await u.click(trigger());
    await u.click(item(/^PNG snapshot/));
    expect(trigger().getAttribute("aria-busy")).toBe("true");
    expect(within(trigger()).getByText("Preparing PNG...")).toBeTruthy();
    expect((within(menu()).getByRole("menuitem", { name: /^SVG snapshot/, hidden: true }) as HTMLButtonElement).disabled).toBe(true); // menu is closed meanwhile
    await act(async () => finish(new Blob(["x"])));
    await waitFor(() => expect(trigger().getAttribute("aria-busy")).toBe("false"));
  });

  it("reports a failed snapshot in an alert that can be dismissed", async () => {
    exportGraphPng.mockRejectedValue(new Error("no canvas"));
    const u = user();
    render(<ExportMenu investigationId="inv_1" />);
    await u.click(trigger());
    await u.click(item(/^PNG snapshot/));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not create the PNG snapshot.");
    expect(clicked).toHaveLength(0);
    await u.click(within(alert).getByRole("button", { name: "Dismiss error" }));
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
