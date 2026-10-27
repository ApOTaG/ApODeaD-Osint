// @part E2E and ambient types (provenance header added in F1) | author: fixer-01
import { readFile } from "node:fs/promises";
import { expect, test, type Download, type Page } from "@playwright/test";
import { collectCsp, DEMO_SEED, SCOPE_STATEMENT, startInvestigation, waitForFinished, watchPage } from "./helpers";

async function readDownload(download: Download): Promise<string> {
  const path = await download.path();
  return readFile(path, "utf8");
}

async function exportAs(page: Page, item: string | RegExp): Promise<Download> {
  await page.getByRole("button", { name: /^Export/ }).click();
  const download = page.waitForEvent("download");
  await page.getByRole("menuitem", { name: item }).click();
  return download;
}

test.describe("investigation (demo mode, production build)", () => {
  test.describe.configure({ mode: "serial" });

  let id = "";
  let page: Page;
  let watch: Awaited<ReturnType<typeof watchPage>>;

  test.beforeAll(async ({ browser }) => {
    page = await browser.newPage({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
    watch = await watchPage(page);
    id = await startInvestigation(page);
  });

  test.afterAll(async () => {
    await page.close();
  });

  test("redirects to /investigations/[id]; provider rail progresses and settles", async () => {
    expect(id).toMatch(/^[A-Za-z0-9_-]{8,128}$/);
    await expect(page).toHaveTitle(/acme-demo\.example/);
    const rail = page.getByRole("list", { name: "Provider status" });
    await expect(rail.getByRole("listitem").first()).toBeVisible();
    // Every card shows a status and a progress ring.
    await expect(rail.getByRole("progressbar").first()).toBeVisible();
    await waitForFinished(page, id);
    await expect(page.getByText("Finished", { exact: true }).first()).toBeVisible();
    // A finished run leaves no provider "Running" (regression: the final progress event arrives after the last finished event).
    await expect(rail.getByText("Running", { exact: true })).toHaveCount(0);
    await expect(rail.getByText("Done", { exact: true }).first()).toBeVisible();
  });

  test("WebGL canvas renders and the graph has more than 100 nodes", async () => {
    const canvas = page.locator("[aria-label='Infrastructure graph'] canvas").first();
    await expect(canvas).toBeVisible();
    const size = await canvas.evaluate((c: HTMLCanvasElement) => ({ w: c.width, h: c.height }));
    expect(size.w).toBeGreaterThan(100);
    expect(size.h).toBeGreaterThan(100);
    const summary = page.getByText(/\d+ nodes · \d+ links/).first();
    await expect(summary).toBeVisible();
    const text = (await summary.textContent()) ?? "";
    const nodes = Number(/(\d+) nodes/.exec(text)?.[1] ?? 0);
    expect(nodes).toBeGreaterThan(100);
    // The WebGL layer did not fail over to the node table.
    await expect(page.getByRole("alert").filter({ hasText: /WebGL|graph/i })).toHaveCount(0);
  });

  test("palette: Ctrl+K opens, search jumps to a node and the drawer opens", async () => {
    await page.keyboard.press("Control+k");
    const dialog = page.getByRole("dialog", { name: "Command palette" });
    await expect(dialog).toBeVisible();
    await dialog.getByRole("combobox").fill("mail.acme-demo.example");
    const option = dialog.getByRole("option", { name: /mail\.acme-demo\.example/ }).first();
    await expect(option).toBeVisible();
    await option.click();
    await expect(dialog).toHaveCount(0);
    const drawer = page.getByRole("complementary", { name: "Node details" });
    await expect(drawer).toBeVisible();
    await expect(drawer.getByRole("heading").first()).toContainText("mail.acme-demo.example");
    await expect(drawer.getByRole("meter", { name: "Confidence" })).toBeVisible();
    // Evidence is fetched lazily; the section settles without an error alert.
    await expect(drawer.getByRole("alert")).toHaveCount(0);
    await drawer.getByRole("button", { name: "Close details" }).click();
    await expect(drawer).toHaveCount(0);

    // Reopens through the top bar button too, and Escape closes it.
    await page.getByRole("button", { name: /^Search/ }).click();
    await expect(dialog).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
  });

  test("timeline scrub changes the visible node count; Live restores the full graph", async () => {
    const slider = page.getByRole("slider", { name: "Replay position" });
    const readNodes = async () => Number(/(\d+) nodes/.exec((await slider.getAttribute("aria-valuetext")) ?? "")?.[1] ?? -1);
    const full = await readNodes();
    expect(full).toBeGreaterThan(100);
    await slider.focus();
    await page.keyboard.press("Home");
    await expect.poll(readNodes, { timeout: 10_000 }).toBeLessThan(full);
    const early = await readNodes();
    // The graph overlay follows the cursor (the top bar keeps showing the totals).
    await expect(page.getByText(new RegExp(`^${early} nodes · \\d+ links$`)).first()).toBeVisible();
    await page.getByRole("button", { name: "Live" }).click();
    await expect.poll(readNodes, { timeout: 10_000 }).toBe(full);
    await expect(page.getByText(new RegExp(`^${full} nodes · \\d+ links$`)).first()).toBeVisible();
    expect(early).toBeLessThan(full);
  });

  test("export menu downloads JSON, CSV, GraphML and reports with correct content", async () => {
    const json = JSON.parse(await readDownload(await exportAs(page, /^JSON/))) as {
      schemaVersion: number;
      snapshot: { nodes: unknown[]; edges: unknown[]; evidence: unknown[] };
    };
    expect(json.snapshot.nodes.length).toBeGreaterThan(100);
    expect(json.snapshot.edges.length).toBeGreaterThan(100);
    expect(json.snapshot.evidence.length).toBeGreaterThan(0);

    const nodesCsv = await readDownload(await exportAs(page, /CSV - nodes/));
    expect(nodesCsv.split("\n")[0]).toMatch(/id/i);
    expect(nodesCsv.split("\n").length).toBeGreaterThan(100);
    expect(nodesCsv).toContain("acme-demo.example");

    const edgesCsv = await readDownload(await exportAs(page, /CSV - edges/));
    expect(edgesCsv.split("\n")[0]).toMatch(/source/i);

    const graphml = await readDownload(await exportAs(page, /GraphML/));
    expect(graphml).toContain("<graphml");
    expect(graphml).toContain("<node ");
    expect(graphml).toContain("<edge ");

    const md = await readDownload(await exportAs(page, /Report \(Markdown\)/));
    expect(md).toMatch(/^# /m);
    expect(md).toContain("acme-demo.example");
    // Demo data is judged at the dataset reference date, not the wall clock.
    expect(md).toContain("Certificate expires in 18 days");
    expect(md).toContain("Certificate expired 12 days ago");

    const htmlDownload = await exportAs(page, /Report \(HTML\)/);
    expect(htmlDownload.suggestedFilename()).toMatch(/\.html$/);
    const html = await readDownload(htmlDownload);
    expect(html.toLowerCase()).toContain("<html");
    expect(html.toLowerCase()).not.toContain("<script");
    expect(html).toContain("acme-demo.example");

    const svg = await readDownload(await exportAs(page, /SVG snapshot/));
    expect(svg).toContain("<svg");
    expect(svg.toLowerCase()).not.toContain("<script");

    const pngDownload = await exportAs(page, /PNG snapshot/);
    const png = await readFile(await pngDownload.path());
    expect(png.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
  });

  test("diff page compares two runs of the same seed", async () => {
    // A second run of the same seed so there is something to compare against.
    const res = await page.request.post("/api/investigations", {
      data: { seed: DEMO_SEED, scope: { basis: "own_asset", statement: SCOPE_STATEMENT, confirmed: true }, config: { demo: true } },
    });
    expect(res.status()).toBe(201);
    const second = ((await res.json()) as { id: string }).id;
    await waitForFinished(page, second);

    await page.goto(`/investigations/${second}`);
    await page.getByRole("button", { name: /^Export/ }).click();
    await page.getByRole("menuitem", { name: /Compare with earlier run/ }).click();
    await page.waitForURL(/\/diff$/);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    const select = page.getByLabel(/Compare with an earlier run/);
    await expect(select).toBeEnabled();
    // Identical demo runs: the page says so instead of listing changes.
    await expect(page.getByText("No changes", { exact: true })).toBeVisible();
    await expect(page.getByText("Both runs found the same assets and relationships.")).toBeVisible();
    await expect(page.getByRole("link", { name: /Summary \(Markdown\)/ })).toBeVisible();
  });

  test("no console errors, page errors or CSP violations during the whole flow", async () => {
    await collectCsp(page, watch);
    expect(watch.cspViolations).toEqual([]);
    expect(watch.pageErrors).toEqual([]);
    expect(watch.consoleErrors).toEqual([]);
  });
});
