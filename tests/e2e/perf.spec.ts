// @part E2E and ambient types (provenance header added in F1) | author: fixer-01
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { chromium, expect, test, type Page } from "@playwright/test";

/**
 * Performance measurements against the production build.
 *
 * - Landing: FCP, LCP, CLS and long tasks (three cold loads, median reported).
 * - Graph: the 5k-node snapshot (fixtures/perf/graph-5k.json) is served to the real page by intercepting the two API calls
 *   the client makes (`GET /api/investigations/:id` and its SSE stream). Nothing in the application knows about it, so no
 *   test-only code ships. Frame rate is sampled with requestAnimationFrame during idle, hover, pan and zoom.
 *
 * Headless Chromium has no GPU: WebGL runs on SwiftShader (software), so frame rates there are a floor, not what a desktop
 * GPU delivers. Run with PERF_HEADED=1 to launch a headed browser that uses the machine's GPU:
 *   PERF_HEADED=1 npx playwright test perf
 * Results are written to test-results/perf.json.
 */

const PERF_ID = "perf-5k-fixture";
const RESULTS = "test-results/perf.json";

interface Fixture {
  nodes: unknown[];
  edges: unknown[];
  evidence: unknown[];
}

async function readFixture(): Promise<Fixture> {
  return JSON.parse(await readFile("fixtures/perf/graph-5k.json", "utf8")) as Fixture;
}

async function record(section: string, values: Record<string, unknown>): Promise<void> {
  await mkdir("test-results", { recursive: true });
  let current: Record<string, unknown> = {};
  try {
    current = JSON.parse(await readFile(RESULTS, "utf8")) as Record<string, unknown>;
  } catch {
    // first write
  }
  current[section] = values;
  await writeFile(RESULTS, JSON.stringify(current, null, 2));
  console.log(`[perf] ${section}: ${JSON.stringify(values)}`);
}

const median = (xs: number[]): number => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)] ?? NaN;

async function mockPerfInvestigation(page: Page, fixture: Fixture): Promise<void> {
  const lastSeq = 0;
  const investigation = {
    id: PERF_ID,
    seed: "perf-5k.example",
    seedType: "domain",
    status: "finished",
    config: { maxDepth: 3, maxNodes: 20000, perWaveBudget: 200, demo: true },
    createdAt: "2026-06-01T12:00:00.000Z",
    finishedAt: "2026-06-01T12:00:30.000Z",
    nodeCount: fixture.nodes.length,
    edgeCount: fixture.edges.length,
    lastSeq,
  };
  const detail = JSON.stringify({ investigation, snapshot: { nodes: fixture.nodes, edges: fixture.edges, evidence: fixture.evidence } });
  await page.route(new RegExp(`/api/investigations/${PERF_ID}(\\?.*)?$`), (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: detail }),
  );
  const finished = {
    type: "investigation.finished",
    status: "finished",
    nodes: fixture.nodes.length,
    edges: fixture.edges.length,
    investigationId: PERF_ID,
    seq: lastSeq + 1,
    ts: "2026-06-01T12:00:30.000Z",
  };
  await page.route(new RegExp(`/api/investigations/${PERF_ID}/events(\\?.*)?$`), (route) =>
    route.fulfill({
      status: 200,
      headers: { "content-type": "text/event-stream", "cache-control": "no-store" },
      body: `id: ${lastSeq + 1}\ndata: ${JSON.stringify(finished)}\n\n`,
    }),
  );
}

test.describe("performance", () => {
  test.describe.configure({ mode: "serial" });

  test("landing page: FCP, LCP, CLS and long tasks", async ({ browser }) => {
    const runs: Array<{ fcp: number; lcp: number; cls: number; longTaskMs: number; ttfb: number }> = [];
    for (let i = 0; i < 3; i += 1) {
      const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const page = await context.newPage();
      await page.addInitScript(() => {
        const w = window as unknown as { __m: { cls: number; lcp: number; fcp: number; longTaskMs: number } };
        w.__m = { cls: 0, lcp: 0, fcp: 0, longTaskMs: 0 };
        new PerformanceObserver((list) => {
          for (const e of list.getEntries()) {
            const shift = e as PerformanceEntry & { hadRecentInput: boolean; value: number };
            if (!shift.hadRecentInput) w.__m.cls += shift.value;
          }
        }).observe({ type: "layout-shift", buffered: true });
        new PerformanceObserver((list) => {
          const last = list.getEntries().at(-1);
          if (last) w.__m.lcp = last.startTime;
        }).observe({ type: "largest-contentful-paint", buffered: true });
        new PerformanceObserver((list) => {
          for (const e of list.getEntries()) if (e.name === "first-contentful-paint") w.__m.fcp = e.startTime;
        }).observe({ type: "paint", buffered: true });
        new PerformanceObserver((list) => {
          for (const e of list.getEntries()) w.__m.longTaskMs += e.duration;
        }).observe({ type: "longtask", buffered: true });
      });
      await page.goto("/", { waitUntil: "load" });
      await expect(page.getByRole("textbox", { name: /^Target:/ })).toBeVisible();
      await page.waitForTimeout(3000); // typewriter, health query and ambient layers all settle; late shifts would show here
      const m = await page.evaluate(() => (window as unknown as { __m: { cls: number; lcp: number; fcp: number; longTaskMs: number } }).__m);
      const ttfb = await page.evaluate(() => (performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming).responseStart);
      runs.push({ ...m, ttfb });
      await context.close();
    }
    const summary = {
      runs,
      fcpMs: Math.round(median(runs.map((r) => r.fcp))),
      lcpMs: Math.round(median(runs.map((r) => r.lcp))),
      cls: Number(median(runs.map((r) => r.cls)).toFixed(4)),
      longTaskMs: Math.round(median(runs.map((r) => r.longTaskMs))),
      ttfbMs: Math.round(median(runs.map((r) => r.ttfb))),
    };
    await record("landing", summary);
    expect(summary.cls).toBeLessThan(0.1); // "good" Core Web Vitals threshold; target is about 0
    expect(summary.fcpMs).toBeGreaterThan(0);
    expect(summary.lcpMs).toBeLessThan(4000); // generous for a CI runner; the 1.5 s target is reported, not gated
  });

  test("5k-node graph: load time and interaction frame rate", async () => {
    test.skip(!!process.env.CI, "a measurement: CI runners render WebGL in software and exceed the time limit");
    test.setTimeout(300_000);
    const headed = process.env.PERF_HEADED === "1";
    const baseURL = test.info().project.use.baseURL ?? "http://localhost:3100";
    const browser = await chromium.launch({
      headless: !headed,
      args: headed ? [] : ["--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader", "--ignore-gpu-blocklist"],
    });
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, baseURL });
    const page = await context.newPage();
    const fixture = await readFixture();
    expect(fixture.nodes.length).toBe(5000);
    await mockPerfInvestigation(page, fixture);
    const consoleErrors: string[] = [];
    const glWarnings = new Set<string>();
    page.on("console", (m) => {
      if (m.type() === "error") consoleErrors.push(m.text());
      if (m.type() === "warning" && m.text().includes("GL_")) glWarnings.add(m.text().replace(/\[\.WebGL-[0-9a-fx]+\]\s*/, ""));
    });
    await page.addInitScript(() => {
      const w = window as unknown as { __long: number[]; __cls: number };
      w.__long = [];
      w.__cls = 0;
      new PerformanceObserver((list) => {
        for (const e of list.getEntries()) w.__long.push(e.duration);
      }).observe({ type: "longtask", buffered: true });
      new PerformanceObserver((list) => {
        for (const e of list.getEntries()) {
          const s = e as PerformanceEntry & { hadRecentInput: boolean; value: number };
          if (!s.hadRecentInput) w.__cls += s.value;
        }
      }).observe({ type: "layout-shift", buffered: true });
    });

    const t0 = Date.now();
    await page.goto(`/investigations/${PERF_ID}`);
    const canvas = page.locator("[aria-label='Infrastructure graph'] canvas").first();
    await expect(canvas).toBeVisible({ timeout: 60_000 });
    await expect(page.getByRole("main").getByText(/^5000 nodes · \d+ links/)).toBeVisible({ timeout: 120_000 });
    const loadMs = Date.now() - t0;

    const box = await page.locator("[aria-label='Infrastructure graph']").boundingBox();
    expect(box).not.toBeNull();
    if (!box) return;
    const cx = box.x + box.width / 2;
    const cy = box.y + box.height / 2;

    const sample = async (name: string, action: () => Promise<void>) => {
      await page.evaluate(() => {
        const w = window as unknown as { __frames: number[]; __run: boolean };
        w.__frames = [];
        w.__run = true;
        let last = performance.now();
        const tick = (now: number) => {
          w.__frames.push(now - last);
          last = now;
          if (w.__run) requestAnimationFrame(tick);
        };
        requestAnimationFrame(tick);
      });
      await action();
      const frames = await page.evaluate(() => {
        const w = window as unknown as { __frames: number[]; __run: boolean };
        w.__run = false;
        return w.__frames.slice(1);
      });
      const sorted = [...frames].sort((a, b) => a - b);
      const total = frames.reduce((a, b) => a + b, 0);
      return {
        name,
        frames: frames.length,
        avgFps: Number(((frames.length / Math.max(total, 1)) * 1000).toFixed(1)),
        medianFrameMs: Number((sorted[Math.floor(sorted.length / 2)] ?? 0).toFixed(1)),
        p95FrameMs: Number((sorted[Math.floor(sorted.length * 0.95)] ?? 0).toFixed(1)),
        maxFrameMs: Number((sorted.at(-1) ?? 0).toFixed(1)),
        over33ms: frames.filter((f) => f > 33.4).length,
      };
    };

    const runInteractions = async (label: string) => {
      const idle = await sample(`${label} idle`, () => page.waitForTimeout(2000));
      const hover = await sample(`${label} hover sweep`, async () => {
        for (let pass = 0; pass < 3; pass += 1) {
          for (let i = 0; i <= 40; i += 1) {
            await page.mouse.move(box.x + 40 + ((box.width - 80) * i) / 40, box.y + 60 + ((box.height - 120) * ((i * 7 + pass * 13) % 41)) / 40);
          }
        }
      });
      const pan = await sample(`${label} pan (drag)`, async () => {
        await page.mouse.move(cx, cy);
        await page.mouse.down();
        for (let i = 1; i <= 60; i += 1) await page.mouse.move(cx + i * 4, cy + Math.sin(i / 6) * 60);
        for (let i = 60; i >= 0; i -= 1) await page.mouse.move(cx + i * 4, cy + Math.sin(i / 6) * 60);
        await page.mouse.up();
      });
      const zoom = await sample(`${label} zoom (wheel)`, async () => {
        await page.mouse.move(cx, cy);
        for (let i = 0; i < 12; i += 1) {
          await page.mouse.wheel(0, -240);
          await page.waitForTimeout(60);
        }
        for (let i = 0; i < 12; i += 1) {
          await page.mouse.wheel(0, 240);
          await page.waitForTimeout(60);
        }
      });
      return { idle, hover, pan, zoom };
    };

    // Phase 1: while the force layout is still iterating (worst case, right after load).
    const arrangingAtLoad = (await page.getByText(/arranging/i).count()) > 0;
    const whileArranging = await runInteractions("arranging");
    // Phase 2: once the layout has settled (if it does within the budget).
    const t1 = Date.now();
    const layoutSettled = await page
      .getByText(/arranging/i)
      .waitFor({ state: "detached", timeout: 90_000 })
      .then(() => true)
      .catch(() => false);
    const layoutSettleWaitMs = Date.now() - t1;
    const afterSettle = await runInteractions("settled");

    const extras = await page.evaluate(() => {
      const w = window as unknown as { __long: number[]; __cls: number };
      const heap = (performance as unknown as { memory?: { usedJSHeapSize: number } }).memory?.usedJSHeapSize ?? 0;
      return { longTasks: w.__long.length, maxLongTaskMs: Math.round(Math.max(0, ...w.__long)), cls: Number(w.__cls.toFixed(4)), heapMb: Math.round(heap / 1048576) };
    });
    const renderer = await page.evaluate(() => {
      const c = document.createElement("canvas").getContext("webgl2") ?? document.createElement("canvas").getContext("webgl");
      const ext = c?.getExtension("WEBGL_debug_renderer_info");
      return ext && c ? String(c.getParameter(ext.UNMASKED_RENDERER_WEBGL)) : "unknown";
    });
    await record("graph5k", {
      mode: headed ? "headed (GPU)" : "headless (SwiftShader)",
      renderer,
      loadToFirstRenderMs: loadMs,
      arrangingAtLoad,
      layoutSettled,
      layoutSettleWaitMs,
      whileArranging,
      afterSettle,
      glWarnings: [...glWarnings],
      ...extras,
    });
    expect(consoleErrors).toEqual([]);
    expect(whileArranging.idle.frames).toBeGreaterThan(0);
    await browser.close();
  });
});
