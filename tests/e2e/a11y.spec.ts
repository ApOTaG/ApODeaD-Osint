// @part E2E and ambient types (provenance header added in F1) | author: fixer-01
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { collectCsp, startInvestigation, waitForFinished, watchPage } from "./helpers";

/** Serious and critical violations fail the test; the rest are attached to the report for review. */
async function scan(page: Page, label: string, include?: string): Promise<void> {
  // Entrance animations fade text in; axe would measure the contrast of a half-transparent frame.
  await page.evaluate(() =>
    Promise.race([
      Promise.all(
        document
          .getAnimations()
          .filter((a) => a.playState === "running" && Number(a.effect?.getComputedTiming().endTime ?? Infinity) < 3000)
          .map((a) => a.finished.catch(() => undefined)),
      ),
      new Promise((resolve) => setTimeout(resolve, 2000)),
    ]),
  );
  let builder = new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]);
  if (include) builder = builder.include(include);
  const { violations } = await builder.analyze();
  const blocking = violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  const summary = blocking.map((v) => `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`);
  expect(summary, `${label}: serious/critical axe violations`).toEqual([]);
}

test.describe("accessibility (axe-core, production build)", () => {
  test("landing page and scope dialog have no serious or critical violations", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("textbox", { name: /^Target:/ })).toBeVisible();
    await scan(page, "landing");

    const input = page.getByRole("textbox", { name: /^Target:/ });
    await input.fill("Jane Doe");
    await expect(page.locator("#seed-status")).toContainText("not allowed");
    await scan(page, "landing with refusal");

    await input.fill("acme-demo.example");
    await input.press("Enter");
    await expect(page.getByRole("dialog")).toBeVisible();
    await scan(page, "scope dialog");
  });

  test("investigation page, drawer, palette and diff page have no serious or critical violations", async ({ page }) => {
    const watch = await watchPage(page);
    const id = await startInvestigation(page);
    await waitForFinished(page, id);
    await expect(page.getByText("Finished", { exact: true }).first()).toBeVisible();
    await page.waitForTimeout(1500); // let the layout settle and the entrance animations end
    await scan(page, "investigation");

    await page.keyboard.press("Control+k");
    const palette = page.getByRole("dialog", { name: "Command palette" });
    await expect(palette).toBeVisible();
    await scan(page, "palette");
    await palette.getByRole("combobox").fill("mail.acme-demo.example");
    await palette.getByRole("option", { name: /mail\.acme-demo\.example/ }).first().click();
    const drawer = page.getByRole("complementary", { name: "Node details" });
    await expect(drawer).toBeVisible();
    await page.waitForTimeout(600);
    await scan(page, "node drawer");
    await drawer.getByRole("button", { name: "Close details" }).click();

    await page.getByRole("button", { name: /^Export/ }).click();
    await expect(page.getByRole("menu")).toBeVisible();
    await scan(page, "export menu");
    await page.keyboard.press("Escape");

    await page.goto(`/investigations/${id}/diff`);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await scan(page, "diff page");

    await page.goto("/nope");
    await scan(page, "404 page");

    await collectCsp(page, watch);
    expect(watch.cspViolations).toEqual([]);
  });

  test("prefers-reduced-motion: ambient animation stops and the page stays usable", async ({ browser }) => {
    const context = await browser.newContext({ reducedMotion: "reduce", viewport: { width: 1440, height: 900 }, acceptDownloads: true });
    const page = await context.newPage();
    const watch = await watchPage(page);
    await page.goto("/");
    const input = page.getByRole("textbox", { name: /^Target:/ });
    await expect(input).toBeVisible();

    // No running CSS animation or transition on the landing page, and the typewriter shows the static first example.
    const running = await page.evaluate(() =>
      document
        .getAnimations()
        .filter((a) => a.playState === "running" && (a.effect?.getComputedTiming().iterations ?? 1) === Infinity)
        .map((a) => (a as CSSAnimation).animationName ?? a.constructor.name),
    );
    expect(running).toEqual([]);
    const reduced = await page.evaluate(() => matchMedia("(prefers-reduced-motion: reduce)").matches);
    expect(reduced).toBe(true);

    const id = await startInvestigation(page);
    await waitForFinished(page, id);
    await expect(page.getByText("Finished", { exact: true }).first()).toBeVisible();
    await page.keyboard.press("Control+k");
    await expect(page.getByRole("dialog", { name: "Command palette" })).toBeVisible();
    await page.keyboard.press("Escape");
    const infinite = await page.evaluate(() =>
      document
        .getAnimations()
        .filter((a) => a.playState === "running" && (a.effect?.getComputedTiming().iterations ?? 1) === Infinity)
        .map((a) => (a as CSSAnimation).animationName ?? "?"),
    );
    // A finished run has no looping animation left except possibly the (hidden) spinner of an idle control.
    expect(infinite.filter((n) => !/spin/i.test(n))).toEqual([]);
    await collectCsp(page, watch);
    expect(watch.cspViolations).toEqual([]);
    expect(watch.consoleErrors).toEqual([]);
    await context.close();
  });
});
