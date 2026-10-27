// @part E2E and ambient types (provenance header added in F1) | author: fixer-01
import { expect, test, type Page } from "@playwright/test";
import { waitForFinished } from "./helpers";

// Regenerates docs/screenshots/*.png. Skipped unless E2E_SCREENSHOTS=1 so routine runs do not touch tracked files:
//   E2E_SCREENSHOTS=1 npx playwright test screenshots
test.setTimeout(240_000);
test.skip(process.env.E2E_SCREENSHOTS !== "1", "set E2E_SCREENSHOTS=1 to regenerate docs/screenshots");

const VIEWPORTS = [
  { name: "desktop", width: 1440, height: 900 },
  { name: "mobile", width: 390, height: 844 },
] as const;

async function settle(page: Page): Promise<void> {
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
  await page.waitForTimeout(300);
}

for (const vp of VIEWPORTS) {
  test(`screenshots at ${vp.width}x${vp.height}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, deviceScaleFactor: 1, reducedMotion: "no-preference" });
    const page = await context.newPage();
    const shot = async (name: string) => { const t0 = Date.now(); await page.screenshot({ path: `docs/screenshots/${name}-${vp.name}.png` }); console.log(name, Date.now() - t0, "ms"); };

    await page.goto("/");
    await expect(page.getByRole("textbox", { name: /^Target:/ })).toBeVisible();
    await page.waitForTimeout(2500); // let the typewriter and ambient layers show
    await shot("landing");

    const input = page.getByRole("textbox", { name: /^Target:/ });
    await input.fill("acme-demo.example");
    await input.press("Enter");
    const dialog = page.getByRole("dialog");
    await expect(dialog).toBeVisible();
    await dialog.getByText("My own asset").click();
    await dialog.getByLabel(/Authorization reference/).fill("Registrant of acme-demo.example (bundled demo dataset)");
    await dialog.getByRole("checkbox", { name: /I am authorized/ }).check();
    await settle(page);
    await shot("scope-dialog");

    await dialog.getByRole("button", { name: "Authorize and start" }).click();
    await page.waitForURL(/\/investigations\/[^/]+$/);
    const id = new URL(page.url()).pathname.split("/").pop() ?? "";
    await waitForFinished(page, id);
    await page.waitForTimeout(3500); // layout settles
    await settle(page);
    await shot("graph");

    await page.keyboard.press("Control+k");
    const palette = page.getByRole("dialog", { name: "Command palette" });
    await expect(palette).toBeVisible();
    await palette.getByRole("combobox").fill("mail");
    await settle(page);
    await shot("palette");
    await palette.getByRole("option").filter({ hasText: /mail\.acme-demo\.example/ }).first().click();
    const drawer = page.getByRole("complementary", { name: "Node details" });
    await expect(drawer).toBeVisible();
    await page.waitForTimeout(1200);
    await settle(page);
    await shot("drawer");
    await context.close();
  });
}
