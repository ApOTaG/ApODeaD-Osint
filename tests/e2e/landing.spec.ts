// @part E2E and ambient types (provenance header added in F1) | author: fixer-01
import { expect, test } from "@playwright/test";
import { collectCsp, SCOPE_STATEMENT, watchPage } from "./helpers";

test.describe("landing", () => {
  test("renders the command line, detects seed types and refuses individuals", async ({ page }) => {
    const watch = await watchPage(page);
    await page.goto("/");
    await expect(page).toHaveTitle(/ApODeaD Osint/);
    await expect(page.getByRole("main")).toBeVisible();
    const input = page.getByRole("textbox", { name: /^Target:/ });
    await expect(input).toBeVisible();

    // Demo mode is announced by the server-driven notice.
    await expect(page.getByText("Demo mode", { exact: false }).first()).toBeVisible();

    const chip = page.locator("#seed-status");
    const cases: Array<[string, RegExp]> = [
      ["acme-demo.example", /Domain/],
      ["203.0.113.0/24", /CIDR range/],
      ["AS64496", /ASN/],
      ["Acme Corp Ltd", /Organization/],
    ];
    for (const [value, expected] of cases) {
      await input.fill(value);
      await expect(chip).toContainText(expected);
    }

    // Individuals are refused with the same wording the server uses.
    await input.fill("jane.doe@example.com");
    await expect(chip).toContainText("Email address - not allowed");
    await expect(chip).toContainText("no individuals");
    await input.press("Enter");
    await expect(page.getByRole("dialog")).toHaveCount(0);

    await input.fill("Jane Doe");
    await expect(chip).toContainText("Person name - not allowed");
    await expect(chip).toContainText("no individuals");
    await input.press("Enter");
    await expect(page.getByRole("dialog")).toHaveCount(0);

    for (const [bad, text] of [
      ["10.0.0.1", /Private, loopback and reserved/],
      ["localhost", /Add a legal suffix|Private|not/i],
    ] as const) {
      await input.fill(bad);
      await input.press("Enter");
      await expect(chip).toContainText(text);
      await expect(page.getByRole("dialog")).toHaveCount(0);
    }

    await collectCsp(page, watch);
    expect(watch.cspViolations).toEqual([]);
    expect(watch.consoleErrors).toEqual([]);
    expect(watch.pageErrors).toEqual([]);
  });

  test("scope dialog is a fixed centred modal gated on basis, reference and consent", async ({ page }) => {
    const watch = await watchPage(page);
    await page.goto("/");
    const input = page.getByRole("textbox", { name: /^Target:/ });
    await input.fill("acme-demo.example");
    await input.press("Enter");

    const dialog = page.getByRole("dialog");
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("heading", { name: "Confirm scope" })).toBeFocused();

    // Real modal: position fixed, centred in the viewport, overlay covers the viewport, scroll locked.
    const info = await dialog.evaluate((el) => {
      const r = el.getBoundingClientRect();
      const cs = getComputedStyle(el);
      return {
        position: cs.position,
        cx: r.left + r.width / 2,
        cy: r.top + r.height / 2,
        vw: window.innerWidth,
        vh: window.innerHeight,
        top: r.top,
        bottom: r.bottom,
        bodyOverflow: getComputedStyle(document.body).overflow,
        lockedAttr: document.body.hasAttribute("data-scroll-locked"),
      };
    });
    expect(info.position).toBe("fixed");
    expect(Math.abs(info.cx - info.vw / 2)).toBeLessThan(2);
    expect(Math.abs(info.cy - info.vh / 2)).toBeLessThan(2);
    expect(info.top).toBeGreaterThanOrEqual(0);
    expect(info.bottom).toBeLessThanOrEqual(info.vh);
    expect(info.lockedAttr || info.bodyOverflow === "hidden").toBe(true);
    const overlay = await page.evaluate(() => {
      const el = document.querySelector("[data-state='open'][aria-hidden], [data-radix-dialog-overlay], [class*='overlay']") as HTMLElement | null;
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { position: getComputedStyle(el).position, w: r.width, h: r.height, vw: window.innerWidth, vh: window.innerHeight };
    });
    if (overlay) {
      expect(overlay.position).toBe("fixed");
      expect(overlay.w).toBeGreaterThanOrEqual(overlay.vw - 1);
      expect(overlay.h).toBeGreaterThanOrEqual(overlay.vh - 1);
    }

    // Cannot submit until basis + reference + consent.
    const submit = dialog.getByRole("button", { name: "Authorize and start" });
    await expect(submit).toBeDisabled();
    await dialog.getByText("Bug bounty program").click();
    await expect(submit).toBeDisabled();
    await dialog.getByLabel(/Authorization reference/).fill("too short");
    await dialog.getByRole("checkbox", { name: /I am authorized/ }).check();
    await expect(submit).toBeDisabled(); // 9 characters
    await dialog.getByLabel(/Authorization reference/).fill(SCOPE_STATEMENT);
    await expect(submit).toBeEnabled();
    await dialog.getByRole("checkbox", { name: /I am authorized/ }).uncheck();
    await expect(submit).toBeDisabled();

    // Escape closes and returns focus to the command input.
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    await expect(input).toBeFocused();

    // Reopen and close with Cancel: focus returns again.
    await input.press("Enter");
    await expect(dialog).toBeVisible();
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await expect(dialog).toHaveCount(0);
    await expect(input).toBeFocused();

    await collectCsp(page, watch);
    expect(watch.cspViolations).toEqual([]);
    expect(watch.consoleErrors).toEqual([]);
  });

  test("scope dialog stays centred when the page is scrolled and at phone width", async ({ page }) => {
    for (const size of [{ width: 390, height: 844 }, { width: 768, height: 700 }]) {
      await page.setViewportSize(size);
      await page.goto("/");
      await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
      const input = page.getByRole("textbox", { name: /^Target:/ });
      await input.fill("acme-demo.example");
      await input.press("Enter");
      const dialog = page.getByRole("dialog");
      await expect(dialog).toBeVisible();
      const box = await dialog.boundingBox();
      expect(box).not.toBeNull();
      if (box) {
        expect(box.x).toBeGreaterThanOrEqual(0);
        expect(box.y).toBeGreaterThanOrEqual(0);
        expect(box.x + box.width).toBeLessThanOrEqual(size.width + 1);
        expect(box.y + box.height).toBeLessThanOrEqual(size.height + 1);
      }
      const noHScroll = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
      expect(noHScroll).toBe(true);
    }
  });
});
