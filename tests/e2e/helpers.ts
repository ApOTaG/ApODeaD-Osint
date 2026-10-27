// @part E2E and ambient types (provenance header added in F1) | author: fixer-01
import { expect, type Page } from "@playwright/test";

export const DEMO_SEED = "acme-demo.example";

export const SCOPE_STATEMENT = "Registrant of acme-demo.example (bundled demo dataset)";

export interface PageWatch {
  consoleErrors: string[];
  cspViolations: string[];
  pageErrors: string[];
}

/** Collects console errors, uncaught exceptions and `securitypolicyviolation` events for the lifetime of the page. */
export async function watchPage(page: Page): Promise<PageWatch> {
  const watch: PageWatch = { consoleErrors: [], cspViolations: [], pageErrors: [] };
  page.on("console", (msg) => {
    if (msg.type() === "error") watch.consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => watch.pageErrors.push(String(err)));
  await page.addInitScript(() => {
    const w = window as unknown as { __csp: string[] };
    w.__csp = [];
    document.addEventListener("securitypolicyviolation", (e) => {
      w.__csp.push(`${e.violatedDirective} blocked ${e.blockedURI} (${e.sourceFile ?? ""}:${e.lineNumber ?? ""})`);
    });
  });
  return watch;
}

export async function collectCsp(page: Page, watch: PageWatch): Promise<void> {
  const fromPage = await page.evaluate(() => (window as unknown as { __csp?: string[] }).__csp ?? []);
  for (const v of fromPage) if (!watch.cspViolations.includes(v)) watch.cspViolations.push(v);
}

/** Fills the landing command line and walks the scope gate; resolves once the investigation page is shown. */
export async function startInvestigation(page: Page, seed = DEMO_SEED): Promise<string> {
  await page.goto("/");
  const input = page.getByRole("textbox", { name: /^Target:/ });
  await input.fill(seed);
  await input.press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await dialog.getByText("My own asset").click();
  await dialog.getByLabel(/Authorization reference/).fill(SCOPE_STATEMENT);
  await dialog.getByRole("checkbox", { name: /I am authorized/ }).check();
  await dialog.getByRole("button", { name: "Authorize and start" }).click();
  await page.waitForURL(/\/investigations\/[^/]+$/);
  return new URL(page.url()).pathname.split("/").pop() ?? "";
}

/** Waits until the server reports the run finished (via the REST snapshot, independent of the UI). */
export async function waitForFinished(page: Page, id: string, timeoutMs = 60_000): Promise<{ nodeCount: number; edgeCount: number }> {
  const out = { nodeCount: 0, edgeCount: 0 };
  await expect
    .poll(
      async () => {
        const res = await page.request.get(`/api/investigations/${id}`);
        const body = (await res.json()) as { investigation: { status: string; nodeCount: number; edgeCount: number } };
        out.nodeCount = body.investigation.nodeCount;
        out.edgeCount = body.investigation.edgeCount;
        return body.investigation.status;
      },
      { timeout: timeoutMs, intervals: [500, 1000] },
    )
    .toBe("finished");
  return out;
}
