// @vitest-environment jsdom
// @part I2 frontend integration | author: integrator-02
import "@/test-utils/dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Landing } from "./Landing";

const push = vi.fn();
vi.mock("next/navigation", () => ({ useRouter: () => ({ push }) }));

const RECORD = {
  id: "inv 1/x",
  seed: "example.com",
  seedType: "domain",
  status: "running",
  config: { maxDepth: 3, maxNodes: 1500, perWaveBudget: 200, demo: false },
  createdAt: "2026-01-02T03:04:05.000Z",
  finishedAt: null,
  nodeCount: 0,
  edgeCount: 0,
  lastSeq: 0,
};

type Handler = (init?: RequestInit) => Response | Promise<Response>;
function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

/** fetch fake: /api/health answers by default; POST /api/investigations is controlled by the test. */
function mockApi(create: Handler, health: unknown = { ok: true, demo: false, version: "0.1.0" }) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const fn = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    if (url === "/api/health") return json(health);
    if (url === "/api/investigations" && init?.method === "POST") return create(init);
    return json({ error: { code: "not_found", message: "nope" } }, 404);
  });
  vi.stubGlobal("fetch", fn);
  return { calls, posts: () => calls.filter((c) => c.init?.method === "POST") };
}

type User = ReturnType<typeof userEvent.setup>;

function renderLanding(): User {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const user = userEvent.setup();
  render(
    <QueryClientProvider client={client}>
      <Landing />
    </QueryClientProvider>,
  );
  return user;
}

const seedInput = () => screen.getByRole("textbox", { name: /^Target:/ });

async function openScopeDialog(user: User, seed = "example.com") {
  await user.type(seedInput(), seed);
  await user.keyboard("{Enter}");
  return screen.findByRole("dialog", { name: "Confirm scope" });
}

async function completeScope(user: User, dialog: HTMLElement) {
  await user.click(within(dialog).getByRole("radio", { name: /My own asset/ }));
  await user.type(within(dialog).getByRole("textbox", { name: /Authorization reference/ }), "Registrant of example.com since 2019");
  await user.click(within(dialog).getByRole("checkbox", { name: "I am authorized to assess this target" }));
}

beforeEach(() => {
  push.mockClear();
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("Landing: seed input and type chip", () => {
  it("starts with the neutral chip and updates it as the user types", async () => {
    mockApi(() => json(RECORD, 201));
    const user = renderLanding();
    expect(screen.getByText("Type is detected as you type")).toBeTruthy();

    await user.type(seedInput(), "example.com");
    expect(screen.getByText("Domain")).toBeTruthy();

    await user.clear(seedInput());
    await user.type(seedInput(), "203.0.113.0");
    expect(screen.queryByText("Domain")).toBeNull();
    expect(screen.getByText(/can only be used in demo mode/)).toBeTruthy();

    await user.clear(seedInput());
    await user.type(seedInput(), "AS19281");
    expect(screen.getByText("ASN")).toBeTruthy();
  });

  // @fix U-5 | author: fixer-01
  it("accepts 'Nordhavn Bank' as an organization and explains what an organization seed does", async () => {
    mockApi(() => json(RECORD, 201));
    const user = renderLanding();
    await user.type(seedInput(), "Nordhavn Bank");
    expect(screen.getByText("Organization")).toBeTruthy();
    expect(screen.queryByText("Person name - not allowed")).toBeNull();
    expect(screen.getByText(/search public code hosting \(GitHub\)/)).toBeTruthy();
    expect(screen.getByText(/start a scan from the organization's domain or AS number/)).toBeTruthy();
  });

  it("refuses e-mail addresses and person names with the explanation and no scope step", async () => {
    mockApi(() => json(RECORD, 201));
    const user = renderLanding();
    await user.type(seedInput(), "jane@acme.com");
    expect(screen.getByText("Email address - not allowed")).toBeTruthy();
    expect(screen.getByText(/no individuals/)).toBeTruthy();
    await user.keyboard("{Enter}");
    expect(screen.queryByRole("dialog")).toBeNull();

    await user.clear(seedInput());
    await user.type(seedInput(), "Jane Doe");
    expect(screen.getByText("Person name - not allowed")).toBeTruthy();
  });

  it("asks for a target when submitting an empty field, and a Try chip fills the field", async () => {
    mockApi(() => json(RECORD, 201));
    const user = renderLanding();
    await user.click(screen.getByRole("button", { name: "Continue to scope confirmation" }));
    // visible prompt plus the screen-reader announcement
    expect(screen.getAllByText("Enter a target to continue.")).toHaveLength(2);
    expect(screen.queryByRole("dialog")).toBeNull();

    await user.click(screen.getByRole("button", { name: "example.com" }));
    expect((seedInput() as HTMLInputElement).value).toBe("example.com");
    // the visible prompt is gone at once; the screen-reader region only updates after typing settles
    expect(screen.getAllByText("Enter a target to continue.").filter((el) => !el.classList.contains("sr-only") && el.tagName === "P")).toHaveLength(0);
  });

  it("in demo mode shows the server-enforced notice and only offers the demo seed", async () => {
    mockApi(() => json(RECORD, 201), { ok: true, demo: true, version: "0.1.0" });
    renderLanding();
    expect(await screen.findByText(/Demo mode is enforced by the server/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "acme-demo.example" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "example.com" })).toBeNull();
  });
});

describe("Landing: scope dialog", () => {
  it("opens on Enter for a valid seed and keeps submit disabled until basis, reference and consent are given", async () => {
    mockApi(() => json(RECORD, 201));
    const user = renderLanding();
    const dialog = await openScopeDialog(user);
    expect(within(dialog).getByText(/Only public third-party datasets are queried/)).toBeTruthy();

    const submit = within(dialog).getByRole("button", { name: "Authorize and start" }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    expect(within(dialog).getByText(/Choose a basis, add a reference and confirm authorization/)).toBeTruthy();

    await user.click(within(dialog).getByRole("radio", { name: /Bug bounty program/ }));
    expect(submit.disabled).toBe(true);
    const reference = within(dialog).getByRole("textbox", { name: /Authorization reference/ });
    await user.type(reference, "short");
    expect(submit.disabled).toBe(true); // below the 10 character minimum
    await user.type(reference, " but longer now");
    expect(submit.disabled).toBe(true); // consent still missing
    const consent = within(dialog).getByRole("checkbox", { name: "I am authorized to assess this target" });
    await user.click(consent);
    expect(submit.disabled).toBe(false);

    await user.click(consent);
    expect(submit.disabled).toBe(true);
  });

  it("moves focus to the dialog title, traps Tab inside and returns focus to the field on Escape", async () => {
    mockApi(() => json(RECORD, 201));
    const user = renderLanding();
    const input = seedInput();
    const dialog = await openScopeDialog(user);
    await waitFor(() => expect(document.activeElement).toBe(within(dialog).getByRole("heading", { name: "Confirm scope" })));

    for (let i = 0; i < 12; i++) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
    for (let i = 0; i < 12; i++) {
      await user.tab({ shift: true });
      expect(dialog.contains(document.activeElement)).toBe(true);
    }

    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(input));
  });

  it("closes with Cancel without calling the API", async () => {
    const api = mockApi(() => json(RECORD, 201));
    const user = renderLanding();
    const dialog = await openScopeDialog(user);
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(api.posts()).toHaveLength(0);
  });

  it("posts the declaration as JSON and navigates to the new investigation", async () => {
    const api = mockApi(() => json(RECORD, 201));
    const user = renderLanding();
    const dialog = await openScopeDialog(user, "  Example.COM ");
    await completeScope(user, dialog);
    await user.click(within(dialog).getByRole("button", { name: "Authorize and start" }));

    await waitFor(() => expect(push).toHaveBeenCalledWith("/investigations/inv%201%2Fx"));
    expect(api.posts()).toHaveLength(1);
    const [post] = api.posts();
    expect(post?.url).toBe("/api/investigations");
    expect((post?.init?.headers as Record<string, string>)["Content-Type"]).toBe("application/json");
    expect(JSON.parse(String(post?.init?.body))).toEqual({
      seed: "Example.COM",
      scope: { basis: "own_asset", statement: "Registrant of example.com since 2019", confirmed: true },
    });
  });

  it("sends config.demo when the server is in demo mode", async () => {
    const api = mockApi(() => json(RECORD, 201), { ok: true, demo: true, version: "0.1.0" });
    const user = renderLanding();
    await screen.findByText(/Demo mode is enforced by the server/);
    const dialog = await openScopeDialog(user, "acme-demo.example");
    await completeScope(user, dialog);
    await user.click(within(dialog).getByRole("button", { name: "Authorize and start" }));
    await waitFor(() => expect(api.posts()).toHaveLength(1));
    expect(JSON.parse(String(api.posts()[0]?.init?.body))).toMatchObject({ config: { demo: true } });
  });

  it("shows a 422 refusal in an alert and offers to edit the target", async () => {
    mockApi(() => json({ error: { code: "private_target", message: "Private addresses are out of scope." } }, 422));
    const user = renderLanding();
    const dialog = await openScopeDialog(user);
    await completeScope(user, dialog);
    await user.click(within(dialog).getByRole("button", { name: "Authorize and start" }));

    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toContain("This target was refused: Private addresses are out of scope.");
    expect(push).not.toHaveBeenCalled();

    await user.click(within(alert).getByRole("button", { name: "Edit target" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("shows a 429 with a Retry-After countdown and keeps submit disabled meanwhile", async () => {
    mockApi(() => json({ error: { code: "rate_limited", message: "Too many requests." } }, 429, { "Retry-After": "30" }));
    const user = renderLanding();
    const dialog = await openScopeDialog(user);
    await completeScope(user, dialog);
    await user.click(within(dialog).getByRole("button", { name: "Authorize and start" }));

    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toContain("Rate limit reached. Try again in 30 seconds.");
    const submit = within(dialog).getByRole("button", { name: /^Retry in \d+s$/ }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
  });

  it("reports a network failure inline", async () => {
    const fn = vi.fn(async (input: string | URL | Request) => {
      if (String(input) === "/api/health") return json({ ok: true, demo: false, version: "0.1.0" });
      throw new TypeError("offline");
    });
    vi.stubGlobal("fetch", fn);
    const user = renderLanding();
    const dialog = await openScopeDialog(user);
    await completeScope(user, dialog);
    await user.click(within(dialog).getByRole("button", { name: "Authorize and start" }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toContain("Network error");
  });

  it("cannot be dismissed with Escape while the request is in flight", async () => {
    let release: (r: Response) => void = () => undefined;
    mockApi(() => new Promise<Response>((resolve) => (release = resolve)));
    const user = renderLanding();
    const dialog = await openScopeDialog(user);
    await completeScope(user, dialog);
    await user.click(within(dialog).getByRole("button", { name: "Authorize and start" }));
    expect(await within(dialog).findByText("Starting investigation...")).toBeTruthy();

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeNull();

    release(json(RECORD, 201));
    await waitFor(() => expect(push).toHaveBeenCalled());
  });
});
