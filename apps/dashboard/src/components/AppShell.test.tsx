import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import AppShell from "./AppShell";

const push = vi.fn();
vi.mock("next/navigation", () => ({
  usePathname: () => "/",
  useRouter: () => ({ push }),
}));

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("AppShell", () => {
  it("test_wordmark_reads_TERVON", () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(200, { is_anonymous: true })));
    render(<AppShell>content</AppShell>);
    expect(within(screen.getByRole("banner")).getByText("TERVON")).toBeTruthy();
  });

  it("test_sidebar_hides_unbuilt_engines", () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(200, { is_anonymous: true })));
    render(<AppShell>content</AppShell>);
    const nav = screen.getByRole("navigation", { name: "Primary" });
    const links = within(nav).getAllByRole("link");
    expect(links.map((a) => [a.textContent, a.getAttribute("href")])).toEqual([
      ["Overview", "/"],
      ["Analyze", "/analyze"],
      ["Samples", "/samples"],
      ["About and limits", "/about"],
    ]);
    expect(nav.textContent).not.toMatch(/phishing|codebase|network|malware|threat/i);
  });

  it("has landmarks and a skip link to main content", () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(200, { is_anonymous: true })));
    render(<AppShell>content</AppShell>);
    const main = screen.getByRole("main");
    expect(main.id).toBe("main");
    expect(screen.getByRole("link", { name: "Skip to content" }).getAttribute("href")).toBe("#main");
  });

  it("offers a demo session when there is no session", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(401, { detail: "Not authenticated" })));
    render(<AppShell>content</AppShell>);
    expect(await screen.findByRole("button", { name: "Start demo session" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Sign in" }).getAttribute("href")).toBe("/login");
  });

  it("does not offer a demo session when signed in", async () => {
    const fetchMock = vi.fn().mockResolvedValue(json(200, { is_anonymous: true }));
    vi.stubGlobal("fetch", fetchMock);
    render(<AppShell>content</AppShell>);
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByRole("button", { name: "Start demo session" })).toBeNull();
  });

  it("shows the API message if starting the demo fails", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(json(401, { detail: "Not authenticated" }))
        .mockResolvedValueOnce(json(429, { detail: "Too many requests, try again later" })),
    );
    render(<AppShell>content</AppShell>);
    fireEvent.click(await screen.findByRole("button", { name: "Start demo session" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Too many requests, try again later");
  });
});
