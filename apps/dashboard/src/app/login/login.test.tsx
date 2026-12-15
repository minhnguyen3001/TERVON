import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import LoginPage from "./page";

const push = vi.fn();
vi.mock("next/navigation", () => ({
  usePathname: () => "/login",
  useRouter: () => ({ push }),
}));

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  push.mockReset();
});

function fillAndSubmit() {
  fireEvent.change(screen.getByLabelText("Email"), { target: { value: "analyst@example.com" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "not-the-password" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
}

describe("login page", () => {
  it("shows the API error message", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(401, { detail: "Invalid email or password" })));
    render(<LoginPage />);
    fillAndSubmit();
    expect((await screen.findByRole("alert")).textContent).toBe("Invalid email or password");
    expect(push).not.toHaveBeenCalled();
  });

  it("posts credentials to the auth login route and goes to the overview", async () => {
    const fetchMock = vi.fn().mockResolvedValue(json(200, { is_anonymous: false }));
    vi.stubGlobal("fetch", fetchMock);
    render(<LoginPage />);
    fillAndSubmit();
    await vi.waitFor(() => expect(push).toHaveBeenCalledWith("/"));
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/v1/auth/login");
    expect(JSON.parse(init.body)).toEqual({ email: "analyst@example.com", password: "not-the-password" });
  });

  it("Try the demo starts a demo session and goes to Analyze", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(json(200, { token: "v1.1.8.x.sig", difficulty_bits: 8 }))
      .mockResolvedValueOnce(json(201, { is_anonymous: true }));
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("Worker", undefined);
    render(<LoginPage />);
    fireEvent.click(screen.getByRole("button", { name: "Try the demo" }));
    await vi.waitFor(() => expect(push).toHaveBeenCalledWith("/analyze"));
    expect(fetchMock.mock.calls[1][0]).toBe("/api/v1/demo/session");
  });
});
