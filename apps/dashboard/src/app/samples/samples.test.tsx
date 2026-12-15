import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ID, FakeEventSource, analysis, calls, finding, json, routeFetch } from "@/test/fakes";
import SamplesPage from "./page";

const startDemoSession = vi.fn();
vi.mock("@/lib/api", async (orig) => ({
  ...(await orig<typeof import("@/lib/api")>()),
  startDemoSession: (...a: unknown[]) => startDemoSession(...a),
}));

const SAMPLES = [
  {
    id: "phishing-email",
    title: "Phishing email",
    description: "A fake <b>invoice</b> lure.",
    input_type: "email",
    synthetic: true,
  },
  { id: "url-list", title: "URL list", description: "Some URLs.", input_type: "file", synthetic: true },
];

beforeEach(() => {
  FakeEventSource.instances = [];
  vi.stubGlobal("EventSource", FakeEventSource);
  startDemoSession.mockReset().mockResolvedValue(undefined);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Samples page", () => {
  it("test_sample_cards_show_synthetic_label", async () => {
    routeFetch({ "GET /api/v1/samples": () => json(200, SAMPLES) });
    render(<SamplesPage />);
    const cards = await screen.findAllByRole("article");
    expect(cards).toHaveLength(2);
    for (const card of cards) {
      expect(within(card).getByText("Synthetic sample")).toBeTruthy();
      expect(within(card).getByRole("button", { name: /^Run/ })).toBeTruthy();
    }
    expect(within(cards[0]).getByRole("heading", { name: "Phishing email" })).toBeTruthy();
    expect(within(cards[0]).getByText("A fake <b>invoice</b> lure.")).toBeTruthy();
    expect(within(cards[0]).getByText("Input type: email")).toBeTruthy();
    expect(cards[0].querySelector("b")).toBeNull();
  });

  it("run button posts to the sample's analyze endpoint and shows progress then results", async () => {
    const fetchMock = routeFetch({
      "GET /api/v1/samples": () => json(200, SAMPLES),
      "POST /api/v1/samples/url-list/analyze": () => json(202, { id: ID }),
      [`GET /api/v1/analyses/${ID}`]: () => json(200, analysis({ findings: [finding({ severity: "MEDIUM" })] })),
    });
    render(<SamplesPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Run URL list" }));
    await screen.findByRole("progressbar");
    expect(calls(fetchMock, "POST /api/v1/samples/url-list/analyze")).toHaveLength(1);
    act(() => FakeEventSource.last.emit("progress", { message: "started", progress: 5 }));
    act(() => FakeEventSource.last.emit("end", { status: "succeeded", error: null }));
    expect(await screen.findByRole("heading", { name: "Medium (1)" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Analyze another" }));
    expect(await screen.findAllByRole("article")).toHaveLength(2);
  });

  it("starts a demo session when listing samples answers 401", async () => {
    const fetchMock = routeFetch({
      "GET /api/v1/samples": [() => json(401, { detail: "Not authenticated" }), () => json(200, SAMPLES)],
    });
    render(<SamplesPage />);
    expect(await screen.findAllByRole("article")).toHaveLength(2);
    expect(startDemoSession).toHaveBeenCalledTimes(1);
    expect(calls(fetchMock, "GET /api/v1/samples")).toHaveLength(2);
  });
});
