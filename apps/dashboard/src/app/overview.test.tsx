import { cleanup, render, screen, within } from "@testing-library/react";
import { cloneElement, type ReactElement } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { calls, json, routeFetch } from "@/test/fakes";
import OverviewPage from "./page";

const startDemoSession = vi.fn();
vi.mock("@/lib/api", async (orig) => ({
  ...(await orig<typeof import("@/lib/api")>()),
  startDemoSession: (...a: unknown[]) => startDemoSession(...a),
}));

// jsdom has no layout, so ResponsiveContainer would measure 0x0 and draw nothing.
vi.mock("recharts", async (orig) => ({
  ...(await orig<typeof import("recharts")>()),
  ResponsiveContainer: ({ children }: { children: ReactElement<{ width?: number; height?: number }> }) =>
    cloneElement(children, { width: 640, height: 240 }),
}));

const URL = "GET /api/v1/dashboard/summary";

// Distinctive numbers so any figure on the page can be traced back to this payload.
const SUMMARY = {
  analyses_total: 731,
  findings_by_severity: { INFO: 4183, LOW: 59, MEDIUM: 266, HIGH: 37, CRITICAL: 8 },
  recent_analyses: [
    {
      id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      status: "succeeded",
      input_type: "email",
      filename: "invoice.eml",
      created_at: "2026-12-14T09:05:00Z",
      findings_count: 17,
    },
    {
      id: "ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee",
      status: "failed",
      input_type: "text",
      filename: null,
      created_at: "2026-12-13T21:47:00Z",
      findings_count: 0,
    },
  ],
  indicators_total: 9412,
};

const EMPTY = {
  analyses_total: 0,
  findings_by_severity: { INFO: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 },
  recent_analyses: [],
  indicators_total: 0,
};

beforeEach(() => startDemoSession.mockReset().mockResolvedValue(undefined));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Overview page", () => {
  it("test_overview_renders_counts_from_api", async () => {
    routeFetch({ [URL]: () => json(200, SUMMARY) });
    render(<OverviewPage />);
    const counts = await screen.findByRole("region", { name: "Totals" });
    expect(within(counts).getByText("Analyses").nextSibling?.textContent).toBe("731");
    expect(within(counts).getByText("Findings").nextSibling?.textContent).toBe("4553");
    expect(within(counts).getByText("Indicators").nextSibling?.textContent).toBe("9412");
    const chart = screen.getByRole("img", { name: /^Findings by severity/ });
    expect(chart.getAttribute("aria-label")).toBe(
      "Findings by severity: Info 4183, Low 59, Medium 266, High 37, Critical 8",
    );
    // the bars are labelled with the API's numbers (not colour alone)
    for (const n of ["4183", "59", "266", "37", "8"]) expect(within(chart).getByText(n)).toBeTruthy();
    const rows = within(screen.getByRole("table", { name: "Recent analyses" })).getAllByRole("row");
    expect(rows).toHaveLength(3);
    expect(rows[1].textContent).toContain("succeeded");
    expect(rows[1].textContent).toContain("invoice.eml");
    expect(rows[1].textContent).toContain("2026-12-14 09:05 UTC");
    expect(rows[1].textContent).toContain("17");
    expect(rows[2].textContent).toContain("failed");
    expect(rows[2].textContent).toContain("No file name");
    expect(screen.queryByText(/No analyses yet/)).toBeNull();
  });

  it("test_overview_empty_state", async () => {
    routeFetch({ [URL]: () => json(200, EMPTY) });
    render(<OverviewPage />);
    const empty = await screen.findByText(/No analyses yet/);
    expect(empty.textContent).toBe("No analyses yet — try a sample");
    expect(within(empty).getByRole("link", { name: "try a sample" }).getAttribute("href")).toBe("/samples");
    expect(screen.queryByRole("img")).toBeNull();
    expect(screen.queryByRole("table")).toBeNull();
    expect(document.querySelector("svg")).toBeNull();
  });

  it("chart text alternative lists all five severities with the API numbers", async () => {
    routeFetch({ [URL]: () => json(200, SUMMARY) });
    render(<OverviewPage />);
    const table = await screen.findByRole("table", { name: "Findings by severity" });
    const rows = within(table)
      .getAllByRole("row")
      .slice(1)
      .map((r) => r.textContent);
    expect(rows).toEqual(["Info4183", "Low59", "Medium266", "High37", "Critical8"]);
  });

  it("shows no number that is not in the API response", async () => {
    routeFetch({ [URL]: () => json(200, SUMMARY) });
    const { container } = render(<OverviewPage />);
    await screen.findByRole("table", { name: "Recent analyses" });
    const findingsTotal = String(Object.values(SUMMARY.findings_by_severity).reduce((a, b) => a + b));
    const allowed = new Set([...(JSON.stringify(SUMMARY).match(/\d+/g) ?? []), findingsTotal]);
    // text node by text node: SVG labels sit next to each other with no separator
    const walker = document.createTreeWalker(container, NodeFilter.SHOW_TEXT);
    const shown: string[] = [];
    while (walker.nextNode()) shown.push(...(walker.currentNode.textContent?.match(/\d+/g) ?? []));
    for (const el of container.querySelectorAll("[aria-label]")) {
      shown.push(...(el.getAttribute("aria-label")?.match(/\d+/g) ?? []));
    }
    expect(shown.length).toBeGreaterThan(0);
    expect(shown.filter((n) => !allowed.has(n))).toEqual([]);
  });

  it("starts a demo session once on 401 and retries", async () => {
    const fetchMock = routeFetch({
      [URL]: [() => json(401, { detail: "Not authenticated" }), () => json(200, SUMMARY)],
    });
    render(<OverviewPage />);
    await screen.findByRole("region", { name: "Totals" });
    expect(startDemoSession).toHaveBeenCalledTimes(1);
    expect(calls(fetchMock, URL)).toHaveLength(2);
  });

  it("shows the API error message", async () => {
    routeFetch({ [URL]: () => json(500, { detail: "Database ‮unavailable" }) });
    render(<OverviewPage />);
    expect((await screen.findByRole("alert")).textContent).toBe("Database \\u202Eunavailable");
    expect(screen.queryByRole("region", { name: "Totals" })).toBeNull();
  });

  it("shows a loading state first", () => {
    routeFetch({ [URL]: () => new Promise<Response>(() => {}) });
    render(<OverviewPage />);
    expect(screen.getByRole("status").textContent).toBe("Loading overview...");
  });

  it("neutralises a bidi override in a filename", async () => {
    const bidi = { ...SUMMARY.recent_analyses[0], filename: "invoice‮fdp.exe" };
    routeFetch({ [URL]: () => json(200, { ...SUMMARY, recent_analyses: [bidi] }) });
    render(<OverviewPage />);
    const table = await screen.findByRole("table", { name: "Recent analyses" });
    expect(table.textContent).toContain("invoice\\u202Efdp.exe");
    expect(table.textContent).not.toMatch(/‮/);
  });
});
