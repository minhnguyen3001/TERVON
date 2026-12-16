import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { analysis, finding } from "@/test/fakes";
import ResultsView from "./ResultsView";

afterEach(cleanup);

describe("ResultsView", () => {
  it("test_results_grouped_by_severity", () => {
    const a = analysis({
      findings: [
        finding({ severity: "LOW", category: "low-one" }),
        finding({ severity: "CRITICAL", category: "crit-one", engine: "phishing", engine_version: "1.2.3" }),
        finding({ severity: "INFO", category: "info-one" }),
        finding({ severity: "CRITICAL", category: "crit-two" }),
        finding({ severity: "HIGH", category: "high-one" }),
      ],
    });
    render(<ResultsView analysis={a} onReset={() => {}} />);
    const headings = screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent);
    // Order critical, high, medium, low, info; empty groups (medium) are not shown.
    expect(headings).toEqual(["Critical (2)", "High (1)", "Low (1)", "Info (1)", "Indicators (0)"]);
    const critical = screen.getByRole("region", { name: "Critical (2)" });
    expect(within(critical).getByText("crit-one")).toBeTruthy();
    expect(within(critical).getByText("phishing 1.2.3")).toBeTruthy();
    expect(within(critical).getByText("crit-two")).toBeTruthy();
  });

  it("says when the API cut findings or indicators at its cap", () => {
    const capped = analysis({
      findings: [finding({ severity: "HIGH" }), finding({ severity: "LOW" })],
      indicators: [{ kind: "domain", value: "a.example" }],
      findings_truncated: true,
      indicators_truncated: true,
    });
    const { unmount } = render(<ResultsView analysis={capped} onReset={() => {}} />);
    expect(screen.getByText("Showing the first 2 findings; more were found.")).toBeTruthy();
    expect(screen.getByText("Showing the first 1 indicators; more were found.")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Indicators (first 1)" })).toBeTruthy();
    unmount();

    render(<ResultsView analysis={analysis({ indicators: [{ kind: "domain", value: "a.example" }] })} onReset={() => {}} />);
    expect(screen.queryByText(/Showing the first/)).toBeNull();
    expect(screen.getByRole("heading", { name: "Indicators (1)" })).toBeTruthy();
  });

  it("labels severity groups with index-based ids, not the severity string", () => {
    const a = analysis({
      findings: [finding({ severity: "HIGH" }), finding({ severity: 'weird "id" <x>', category: "odd" })],
    });
    render(<ResultsView analysis={a} onReset={() => {}} />);
    const ids = screen.getAllByRole("heading", { level: 3 }).map((h) => h.id);
    expect(ids).toEqual(["severity-0", "severity-1", "indicators-heading"]);
    expect(within(screen.getByRole("region", { name: 'weird "id" <x> (1)' })).getByText("odd")).toBeTruthy();
  });

  it("shows category, evidence, explanation, remediation, engine + version and location", () => {
    const a = analysis({
      findings: [
        finding({
          severity: "MEDIUM",
          category: "secret",
          evidence: "AKIA****",
          explanation: "Looks like a key.",
          remediation: "Rotate it.",
          file_path: "src/app.py",
          line_start: 12,
          line_end: 14,
        }),
      ],
    });
    render(<ResultsView analysis={a} onReset={() => {}} />);
    expect(screen.getByText("secret")).toBeTruthy();
    expect(screen.getByText("AKIA****").tagName).toBe("PRE");
    expect(screen.getByText("Looks like a key.")).toBeTruthy();
    expect(screen.getByText("Rotate it.")).toBeTruthy();
    expect(screen.getByText("indicator_inventory 0.1.0")).toBeTruthy();
    expect(screen.getByText("src/app.py:12-14")).toBeTruthy();
  });

  it("test_null_confidence_not_rendered_as_zero", () => {
    const a = analysis({
      findings: [
        finding({ category: "rule-based", confidence: null }),
        finding({ category: "model", confidence: 0.87, prediction: "phishing" }),
      ],
    });
    const { container } = render(<ResultsView analysis={a} onReset={() => {}} />);
    const ruleBased = screen.getByText("rule-based").closest("article")!;
    expect(ruleBased.textContent).toContain("Confidence: not a model prediction");
    expect(ruleBased.textContent).not.toMatch(/Confidence: 0|0%/);
    const model = screen.getByText("model").closest("article")!;
    expect(model.textContent).toContain("Confidence: 0.87 (phishing)");
    expect(model.textContent).not.toContain("not a model prediction");
    expect(container.textContent).not.toContain("NaN");
  });

  it("renders a malicious URL indicator as plain text with no link", () => {
    const evil = "https://evil.example/‮gnp.exe?q=<script>";
    const a = analysis({ indicators: [{ kind: "url", value: evil }] });
    const { container } = render(<ResultsView analysis={a} onReset={() => {}} />);
    expect(container.querySelector("a")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    const table = screen.getByRole("table");
    expect(within(table).getByText("https://evil.example/\\u202Egnp.exe?q=<script>")).toBeTruthy();
    expect(table.textContent).not.toContain("‮");
  });

  it("renders HTML in evidence as literal text", () => {
    const a = analysis({ findings: [finding({ evidence: '<img src=x onerror=alert(1)>' })] });
    const { container } = render(<ResultsView analysis={a} onReset={() => {}} />);
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText("<img src=x onerror=alert(1)>")).toBeTruthy();
  });

  it("truncates very long values and can show the full value", () => {
    const long = "x".repeat(5000);
    render(<ResultsView analysis={analysis({ findings: [finding({ evidence: long })] })} onReset={() => {}} />);
    expect(screen.queryByText(long)).toBeNull();
    expect(screen.getByText(/truncated, 5000 characters/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Show full value" }));
    expect(screen.getByText(long)).toBeTruthy();
  });

  it("shows the API's error text for failed and expired analyses", () => {
    const { rerender } = render(
      <ResultsView analysis={analysis({ status: "failed", error: "engine phishing failed" })} onReset={() => {}} />,
    );
    expect(screen.getByRole("alert").textContent).toContain("engine phishing failed");
    rerender(<ResultsView analysis={analysis({ status: "expired", error: "analysis timed out" })} onReset={() => {}} />);
    expect(screen.getByRole("alert").textContent).toContain("analysis timed out");
  });

  it("focuses the results heading and offers Analyze another", () => {
    const onReset = vi.fn();
    render(<ResultsView analysis={analysis()} onReset={onReset} />);
    expect(document.activeElement).toBe(screen.getByRole("heading", { level: 2, name: "Results" }));
    expect(screen.getByText("No findings.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Analyze another" }));
    expect(onReset).toHaveBeenCalled();
  });
});
