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

describe("repository results", () => {
  const NO_RULE = "No rule matched. TERVON cannot prove something is safe.";
  const CODE_NOT_CHECKED = ["Known vulnerabilities in dependencies", "How the code behaves when it runs"];
  const code = (over: Record<string, unknown> = {}) =>
    finding({ engine: "codebase", engine_version: "0.1.0", category: "code", line_start: 1, line_end: 1, ...over });
  const repo = (over: Record<string, unknown>) =>
    render(
      <ResultsView
        analysis={analysis({ input_type: "repository", filename: "repo.zip", did_not_check: CODE_NOT_CHECKED, ...over })}
        onReset={() => {}}
      />,
    );
  const openDetails = () => fireEvent.click(screen.getByRole("button", { name: "Show details" }));

  it("test_code_findings_grouped_by_file_worst_first", () => {
    repo({
      verdict: "findings",
      verdict_summary: "s",
      findings: [
        code({ severity: "LOW", file_path: "a.py", rule_id: "py.low" }),
        code({ severity: "MEDIUM", file_path: "b.js", line_start: 9, line_end: 9, rule_id: "js.medium" }),
        code({ severity: "HIGH", file_path: "b.js", line_start: 30, line_end: 31, rule_id: "js.high" }),
        code({ severity: "CRITICAL", file_path: "c.go", rule_id: "go.crit" }),
        code({ severity: "HIGH", file_path: "b.js", line_start: 4, line_end: 4, rule_id: "js.high2" }),
        code({ severity: "INFO", file_path: null, line_start: null, line_end: null, rule_id: "code.inventory" }),
      ],
    });
    openDetails();
    const details = screen.getByRole("region", { name: "Details" });
    const files = within(details).getAllByRole("region", { name: /^File / });
    expect(files.map((f) => f.getAttribute("aria-label"))).toEqual(["File c.go", "File b.js", "File a.py"]);
    // Within a file: worst severity first, then by line.
    const rules = within(files[1]).getAllByText(/^js\./).map((e) => e.textContent);
    expect(rules).toEqual(["js.high2", "js.high", "js.medium"]);
    expect(within(files[1]).getByText("b.js:30-31")).toBeTruthy();
    // No severity groups for repositories; summaries sit in their own section, not in a file group.
    expect(within(details).queryByRole("heading", { name: /^(Critical|High|Info) \(/ })).toBeNull();
    const summary = within(details).getByRole("region", { name: "Repository summary" });
    expect(within(summary).getByText("code.inventory")).toBeTruthy();
    for (const f of files) expect(within(f).queryByText("code.inventory")).toBeNull();
  });

  it("test_banner_counts_by_severity", () => {
    repo({
      verdict: "findings",
      verdict_summary: "s",
      findings: [
        code({ severity: "HIGH", file_path: "a.py" }),
        code({ severity: "HIGH", file_path: "b.py" }),
        code({ severity: "LOW", file_path: "a.py" }),
        code({ severity: "INFO", file_path: null, line_start: null, line_end: null }),
      ],
    });
    const banner = screen.getByRole("region", { name: "Serious findings" });
    expect(within(banner).getByText("Findings by severity: High 2, Low 1")).toBeTruthy();
  });

  it("says the counts cover only the listed findings when the list was cut", () => {
    repo({
      verdict: "review",
      verdict_summary: "s",
      findings_truncated: true,
      findings: [
        code({ severity: "LOW", file_path: "a.py" }),
        // Summaries have no file: not counted in "first N listed".
        code({ severity: "INFO", file_path: null, line_start: null, line_end: null, rule_id: "code.inventory" }),
      ],
    });
    const banner = screen.getByRole("region", { name: "Findings to review" });
    expect(within(banner).getByText("Findings by severity (first 1 listed): Low 1")).toBeTruthy();
  });

  it("test_nothing_analysed_banner_says_so_with_the_not_checked_list", () => {
    const NOTHING = "No source file in a supported language was analysed, so TERVON can tell you little about this code.";
    const { container } = repo({
      verdict: "nothing_analysed",
      verdict_summary: NOTHING,
      findings: [code({ severity: "INFO", file_path: null, line_start: null, line_end: null, rule_id: "code.nothing_analysed" })],
    });
    const banner = screen.getByRole("region", { name: "Nothing was analysed" });
    expect(within(banner).getByText(NOTHING)).toBeTruthy();
    expect(container.textContent).not.toMatch(/No rule matched|\bsafe/i);
    const section = screen.getByRole("region", { name: "What TERVON did not check" });
    expect(within(section).getAllByRole("listitem").map((li) => li.textContent)).toEqual(CODE_NOT_CHECKED);
  });

  it("shows the path:line label, a CWE chip and the fixed texts", () => {
    repo({
      verdict: "findings",
      verdict_summary: "s",
      findings: [
        code({
          severity: "HIGH",
          file_path: "src/app.py",
          line_start: 12,
          line_end: 12,
          cwe: "CWE-95",
          rule_id: "py.eval_exec",
          evidence: "eval(user)",
          explanation: "Eval runs text as code.",
          remediation: "Do not eval input.",
        }),
      ],
    });
    openDetails();
    expect(screen.getByText("src/app.py:12")).toBeTruthy();
    expect(screen.getByText("CWE-95")).toBeTruthy();
    expect(screen.getByText("eval(user)").tagName).toBe("PRE");
    expect(screen.getByText("Eval runs text as code.")).toBeTruthy();
    expect(screen.getByText("Do not eval input.")).toBeTruthy();
  });

  it("test_hostile_file_path_and_evidence_render_as_text", () => {
    const evil = "<img src=x onerror=alert(1)>";
    const { container } = repo({
      verdict: "findings",
      verdict_summary: "s",
      findings: [
        code({ severity: "HIGH", file_path: `${evil}/a\u202Egnp.py`, evidence: `x = "${evil}\u2066\u200B"`, cwe: "<b>CWE</b>" }),
      ],
    });
    openDetails();
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
    expect(screen.getByRole("heading", { name: `${evil}/a\\u202Egnp.py` })).toBeTruthy();
    expect(screen.getByText(`${evil}/a\\u202Egnp.py:1`)).toBeTruthy();
    expect(screen.getByText(`x = "${evil}\\u2066\\u200B"`).tagName).toBe("PRE");
    expect(screen.getByText("<b>CWE</b>")).toBeTruthy();
    expect(container.textContent).not.toMatch(/[\u202E\u2066\u200B]/);
  });

  it("test_repository_never_says_safe_and_has_no_phishing_wording", () => {
    for (const verdict of ["findings", "review", "no_rule_matched", "nothing_analysed"]) {
      const { container, unmount } = repo({
        verdict,
        verdict_summary: verdict === "no_rule_matched" ? NO_RULE : "A code finding.",
        findings: [
          code({ severity: verdict === "findings" ? "HIGH" : "LOW", file_path: "a.py" }),
          code({ severity: "INFO", file_path: null, line_start: null, line_end: null, rule_id: "code.inventory" }),
        ],
        indicators: [{ kind: "package", value: "pypi:requests==2.0" }],
      });
      openDetails();
      const text = container.textContent!.replace("cannot prove something is safe", "");
      expect(text).not.toMatch(/\bsafe/i);
      expect(text).not.toMatch(/phishing|This looks|dangerous|suspicious|\blink|sender|email|page/i);
      const section = screen.getByRole("region", { name: "What TERVON did not check" });
      expect(within(section).getAllByRole("listitem").map((li) => li.textContent)).toEqual(CODE_NOT_CHECKED);
      unmount();
    }
  });

  it("test_repository_details_toggle_is_keyboard_operable", () => {
    repo({ verdict: "review", verdict_summary: "s", findings: [code({ severity: "LOW", file_path: "a.py" })] });
    const button = screen.getByRole("button", { name: "Show details" });
    expect(button.tagName).toBe("BUTTON");
    expect(button.tabIndex).toBe(0);
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(button.getAttribute("aria-controls")).toBeTruthy();
    expect(screen.queryByRole("region", { name: "File a.py" })).toBeNull();
    button.focus();
    fireEvent.click(button);
    expect(button.getAttribute("aria-expanded")).toBe("true");
    expect(document.getElementById(button.getAttribute("aria-controls")!)).toBe(screen.getByRole("region", { name: "Details" }));
    expect(screen.getByRole("region", { name: "File a.py" })).toBeTruthy();
    fireEvent.click(button);
    expect(button.getAttribute("aria-expanded")).toBe("false");
  });
});
