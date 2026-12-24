import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { analysis, finding } from "@/test/fakes";
import ResultsView from "./ResultsView";

afterEach(cleanup);

const NO_RULE = "No rule matched. TERVON cannot prove something is safe.";
const NOT_CHECKED = ["Whether the page or link is live", "Threat-feed listings"];

function show(over: Record<string, unknown>) {
  return render(<ResultsView analysis={analysis({ did_not_check: NOT_CHECKED, ...over })} onReset={() => {}} />);
}

describe("verdict banner", () => {
  it("test_banner_levels_and_wording", () => {
    const cases: [string, string | null, string][] = [
      ["dangerous", "This link sends you to a different site than it shows.", "This looks dangerous"],
      ["suspicious", "This message pressures you to act quickly.", "This looks suspicious"],
      ["findings", "A high code finding.", "Serious findings"],
      ["review", "A medium code finding.", "Findings to review"],
      ["no_rule_matched", NO_RULE, "No rule matched"],
      ["nothing_analysed", "No source file in a supported language was analysed.", "Nothing was analysed"],
    ];
    for (const [verdict, summary, title] of cases) {
      const { unmount } = show({ verdict, verdict_summary: summary });
      const banner = screen.getByRole("region", { name: title });
      expect(within(banner).getByRole("heading", { name: title }).textContent).toBe(title);
      expect(within(banner).getByText(summary!)).toBeTruthy();
      unmount();
    }
  });

  it("renders the banner without a reason sentence when the summary is null", () => {
    show({ verdict: "dangerous", verdict_summary: null });
    const banner = screen.getByRole("region", { name: "This looks dangerous" });
    expect(banner.querySelector("p")).toBeNull();
  });

  it("moves focus to the banner when a finished result arrives", () => {
    show({ verdict: "suspicious", verdict_summary: "x" });
    expect(document.activeElement).toBe(screen.getByRole("region", { name: "This looks suspicious" }));
  });

  it("test_clean_result_never_says_safe", () => {
    const { container } = show({
      verdict: "no_rule_matched",
      verdict_summary: NO_RULE,
      findings: [finding({ severity: "INFO" })],
    });
    // The only allowed use is the backend's negated sentence.
    const text = container.textContent!.replace("cannot prove something is safe", "");
    expect(text).not.toMatch(/\bsafe/i);
    expect(screen.getByRole("heading", { name: "No rule matched" })).toBeTruthy();
    expect(container.textContent).toContain(NO_RULE);
  });

  it("test_did_not_check_list_always_rendered", () => {
    for (const verdict of ["dangerous", "suspicious", "no_rule_matched"]) {
      const { unmount } = show({ verdict, verdict_summary: null });
      const section = screen.getByRole("region", { name: "What TERVON did not check" });
      expect(within(section).getAllByRole("listitem").map((li) => li.textContent)).toEqual(NOT_CHECKED);
      unmount();
    }
  });

  it("does not show a verdict or the not-checked list for a failed analysis", () => {
    show({ status: "failed", error: "engine failed", verdict: null, did_not_check: [] });
    expect(screen.queryByRole("region", { name: "What TERVON did not check" })).toBeNull();
    expect(screen.queryByRole("heading", { name: /This looks|No rule matched/ })).toBeNull();
  });
});

describe("show details", () => {
  const withFinding = () =>
    show({
      verdict: "dangerous",
      verdict_summary: "s",
      findings: [
        finding({
          severity: "HIGH",
          category: "phishing-link",
          engine: "phishing",
          rule_id: "url.userinfo",
          plain: "This link hides its real destination.",
          evidence: "http://paypal.com@evil.example/",
          confidence: null,
        }),
      ],
      indicators: [{ kind: "url", value: "http://paypal.com@evil.example/" }],
    });

  it("test_details_hidden_by_default", () => {
    withFinding();
    const button = screen.getByRole("button", { name: "Show details" });
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByText("url.userinfo")).toBeNull();
    expect(screen.queryByText("http://paypal.com@evil.example/")).toBeNull();
    expect(screen.queryByRole("heading", { name: "High (1)" })).toBeNull();
  });

  it("test_show_details_toggles_and_is_keyboard_operable", () => {
    withFinding();
    const button = screen.getByRole("button", { name: "Show details" });
    // A native button: Enter and Space click it; it is in the tab order.
    expect(button.tagName).toBe("BUTTON");
    expect(button.getAttribute("type")).toBe("button");
    expect(button.tabIndex).toBe(0);
    button.focus();
    expect(document.activeElement).toBe(button);
    fireEvent.click(button);
    expect(button.getAttribute("aria-expanded")).toBe("true");
    expect(button.textContent).toBe("Hide details");
    const details = screen.getByRole("region", { name: "Details" });
    expect(within(details).getByRole("heading", { name: "High (1)" })).toBeTruthy();
    expect(within(details).getByText("url.userinfo")).toBeTruthy();
    expect(within(details).getByText("This link hides its real destination.")).toBeTruthy();
    expect(within(details).getAllByText("http://paypal.com@evil.example/").length).toBeGreaterThan(0);
    fireEvent.click(button);
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByText("url.userinfo")).toBeNull();
  });

  it("test_rule_internals_not_rendered", () => {
    const { container } = withFinding();
    fireEvent.click(screen.getByRole("button", { name: "Show details" }));
    const text = container.textContent!;
    expect(text).toContain("url.userinfo"); // the rule name and the evidence only
    expect(text).not.toMatch(/threshold|weight|score|\d+%/i);
    expect(text).toContain("Confidence: not a model prediction");
  });

  it("renders plain text and rule ids as text, never as markup", () => {
    show({
      verdict: "dangerous",
      verdict_summary: "s",
      findings: [finding({ severity: "HIGH", plain: "<b>x</b>", rule_id: "a‮b" })],
    });
    fireEvent.click(screen.getByRole("button", { name: "Show details" }));
    expect(document.querySelector("b")).toBeNull();
    expect(screen.getByText("<b>x</b>")).toBeTruthy();
    expect(screen.getByText("a\\u202Eb")).toBeTruthy();
  });
});
