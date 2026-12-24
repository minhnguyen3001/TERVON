import type { Ref } from "react";
import SafeText from "./SafeText";

// "findings", "review" and "nothing_analysed" are repository (code) values; "dangerous" and
// "suspicious" are phishing wording.
export type Verdict = "dangerous" | "suspicious" | "findings" | "review" | "no_rule_matched" | "nothing_analysed";

// Fixed titles. Never the word "safe" here: a clean result only says no rule matched.
const LEVELS: Record<Verdict, { title: string; border: string }> = {
  dangerous: { title: "This looks dangerous", border: "border-danger" },
  suspicious: { title: "This looks suspicious", border: "border-warn" },
  findings: { title: "Serious findings", border: "border-danger" },
  review: { title: "Findings to review", border: "border-warn" },
  no_rule_matched: { title: "No rule matched", border: "border-accent" },
  nothing_analysed: { title: "Nothing was analysed", border: "border-warn" },
};

export function isVerdict(v: unknown): v is Verdict {
  return typeof v === "string" && Object.hasOwn(LEVELS, v);
}

/** The result's headline. Focus lands here when a finished result arrives. */
export default function VerdictBanner({
  verdict,
  summary,
  counts,
  ref,
}: {
  verdict: Verdict;
  summary: string | null;
  // Repositories: the listed findings counted by severity (fixed words and numbers only).
  counts?: string | null;
  ref?: Ref<HTMLElement>;
}) {
  const { title, border } = LEVELS[verdict];
  return (
    <section
      ref={ref}
      tabIndex={-1}
      aria-labelledby="verdict-title"
      className={`rounded border border-l-8 ${border} bg-surface p-4`}
    >
      <h3 id="verdict-title" className="text-xl font-semibold">
        {title}
      </h3>
      {summary && (
        <p className="mt-2">
          <SafeText value={summary} max={500} />
        </p>
      )}
      {counts && (
        <p className="mt-2 text-sm text-muted">
          <SafeText value={counts} />
        </p>
      )}
    </section>
  );
}
