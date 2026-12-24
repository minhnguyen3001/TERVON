"use client";

import { useEffect, useRef, useState } from "react";
import { safeText } from "@/lib/safeText";
import SafeText from "./SafeText";
import VerdictBanner, { isVerdict } from "./VerdictBanner";

// Shapes of backend/tervon/api/routes/analyses.py (FindingOut, IndicatorOut, AnalysisOut).
export type Finding = {
  id: string;
  engine: string;
  engine_version: string;
  severity: string;
  category: string;
  cwe: string | null;
  prediction: string | null;
  confidence: number | null;
  evidence: string;
  explanation: string;
  remediation: string;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  // Phishing and codebase rules only: the rule's name and its fixed plain-words sentence (null otherwise).
  rule_id?: string | null;
  plain?: string | null;
};

export type Analysis = {
  id: string;
  status: string;
  progress: number;
  input_type: string;
  filename: string | null;
  created_at: string;
  error: string | null;
  findings: Finding[];
  indicators: { kind: string; value: string }[];
  // True when the API cut the list at its cap (1000) and more exist.
  findings_truncated: boolean;
  indicators_truncated: boolean;
  // Set once the analysis succeeded (tervon.verdict); absent or null otherwise.
  verdict?: string | null;
  verdict_summary?: string | null;
  did_not_check?: string[];
};

// Backend tervon.limits.SEVERITIES, most severe first.
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

function label(severity: string): string {
  return severity.charAt(0) + severity.slice(1).toLowerCase();
}

// Unknown severities sort after INFO.
function rank(severity: string): number {
  const i = SEVERITIES.indexOf(severity);
  return i < 0 ? SEVERITIES.length : i;
}

function location(f: Finding): string | null {
  if (!f.file_path) return null;
  if (f.line_start == null) return f.file_path;
  const end = f.line_end != null && f.line_end !== f.line_start ? `-${f.line_end}` : "";
  return `${f.file_path}:${f.line_start}${end}`;
}

export default function ResultsView({ analysis, onReset }: { analysis: Analysis; onReset: () => void }) {
  const heading = useRef<HTMLHeadingElement>(null);
  const banner = useRef<HTMLElement>(null);
  const [open, setOpen] = useState(false);
  // A finished result moves focus to its verdict banner; anything else to the results heading.
  useEffect(() => (banner.current ?? heading.current)?.focus(), []);

  const failed = analysis.status === "failed" || analysis.status === "expired";
  const verdict = !failed && isVerdict(analysis.verdict) ? analysis.verdict : null;
  const notChecked = analysis.did_not_check ?? [];
  // Known severities in order, then anything unexpected so no finding is hidden.
  const order = [...SEVERITIES, ...new Set(analysis.findings.map((f) => f.severity).filter((s) => !SEVERITIES.includes(s)))];
  const groups = order
    .map((severity) => ({ severity, items: analysis.findings.filter((f) => f.severity === severity) }))
    .filter((g) => g.items.length > 0);

  // Repositories: findings with a file are grouped by file (worst file first); the engine's
  // summaries (no file) sit in their own section.
  const code = analysis.input_type === "repository";
  const inFiles = analysis.findings
    .filter((f) => f.file_path)
    .sort((a, b) => rank(a.severity) - rank(b.severity) || (a.line_start ?? 0) - (b.line_start ?? 0));
  // A reduce, not Map.groupBy: that throws on browsers older than Chrome 117 / Safari 17.4.
  const byFile = inFiles.reduce((m, f) => m.set(f.file_path!, [...(m.get(f.file_path!) ?? []), f]), new Map<string, Finding[]>());
  const files = [...byFile]
    .map(([path, items]) => ({ path, items, worst: rank(items[0].severity) }))
    .sort((a, b) => a.worst - b.worst || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const summaries = analysis.findings.filter((f) => !f.file_path);
  const counts = order
    .map((s) => [s, inFiles.filter((f) => f.severity === s).length] as const)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${label(s)} ${n}`)
    .join(", ");
  const countLine = !code
    ? null
    : analysis.findings_truncated
      ? `Findings by severity (first ${inFiles.length} listed): ${counts || "none"}`
      : counts && `Findings by severity: ${counts}`;

  // With a verdict the full findings view sits behind "Show details"; without one (failed or older
  // results) it is shown as it always was.
  const findings = (
    <>
      {!failed && groups.length === 0 && <p>No findings.</p>}
      {analysis.findings_truncated && (
        <p className="text-sm text-muted">
          <SafeText value={`Showing the first ${analysis.findings.length} findings; more were found.`} />
        </p>
      )}
      {code && summaries.length > 0 && (
        <section aria-labelledby="summary-heading">
          <h3 id="summary-heading" className="text-lg font-semibold">
            Repository summary
          </h3>
          <ul className="mt-2 space-y-3">
            {summaries.map((f) => (
              <li key={f.id}>
                <FindingCard finding={f} />
              </li>
            ))}
          </ul>
        </section>
      )}
      {code &&
        files.map(({ path, items }) => (
          <section key={path} aria-label={`File ${safeText(path).text}`}>
            <h3 className="font-mono text-lg font-semibold break-all">
              <SafeText value={path} />
            </h3>
            <ul className="mt-2 space-y-3">
              {items.map((f) => (
                <li key={f.id}>
                  <FindingCard finding={f} />
                </li>
              ))}
            </ul>
          </section>
        ))}
      {!code && groups.map(({ severity, items }, n) => {
        const title = `${label(severity)} (${items.length})`;
        const id = `severity-${n}`;
        return (
          <section key={severity} aria-labelledby={id}>
            <h3 id={id} className="text-lg font-semibold">
              <SafeText value={title} />
            </h3>
            <ul className="mt-2 space-y-3">
              {items.map((f) => (
                <li key={f.id}>
                  <FindingCard finding={f} />
                </li>
              ))}
            </ul>
          </section>
        );
      })}
      <section aria-labelledby="indicators-heading">
        <h3 id="indicators-heading" className="text-lg font-semibold">
          <SafeText
            value={
              analysis.indicators_truncated
                ? `Indicators (first ${analysis.indicators.length})`
                : `Indicators (${analysis.indicators.length})`
            }
          />
        </h3>
        {analysis.indicators_truncated && (
          <p className="text-sm text-muted">
            <SafeText value={`Showing the first ${analysis.indicators.length} indicators; more were found.`} />
          </p>
        )}
        {analysis.indicators.length > 0 && (
          <table className="mt-2 w-full table-fixed text-left text-sm">
            <thead className="text-muted">
              <tr>
                <th scope="col" className="w-40 py-1">Kind</th>
                <th scope="col" className="py-1">Value</th>
              </tr>
            </thead>
            <tbody>
              {analysis.indicators.map((i, n) => (
                <tr key={n} className="border-t border-line align-top">
                  <td className="py-1 pr-2 break-words">
                    <SafeText value={i.kind} />
                  </td>
                  <td className="py-1 font-mono break-all">
                    <SafeText value={i.value} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );

  return (
    <section aria-labelledby="results-heading" className="mt-6 space-y-6">
      <h2 id="results-heading" ref={heading} tabIndex={-1} className="text-xl font-semibold">
        Results
      </h2>
      <p className="text-sm text-muted">
        Status: <SafeText value={analysis.status} /> · Input type: <SafeText value={analysis.input_type} />
        {analysis.filename && (
          <>
            {" "}
            · File: <SafeText value={analysis.filename} />
          </>
        )}
      </p>
      {failed && (
        <p role="alert" className="text-danger">
          <SafeText value={analysis.error ?? "The analysis did not finish."} />
        </p>
      )}
      {verdict && (
        <>
          <VerdictBanner ref={banner} verdict={verdict} summary={analysis.verdict_summary ?? null} counts={countLine || null} />
          {notChecked.length > 0 && (
            <section aria-labelledby="not-checked-heading">
              <h3 id="not-checked-heading" className="text-lg font-semibold">
                What TERVON did not check
              </h3>
              <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
                {notChecked.map((item, n) => (
                  <li key={n}>
                    <SafeText value={item} />
                  </li>
                ))}
              </ul>
            </section>
          )}
          <button
            type="button"
            aria-expanded={open}
            aria-controls="results-details"
            onClick={() => setOpen((o) => !o)}
            className="rounded border border-field px-3 py-1.5 font-medium text-fg"
          >
            {open ? "Hide details" : "Show details"}
          </button>
          {open && (
            <section id="results-details" aria-label="Details" className="space-y-6">
              {findings}
            </section>
          )}
        </>
      )}
      {!verdict && findings}
      <button type="button" onClick={onReset} className="rounded bg-accent px-3 py-1.5 font-medium text-bg">
        Analyze another
      </button>
    </section>
  );
}

function FindingCard({ finding: f }: { finding: Finding }) {
  const where = location(f);
  return (
    <article className="rounded border border-line bg-surface p-4 text-sm">
      <h4 className="font-medium">
        <SafeText value={f.category} />
      </h4>
      <p className="mt-1 text-muted">
        <SafeText value={`${f.engine} ${f.engine_version}`} />
      </p>
      {f.rule_id && (
        <p className="mt-1 text-muted">
          <span>Rule: </span>
          <span>
            <SafeText value={f.rule_id} />
          </span>
        </p>
      )}
      {f.plain && (
        <p className="mt-2">
          <SafeText value={f.plain} max={500} />
        </p>
      )}
      {(where || f.cwe) && (
        <p className="mt-1 flex flex-wrap items-center gap-2 text-muted">
          {where && (
            <span className="font-mono break-all">
              <SafeText value={where} />
            </span>
          )}
          {f.cwe && (
            <span className="rounded border border-line px-1.5 text-xs">
              <SafeText value={f.cwe} />
            </span>
          )}
        </p>
      )}
      <pre className="mt-2 max-h-80 overflow-auto rounded bg-bg p-2 font-mono whitespace-pre-wrap break-words">
        <SafeText value={f.evidence} max={2000} multiline />
      </pre>
      <p className="mt-2 whitespace-pre-wrap">
        <SafeText value={f.explanation} max={2000} multiline />
      </p>
      {f.remediation && (
        <p className="mt-2 whitespace-pre-wrap">
          <span className="text-muted">Remediation: </span>
          <span>
            <SafeText value={f.remediation} max={2000} multiline />
          </span>
        </p>
      )}
      <p className="mt-2 text-muted">
        Confidence:{" "}
        {f.confidence == null ? (
          "not a model prediction"
        ) : (
          <>
            {f.confidence}
            {f.prediction && (
              <>
                {" ("}
                <SafeText value={f.prediction} />
                {")"}
              </>
            )}
          </>
        )}
      </p>
    </article>
  );
}
