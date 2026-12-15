"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Bar, BarChart, LabelList, ResponsiveContainer, XAxis } from "recharts";
import { withDemoSession } from "@/components/AnalysisRunner";
import SafeText from "@/components/SafeText";
import { ApiError, apiGet } from "@/lib/api";

// backend/tervon/api/routes/dashboard.py DashboardSummary
type Summary = {
  analyses_total: number;
  findings_by_severity: Record<string, number>;
  recent_analyses: {
    id: string;
    status: string;
    input_type: string;
    filename: string | null;
    created_at: string;
    findings_count: number;
  }[];
  indicators_total: number;
};

// Backend tervon.limits.SEVERITIES order (least to most severe), as the API returns them.
const SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

function label(severity: string): string {
  return severity.charAt(0) + severity.slice(1).toLowerCase();
}

/** "2026-12-14 09:05 UTC" from the API timestamp; anything unparsable is shown as given. */
function when(iso: string) {
  const t = new Date(iso);
  if (Number.isNaN(t.getTime())) return <SafeText value={iso} />;
  return <time dateTime={t.toISOString()}>{t.toISOString().slice(0, 16).replace("T", " ")} UTC</time>;
}

export default function OverviewPage() {
  const [summary, setSummary] = useState<Summary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [startingDemo, setStartingDemo] = useState(false);

  useEffect(() => {
    const ctrl = new AbortController();
    withDemoSession(() => apiGet<Summary>("/dashboard/summary"), () => setStartingDemo(true), ctrl.signal).then(
      (s) => !ctrl.signal.aborted && setSummary(s),
      (e: unknown) => {
        if (ctrl.signal.aborted) return;
        setError(e instanceof ApiError ? e.message : "Something went wrong. Please try again.");
      },
    );
    return () => ctrl.abort();
  }, []);

  return (
    <>
      <h1 className="text-2xl font-semibold">Overview</h1>
      {!summary && !error && (
        <p role="status" className="mt-4 text-sm text-muted">
          {startingDemo ? "Starting demo session..." : "Loading overview..."}
        </p>
      )}
      {error && (
        <p role="alert" className="mt-4 text-sm text-danger">
          <SafeText value={error} />
        </p>
      )}
      {summary &&
        (summary.analyses_total === 0 ? (
          <p className="mt-4">
            No analyses yet —{" "}
            <Link href="/samples" className="rounded text-accent underline">
              try a sample
            </Link>
          </p>
        ) : (
          <Dashboard summary={summary} />
        ))}
    </>
  );
}

function Dashboard({ summary }: { summary: Summary }) {
  const bars = SEVERITIES.map((s) => ({ severity: label(s), count: summary.findings_by_severity[s] ?? 0 }));
  // Every finding has one of these five severities (a database CHECK), so this is the total.
  const findingsTotal = bars.reduce((sum, b) => sum + b.count, 0);
  const totals = [
    ["Analyses", summary.analyses_total],
    ["Findings", findingsTotal],
    ["Indicators", summary.indicators_total],
  ] as const;

  return (
    <div className="mt-6 space-y-8">
      <section aria-label="Totals">
        <dl className="grid gap-4 sm:grid-cols-3">
          {totals.map(([name, n]) => (
            <div key={name} className="rounded border border-line bg-surface p-4">
              <dt className="text-sm text-muted">{name}</dt>
              <dd className="mt-1 text-3xl font-semibold">{n}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section aria-labelledby="severity-heading">
        <h2 id="severity-heading" className="text-xl font-semibold">
          Findings by severity
        </h2>
        <div
          role="img"
          aria-label={`Findings by severity: ${bars.map((b) => `${b.severity} ${b.count}`).join(", ")}`}
          className="mt-2 h-60 rounded border border-line bg-surface p-4"
        >
          <ResponsiveContainer width="100%" height="100%">
            {/* One series in the accent colour; each bar carries its severity name and number. */}
            <BarChart data={bars} margin={{ top: 20, right: 8, bottom: 0, left: 8 }}>
              <XAxis
                dataKey="severity"
                tickLine={false}
                axisLine={{ stroke: "var(--color-line)" }}
                tick={{ fill: "var(--color-muted)", fontSize: 13 }}
              />
              <Bar dataKey="count" fill="var(--color-accent)" radius={[4, 4, 0, 0]} isAnimationActive={false}>
                <LabelList dataKey="count" position="top" fill="var(--color-fg)" fontSize={13} />
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
        <table className="sr-only">
          <caption>Findings by severity</caption>
          <thead>
            <tr>
              <th scope="col">Severity</th>
              <th scope="col">Findings</th>
            </tr>
          </thead>
          <tbody>
            {bars.map((b) => (
              <tr key={b.severity}>
                <th scope="row">{b.severity}</th>
                <td>{b.count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section aria-labelledby="recent-heading">
        <h2 id="recent-heading" className="text-xl font-semibold">
          Recent analyses
        </h2>
        <table aria-labelledby="recent-heading" className="mt-2 w-full table-fixed text-left text-sm">
          <thead className="text-muted">
            <tr>
              <th scope="col" className="py-1">Status</th>
              <th scope="col" className="py-1">Input type</th>
              <th scope="col" className="py-1">File</th>
              <th scope="col" className="py-1">Created</th>
              <th scope="col" className="py-1">Findings</th>
            </tr>
          </thead>
          <tbody>
            {summary.recent_analyses.map((a) => (
              <tr key={a.id} className="border-t border-line align-top">
                <td className="py-1 pr-2 break-words">
                  <SafeText value={a.status} />
                </td>
                <td className="py-1 pr-2 break-words">
                  <SafeText value={a.input_type} />
                </td>
                <td className="py-1 pr-2 break-all">
                  {a.filename == null ? <span className="text-muted">No file name</span> : <SafeText value={a.filename} max={120} />}
                </td>
                <td className="py-1 pr-2">{when(a.created_at)}</td>
                <td className="py-1">{a.findings_count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
