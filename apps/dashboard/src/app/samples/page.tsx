"use client";

import { useEffect, useState } from "react";
import AnalysisRunner, { useAnalysisRun, withDemoSession } from "@/components/AnalysisRunner";
import SafeText from "@/components/SafeText";
import { ApiError, apiGet, apiPost } from "@/lib/api";
import { safeText } from "@/lib/safeText";

// backend/tervon/api/routes/samples.py SampleOut
type Sample = { id: string; title: string; description: string; input_type: string; synthetic: true };

export default function SamplesPage() {
  const { state, run, reset } = useAnalysisRun();
  const [samples, setSamples] = useState<Sample[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [startingDemo, setStartingDemo] = useState(false);

  useEffect(() => {
    const ctrl = new AbortController();
    withDemoSession(() => apiGet<Sample[]>("/samples"), () => setStartingDemo(true), ctrl.signal).then(
      (list) => !ctrl.signal.aborted && setSamples(list),
      (e: unknown) => {
        if (ctrl.signal.aborted) return;
        setLoadError(e instanceof ApiError ? e.message : "Something went wrong. Please try again.");
      },
    );
    return () => ctrl.abort();
  }, []);

  return (
    <>
      <h1 className="text-2xl font-semibold">Samples</h1>
      <p className="mt-2 text-muted">Synthetic samples you can analyze without uploading your own data.</p>

      {state.phase === "idle" && (
        <>
          {!samples && !loadError && (
            <p role="status" className="mt-4 text-sm text-muted">
              {startingDemo ? "Starting demo session..." : "Loading samples..."}
            </p>
          )}
          {loadError && (
            <p role="alert" className="mt-4 text-sm text-danger">
              <SafeText value={loadError} />
            </p>
          )}
          {samples && (
            <ul className="mt-6 grid gap-4 md:grid-cols-2">
              {samples.map((s) => (
                <li key={s.id}>
                  <article className="flex h-full flex-col rounded border border-line bg-surface p-4 text-sm">
                    <p className="text-xs font-medium uppercase tracking-wide text-accent">Synthetic sample</p>
                    <h2 className="mt-1 text-lg font-semibold">
                      <SafeText value={s.title} />
                    </h2>
                    <p className="mt-1 text-muted">
                      <SafeText value={s.description} />
                    </p>
                    <p className="mt-1 text-muted">
                      <SafeText value={`Input type: ${s.input_type}`} />
                    </p>
                    <button
                      type="button"
                      aria-label={`Run ${safeText(s.title, { max: 120 }).text}`}
                      onClick={() => run(() => apiPost<{ id: string }>(`/samples/${encodeURIComponent(s.id)}/analyze`, {}))}
                      className="mt-4 self-start rounded bg-accent px-3 py-1.5 font-medium text-bg"
                    >
                      Run
                    </button>
                  </article>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      <AnalysisRunner state={state} onReset={reset} />
    </>
  );
}
