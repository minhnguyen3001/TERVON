"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { API_BASE, ApiError, apiGet, startDemoSession } from "@/lib/api";
import ResultsView, { type Analysis } from "./ResultsView";
import SafeText from "./SafeText";

export type RunState =
  | { phase: "idle"; error?: string }
  | { phase: "submitting"; demo: boolean }
  | { phase: "running"; progress: number; message: string | null; note?: string }
  | { phase: "done"; analysis: Analysis };

const FINAL = ["succeeded", "failed", "expired"];
const POLL_MS = 1000;
const MAX_POLLS = 180; // 3 minutes: well past the backend's analysis timeout and reaper
const MAX_POLL_FAILURES = 3;
const LOST = "Lost contact with the TERVON API while waiting for results. The analysis may still finish: try again later.";
const TOO_LONG = "The analysis is taking longer than expected. Try again later.";

function messageOf(e: unknown): string {
  return e instanceof ApiError ? e.message : "Something went wrong. Please try again.";
}

/** Runs `call`; on 401 starts a demo session once (calling `onStarting` first) and retries. */
export async function withDemoSession<T>(call: () => Promise<T>, onStarting: () => void, signal: AbortSignal): Promise<T> {
  try {
    return await call();
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 401)) throw e;
  }
  signal.throwIfAborted();
  onStarting();
  await startDemoSession(signal);
  return call();
}

const clamp = (p: number) => Math.min(100, Math.max(0, p));

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => (clearTimeout(t), reject(signal.reason)), { once: true });
  });
}

type Progress = (progress: number, message: string | null, note?: string) => void;

/** Live events until the stream ends or fails. Resolves false if it failed. */
function stream(path: string, onProgress: Progress, signal: AbortSignal): Promise<boolean> {
  if (typeof EventSource === "undefined") return Promise.resolve(false);
  return new Promise((resolve) => {
    // Same origin, so the session cookie goes along without withCredentials.
    const es = new EventSource(`${API_BASE}${path}/events`);
    const stop = (ok: boolean) => {
      es.close(); // also stops the browser's automatic reconnect
      signal.removeEventListener("abort", onAbort);
      resolve(ok);
    };
    const onAbort = () => stop(false);
    signal.addEventListener("abort", onAbort, { once: true });
    es.addEventListener("progress", (e: MessageEvent<string>) => {
      try {
        const d = JSON.parse(e.data) as { message?: unknown; progress?: unknown };
        onProgress(typeof d.progress === "number" ? clamp(d.progress) : 0, typeof d.message === "string" ? d.message : null);
      } catch {
        // a malformed frame is skipped; the final GET is the source of truth
      }
    });
    es.addEventListener("end", () => stop(true));
    es.onerror = () => stop(false);
  });
}

/** Follows an analysis to a final status: live events first, then GET (polling every second
 * if the stream failed or ended early). */
async function follow(id: string, onProgress: Progress, signal: AbortSignal): Promise<Analysis> {
  const path = `/analyses/${encodeURIComponent(id)}`;
  const streamed = await stream(path, onProgress, signal);
  signal.throwIfAborted();
  const note = streamed ? undefined : "Live updates are unavailable; checking every second.";
  let failures = 0;
  for (let i = 0; i < MAX_POLLS; i++) {
    if (i > 0) await sleep(POLL_MS, signal);
    try {
      const a = await apiGet<Analysis>(path);
      signal.throwIfAborted();
      if (FINAL.includes(a.status)) return a;
      failures = 0;
      onProgress(clamp(a.progress), null, note);
    } catch (e) {
      if (signal.aborted) throw e;
      if (e instanceof ApiError && e.status >= 400 && e.status < 500) throw e;
      if (++failures >= MAX_POLL_FAILURES) throw new ApiError(0, LOST);
    }
  }
  throw new ApiError(0, TOO_LONG);
}

/** Submit-and-follow state shared by the Analyze and Samples pages. */
export function useAnalysisRun() {
  const [state, setState] = useState<RunState>({ phase: "idle" });
  const current = useRef<AbortController | null>(null);
  useEffect(() => () => current.current?.abort(), []);

  const run = useCallback(async (submit: () => Promise<{ id: string }>) => {
    current.current?.abort();
    const ctrl = new AbortController();
    current.current = ctrl;
    const { signal } = ctrl;
    setState({ phase: "submitting", demo: false });
    try {
      const { id } = await withDemoSession(submit, () => setState({ phase: "submitting", demo: true }), signal);
      signal.throwIfAborted();
      setState({ phase: "running", progress: 0, message: null });
      const analysis = await follow(
        id,
        (progress, message, note) =>
          setState((s) => ({
            phase: "running",
            progress,
            message: message ?? (s.phase === "running" ? s.message : null),
            note,
          })),
        signal,
      );
      setState({ phase: "done", analysis });
    } catch (e) {
      if (!signal.aborted) setState({ phase: "idle", error: messageOf(e) });
    }
  }, []);

  const reset = useCallback(() => {
    current.current?.abort();
    setState({ phase: "idle" });
  }, []);

  return { state, run, reset };
}

/** Status, progress and results for one run; renders nothing while idle without an error. */
export default function AnalysisRunner({ state, onReset }: { state: RunState; onReset: () => void }) {
  switch (state.phase) {
    case "idle":
      return state.error ? (
        <p role="alert" className="mt-4 text-sm text-danger">
          <SafeText value={state.error} />
        </p>
      ) : null;
    case "submitting":
      return (
        <p role="status" className="mt-4 text-sm text-muted">
          {state.demo ? "Starting demo session..." : "Submitting..."}
        </p>
      );
    case "running":
      return (
        <section aria-label="Analysis in progress" className="mt-6 space-y-2">
          <div
            role="progressbar"
            aria-label="Analysis progress"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={state.progress}
            className="h-3 w-full overflow-hidden rounded bg-surface ring-1 ring-field"
          >
            <div className="h-full bg-accent transition-[width]" style={{ width: `${state.progress}%` }} />
          </div>
          <p aria-live="polite" className="text-sm">
            {state.message === null ? "Waiting for the analysis to start..." : <SafeText value={state.message} />}
          </p>
          {state.note && <p className="text-sm text-muted">{state.note}</p>}
        </section>
      );
    case "done":
      return <ResultsView analysis={state.analysis} onReset={onReset} />;
  }
}
