"use client";

import { useState, type DragEvent, type FormEvent } from "react";
import AnalysisRunner, { useAnalysisRun } from "@/components/AnalysisRunner";
import SafeText from "@/components/SafeText";
import { apiPost, apiPostForm } from "@/lib/api";
import { HOURLY_ANALYSIS_LIMIT, MAX_UPLOAD_BYTES, MAX_UPLOAD_LABEL } from "@/lib/limits";

type Created = { id: string };

export default function AnalyzePage() {
  const { state, run, reset } = useAnalysisRun();
  const [file, setFile] = useState<File | null>(null);
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);

  function submitFile(e: FormEvent) {
    e.preventDefault();
    if (!file) return setProblem("Choose a file first.");
    if (file.size === 0) return setProblem("This file is empty.");
    if (file.size > MAX_UPLOAD_BYTES) return setProblem(`This file is larger than the ${MAX_UPLOAD_LABEL} limit.`);
    setProblem(null);
    const form = new FormData();
    form.append("file", file);
    run(() => apiPostForm<Created>("/analyses", form));
  }

  function submitText(e: FormEvent) {
    e.preventDefault();
    if (!text.trim()) return setProblem("Paste some text first.");
    if (new TextEncoder().encode(text).length > MAX_UPLOAD_BYTES) {
      return setProblem(`This text is larger than the ${MAX_UPLOAD_LABEL} limit.`);
    }
    setProblem(null);
    // Always {"text"}: the backend detects a lone http(s) URL in text as a URL anyway.
    run(() => apiPost<Created>("/analyses", { text }));
  }

  function onDrop(e: DragEvent) {
    e.preventDefault();
    setDragging(false);
    const { files } = e.dataTransfer;
    if (files.length > 1) return setProblem("Only one file at a time");
    if (files[0]) {
      setProblem(null);
      setFile(files[0]);
    }
  }

  function analyzeAnother() {
    reset();
    setFile(null);
    setText("");
  }

  const busy = state.phase !== "idle";

  return (
    <>
      <h1 className="text-2xl font-semibold">Analyze</h1>
      <p className="mt-2 text-muted">Submit a file, a URL or text for analysis.</p>
      <div className="mt-4 rounded border border-line bg-surface p-4 text-sm">
        <p className="font-semibold">Do not upload private material</p>
        <p className="mt-1 text-muted">
          Maximum file size: {MAX_UPLOAD_LABEL}. Up to {HOURLY_ANALYSIS_LIMIT} analyses per hour per visitor.
        </p>
      </div>

      {!busy && (
        <div className="mt-6 grid gap-6 lg:grid-cols-2">
          <form onSubmit={submitFile} className="space-y-3">
            <label
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={onDrop}
              className={`flex min-h-40 cursor-pointer flex-col items-center justify-center rounded border-2 border-dashed p-6 text-center focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-accent ${
                dragging ? "border-accent" : "border-field"
              }`}
            >
              <span className="font-medium">Choose a file or drop it here</span>
              <span className="mt-1 text-sm text-muted">
                {file ? (
                  <>
                    Selected: <SafeText value={file.name} max={120} /> ({file.size} bytes)
                  </>
                ) : (
                  "No file selected"
                )}
              </span>
              <input
                type="file"
                className="sr-only"
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              />
            </label>
            <button type="submit" className="rounded bg-accent px-3 py-1.5 font-medium text-bg">
              Analyze file
            </button>
          </form>

          <form onSubmit={submitText} className="space-y-3">
            <label htmlFor="paste" className="block font-medium">
              Paste text or a URL
            </label>
            <textarea
              id="paste"
              value={text}
              onChange={(e) => setText(e.target.value)}
              rows={7}
              spellCheck={false}
              className="w-full rounded border border-field bg-bg p-2 font-mono text-sm"
            />
            <button type="submit" className="rounded bg-accent px-3 py-1.5 font-medium text-bg">
              Analyze text
            </button>
          </form>
        </div>
      )}

      {problem && !busy && (
        <p role="alert" className="mt-4 text-sm text-danger">
          {problem}
        </p>
      )}
      <AnalysisRunner state={state} onReset={analyzeAnother} />
    </>
  );
}
