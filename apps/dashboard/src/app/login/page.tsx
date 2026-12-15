"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { ApiError, apiPost, startDemoSession } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(action: () => Promise<unknown>, next: string) {
    setBusy(true);
    setError(null);
    try {
      await action();
      router.push(next);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Something went wrong. Please try again.");
      setBusy(false);
    }
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    void run(() => apiPost("/auth/login", { email, password }), "/");
  }

  const field = "mt-1 block w-full rounded border border-field bg-bg px-3 py-2 text-fg";

  return (
    <div className="max-w-sm">
      <h1 className="mb-6 text-2xl font-semibold">Sign in</h1>
      <form onSubmit={onSubmit} className="space-y-4">
        <label className="block text-sm">
          Email
          <input
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className={field}
          />
        </label>
        <label className="block text-sm">
          Password
          <input
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className={field}
          />
        </label>
        {error && (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        )}
        <button
          type="submit"
          disabled={busy}
          className="w-full rounded bg-accent px-3 py-2 font-medium text-bg disabled:opacity-70"
        >
          Sign in
        </button>
      </form>
      <p className="mt-6 text-sm text-muted">No account? Explore with a temporary demo session.</p>
      <button
        type="button"
        disabled={busy}
        onClick={() => void run(startDemoSession, "/analyze")}
        className="mt-2 w-full rounded border border-accent px-3 py-2 text-accent disabled:opacity-70"
      >
        Try the demo
      </button>
    </div>
  );
}
