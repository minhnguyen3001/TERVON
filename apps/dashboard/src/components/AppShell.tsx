"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { ApiError, SESSION_EVENT, apiGet, startDemoSession } from "@/lib/api";

// Only pages that exist. Engines get an entry when their page is built.
const NAV = [
  { href: "/", label: "Overview" },
  { href: "/analyze", label: "Analyze" },
  { href: "/samples", label: "Samples" },
  { href: "/about", label: "About and limits" },
];

type Session = "checking" | "signed-in" | "none" | "starting";

export default function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const [session, setSession] = useState<Session>("checking");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiGet("/auth/me").then(
      () => setSession("signed-in"),
      (e: unknown) => {
        setSession("none");
        if (!(e instanceof ApiError && e.status === 401)) setError(messageOf(e));
      },
    );
    // A page may start a demo session itself (on a 401): drop the prompt when it does.
    const onSession = () => {
      setSession("signed-in");
      setError(null);
    };
    window.addEventListener(SESSION_EVENT, onSession);
    return () => window.removeEventListener(SESSION_EVENT, onSession);
  }, []);

  async function startDemo() {
    setSession("starting");
    setError(null);
    try {
      await startDemoSession();
      setSession("signed-in");
    } catch (e) {
      setSession("none");
      setError(messageOf(e));
    }
  }

  const showSessionPrompt = pathname !== "/login" && (session === "none" || session === "starting");

  return (
    <div className="flex min-h-screen flex-col">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-10 focus:rounded focus:bg-accent focus:px-3 focus:py-2 focus:text-bg"
      >
        Skip to content
      </a>
      <header className="flex items-center border-b border-line bg-surface px-6 py-3">
        <Link href="/" className="rounded text-lg font-semibold tracking-[0.25em] text-fg">
          TERVON
        </Link>
      </header>
      <div className="flex flex-1">
        <nav aria-label="Primary" className="w-48 shrink-0 border-r border-line bg-surface p-3">
          <ul className="space-y-1">
            {NAV.map(({ href, label }) => {
              const current = pathname === href;
              return (
                <li key={href}>
                  <Link
                    href={href}
                    aria-current={current ? "page" : undefined}
                    className={`block rounded px-3 py-2 text-sm ${
                      current ? "bg-bg font-medium text-accent" : "text-muted hover:text-fg"
                    }`}
                  >
                    {label}
                  </Link>
                </li>
              );
            })}
          </ul>
        </nav>
        <main id="main" tabIndex={-1} className="flex-1 p-6">
          {showSessionPrompt && (
            <section
              aria-label="Session"
              className="mb-6 flex flex-wrap items-center gap-3 rounded border border-line bg-surface p-4 text-sm"
            >
              <p className="text-muted">You are not signed in. Start a demo session or sign in.</p>
              <button
                type="button"
                onClick={startDemo}
                disabled={session === "starting"}
                className="rounded bg-accent px-3 py-1.5 font-medium text-bg disabled:opacity-70"
              >
                {session === "starting" ? "Starting demo session…" : "Start demo session"}
              </button>
              <Link href="/login" className="rounded text-accent underline">
                Sign in
              </Link>
            </section>
          )}
          {error && (
            <p role="alert" className="mb-6 text-sm text-danger">
              {error}
            </p>
          )}
          {children}
        </main>
      </div>
    </div>
  );
}

function messageOf(e: unknown): string {
  return e instanceof ApiError ? e.message : "Something went wrong. Please try again.";
}
