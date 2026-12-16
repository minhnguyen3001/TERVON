import { vi } from "vitest";

export function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

type Handler = (init: RequestInit) => Response | Promise<Response>;

/** fetch stub keyed by "METHOD /api/v1/path"; a list of handlers is used in order (last repeats). */
export function routeFetch(routes: Record<string, Handler | Handler[]>) {
  const used: Record<string, number> = {};
  const mock = vi.fn(async (url: string, init: RequestInit = {}) => {
    const key = `${init.method ?? "GET"} ${url}`;
    const entry = routes[key];
    if (!entry) throw new Error(`unexpected request ${key}`);
    const list = Array.isArray(entry) ? entry : [entry];
    const i = Math.min(used[key] ?? 0, list.length - 1);
    used[key] = (used[key] ?? 0) + 1;
    return list[i](init);
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}

export function calls(mock: ReturnType<typeof routeFetch>, key: string) {
  return mock.mock.calls.filter(([url, init]) => `${init?.method ?? "GET"} ${url}` === key);
}

/** Stands in for the browser EventSource (jsdom has none). */
export class FakeEventSource {
  static instances: FakeEventSource[] = [];
  listeners: Record<string, ((e: MessageEvent) => void)[]> = {};
  onerror: ((e: Event) => void) | null = null;
  closed = false;
  constructor(readonly url: string) {
    FakeEventSource.instances.push(this);
  }
  addEventListener(type: string, fn: (e: MessageEvent) => void) {
    (this.listeners[type] ??= []).push(fn);
  }
  close() {
    this.closed = true;
  }
  emit(type: string, data: unknown) {
    for (const fn of this.listeners[type] ?? []) fn({ data: JSON.stringify(data) } as MessageEvent);
  }
  fail() {
    this.onerror?.(new Event("error"));
  }
  static get last(): FakeEventSource {
    return FakeEventSource.instances[FakeEventSource.instances.length - 1];
  }
}

export const ID = "11111111-2222-3333-4444-555555555555";

export function finding(over: Record<string, unknown> = {}) {
  return {
    id: crypto.randomUUID(),
    engine: "indicator_inventory",
    engine_version: "0.1.0",
    severity: "INFO",
    category: "indicator",
    cwe: null,
    prediction: null,
    confidence: null,
    evidence: "example evidence",
    explanation: "An explanation.",
    remediation: "",
    file_path: null,
    line_start: null,
    line_end: null,
    rule_id: null,
    plain: null,
    ...over,
  };
}

export function analysis(over: Record<string, unknown> = {}) {
  return {
    id: ID,
    status: "succeeded",
    progress: 100,
    input_type: "email",
    filename: null,
    created_at: "2026-12-16T00:00:00Z",
    error: null,
    findings: [],
    indicators: [],
    findings_truncated: false,
    indicators_truncated: false,
    ...over,
  };
}
