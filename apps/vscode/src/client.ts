import { solvePowChunked } from "../../dashboard/src/lib/pow";

const UNREACHABLE = "Could not reach the TERVON server.";
// Any failed status, 400 included, is one fixed sentence: the server's text is never shown.
const FAILED = "The check could not be sent. Please try again.";
const BAD_CHALLENGE = "The demo challenge was invalid. Please try again.";
const POW_FAILED = "Could not complete the demo session check. Please try again.";
const TOO_SLOW = "The check took too long. Please try again.";
const SESSION_COOKIE = "tervon_session";
const FINAL = new Set(["succeeded", "failed", "expired"]);

export class ClientError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ClientError";
  }
}

/** Talks to one TERVON origin's /api/v1, as the Chrome plug-in's client does. Node's fetch has
 * no cookie jar, so the demo session cookie is kept here, in memory, for this one client (one
 * check) and sent back only to the same origin. Redirects are refused. */
export class TervonClient {
  private cookie: string | null = null;

  constructor(readonly origin: string) {}

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    if (this.cookie) headers.set("Cookie", this.cookie);
    let res: Response;
    try {
      res = await fetch(`${this.origin}/api/v1${path}`, { ...init, headers, redirect: "error" });
    } catch {
      throw new ClientError(0, UNREACHABLE);
    }
    if (!res.ok) throw new ClientError(res.status, FAILED);
    for (const line of res.headers.getSetCookie()) {
      const pair = line.split(";", 1)[0].trim();
      if (pair.startsWith(`${SESSION_COOKIE}=`)) this.cookie = pair;
    }
    try {
      return (await res.json()) as T;
    } catch {
      throw new ClientError(res.status, FAILED);
    }
  }

  /** Anonymous demo session: the dashboard's proof-of-work solver, then the server sets the cookie. */
  async startSession(signal?: AbortSignal): Promise<void> {
    const { token, difficulty_bits: bits } = await this.request<{ token: unknown; difficulty_bits: unknown }>(
      "/demo/challenge",
    );
    // Same bounds as the backend's pow_difficulty_bits.
    if (typeof token !== "string" || !Number.isInteger(bits) || (bits as number) < 8 || (bits as number) > 28) {
      throw new ClientError(0, BAD_CHALLENGE);
    }
    let nonce: string;
    try {
      nonce = await solvePowChunked(token, bits as number, signal);
    } catch (e) {
      if (signal?.aborted) throw e;
      throw new ClientError(0, POW_FAILED);
    }
    await this.request("/demo/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token, nonce }),
    });
  }

  async analyzeRepository(zip: Uint8Array): Promise<string> {
    const form = new FormData();
    form.append("file", new Blob([zip as Uint8Array<ArrayBuffer>], { type: "application/zip" }), "workspace.zip");
    const { id } = await this.request<{ id: unknown }>("/analyses", { method: "POST", body: form });
    if (typeof id !== "string") throw new ClientError(0, FAILED);
    return id;
  }

  getResult(id: string): Promise<unknown> {
    return this.request<unknown>(`/analyses/${encodeURIComponent(id)}`);
  }

  /** Polls until the analysis is final (succeeded, failed or expired). */
  async waitForResult(
    id: string,
    { intervalMs = 1000, timeoutMs = 300_000, signal }: { intervalMs?: number; timeoutMs?: number; signal?: AbortSignal } = {},
  ): Promise<{ status?: unknown }> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      signal?.throwIfAborted();
      const result = (await this.getResult(id)) as { status?: unknown };
      if (FINAL.has(result?.status as string)) return result;
      if (Date.now() >= deadline) throw new ClientError(0, TOO_SLOW);
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
  }
}
