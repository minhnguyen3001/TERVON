import { solvePowChunked } from "../../dashboard/src/lib/pow";
import type { PageFeatures } from "./pageFeatures";

const UNREACHABLE = "Could not reach the TERVON server.";
// Any failed status, 400 included, is one fixed sentence: the server's text is never shown.
const FAILED = "The check could not be sent. Please try again.";
const BAD_CHALLENGE = "The demo challenge was invalid. Please try again.";
const POW_FAILED = "Could not complete the demo session check. Please try again.";

export class ClientError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ClientError";
  }
}

/** Talks to one TERVON origin's /api/v1. Every call sends cookies (`credentials: "include"`) so
 * the demo session cookie set by startSession comes back on analyze and result calls. */
export class TervonClient {
  constructor(readonly origin: string) {}

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    let res: Response;
    try {
      res = await fetch(`${this.origin}/api/v1${path}`, { ...init, credentials: "include" });
    } catch {
      throw new ClientError(0, UNREACHABLE);
    }
    if (!res.ok) throw new ClientError(res.status, FAILED);
    try {
      return (await res.json()) as T;
    } catch {
      throw new ClientError(res.status, FAILED);
    }
  }

  private post<T>(path: string, body: unknown): Promise<T> {
    return this.request<T>(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  }

  /** Anonymous demo session: the dashboard's proof-of-work solver, then the server sets the cookie.
   * The main-thread solver: the bundled extension has no separate worker file for solvePow. */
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
    await this.post("/demo/session", { token, nonce });
  }

  async analyzeUrl(url: string): Promise<string> {
    return (await this.post<{ id: string }>("/analyses", { url })).id;
  }

  async analyzePage(url: string, features: PageFeatures): Promise<string> {
    return (await this.post<{ id: string }>("/analyses", { url, page_features: features })).id;
  }

  getResult(id: string): Promise<unknown> {
    return this.request<unknown>(`/analyses/${encodeURIComponent(id)}`);
  }
}
