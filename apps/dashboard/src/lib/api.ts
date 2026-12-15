import { solvePow } from "./pow";

/** All paths are relative to /api/v1, e.g. apiGet("/auth/me"). The browser only talks to
 * its own origin; next.config rewrites /api/v1 to the backend (TERVON_API_URL). */
export const API_BASE = "/api/v1";

const GENERIC_ERROR = "Request failed. Please try again.";

/** Message is the server's `detail` string or a fixed generic text, never a raw body. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(path: string, init: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(API_BASE + path, { ...init, credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "Could not reach the TERVON API.");
  }
  if (!res.ok) {
    const body: unknown = await res.json().catch(() => null);
    const detail = (body as { detail?: unknown } | null)?.detail;
    throw new ApiError(res.status, typeof detail === "string" ? detail : GENERIC_ERROR);
  }
  if (res.status === 204) return undefined as T;
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, GENERIC_ERROR);
  }
}

export function apiGet<T>(path: string): Promise<T> {
  return request<T>(path, { method: "GET" });
}

export function apiPost<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export function apiPostForm<T>(path: string, body: FormData): Promise<T> {
  return request<T>(path, { method: "POST", body });
}

const BAD_CHALLENGE = "The demo challenge was invalid. Please try again.";
const POW_FAILED = "Could not complete the demo session check. Please try again.";

/** Fired on window after a demo session starts, so the shell can drop its sign-in prompt. */
export const SESSION_EVENT = "tervon:session";

/** Anonymous demo: fetch a challenge, solve its proof-of-work off the UI thread, then
 * post it; the backend answers with the `tervon_session` cookie. Aborting stops the solver. */
export async function startDemoSession(signal?: AbortSignal): Promise<void> {
  const { token, difficulty_bits: bits } = await apiGet<{ token: unknown; difficulty_bits: unknown }>(
    "/demo/challenge",
  );
  // Same bounds as the backend's pow_difficulty_bits; anything else is not worth solving.
  if (typeof token !== "string" || !Number.isInteger(bits) || (bits as number) < 8 || (bits as number) > 28) {
    throw new ApiError(0, BAD_CHALLENGE);
  }
  let nonce: string;
  try {
    nonce = await solvePow(token, bits as number, signal);
  } catch (e) {
    if (signal?.aborted) throw e;
    throw new ApiError(0, POW_FAILED);
  }
  await apiPost("/demo/session", { token, nonce });
  if (typeof window !== "undefined") window.dispatchEvent(new Event(SESSION_EVENT));
}
