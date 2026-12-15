import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, apiGet, apiPost, startDemoSession } from "./api";
import { solvePow } from "./pow";

// Produced by the backend verifier (tervon.core.limits.verify_pow, secret
// "known-answer-test-secret"): 9521 is the first decimal nonce that passes at 16 bits.
const KAV_TOKEN =
  "v1.1765843200.16.AAAAAAAAAAAAAAAA.70260749838877666e7889389d1a10b8ac66033212e67d562212bb51a0b2748c";
const KAV_NONCE = "9521";

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function failure(p: Promise<unknown>): Promise<ApiError> {
  try {
    await p;
  } catch (e) {
    return e as ApiError;
  }
  throw new Error("expected the request to fail");
}

afterEach(() => vi.unstubAllGlobals());

describe("api client", () => {
  it("sends same-origin credentials to /api/v1 and parses JSON", async () => {
    const fetchMock = vi.fn().mockResolvedValue(json(200, { ok: true }));
    vi.stubGlobal("fetch", fetchMock);
    await expect(apiGet<{ ok: boolean }>("/auth/me")).resolves.toEqual({ ok: true });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/v1/auth/me");
    expect(init.credentials).toBe("same-origin");
  });

  it("posts JSON bodies", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);
    await expect(apiPost("/auth/logout", {})).resolves.toBeUndefined();
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/v1/auth/logout");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("same-origin");
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/json");
    expect(init.body).toBe("{}");
  });

  it("test_api_error_surfaces_message_without_stack", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(401, { detail: "Invalid email or password" })));
    const err = await failure(apiPost("/auth/login", { email: "a@b.co", password: "x" }));
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(401);
    expect(err.message).toBe("Invalid email or password");
    expect(err.message).not.toMatch(/\n|\bat\s|Error:/);
  });

  it("uses a generic message when the error body is not JSON or detail is not a string", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response("<html>Traceback (most recent call last)</html>", { status: 500 })),
    );
    const err = await failure(apiGet("/auth/me"));
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(500);
    expect(err.message).toBe("Request failed. Please try again.");

    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(json(422, { detail: [{ loc: ["body"], msg: "bad" }] })));
    const err2 = await failure(apiGet("/auth/me"));
    expect(err2.status).toBe(422);
    expect(err2.message).toBe("Request failed. Please try again.");
  });

  it("turns a network failure into an ApiError with a fixed message", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    const err = await failure(apiGet("/auth/me"));
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(0);
    expect(err.message).toBe("Could not reach the TERVON API.");
  });
});

describe("proof of work", () => {
  it("finds the same first nonce as the Python verifier", async () => {
    await expect(solvePow(KAV_TOKEN, 16)).resolves.toBe(KAV_NONCE);
  });

  it("test_startDemoSession_solves_pow_and_posts", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(json(200, { token: KAV_TOKEN, difficulty_bits: 16 }))
      .mockResolvedValueOnce(json(201, { user_id: "u", org_id: "o", role: "analyst", is_anonymous: true, email: null }));
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("Worker", undefined); // force the chunked main-thread fallback
    await startDemoSession();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/demo/challenge");
    const [url, init] = fetchMock.mock.calls[1];
    expect(url).toBe("/api/v1/demo/session");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body)).toEqual({ token: KAV_TOKEN, nonce: KAV_NONCE });
  });
});
