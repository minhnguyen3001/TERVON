import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, expect, test, vi } from "vitest";
import { leadingZeroBits, sha256 } from "../../dashboard/src/lib/sha256";
import * as pow from "../../dashboard/src/lib/pow";
import { ClientError, TervonClient } from "./client";

vi.mock("../../dashboard/src/lib/pow", async (orig) => {
  const real = await orig<typeof import("../../dashboard/src/lib/pow")>();
  return { ...real, solvePowChunked: vi.fn(real.solvePowChunked) };
});

const ORIGIN = "http://tervon.test";

function reply(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

test("test_client_uses_same_pow_solver_as_dashboard", async () => {
  const fetchSpy = vi
    .fn()
    .mockResolvedValueOnce(reply(200, { token: "challenge-token", difficulty_bits: 8 }))
    .mockResolvedValueOnce(reply(201, { ok: true }));
  vi.stubGlobal("fetch", fetchSpy);
  await new TervonClient(ORIGIN).startSession();

  expect(pow.solvePowChunked).toHaveBeenCalledWith("challenge-token", 8, undefined);
  const [url, init] = fetchSpy.mock.calls[1];
  expect(url).toBe(`${ORIGIN}/api/v1/demo/session`);
  const { token, nonce } = JSON.parse(init.body);
  expect(token).toBe("challenge-token");
  expect(leadingZeroBits(sha256(new TextEncoder().encode(token + nonce)))).toBeGreaterThanOrEqual(8);

  // No second solver in the extension: no SHA-256 or nonce search of its own.
  for (const name of readdirSync(import.meta.dirname)) {
    if (name.endsWith(".test.ts")) continue;
    const src = readFileSync(join(import.meta.dirname, name), "utf8");
    expect(src).not.toMatch(/sha256|searchNonce|leadingZeroBits/);
  }
});

test("every call goes to the TERVON origin with credentials included", async () => {
  const fetchSpy = vi.fn(async () => reply(202, { id: "abc" }));
  vi.stubGlobal("fetch", fetchSpy);
  const client = new TervonClient(ORIGIN);
  expect(await client.analyzeUrl("https://example.test/")).toBe("abc");
  const features = { forms: [], link_count: 0, external_link_count: 0, has_hidden_frame: false };
  expect(await client.analyzePage("https://example.test/", features)).toBe("abc");
  fetchSpy.mockResolvedValueOnce(reply(200, { id: "abc", status: "queued" }));
  await client.getResult("a/b");

  const calls = fetchSpy.mock.calls as unknown as [string, RequestInit][];
  expect(calls.map(([u]) => u)).toEqual([
    `${ORIGIN}/api/v1/analyses`,
    `${ORIGIN}/api/v1/analyses`,
    `${ORIGIN}/api/v1/analyses/a%2Fb`,
  ]);
  for (const [, init] of calls) expect(init.credentials).toBe("include");
  expect(JSON.parse(calls[0][1].body as string)).toEqual({ url: "https://example.test/" });
  expect(JSON.parse(calls[1][1].body as string)).toEqual({ url: "https://example.test/", page_features: features });
});

test("server errors become fixed messages, never the server's text", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => reply(400, { detail: "<b>echoed input</b>" })));
  const err = await new TervonClient(ORIGIN).analyzeUrl("https://example.test/").catch((e) => e);
  expect(err).toBeInstanceOf(ClientError);
  expect(err.status).toBe(400);
  expect(err.message).toBe("The check could not be sent. Please try again.");

  vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("offline"))));
  const down = (await new TervonClient(ORIGIN).getResult("x").catch((e) => e)) as ClientError;
  expect(down.message).toBe("Could not reach the TERVON server.");

  vi.stubGlobal("fetch", vi.fn(async () => reply(200, { token: "t", difficulty_bits: 40 })));
  const bad = await new TervonClient(ORIGIN).startSession().catch((e) => e);
  expect(bad.message).toBe("The demo challenge was invalid. Please try again.");
  expect(pow.solvePowChunked).not.toHaveBeenCalled();
});
