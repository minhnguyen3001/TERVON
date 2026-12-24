import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, expect, test, vi } from "vitest";
import * as pow from "../../dashboard/src/lib/pow";
import { ClientError, TervonClient } from "./client";

vi.mock("../../dashboard/src/lib/pow", async (orig) => {
  const real = await orig<typeof import("../../dashboard/src/lib/pow")>();
  return { ...real, solvePowChunked: vi.fn(real.solvePowChunked) };
});

const ORIGIN = "http://tervon.test";

function reply(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

test("uses the dashboard's proof-of-work solver and keeps only the session cookie, in memory", async () => {
  const fetchSpy = vi
    .fn()
    .mockResolvedValueOnce(reply(200, { token: "challenge-token", difficulty_bits: 8 }))
    .mockResolvedValueOnce(reply(201, {}, { "Set-Cookie": "tervon_session=abc; HttpOnly; Path=/" }))
    .mockResolvedValueOnce(reply(202, { id: "x/y" }))
    .mockResolvedValueOnce(reply(200, { status: "running" }))
    .mockResolvedValueOnce(reply(200, { status: "succeeded", findings: [] }));
  vi.stubGlobal("fetch", fetchSpy);
  const client = new TervonClient(ORIGIN);
  await client.startSession();
  expect(pow.solvePowChunked).toHaveBeenCalledWith("challenge-token", 8, undefined);
  expect(await client.analyzeRepository(new Uint8Array([80, 75]))).toBe("x/y");
  expect(await client.waitForResult("x/y", { intervalMs: 1 })).toEqual({ status: "succeeded", findings: [] });
  const urls = fetchSpy.mock.calls.map(([u]) => u);
  expect(urls[3]).toBe(`${ORIGIN}/api/v1/analyses/x%2Fy`);
  expect(new Headers(fetchSpy.mock.calls[2][1].headers).get("cookie")).toBe("tervon_session=abc");

  // No second solver here: no SHA-256 or nonce search of its own.
  for (const name of readdirSync(import.meta.dirname)) {
    if (!name.endsWith(".ts") || name.endsWith(".test.ts")) continue;
    expect(readFileSync(join(import.meta.dirname, name), "utf8")).not.toMatch(/sha256|searchNonce|leadingZeroBits/);
  }
});

test("server errors become fixed messages, never the server's text", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => reply(400, { detail: "<b>echoed input</b>" })));
  const err = await new TervonClient(ORIGIN).analyzeRepository(new Uint8Array()).catch((e) => e);
  expect(err).toBeInstanceOf(ClientError);
  expect(err.message).toBe("The check could not be sent. Please try again.");

  vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("offline"))));
  expect(((await new TervonClient(ORIGIN).getResult("x").catch((e) => e)) as Error).message).toBe("Could not reach the TERVON server.");

  vi.stubGlobal("fetch", vi.fn(async () => reply(200, { token: "t", difficulty_bits: 40 })));
  expect(((await new TervonClient(ORIGIN).startSession().catch((e) => e)) as Error).message).toBe("The demo challenge was invalid. Please try again.");

  vi.stubGlobal("fetch", vi.fn(async () => reply(200, { status: "queued" })));
  const slow = await new TervonClient(ORIGIN).waitForResult("x", { intervalMs: 1, timeoutMs: 5 }).catch((e) => e);
  expect(slow.message).toBe("The check took too long. Please try again.");
});
