import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, startDemoSession } from "./api";
import { solvePow } from "./pow";

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

/** Stands in for a Web Worker; tests decide what it posts back. */
class FakeWorker {
  static last: FakeWorker | null = null;
  onmessage: ((e: MessageEvent) => void) | null = null;
  onerror: (() => void) | null = null;
  terminated = false;
  posted: unknown[] = [];
  constructor() {
    FakeWorker.last = this;
  }
  postMessage(m: unknown) {
    this.posted.push(m);
  }
  terminate() {
    this.terminated = true;
  }
  reply(data: unknown) {
    this.onmessage?.({ data } as MessageEvent);
  }
}

afterEach(() => {
  vi.unstubAllGlobals();
  FakeWorker.last = null;
});

describe("proof-of-work hardening", () => {
  it.each([7, 29, 16.5, Number.NaN, "16", null])(
    "rejects a challenge with difficulty_bits %s before solving or posting",
    async (bits) => {
      const fetchMock = vi.fn().mockResolvedValue(json(200, { token: "v1.t", difficulty_bits: bits }));
      vi.stubGlobal("fetch", fetchMock);
      vi.stubGlobal("Worker", FakeWorker);
      const err = await startDemoSession().catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ApiError);
      expect((err as ApiError).message).toBe("The demo challenge was invalid. Please try again.");
      expect(FakeWorker.last).toBeNull();
      expect(fetchMock).toHaveBeenCalledTimes(1);
    },
  );

  it("treats a worker message without a nonce as failure", async () => {
    vi.stubGlobal("Worker", FakeWorker);
    const p = solvePow("tok", 8);
    FakeWorker.last!.reply(null);
    await expect(p).rejects.toThrow();
    expect(FakeWorker.last!.terminated).toBe(true);
  });

  it("resolves with the worker's nonce and terminates it", async () => {
    vi.stubGlobal("Worker", FakeWorker);
    const p = solvePow("tok", 8);
    FakeWorker.last!.reply("123");
    await expect(p).resolves.toBe("123");
    expect(FakeWorker.last!.terminated).toBe(true);
  });

  it("terminates the worker when the caller aborts", async () => {
    vi.stubGlobal("Worker", FakeWorker);
    const ctrl = new AbortController();
    const p = solvePow("tok", 8, ctrl.signal);
    ctrl.abort();
    await expect(p).rejects.toThrow();
    expect(FakeWorker.last!.terminated).toBe(true);
  });

  it("startDemoSession stops without posting when aborted during the solve", async () => {
    const fetchMock = vi.fn().mockResolvedValue(json(200, { token: "v1.t", difficulty_bits: 16 }));
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("Worker", FakeWorker);
    const ctrl = new AbortController();
    const p = startDemoSession(ctrl.signal);
    await vi.waitFor(() => expect(FakeWorker.last).not.toBeNull());
    ctrl.abort();
    await expect(p).rejects.toThrow();
    expect(FakeWorker.last!.terminated).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
