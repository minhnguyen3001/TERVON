import { searchNonce } from "./powSearch";

const CHUNK = 2000;

/** Main-thread fallback (no Worker, e.g. tests): yields to the event loop between chunks. */
export async function solvePowChunked(token: string, bits: number, signal?: AbortSignal): Promise<string> {
  for (let start = 0; ; start += CHUNK) {
    signal?.throwIfAborted();
    const nonce = searchNonce(token, bits, start, CHUNK);
    if (nonce !== null) return nonce;
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

/** Solve in a Web Worker so the UI stays responsive; fall back to the chunked loop if the
 * worker cannot run. A reply without a nonce is a failure; aborting terminates the worker. */
export function solvePow(token: string, bits: number, signal?: AbortSignal): Promise<string> {
  if (typeof Worker === "undefined") return solvePowChunked(token, bits, signal);
  if (signal?.aborted) return Promise.reject(signal.reason);
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./pow.worker.ts", import.meta.url), { type: "module" });
    const stop = () => {
      worker.terminate();
      signal?.removeEventListener("abort", onAbort);
    };
    const onAbort = () => {
      stop();
      reject(signal!.reason);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    worker.onmessage = (e: MessageEvent<string | null>) => {
      stop();
      if (e.data == null) reject(new Error("proof-of-work worker found no nonce"));
      else resolve(e.data);
    };
    worker.onerror = () => {
      stop();
      resolve(solvePowChunked(token, bits, signal));
    };
    worker.postMessage({ token, bits });
  });
}
