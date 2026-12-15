import { searchNonce } from "./powSearch";

const CHUNK = 2000;

/** Main-thread fallback (no Worker, e.g. tests): yields to the event loop between chunks. */
export async function solvePowChunked(token: string, bits: number): Promise<string> {
  for (let start = 0; ; start += CHUNK) {
    const nonce = searchNonce(token, bits, start, CHUNK);
    if (nonce !== null) return nonce;
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

/** Solve in a Web Worker so the UI stays responsive; fall back to the chunked loop. */
export function solvePow(token: string, bits: number): Promise<string> {
  if (typeof Worker === "undefined") return solvePowChunked(token, bits);
  return new Promise((resolve) => {
    const worker = new Worker(new URL("./pow.worker.ts", import.meta.url), { type: "module" });
    const done = (fallback: boolean, nonce?: string) => {
      worker.terminate();
      resolve(fallback || nonce === undefined ? solvePowChunked(token, bits) : nonce);
    };
    worker.onmessage = (e: MessageEvent<string>) => done(false, e.data);
    worker.onerror = () => done(true);
    worker.postMessage({ token, bits });
  });
}
