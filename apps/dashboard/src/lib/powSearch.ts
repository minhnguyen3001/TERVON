import { leadingZeroBits, sha256 } from "./sha256";

const enc = new TextEncoder();

/** Mirrors backend verify_pow: sha256(token + nonce) needs `bits` leading zero bits.
 * Nonces are decimal counters from `start`, `count` tries; returns null if none passed. */
export function searchNonce(token: string, bits: number, start: number, count: number): string | null {
  for (let n = start; n < start + count; n++) {
    const nonce = String(n);
    if (leadingZeroBits(sha256(enc.encode(token + nonce))) >= bits) return nonce;
  }
  return null;
}
