// The proof-of-work solver. ONE implementation for the web (in a Worker), the CLI and the signer: nothing else writes its
// own. The gateway verifies with node:crypto; the test vector in test/pow.test.ts pins that both agree bit for bit.
import { sha256 } from "@noble/hashes/sha2.js";

const enc = new TextEncoder();

/** Leading zero bits of a digest. */
export function leadingZeroBits(digest: Uint8Array): number {
  let n = 0;
  for (const b of digest) {
    if (b === 0) {
      n += 8;
      continue;
    }
    n += Math.clz32(b) - 24;
    break;
  }
  return n;
}

export interface SolveOptions {
  /** Called now and then with the number of hashes tried (for a progress bar). */
  onProgress?: (tried: number) => void;
  signal?: AbortSignal;
  /** Hashes between yields to the event loop. */
  chunk?: number;
}

/**
 * Finds x such that SHA-256(challenge ":" x) has at least `bits` leading zero bits. x is the base-36 counter 0, 1, 2, …,
 * so the answer is deterministic (the same on every platform) and at most 64 characters. Synchronous: call it in a Worker.
 */
export function solvePowSync(challenge: string, bits: number): string {
  const prefix = enc.encode(`${challenge}:`);
  for (let i = 0; ; i++) {
    const x = i.toString(36);
    if (leadingZeroBits(sha256(concat(prefix, enc.encode(x)))) >= bits) return x;
  }
}

/** The same search, yielding to the event loop every `chunk` hashes so a page stays responsive; abortable. */
export async function solvePow(
  challenge: string,
  bits: number,
  o: SolveOptions = {},
): Promise<string> {
  const prefix = enc.encode(`${challenge}:`);
  const chunk = o.chunk ?? 20_000;
  for (let i = 0; ; i++) {
    if (i % chunk === 0) {
      if (o.signal?.aborted) throw new DOMException("proof of work cancelled", "AbortError");
      o.onProgress?.(i);
      if (i > 0) await new Promise<void>((r) => setTimeout(r, 0));
    }
    const x = i.toString(36);
    if (leadingZeroBits(sha256(concat(prefix, enc.encode(x)))) >= bits) return x;
  }
}

/** True when x solves the challenge (what the gateway checks after the MAC). */
export function checkPow(challenge: string, x: string, bits: number): boolean {
  return leadingZeroBits(sha256(enc.encode(`${challenge}:${x}`))) >= bits;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}
