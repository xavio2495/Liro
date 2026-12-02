// Stateless hashcash for anonymous uploads. A challenge is "v1.<expiresAt>.<bits>.<nonce>.<mac>" signed with a server
// secret; the client finds x with SHA-256(challenge ":" x) having `bits` leading zero bits. Each challenge works once.
import { createHash, createHmac, randomBytes } from "node:crypto";
import { safeEqual } from "./crypto.js";
import { ApiError } from "./errors.js";

const MAC = (secret: Buffer, body: string): string =>
  createHmac("sha256", secret).update(body).digest("hex").slice(0, 32);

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

export const requiredBits = (base: number, totalBytes: number): number =>
  base === 0
    ? 0
    : Math.min(
        32,
        base + Math.max(0, Math.ceil(Math.log2(Math.max(1, totalBytes) / (64 * 1024 * 1024)))),
      );

export class Pow {
  private readonly used = new Map<string, number>();
  constructor(
    private readonly secret: Buffer,
    private readonly ttl = 300,
  ) {}

  issue(bits: number, now: number): { challenge: string; difficulty: number; expiresAt: number } {
    const expiresAt = now + this.ttl;
    const body = `v1.${expiresAt}.${bits}.${randomBytes(12).toString("hex")}`;
    return { challenge: `${body}.${MAC(this.secret, body)}`, difficulty: bits, expiresAt };
  }

  /**
   * Throws POW_REQUIRED unless `x` solves an unexpired, unused challenge of at least `minBits` bits. It does NOT spend
   * the challenge: the caller spends it with `consume` once every other check has passed, so a quota refusal never
   * throws the client's work away.
   */
  check(
    sol: { challenge: string; x: string } | undefined,
    minBits: number,
    now: number,
  ): { challenge: string; expiresAt: number } {
    const need = (msg: string): never => {
      throw new ApiError("POW_REQUIRED", msg);
    };
    if (!sol) return need("proof of work required");
    const parts = sol.challenge.split(".");
    if (parts.length !== 5 || parts[0] !== "v1" || sol.x.length > 64)
      return need("bad proof of work");
    const body = parts.slice(0, 4).join(".");
    if (!safeEqual(MAC(this.secret, body), parts[4] as string)) return need("bad proof of work");
    const expiresAt = Number(parts[1]);
    const bits = Number(parts[2]);
    if (!Number.isSafeInteger(expiresAt) || expiresAt <= now) return need("proof of work expired");
    if (!Number.isInteger(bits) || bits < minBits)
      return need("proof of work is too easy for this upload");
    if (this.used.has(sol.challenge)) return need("proof of work was already used");
    const digest = createHash("sha256").update(`${sol.challenge}:${sol.x}`).digest();
    if (leadingZeroBits(digest) < bits) return need("proof of work does not solve the challenge");
    return { challenge: sol.challenge, expiresAt };
  }

  consume(spent: { challenge: string; expiresAt: number }): void {
    this.used.set(spent.challenge, spent.expiresAt);
  }

  /** Gives a spent challenge back (the request that spent it queued nothing); it still expires on its own. */
  release(challenge: string): void {
    this.used.delete(challenge);
  }

  gc(now: number): void {
    for (const [k, exp] of this.used) if (exp <= now) this.used.delete(k);
  }
}

/** Reference solver (the browser worker does the same loop). */
export function solve(challenge: string, bits: number): string {
  // a refusal passed in by mistake (no challenge, no difficulty) would otherwise loop for ever, and block the thread
  if (typeof challenge !== "string" || !Number.isInteger(bits) || bits < 0 || bits > 32)
    throw new Error("there is no proof-of-work challenge to solve");
  // bounded: 64 times the expected work; going past it by chance has a probability of about e^-64
  const most = 2 ** (bits + 6);
  for (let i = 0; i < most; i++) {
    const x = i.toString(36);
    if (leadingZeroBits(createHash("sha256").update(`${challenge}:${x}`).digest()) >= bits)
      return x;
  }
  throw new Error("no solution found for the proof-of-work challenge");
}
