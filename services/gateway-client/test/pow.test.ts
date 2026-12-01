import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { hashToken } from "../../gateway/src/crypto.js";
import { leadingZeroBits as serverBits, solve as serverSolve } from "../../gateway/src/pow.js";
import {
  checkPow,
  leadingZeroBits,
  newToken,
  solvePow,
  solvePowSync,
  verifierOf,
  verifierOfToken,
} from "../src/index.js";

// THE shared test vector: a fixed challenge and difficulty, the solution both implementations must find.
const CHALLENGE = "v1.1800000300.12.0123456789abcdef01234567.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BITS = 12;

describe("proof of work: client solver and gateway verifier agree", () => {
  it("finds the same solution as the gateway's reference solver, and node:crypto agrees it is valid", async () => {
    const x = solvePowSync(CHALLENGE, BITS);
    expect(x).toBe(serverSolve(CHALLENGE, BITS));
    expect(await solvePow(CHALLENGE, BITS)).toBe(x);
    expect(checkPow(CHALLENGE, x, BITS)).toBe(true);
    const digest = createHash("sha256").update(`${CHALLENGE}:${x}`).digest();
    expect(serverBits(digest)).toBeGreaterThanOrEqual(BITS);
    expect(leadingZeroBits(digest)).toBe(serverBits(digest));
  });

  it("pins the vector so a change in either side is noticed", () => {
    expect(solvePowSync(CHALLENGE, BITS)).toMatchInlineSnapshot(`"wk"`);
  });

  it("rejects a wrong answer and can be cancelled", async () => {
    expect(checkPow(CHALLENGE, "definitely-not", 30)).toBe(false);
    const ac = new AbortController();
    ac.abort();
    await expect(solvePow(CHALLENGE, 40, { signal: ac.signal })).rejects.toMatchObject({
      name: "AbortError",
    });
  });

  it("reports progress while it works", async () => {
    const seen: number[] = [];
    await solvePow(CHALLENGE, 14, { chunk: 500, onProgress: (n) => seen.push(n) });
    expect(seen[0]).toBe(0);
    expect(seen.length).toBeGreaterThan(0);
  });

  it("counts leading zero bits like the server", () => {
    for (const d of [[0, 0, 16], [255], [0, 1], [0, 0, 0, 0], [1], [128], [0, 64]]) {
      const a = new Uint8Array(d);
      expect(leadingZeroBits(a)).toBe(serverBits(a));
    }
  });
});

describe("tokens", () => {
  it("makes 32-byte tokens whose verifier is the SHA-256 the gateway expects", () => {
    const t = newToken();
    expect(t.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(t.h).toMatch(/^[0-9a-f]{64}$/);
    expect(verifierOfToken(t.token)).toBe(t.h);
    expect(hashToken(t.token)).toBe(t.h); // the gateway's own derivation
    expect(newToken().token).not.toBe(t.token);
  });

  it("is deterministic given the random source, and refuses anything that is not 32 bytes", () => {
    const fixed = newToken(() => new Uint8Array(32).fill(7));
    expect(fixed.h).toBe(verifierOf(new Uint8Array(32).fill(7)));
    expect(() => verifierOfToken("AAAA")).toThrow(/32 bytes/);
    expect(() => verifierOfToken("not base64url!")).toThrow();
  });
});
