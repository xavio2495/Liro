import { describe, expect, it } from "vitest";
import { openBody, sealBody } from "../src/v2/body.js";
import { concat, toHex } from "../src/v2/crypto.js";
import { isV2Error } from "../src/v2/errors.js";
import type { BodySchedule } from "../src/v2/schedule.js";

const dek = new Uint8Array(32).fill(1);
const ctx = new Uint8Array(32).fill(2);
const salt = new Uint8Array(16).fill(3);
const plain = Uint8Array.from({ length: 700 }, (_, i) => (i * 7) & 0xff);
const code = async (f: () => Promise<unknown>) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};

describe("sealBody and openBody", () => {
  it("round trip: the commitment passes, the chunks open, the plaintext comes back", async () => {
    const sealed = await sealBody({
      dek,
      bodyCtx: ctx,
      salt16: salt,
      plaintext: plain,
      chunkSize: 256,
    });
    const out = await openBody({
      dek,
      bodyCtx: ctx,
      salt16: salt,
      bodyCommit: sealed.bodyCommit,
      chunks: sealed.chunks,
      chunkCount: sealed.chunks.length,
      expectedRoot: sealed.root,
      chunkSize: 256,
    });
    expect(toHex(concat(...out))).toBe(toHex(plain));
  });

  it("a wrong commitment is KEY_COMMITMENT_MISMATCH and NO chunk is decrypted", async () => {
    const sealed = await sealBody({
      dek,
      bodyCtx: ctx,
      salt16: salt,
      plaintext: plain,
      chunkSize: 256,
    });
    let decrypts = 0;
    const decrypt = async () => {
      decrypts++;
      return new Uint8Array(1);
    };
    const wrong = sealed.bodyCommit.slice();
    wrong[0] = (wrong[0] as number) ^ 1;
    expect(
      await code(() =>
        openBody({
          dek,
          bodyCtx: ctx,
          salt16: salt,
          bodyCommit: wrong,
          chunks: sealed.chunks,
          chunkCount: 3,
          expectedRoot: sealed.root,
          chunkSize: 256,
          decrypt,
        }),
      ),
    ).toBe("KEY_COMMITMENT_MISMATCH");
    expect(decrypts).toBe(0);
    // another DEK: same story (the salamander case: a second key that would also "decrypt" is caught by the commitment)
    expect(
      await code(() =>
        openBody({
          dek: new Uint8Array(32).fill(9),
          bodyCtx: ctx,
          salt16: salt,
          bodyCommit: sealed.bodyCommit,
          chunks: sealed.chunks,
          chunkCount: 3,
          expectedRoot: sealed.root,
          chunkSize: 256,
          decrypt,
        }),
      ),
    ).toBe("KEY_COMMITMENT_MISMATCH");
    expect(decrypts).toBe(0);
  });

  it("a sink receives chunks as they verify, nothing is kept in memory, and a bad root still rejects", async () => {
    const sealed = await sealBody({
      dek,
      bodyCtx: ctx,
      salt16: salt,
      plaintext: plain,
      chunkSize: 256,
    });
    const seen: number[] = [];
    const out = await openBody({
      dek,
      bodyCtx: ctx,
      salt16: salt,
      bodyCommit: sealed.bodyCommit,
      chunks: sealed.chunks,
      chunkCount: 3,
      expectedRoot: sealed.root,
      chunkSize: 256,
      onChunk: (_p, i) => void seen.push(i),
    });
    expect(out).toEqual([]);
    expect(seen).toEqual([0, 1, 2]);
    const seen2: number[] = [];
    expect(
      await code(() =>
        openBody({
          dek,
          bodyCtx: ctx,
          salt16: salt,
          bodyCommit: sealed.bodyCommit,
          chunks: sealed.chunks,
          chunkCount: 3,
          expectedRoot: new Uint8Array(32),
          chunkSize: 256,
          onChunk: (_p, i) => void seen2.push(i),
        }),
      ),
    ).toBe("CHUNK_ROOT_MISMATCH");
    expect(seen2).toEqual([0, 1, 2]); // the sink saw them (provisional); the caller deletes on rejection
  });

  it("the derived key schedule is wiped after sealing and after opening (best effort, SEC-17)", async () => {
    const captured: BodySchedule[] = [];
    const sealed = await sealBody({
      dek,
      bodyCtx: ctx,
      salt16: salt,
      plaintext: plain,
      chunkSize: 256,
      onSchedule: (s) => captured.push(s),
    });
    await openBody({
      dek,
      bodyCtx: ctx,
      salt16: salt,
      bodyCommit: sealed.bodyCommit,
      chunks: sealed.chunks,
      chunkCount: 3,
      expectedRoot: sealed.root,
      chunkSize: 256,
      onSchedule: (s) => captured.push(s),
    });
    expect(captured).toHaveLength(2);
    for (const s of captured) {
      expect(s.encKey.every((b) => b === 0)).toBe(true);
      expect(s.noncePrefix.every((b) => b === 0)).toBe(true);
      expect(s.bodyCommit.every((b) => b === 0)).toBe(true);
    }
    // the returned commitment is a copy: wiping the schedule did not erase it
    expect(sealed.bodyCommit.some((b) => b !== 0)).toBe(true);
  });
});
