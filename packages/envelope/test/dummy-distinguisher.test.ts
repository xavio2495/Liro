import {
  ENTRY_LENGTH,
  generateSealKeys,
  parseEnvelope,
  recipientOf,
  seal,
} from "@qorechain/qoreseal";
import { describe, expect, it } from "vitest";
import { assertIndistinguishable, compareSamples } from "./support/distinguisher.js";

// G1 finding E-1 (REVIEW-G1-INTERNAL): dummy member entries must be indistinguishable from real ones. This file proves the
// TEST TOOL against two controls built from the real QoreSeal hybrid sealer; the v2 envelope code plugs its own dummy
// generator into `assertIndistinguishable` the day it exists (SPEC-ENVELOPE-V2 §7.3, §16).
const N = Number(process.env.DISTINGUISHER_N ?? 2000);
const PLAINTEXT = new Uint8Array(152).fill(7);
const PURPOSE = "liro/v2:" + "ab".repeat(32);

const keyPool = Array.from({ length: 16 }, () => generateSealKeys());
const recipients = keyPool.map((k) => recipientOf(k));

/** One member entry sealed the way v2 does it: anonymous, hybrid, one recipient, a 152-byte plaintext. */
function entryTo(recipient: ReturnType<typeof recipientOf>): Uint8Array {
  return seal({
    chainId: "qorechain-diana",
    purpose: PURPOSE,
    recipients: [recipient],
    plaintext: PLAINTEXT,
    anonymous: true,
  });
}

const real = (): Uint8Array[] =>
  Array.from({ length: N }, (_, i) => entryTo(recipients[i % recipients.length] as never));

/** The generator SPEC-ENVELOPE-V2 §7.3 requires: the same code path as `seal`, to a throwaway recipient, secrets dropped. */
const dummySealPath = (): Uint8Array[] =>
  Array.from({ length: N }, () => entryTo(recipientOf(generateSealKeys())));

/** The generator of the first draft: a real-looking entry whose X25519 part is replaced by uniformly random bytes. */
function dummyRandomX25519(x25519Offset: number): Uint8Array[] {
  return Array.from({ length: N }, (_, i) => {
    const e = entryTo(recipients[i % recipients.length] as never).slice();
    crypto.getRandomValues(e.subarray(x25519Offset, x25519Offset + 32));
    return e;
  });
}

describe("dummy-versus-real distinguisher (E-1)", () => {
  const sample = entryTo(recipients[0] as never);
  const p = parseEnvelope(sample);
  // Where the X25519 ephemeral key sits in the entry bytes, found from the parsed field rather than assumed.
  const parsedX = (p.entries[0] as { x25519Ciphertext: Uint8Array }).x25519Ciphertext;
  const x25519Offset = Buffer.from(sample).indexOf(Buffer.from(parsedX));

  it("the entry layout is what the spec says: 1,872 bytes, anonymous, zero hint, X25519 key where expected", () => {
    expect(sample.length).toBe(1872);
    expect(ENTRY_LENGTH.hybrid).toBe(1664);
    expect(p.anonymous).toBe(true);
    expect((p.entries[0] as { hint: Uint8Array }).hint.every((b) => b === 0)).toBe(true);
    expect(x25519Offset).toBeGreaterThan(0);
    expect(Array.from(sample.subarray(x25519Offset, x25519Offset + 32))).toEqual(
      Array.from(parsedX),
    );
  });

  it("the control that must FAIL is caught: random X25519 bytes expose bit 255 of the ephemeral key", () => {
    const r = compareSamples(real(), dummyRandomX25519(x25519Offset));
    const top = r.flags.find((f) => f.byte === x25519Offset + 31 && f.bitInByte === 0);
    expect(top, "the top bit of the X25519 key must be flagged").toBeDefined();
    expect((top as { realShare: number }).realShare).toBe(0);
    expect(() => assertIndistinguishable(real(), dummyRandomX25519(x25519Offset))).toThrow(
      /separate real from dummy/,
    );
  }, 120_000);

  it("the control that must PASS passes: dummies from the seal path to a throwaway recipient", () => {
    const r = compareSamples(real(), dummySealPath());
    expect(r.lengthMismatch).toBe(false);
    expect(r.flags).toEqual([]);
    expect(r.skippedConstant).toBeGreaterThan(0); // the headers and the zero hint are the same in both
  }, 120_000);
});
