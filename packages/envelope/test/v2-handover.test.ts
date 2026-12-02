import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import { equalCt, toHex } from "../src/v2/crypto.js";
import {
  decodeHandover,
  encodeHandover,
  type Handover,
  isOwnerAt,
  ownerAt,
  ownershipTimeline,
  signHandover,
  verifyHandoverSignature,
} from "../src/v2/handover.js";
import { type SignerRef, signerHash } from "../src/v2/manifest.js";

const room = new Uint8Array(32).fill(1);
const doc = new Uint8Array(32).fill(2);
const refOf = (n: number): SignerRef => ({
  kind: 1,
  account: `qor1${String.fromCharCode(96 + n).repeat(38)}`,
});
const id = (n: number) => (n >= 1 && n <= 3 ? signerHash(refOf(n)) : new Uint8Array(32).fill(n));
const keys = new Map([1, 2, 3].map((n) => [n, mldsa87.keygen()]));
const keyOf = (hash: Uint8Array) =>
  [1, 2, 3].map((n) => [n, id(n)] as const).find(([, h]) => toHex(h) === toHex(hash))?.[0] !==
  undefined
    ? keys.get([1, 2, 3].find((n) => toHex(id(n)) === toHex(hash)) as number)
    : undefined;

function ho(
  from: number,
  to: number,
  effectiveEpoch: bigint,
  over: Partial<Handover> = {},
): Handover {
  const base = {
    roomId: room,
    docId: doc,
    fromSignerHash: id(from),
    toSignerHash: id(to),
    effectiveEpoch,
  };
  return {
    ...base,
    fromRef: refOf(from),
    signature: signHandover(keys.get(from)!.secretKey, { ...base, ...over }),
    ...over,
  };
}
const verifySignature = (h: Handover) => {
  const k = keyOf(h.fromSignerHash);
  return k ? verifyHandoverSignature(k.publicKey, h) : false;
};
const timeline = (handovers: Handover[]) =>
  ownershipTimeline({ roomId: room, docId: doc, epoch0Signer: id(1), handovers, verifySignature });

describe("hand-over statements", () => {
  it("round trip through the wire form, and the signature verifies under the previous owner's key only", () => {
    const h = ho(1, 2, 3n);
    const back = decodeHandover(encodeHandover(h));
    expect(back.effectiveEpoch).toBe(3n);
    expect(verifyHandoverSignature(keys.get(1)!.publicKey, back)).toBe(true);
    expect(verifyHandoverSignature(keys.get(2)!.publicKey, back)).toBe(false);
  });

  it("the signature covers every field: room, document, both signers and the effective epoch", () => {
    const h = ho(1, 2, 3n);
    for (const t of [
      { roomId: id(9) },
      { docId: id(9) },
      { fromSignerHash: id(9) },
      { toSignerHash: id(9) },
      { effectiveEpoch: 4n },
    ]) {
      expect(verifyHandoverSignature(keys.get(1)!.publicKey, { ...h, ...t })).toBe(false);
    }
  });

  it("a hedged signature: two of the same statement differ", () => {
    expect(toHex(ho(1, 2, 3n).signature)).not.toBe(toHex(ho(1, 2, 3n).signature));
  });
});

describe("ownership (only the owner at epoch N may sign epoch N)", () => {
  it("with no hand-over the epoch-0 signer owns every epoch", () => {
    const t = timeline([]);
    expect(t.ok && isOwnerAt(t.owners, id(1), 7n)).toBe(true);
    expect(t.ok && isOwnerAt(t.owners, id(2), 7n)).toBe(false);
  });

  it("after A hands to B at epoch 3, A owns epochs 0-2 and B owns 3 onwards; A signing epoch 4 is not the owner", () => {
    const t = timeline([ho(1, 2, 3n)]);
    if (!t.ok) throw new Error(t.reason);
    expect(isOwnerAt(t.owners, id(1), 2n)).toBe(true);
    expect(isOwnerAt(t.owners, id(1), 3n)).toBe(false);
    expect(isOwnerAt(t.owners, id(2), 3n)).toBe(true);
    expect(isOwnerAt(t.owners, id(1), 4n)).toBe(false);
  });

  it("a chain A to B to C, then a hand-over back to A with a later epoch", () => {
    const t = timeline([ho(1, 2, 2n), ho(2, 3, 5n), ho(3, 1, 8n)]);
    if (!t.ok) throw new Error(t.reason);
    expect(
      [1n, 2n, 4n, 5n, 7n, 8n, 9n].map(
        (e) =>
          [
            ...(equalCt(ownerAt(t.owners, e), id(1))
              ? [1]
              : equalCt(ownerAt(t.owners, e), id(2))
                ? [2]
                : [3]),
          ][0],
      ),
    ).toEqual([1, 2, 2, 3, 3, 1, 1]);
  });

  it("refuses: a non-increasing effective epoch, a hand-over not from the current owner, another room or document, a bad signature", () => {
    expect(timeline([ho(1, 2, 3n), ho(2, 3, 3n)])).toMatchObject({
      ok: false,
      reason: /strictly increase/,
    });
    expect(timeline([ho(1, 2, 3n), ho(2, 3, 2n)])).toMatchObject({
      ok: false,
      reason: /strictly increase/,
    });
    expect(timeline([ho(2, 3, 1n)])).toMatchObject({
      ok: false,
      reason: /not signed by the owner/,
    });
    expect(timeline([ho(1, 2, 3n), ho(1, 3, 5n)])).toMatchObject({
      ok: false,
      reason: /not signed by the owner/,
    }); // the previous owner cannot hand over again
    expect(timeline([ho(1, 2, 3n, { roomId: id(8) })])).toMatchObject({
      ok: false,
      reason: /another room or document/,
    });
    expect(timeline([ho(1, 2, 3n, { docId: id(8) })])).toMatchObject({
      ok: false,
      reason: /another room or document/,
    });
    const forged = ho(1, 2, 3n);
    forged.signature = ho(3, 2, 3n).signature;
    expect(timeline([forged])).toMatchObject({ ok: false, reason: /signature does not verify/ });
  });
});
