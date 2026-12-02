import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { mldsa87 } from "@qorechain/pqc";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { domain } from "../src/domains.js";
import { fromHex, toHex, u32 } from "../src/v2/bytes.js";
import { merklePath, merkleRoot } from "../src/v2/chunkTree.js";
import { keccak256 } from "../src/v2/crypto.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  CAPS,
  type DeviceCard,
  type DeviceList,
  deviceCardHash,
  encodeDeviceCard,
  signDeviceCard,
  signDeviceList,
} from "../src/v2/keys/device.js";
import {
  buildReceiptBatch,
  decodeInclusion,
  decodeReceipt,
  encodeInclusion,
  encodeReceipt,
  encodeReceiptBody,
  inclusionProof,
  MAX_BATCH_RECEIPTS,
  pathLength,
  type Receipt,
  type ReceiptBody,
  receiptLeaf,
  receiptPath,
  receiptRoot,
  receiptTreeRoot,
  signReceipt,
  verifyAnchoredReceipt,
  verifyInclusion,
  verifyReceipt,
  verifyReceiptPath,
  verifyReceiptSignature,
} from "../src/v2/keys/receipt.js";
import { treeNode } from "../src/v2/tree.js";
import { rnd } from "./support/v2-fixtures.js";

const code = (f: () => unknown) => {
  try {
    f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const T0 = 1_800_000_000n;
const SIG = 4627;
const seeded = (label: string, n: number) => {
  // the twin's spec.seeded: SHAKE256-style counter stream, reproduced here only for vector inputs it names
  const out = new Uint8Array(n);
  let o = 0;
  for (let c = 0; o < n; c++) {
    const h = createHash("sha256").update(`${label}/${c}`).digest();
    out.set(h.subarray(0, Math.min(32, n - o)), o);
    o += 32;
  }
  return out;
};
void seeded;

const body = (over: Partial<ReceiptBody> = {}): ReceiptBody => ({
  roomId: rnd(32),
  docId: rnd(32),
  contentId: rnd(16),
  kind: 1,
  ts: T0 + 10n,
  deviceCardHash: rnd(32),
  ...over,
});
/** A receipt with a stand-in signature: enough for everything that does not verify it. */
const fake = (over: Partial<ReceiptBody> = {}): Uint8Array =>
  encodeReceipt({ ...body(over), signature: rnd(SIG) });

describe("the receipt body and signed bytes", () => {
  it("has the layout of SPEC-KEYS §7", () => {
    const b = body({ kind: 2, ts: 0x0102030405060708n });
    const bytes = encodeReceiptBody(b);
    const tag = new TextEncoder().encode(domain("TAG_RECEIPT"));
    expect(bytes.length).toBe(4 + tag.length + 32 + 32 + 16 + 1 + 8 + 32);
    expect(toHex(bytes.subarray(4, 4 + tag.length))).toBe(toHex(tag));
    expect(domain("TAG_RECEIPT")).toBe("LIRO-RECEIPT/1");
    let o = 4 + tag.length;
    expect(toHex(bytes.subarray(o, o + 32))).toBe(toHex(b.roomId));
    o += 32;
    expect(toHex(bytes.subarray(o, o + 32))).toBe(toHex(b.docId));
    o += 32;
    expect(toHex(bytes.subarray(o, o + 16))).toBe(toHex(b.contentId));
    o += 16;
    expect(bytes[o]).toBe(2);
    expect(toHex(bytes.subarray(o + 1, o + 9))).toBe("0102030405060708");
    expect(toHex(bytes.subarray(o + 9))).toBe(toHex(b.deviceCardHash));
  });

  it("round trips, and refuses every field that is the wrong size, an unknown kind, a bad time", () => {
    const signed = fake({ kind: 2 });
    expect(toHex(encodeReceipt(decodeReceipt(signed)))).toBe(toHex(signed));
    const wrong: Array<Partial<ReceiptBody>> = [
      { roomId: rnd(31) },
      { docId: rnd(33) },
      { contentId: rnd(15) },
      { deviceCardHash: rnd(31) },
      { kind: 0 as 1 },
      { kind: 3 as 1 },
      { ts: -1n },
      { ts: 1n << 64n },
    ];
    for (const w of wrong) expect(code(() => encodeReceiptBody(body(w)))).toBe("MALFORMED");
    expect(code(() => encodeReceipt({ ...body(), signature: rnd(SIG - 1) }))).toBe("MALFORMED");
  });

  it("decodes only the canonical form: trailing bytes, truncation, another tag, a short signature", () => {
    const signed = fake();
    expect(code(() => decodeReceipt(new Uint8Array([...signed, 0])))).not.toBe("no error");
    for (const cut of [1, 5, 100, SIG])
      expect(code(() => decodeReceipt(signed.subarray(0, signed.length - cut)))).not.toBe(
        "no error",
      );
    expect(code(() => decodeReceipt(new Uint8Array(0)))).not.toBe("no error");
    const other = Uint8Array.from(signed);
    other[8] = (other[8] as number) ^ 1; // inside the tag
    expect(code(() => decodeReceipt(other))).toBe("MALFORMED");
    // a kind byte of 3 inside an otherwise valid frame
    const k3 = Uint8Array.from(signed);
    const kindAt = 4 + 4 + 14 + 32 + 32 + 16;
    expect(k3[kindAt]).toBe(1);
    k3[kindAt] = 3;
    expect(code(() => decodeReceipt(k3))).toBe("MALFORMED");
  });

  it("is signed by the receipt key under its own domain, and any changed field breaks the signature", () => {
    const kp = mldsa87.keygen();
    const r = signReceipt(kp.secretKey, body());
    expect(r.signature.length).toBe(SIG);
    expect(verifyReceiptSignature(kp.publicKey, r)).toBe(true);
    expect(verifyReceiptSignature(mldsa87.keygen().publicKey, r)).toBe(false);
    for (const change of [
      { roomId: rnd(32) },
      { docId: rnd(32) },
      { contentId: rnd(16) },
      { kind: 2 as const },
      { ts: r.ts + 1n },
      { deviceCardHash: rnd(32) },
    ])
      expect(verifyReceiptSignature(kp.publicKey, { ...r, ...change })).toBe(false);
    // the domain: the same body signed as a bare message (no domain prefix) is not a receipt signature
    const bare = mldsa87.sign(kp.secretKey, encodeReceiptBody(r), { hedged: true });
    expect(verifyReceiptSignature(kp.publicKey, { ...r, signature: bare })).toBe(false);
    expect(verifyReceiptSignature(new Uint8Array(10), r)).toBe(false);
  });
});

describe("the receipt tree", () => {
  const leavesOf = (n: number) =>
    Array.from({ length: n }, (_, i) =>
      keccak256(new TextEncoder().encode(`receipt-test-leaf-${i}`)),
    ).sort(Buffer.compare);

  it("leaf = keccak256(0x00 ‖ 'liro/v2/receipt-leaf' ‖ signed receipt)", () => {
    const signed = fake();
    const pre = new Uint8Array([0, ...new TextEncoder().encode("liro/v2/receipt-leaf"), ...signed]);
    expect(toHex(receiptLeaf(signed))).toBe(toHex(keccak256(pre)));
    expect(domain("RECEIPT_LEAF")).toBe("liro/v2/receipt-leaf");
    // the signature is inside the leaf
    const other = Uint8Array.from(signed);
    other[other.length - 1] = (other[other.length - 1] as number) ^ 1;
    expect(toHex(receiptLeaf(other))).not.toBe(toHex(receiptLeaf(signed)));
  });

  it("every path in every tree of 1 to 70 leaves verifies, and the root matches the generic RFC 6962 shape", () => {
    for (let n = 1; n <= 70; n++) {
      const leaves = leavesOf(n);
      const root = receiptRoot(leaves);
      expect(toHex(receiptTreeRoot(leaves))).toBe(toHex(merkleRoot(leaves, treeNode)));
      expect(toHex(root)).toBe(
        toHex(keccak256(new Uint8Array([...u32(n), ...receiptTreeRoot(leaves)]))),
      );
      for (let i = 0; i < n; i++) {
        const path = receiptPath(leaves, i);
        expect(path.length, `${n}/${i}`).toBe(pathLength(i, n));
        expect(verifyReceiptPath(leaves[i] as Uint8Array, i, n, path, root), `${n}/${i}`).toBe(
          true,
        );
        // the same hashes as the side-tagged path of the generic tree
        expect(path.map(toHex)).toEqual(merklePath(leaves, i, treeNode).map((s) => toHex(s.hash)));
      }
    }
  });

  it("a proof fails for another index, another count, another leaf, a longer or shorter or altered path", () => {
    const n = 11;
    const leaves = leavesOf(n);
    const root = receiptRoot(leaves);
    const i = 6;
    const path = receiptPath(leaves, i);
    const ok = (idx: number, count: number, p: Uint8Array[], leaf = leaves[i] as Uint8Array) =>
      verifyReceiptPath(leaf, idx, count, p, root);
    expect(ok(i, n, path)).toBe(true);
    for (let j = 0; j < n; j++) if (j !== i) expect(ok(j, n, path), `index ${j}`).toBe(false);
    // the count is committed into the root: no other count reaches it, whatever the shape of the path
    for (const c of [n - 1, n + 1, 12, 16, 1, 0, -1, 65_537])
      expect(ok(i, c, path), `count ${c}`).toBe(false);
    expect(ok(i, n, path, leaves[i + 1] as Uint8Array)).toBe(false);
    expect(ok(i, n, [...path, rnd(32)])).toBe(false);
    expect(ok(i, n, path.slice(1))).toBe(false);
    expect(ok(i, n, [])).toBe(false);
    for (let k = 0; k < path.length; k++) {
      const bad = path.map((p) => Uint8Array.from(p));
      const flipped = bad[k] as Uint8Array;
      flipped[0] = (flipped[0] as number) ^ 1;
      expect(ok(i, n, bad), `step ${k}`).toBe(false);
    }
    expect(
      ok(
        i,
        n,
        path.map((p) => p.subarray(1)),
      ),
    ).toBe(false);
    // an interior node is not a leaf: its hash cannot stand in at a leaf position
    const interior = treeNode(leaves[0] as Uint8Array, leaves[1] as Uint8Array);
    expect(ok(0, n, receiptPath(leaves, 0).slice(1), interior)).toBe(false);
    // swapping the sides of a proof for the last leaf of an odd tree
    const last = receiptPath(leaves, n - 1);
    expect(ok(n - 1, n, last, leaves[n - 1] as Uint8Array)).toBe(true);
    expect(ok(n - 1, n, [...last].reverse(), leaves[n - 1] as Uint8Array)).toBe(false);
  });

  it("refuses an empty tree and one past the largest batch", () => {
    expect(() => receiptRoot([])).toThrow(RangeError);
    expect(() => receiptPath(leavesOf(3), 3)).toThrow(RangeError);
    expect(() => receiptPath(leavesOf(3), -1)).toThrow(RangeError);
    expect(MAX_BATCH_RECEIPTS).toBe(65_536);
    expect(pathLength(65_535, 65_536)).toBe(16);
    expect(pathLength(0, 1)).toBe(0);
  });
});

describe("a batch", () => {
  const room = rnd(32);
  const mk = (n: number, over: Partial<ReceiptBody> = {}) =>
    Array.from({ length: n }, (_, i) => fake({ roomId: room, ts: T0 + BigInt(100 - i), ...over }));

  it("is sorted by leaf, carries the window of its receipts, and its root is the one over those leaves", () => {
    const signed = mk(13);
    const b = buildReceiptBatch(signed);
    expect(b.count).toBe(13);
    expect(toHex(b.roomId)).toBe(toHex(room));
    expect(b.fromTs).toBe(T0 + 88n);
    expect(b.toTs).toBe(T0 + 100n);
    for (let i = 1; i < b.entries.length; i++)
      expect(
        Buffer.compare(
          (b.entries[i - 1] as { leaf: Uint8Array }).leaf,
          (b.entries[i] as { leaf: Uint8Array }).leaf,
        ),
      ).toBeLessThan(0);
    expect(toHex(b.root)).toBe(toHex(receiptRoot(b.entries.map((e) => e.leaf))));
    // order of submission does not change the root
    const shuffled = buildReceiptBatch([...signed].reverse());
    expect(toHex(shuffled.root)).toBe(toHex(b.root));
    expect(new Set(b.entries.map((e) => toHex(e.signed))).size).toBe(13);
  });

  it("refuses none, a mix of rooms, the same body twice (even with two signatures), junk, and too many", () => {
    expect(code(() => buildReceiptBatch([]))).toBe("MALFORMED");
    expect(code(() => buildReceiptBatch([fake({ roomId: room }), fake({ roomId: rnd(32) })]))).toBe(
      "MALFORMED",
    );
    const b = body({ roomId: room });
    const twice = [
      encodeReceipt({ ...b, signature: rnd(SIG) }),
      encodeReceipt({ ...b, signature: rnd(SIG) }),
    ];
    expect(code(() => buildReceiptBatch(twice))).toBe("MALFORMED");
    expect(code(() => buildReceiptBatch([twice[0] as Uint8Array, twice[0] as Uint8Array]))).toBe(
      "MALFORMED",
    );
    expect(code(() => buildReceiptBatch([new Uint8Array([1, 2, 3])]))).not.toBe("no error");
    const one = fake({ roomId: room });
    expect(code(() => buildReceiptBatch(new Array(MAX_BATCH_RECEIPTS + 1).fill(one)))).toBe(
      "TOO_LARGE",
    );
  });

  it("gives every receipt a proof that a verifier checks against what the chain recorded", () => {
    const b = buildReceiptBatch(mk(21));
    const anchor = {
      roomId: b.roomId,
      root: b.root,
      count: b.count,
      fromTs: b.fromTs,
      toTs: b.toTs,
    };
    for (let i = 0; i < b.count; i++) {
      const proof = encodeInclusion(inclusionProof(b, i));
      const r = verifyInclusion(proof, anchor);
      expect(r.ok, `proof ${i}`).toBe(true);
      expect(toHex(encodeReceipt((r as { receipt: Receipt }).receipt))).toBe(
        toHex((b.entries[i] as { signed: Uint8Array }).signed),
      );
      expect(toHex(encodeInclusion(decodeInclusion(proof)))).toBe(toHex(proof));
    }
  });

  it("a proof is refused against the wrong root, count, room or window, and when it was altered", () => {
    const b = buildReceiptBatch(mk(9));
    const anchor = {
      roomId: b.roomId,
      root: b.root,
      count: b.count,
      fromTs: b.fromTs,
      toTs: b.toTs,
    };
    const proof = encodeInclusion(inclusionProof(b, 4));
    const reason = (p: Uint8Array, a = anchor) => {
      const r = verifyInclusion(p, a);
      return r.ok ? "ok" : r.reason;
    };
    expect(reason(proof)).toBe("ok");
    expect(reason(proof, { ...anchor, root: rnd(32) })).toBe("not_in_root");
    expect(reason(proof, { ...anchor, count: 10 })).toBe("count_mismatch");
    expect(reason(proof, { ...anchor, roomId: rnd(32) })).toBe("wrong_room");
    const e = (b.entries[4] as { receipt: Receipt }).receipt;
    expect(reason(proof, { ...anchor, fromTs: e.ts + 1n, toTs: e.ts + 9n })).toBe("outside_window");
    expect(reason(proof, { ...anchor, fromTs: e.ts - 9n, toTs: e.ts - 1n })).toBe("outside_window");
    for (const at of [10, 40, proof.length - 5, proof.length - 40]) {
      const bad = Uint8Array.from(proof);
      bad[at] = (bad[at] as number) ^ 1;
      expect(reason(bad), `byte ${at}`).not.toBe("ok");
    }
    expect(reason(proof.subarray(0, proof.length - 1))).toBe("malformed");
    expect(reason(new Uint8Array([...proof, 0]))).toBe("malformed");
    expect(reason(new Uint8Array(0))).toBe("malformed");
    // another receipt's leaf with this one's path
    const other = inclusionProof(b, 5);
    const spliced = encodeInclusion({ ...inclusionProof(b, 4), signed: other.signed });
    expect(reason(spliced)).toBe("not_in_root");
  });

  it("the proof encoding refuses a path of the wrong length, an index past the count, a count past the cap", () => {
    const b = buildReceiptBatch(mk(5));
    const p = inclusionProof(b, 2);
    expect(code(() => encodeInclusion({ ...p, path: p.path.slice(1) }))).toBe("MALFORMED");
    const proof = encodeInclusion(p);
    const countAt = proof.length - 32 * p.path.length - 1 - 4;
    const view = (f: (d: DataView) => void) => {
      const c = Uint8Array.from(proof);
      f(new DataView(c.buffer));
      return c;
    };
    expect(code(() => decodeInclusion(view((d) => d.setUint32(countAt, 2))))).toBe("MALFORMED");
    expect(code(() => decodeInclusion(view((d) => d.setUint32(countAt, 65_537))))).toBe(
      "MALFORMED",
    );
    expect(code(() => decodeInclusion(view((d) => d.setUint32(countAt, 0))))).toBe("MALFORMED");
    expect(code(() => decodeInclusion(view((d) => d.setUint32(countAt - 4, 9))))).toBe("MALFORMED");
  });
});

describe("what a batcher checks before a receipt may enter a batch", () => {
  const acct = addressFromBytes(rnd(20)).bech32;
  const accountKp = mldsa87.keygen();
  const receiptKp = mldsa87.keygen();
  const cardOf = (over: Partial<DeviceCard> = {}): DeviceCard =>
    signDeviceCard(accountKp.secretKey, {
      account: acct,
      deviceId: rnd(16),
      sigAlg: 2,
      mlsSigKey: mldsa87.keygen().publicKey,
      receiptKey: receiptKp.publicKey,
      manifestKey: new Uint8Array(0),
      caps: CAPS.receipts | CAPS.chat,
      issuedAt: T0,
      expiresAt: T0 + 86_400n,
      seq: 1n,
      displayName: "phone",
      ...over,
    });
  const card = cardOf();
  const cardBytes = encodeDeviceCard(card);
  const cardHash = deviceCardHash(cardBytes);
  const listOf = (over: Partial<DeviceList> = {}): DeviceList =>
    signDeviceList(accountKp.secretKey, {
      account: acct,
      seq: 1n,
      issuedAt: T0,
      validUntil: T0 + 86_400n,
      cards: [cardHash],
      ...over,
    });
  const list = listOf();
  const make = (over: Partial<ReceiptBody> = {}, key = receiptKp.secretKey) =>
    encodeReceipt(signReceipt(key, body({ deviceCardHash: cardHash, ts: T0 + 3600n, ...over })));
  const NOW = T0 + 3700n;
  const input = (over: Record<string, unknown> = {}) => ({
    receipt: make(),
    card: cardBytes,
    accountPublicKey: accountKp.publicKey,
    now: NOW,
    list,
    ...over,
  });
  const verdict = (over: Record<string, unknown> = {}) => {
    const v = verifyReceipt(input(over) as Parameters<typeof verifyReceipt>[0]);
    return v.ok ? "ok" : v.reason;
  };

  it("accepts a receipt whose whole chain holds", () => {
    const v = verifyReceipt(input());
    expect(v.ok).toBe(true);
    if (v.ok) {
      expect(v.card.account).toBe(acct);
      expect(toHex(v.receipt.deviceCardHash)).toBe(toHex(cardHash));
    }
  });

  it("refuses each broken link by name", () => {
    expect(verdict({ receipt: new Uint8Array([1]) })).toBe("malformed");
    expect(
      verdict({ receipt: make({ ts: T0 - 8n * 86_400n }), now: T0 + 3700n + 86_400n * 7n }),
    ).toBe("too_old");
    expect(verdict({ receipt: make({ ts: NOW + 301n }) })).toBe("in_the_future");
    expect(verdict({ receipt: make({ ts: NOW + 300n }) })).toBe("ok");
    expect(verdict({ receipt: make({ deviceCardHash: rnd(32) }) })).toBe("card_mismatch");
    // the card bytes are not the card the receipt names
    expect(verdict({ card: encodeDeviceCard(cardOf({ seq: 2n })) })).toBe("card_mismatch");
  });

  it("refuses a card that cannot sign receipts, is not valid then, or was not signed by the account", () => {
    const noCap = cardOf({ caps: CAPS.chat });
    const nb = encodeDeviceCard(noCap);
    expect(
      verdict({
        card: nb,
        receipt: make({ deviceCardHash: deviceCardHash(nb) }),
        list: listOf({ cards: [deviceCardHash(nb)] }),
      }),
    ).toBe("no_receipts_capability");
    expect(verdict({ receipt: make({ ts: T0 - 10n }), now: T0 })).toBe("card_not_valid_at_ts");
    expect(verdict({ receipt: make({ ts: T0 + 86_401n }), now: T0 + 86_402n })).toBe(
      "card_not_valid_at_ts",
    );
    expect(
      verdict({
        accountPublicKey: mldsa87.keygen().publicKey,
        list: undefined,
        requireList: false,
      }),
    ).toBe("card_signature");
    // the card junk is not canonical
    const junk = Uint8Array.from(cardBytes);
    junk[junk.length - 1] = (junk[junk.length - 1] as number) ^ 1;
    expect(
      verdict({
        card: junk,
        receipt: make({ deviceCardHash: deviceCardHash(junk) }),
        list: listOf({ cards: [deviceCardHash(junk)] }),
      }),
    ).toBe("card_signature");
    const truncated = cardBytes.subarray(0, cardBytes.length - 3);
    expect(
      verdict({ card: truncated, receipt: make({ deviceCardHash: deviceCardHash(truncated) }) }),
    ).toBe("card_invalid");
  });

  it("insists on the device list unless told otherwise, and judges it", () => {
    expect(verdict({ list: undefined })).toBe("list_required");
    expect(verdict({ list: undefined, requireList: false })).toBe("ok");
    expect(verdict({ list: listOf({ cards: [rnd(32)] }) })).toBe("not_listed");
    expect(verdict({ list: listOf({ issuedAt: T0 + 7200n, validUntil: T0 + 9000n }) })).toBe(
      "not_listed",
    );
    expect(verdict({ list: listOf({ validUntil: T0 + 1800n }) })).toBe("not_listed");
    expect(verdict({ list: { ...list, seq: 2n } })).toBe("list_invalid");
    const otherAccount = addressFromBytes(rnd(20)).bech32;
    expect(
      verdict({
        list: signDeviceList(accountKp.secretKey, {
          account: otherAccount,
          seq: 1n,
          issuedAt: T0,
          validUntil: T0 + 86_400n,
          cards: [cardHash],
        }),
      }),
    ).toBe("list_invalid");
    expect(
      verdict({
        list: signDeviceList(mldsa87.keygen().secretKey, {
          account: acct,
          seq: 1n,
          issuedAt: T0,
          validUntil: T0 + 86_400n,
          cards: [cardHash],
        }),
      }),
    ).toBe("list_invalid");
  });

  it("refuses a receipt signed by any key but the card's receipt key, or altered after signing", () => {
    expect(verdict({ receipt: make({}, mldsa87.keygen().secretKey) })).toBe("signature_invalid");
    const r = decodeReceipt(make());
    expect(verdict({ receipt: encodeReceipt({ ...r, docId: rnd(32) }) })).toBe("signature_invalid");
    expect(verdict({ receipt: encodeReceipt({ ...r, kind: 2 }) })).toBe("signature_invalid");
    // a receipt signed with the card's MLS key or with the account key is not a receipt
    expect(verdict({ receipt: make({}, accountKp.secretKey) })).toBe("signature_invalid");
  });

  it("a batch of verified receipts anchors and proves end to end", () => {
    const rooms = rnd(32);
    const signed = Array.from({ length: 6 }, (_, i) =>
      make({ roomId: rooms, ts: T0 + 3600n + BigInt(i), docId: rnd(32) }),
    );
    for (const s of signed) expect(verdict({ receipt: s })).toBe("ok");
    const b = buildReceiptBatch(signed);
    const anchor = {
      roomId: b.roomId,
      root: b.root,
      count: b.count,
      fromTs: b.fromTs,
      toTs: b.toTs,
    };
    for (let i = 0; i < b.count; i++) {
      const r = verifyInclusion(encodeInclusion(inclusionProof(b, i)), anchor);
      expect(r.ok).toBe(true);
      if (r.ok) expect(verifyReceiptSignature(card.receiptKey, r.receipt)).toBe(true);
    }
  });
});

describe("receipt.json (the Python twin)", () => {
  interface V {
    id: string;
    inputs: Record<string, any>;
    expected?: Record<string, any>;
    reject?: string;
  }
  const cases = (
    JSON.parse(
      readFileSync(join(import.meta.dirname, "vectors", "v2", "receipt.json"), "utf8"),
    ) as { cases: V[] }
  ).cases;
  const get = (id: string) => cases.find((c) => c.id === id) as V;
  const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
  const hx = fromHex;
  // the twin's seeded(label, n): SHAKE256 over the label, taken to n bytes
  const room = hx(get("body").inputs.roomId);
  const stand = Uint8Array.from({ length: SIG }, (_, i) => (i * 31 + 7) & 0xff);

  it("body, signed bytes and leaf match", () => {
    const i = get("body").inputs;
    const b: ReceiptBody = {
      roomId: room,
      docId: hx(i.docId),
      contentId: hx(i.contentId),
      kind: i.kind,
      ts: BigInt(i.ts),
      deviceCardHash: hx(i.deviceCardHash),
    };
    const bytes = encodeReceiptBody(b);
    expect(toHex(bytes)).toBe(get("body").expected?.body);
    const signed = encodeReceipt({ ...b, signature: stand });
    expect(signed.length).toBe(get("signed").expected?.length);
    expect(sha(signed)).toBe(get("signed").expected?.sha256);
    expect(toHex(signed.subarray(0, 40))).toBe(get("signed").expected?.head);
    expect(sha(stand)).toBe(get("signed").inputs.signatureSha256);
    expect(toHex(receiptLeaf(signed))).toBe(get("leaf").expected?.leaf);
    expect(sha(signed)).toBe(get("leaf").inputs.signedSha256);
  });

  it("unknown kinds are refused", () => {
    for (const c of cases.filter((x) => x.id.startsWith("body-kind-"))) {
      const i = get("body").inputs;
      expect(
        code(() =>
          encodeReceiptBody({
            roomId: room,
            docId: hx(i.docId),
            contentId: hx(i.contentId),
            kind: c.inputs.kind,
            ts: 1n,
            deviceCardHash: hx(i.deviceCardHash),
          }),
        ),
      ).toBe(c.reject);
    }
  });

  it("roots and audit paths of every tree match, and verify", () => {
    for (const c of cases.filter((x) => x.id.startsWith("tree-"))) {
      const leaves = (c.expected?.leaves as string[]).map(hx);
      expect(leaves.length).toBe(c.inputs.count);
      expect(toHex(receiptRoot(leaves))).toBe(c.expected?.root);
      expect(toHex(receiptTreeRoot(leaves))).toBe(c.expected?.treeRoot);
      for (const [idx, path] of Object.entries(c.expected?.paths as Record<string, string[]>)) {
        const i = Number(idx);
        expect(receiptPath(leaves, i).map(toHex), `${c.id}/${i}`).toEqual(path);
        expect(
          verifyReceiptPath(
            leaves[i] as Uint8Array,
            i,
            leaves.length,
            path.map(hx),
            hx(c.expected?.root),
          ),
        ).toBe(true);
      }
    }
  });

  it("the proof bytes match", () => {
    const c = get("proof-bytes");
    const i = get("body").inputs;
    const signed = encodeReceipt({
      roomId: room,
      docId: hx(i.docId),
      contentId: hx(i.contentId),
      kind: i.kind,
      ts: BigInt(i.ts),
      deviceCardHash: hx(i.deviceCardHash),
      signature: stand,
    });
    expect(sha(signed)).toBe(c.inputs.signedSha256);
    const proof = encodeInclusion({
      signed,
      index: c.inputs.index,
      count: c.inputs.count,
      path: (c.inputs.path as string[]).map(hx),
    });
    expect(toHex(proof)).toBe(c.expected?.proof);
    expect(pathLength(c.inputs.index, c.inputs.count)).toBe(c.expected?.pathLength);
  });

  it("path lengths match", () => {
    for (const c of cases.filter((x) => x.id.startsWith("path-length-")))
      expect(pathLength(c.inputs.index, c.inputs.count), c.id).toBe(c.expected?.length);
  });
});

describe("the batcher's list must be current, and a page uses the combined check (RCPT-1, RCPT-3)", () => {
  const DAY = 86_400n;
  const acct = addressFromBytes(rnd(20)).bech32;
  const accountKp = mldsa87.keygen();
  const receiptKp = mldsa87.keygen();
  const card = signDeviceCard(accountKp.secretKey, {
    account: acct,
    deviceId: rnd(16),
    sigAlg: 2,
    mlsSigKey: mldsa87.keygen().publicKey,
    receiptKey: receiptKp.publicKey,
    manifestKey: new Uint8Array(0),
    caps: CAPS.receipts,
    issuedAt: T0,
    expiresAt: T0 + 10n * DAY,
    seq: 1n,
    displayName: "phone",
  });
  const cardBytes = encodeDeviceCard(card);
  const hash = deviceCardHash(cardBytes);
  const list = signDeviceList(accountKp.secretKey, {
    account: acct,
    seq: 1n,
    issuedAt: T0,
    validUntil: T0 + 3n * DAY,
    cards: [hash],
  });
  const signed = (ts: bigint, key = receiptKp.secretKey) =>
    encodeReceipt(signReceipt(key, body({ deviceCardHash: hash, ts })));

  it("refuses a receipt backed only by a list that has run out at the batcher's clock", () => {
    const base = { card: cardBytes, accountPublicKey: accountKp.publicKey, list };
    const at = (now: bigint) => {
      const v = verifyReceipt({ ...base, receipt: signed(T0 + 2n * DAY), now });
      return v.ok ? "ok" : v.reason;
    };
    expect(at(T0 + 3n * DAY)).toBe("ok"); // the last instant the list covers
    expect(at(T0 + 3n * DAY + 1n)).toBe("list_expired");
    expect(at(T0 + 5n * DAY)).toBe("list_expired");
  });

  it("verifyAnchoredReceipt shows a receipt only when the proof AND the receipt's own checks hold", () => {
    const ts = T0 + DAY;
    const good = signed(ts);
    // a hostile anchorer puts a receipt with a random signature under a real root
    const forged = encodeReceipt({ ...body({ deviceCardHash: hash, ts }), signature: rnd(SIG) });
    for (const [name, bytes, want] of [
      ["good", good, "ok"],
      ["forged", forged, "receipt:signature_invalid"],
    ] as const) {
      const r = decodeReceipt(bytes);
      const batch = buildReceiptBatch([bytes]);
      const anchor = { roomId: r.roomId, root: batch.root, count: 1, fromTs: ts, toTs: ts };
      const proof = encodeInclusion(inclusionProof(batch, 0));
      // inclusion alone says yes to both: it is not a verdict
      expect(verifyInclusion(proof, anchor).ok, name).toBe(true);
      const v = verifyAnchoredReceipt({
        proof,
        anchor,
        anchoredAt: ts + 60n,
        card: cardBytes,
        accountPublicKey: accountKp.publicKey,
        list,
      });
      expect(v.ok ? "ok" : v.reason, name).toBe(want);
    }
    // a proof that does not reach the root is refused before the receipt is looked at
    const batch = buildReceiptBatch([good]);
    const bad = verifyAnchoredReceipt({
      proof: encodeInclusion(inclusionProof(batch, 0)),
      anchor: { roomId: decodeReceipt(good).roomId, root: rnd(32), count: 1, fromTs: ts, toTs: ts },
      anchoredAt: ts,
      card: cardBytes,
      accountPublicKey: accountKp.publicKey,
      list,
    });
    expect(bad.ok ? "ok" : bad.reason).toBe("inclusion:not_in_root");
    // judged at the anchor's time: the same receipt read much later still verifies, because the list was current then
    const later = verifyAnchoredReceipt({
      proof: encodeInclusion(inclusionProof(batch, 0)),
      anchor: {
        roomId: decodeReceipt(good).roomId,
        root: batch.root,
        count: 1,
        fromTs: ts,
        toTs: ts,
      },
      anchoredAt: ts + 3600n,
      card: cardBytes,
      accountPublicKey: accountKp.publicKey,
      list,
    });
    expect(later.ok).toBe(true);
  });
});

describe("a list signed by another key of the account than the card (after a rotation)", () => {
  const acct = addressFromBytes(rnd(20)).bech32;
  const oldKp = mldsa87.keygen();
  const newKp = mldsa87.keygen();
  const receiptKp = mldsa87.keygen();
  const card = signDeviceCard(oldKp.secretKey, {
    account: acct,
    deviceId: rnd(16),
    sigAlg: 2,
    mlsSigKey: mldsa87.keygen().publicKey,
    receiptKey: receiptKp.publicKey,
    manifestKey: new Uint8Array(0),
    caps: CAPS.receipts,
    issuedAt: T0,
    expiresAt: T0 + 86_400n,
    seq: 1n,
    displayName: "phone",
  });
  const cardBytes = encodeDeviceCard(card);
  const hash = deviceCardHash(cardBytes);
  // the list was signed after the rotation, by the new key; the card before it, by the old one
  const list = signDeviceList(newKp.secretKey, {
    account: acct,
    seq: 2n,
    issuedAt: T0,
    validUntil: T0 + 86_400n,
    cards: [hash],
  });
  const receipt = encodeReceipt(
    signReceipt(receiptKp.secretKey, body({ deviceCardHash: hash, ts: T0 + 100n })),
  );
  const verdict = (over: Record<string, unknown>) => {
    const v = verifyReceipt({
      receipt,
      card: cardBytes,
      accountPublicKey: oldKp.publicKey,
      now: T0 + 200n,
      list,
      ...over,
    } as Parameters<typeof verifyReceipt>[0]);
    return v.ok ? "ok" : v.reason;
  };

  it("takes the card under one key and the list under another when both are named", () => {
    expect(verdict({})).toBe("list_invalid"); // one key for both: the list does not verify under the old key
    expect(verdict({ listPublicKey: newKp.publicKey })).toBe("ok");
    expect(verdict({ listPublicKey: mldsa87.keygen().publicKey })).toBe("list_invalid");
    // the card still has to verify under accountPublicKey
    expect(verdict({ accountPublicKey: newKp.publicKey, listPublicKey: newKp.publicKey })).toBe(
      "card_signature",
    );
  });
});
