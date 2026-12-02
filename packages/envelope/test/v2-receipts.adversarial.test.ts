import { mldsa87 } from "@qorechain/pqc";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { toHex } from "../src/v2/bytes.js";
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
  encodeInclusion,
  encodeReceipt,
  inclusionProof,
  type ReceiptBody,
  receiptPath,
  receiptRoot,
  receiptTreeRoot,
  signReceipt,
  verifyAnchoredReceipt,
  verifyInclusion,
  verifyReceipt,
  verifyReceiptPath,
} from "../src/v2/keys/receipt.js";
import { rnd } from "./support/v2-fixtures.js";

// Probes of access receipts (dev-tester): the audit path against index/count/depth games, the count commitment, a forged
// receipt inside an honest-looking anchor, a removed device, and what the codec cannot know.
const T0 = 1_800_000_000n;
const DAY = 86_400n;
const leavesOf = (n: number) =>
  Array.from({ length: n }, (_, i) => keccak256(new TextEncoder().encode(`adv-leaf-${i}`))).sort(
    Buffer.compare,
  );

describe("the audit path cannot be played with index, count or depth", () => {
  it("a proof for (index, count) verifies at no other index and no other count, for every tree up to 24 leaves", () => {
    const N = 24;
    for (let n = 1; n <= N; n++) {
      const leaves = leavesOf(n);
      const root = receiptRoot(leaves);
      for (let i = 0; i < n; i++) {
        const path = receiptPath(leaves, i);
        for (let m = 1; m <= N; m++) {
          for (let j = 0; j < m; j++) {
            const want = j === i && m === n;
            expect(
              verifyReceiptPath(leaves[i] as Uint8Array, j, m, path, root),
              `${i}/${n} at ${j}/${m}`,
            ).toBe(want);
          }
        }
      }
    }
  });

  it("an interior node cannot be passed off as a leaf of a smaller tree (the count is in the root)", () => {
    const leaves = leavesOf(8);
    const root = receiptRoot(leaves);
    // the level-2 nodes of the 8-leaf tree, treated as the 4 leaves of a tree that has the same tree root
    const nodes = [0, 2, 4, 6].map((k) => receiptTreeRoot(leaves.slice(k, k + 2)));
    expect(toHex(receiptTreeRoot(nodes))).toBe(toHex(receiptTreeRoot(leaves)));
    const path = receiptPath(nodes, 1);
    expect(verifyReceiptPath(nodes[1] as Uint8Array, 1, 4, path, root)).toBe(false);
    // and a bare tree root (no count) is not an anchored root either
    expect(
      verifyReceiptPath(
        leaves[0] as Uint8Array,
        0,
        8,
        receiptPath(leaves, 0),
        receiptTreeRoot(leaves),
      ),
    ).toBe(false);
  });

  it("a path of any wrong length is refused, even if its hashes happen to be right so far", () => {
    const leaves = leavesOf(11);
    const root = receiptRoot(leaves);
    for (let i = 0; i < 11; i++) {
      const path = receiptPath(leaves, i);
      expect(verifyReceiptPath(leaves[i] as Uint8Array, i, 11, [...path, rnd(32)], root)).toBe(
        false,
      );
      expect(verifyReceiptPath(leaves[i] as Uint8Array, i, 11, path.slice(0, -1), root)).toBe(
        false,
      );
      expect(verifyReceiptPath(leaves[i] as Uint8Array, i, 11, [], root)).toBe(false);
    }
  });

  it("odd values are refused without a crash: negative, fractional, huge, NaN, count 0 and 65,537", () => {
    const leaves = leavesOf(5);
    const root = receiptRoot(leaves);
    const path = receiptPath(leaves, 2);
    const leaf = leaves[2] as Uint8Array;
    for (const [i, c] of [
      [-1, 5],
      [2.5, 5],
      [2, 5.5],
      [Number.NaN, 5],
      [2, Number.NaN],
      [2 ** 32, 5],
      [2, 2 ** 32],
      [0, 0],
      [0, 65_537],
      [65_536, 65_536],
      [2, 2],
    ] as const)
      expect(verifyReceiptPath(leaf, i, c, path, root), `${i}/${c}`).toBe(false);
    expect(
      verifyReceiptPath(
        leaf,
        2,
        5,
        path.map((p) => p.subarray(1)),
        root,
      ),
    ).toBe(false); // 31-byte hashes
  });

  it("2,000 random mutations of a real proof never throw anything but a typed error, and never verify", () => {
    const signed = Array.from({ length: 9 }, (_, i) =>
      encodeReceipt({
        roomId: new Uint8Array(32).fill(7),
        docId: rnd(32),
        contentId: rnd(16),
        kind: 1,
        ts: T0 + BigInt(i),
        deviceCardHash: rnd(32),
        signature: rnd(4627),
      }),
    );
    const batch = buildReceiptBatch(signed);
    const anchor = {
      roomId: batch.roomId,
      root: batch.root,
      count: batch.count,
      fromTs: batch.fromTs,
      toTs: batch.toTs,
    };
    const good = encodeInclusion(inclusionProof(batch, 4));
    expect(verifyInclusion(good, anchor).ok).toBe(true);
    let state = 12345;
    const next = () => {
      state = (state * 1_103_515_245 + 12_345) & 0x7fffffff;
      return state;
    };
    for (let k = 0; k < 2000; k++) {
      const m = Uint8Array.from(good);
      const flips = 1 + (next() % 3);
      for (let f = 0; f < flips; f++) {
        const at = next() % m.length;
        m[at] = (m[at] as number) ^ (1 << (next() % 8));
      }
      let out: ReturnType<typeof verifyInclusion> | undefined;
      try {
        out = verifyInclusion(m, anchor);
      } catch (e) {
        throw new Error(`verifyInclusion threw: ${String(e)}`);
      }
      if (toHex(m) !== toHex(good)) expect(out.ok, `mutation ${k}`).toBe(false);
      try {
        decodeInclusion(m);
      } catch (e) {
        expect(isV2Error(e)).toBe(true);
      }
    }
  });
});

describe("what an anchored root does and does not show", () => {
  const room = new Uint8Array(32).fill(9);

  // RCPT-3: a hostile uploader/relayer may anchor a root over anything. A proof against such a root verifies, because
  // verifyInclusion does not look at signatures (documented), and it returns { ok: true, receipt }. A page that shows that
  // result as "this device accessed the document" is showing a forgery. These two lines are the contract of the API.
  it("a receipt with a random signature, in a batch anyone could have anchored, passes verifyInclusion and fails verifyReceipt", () => {
    const accountKp = mldsa87.keygen();
    const receiptKp = mldsa87.keygen();
    const acct = addressFromBytes(rnd(20)).bech32;
    const card: DeviceCard = signDeviceCard(accountKp.secretKey, {
      account: acct,
      deviceId: rnd(16),
      sigAlg: 2,
      mlsSigKey: mldsa87.keygen().publicKey,
      receiptKey: receiptKp.publicKey,
      manifestKey: new Uint8Array(0),
      caps: CAPS.receipts,
      issuedAt: T0,
      expiresAt: T0 + DAY,
      seq: 1n,
      displayName: "phone",
    });
    const cardBytes = encodeDeviceCard(card);
    const forged = encodeReceipt({
      roomId: room,
      docId: rnd(32),
      contentId: rnd(16),
      kind: 2,
      ts: T0 + 100n,
      deviceCardHash: deviceCardHash(cardBytes),
      signature: rnd(4627), // never signed
    });
    const batch = buildReceiptBatch([forged]);
    const anchor = {
      roomId: batch.roomId,
      root: batch.root,
      count: batch.count,
      fromTs: batch.fromTs,
      toTs: batch.toTs,
    };
    expect(verifyInclusion(encodeInclusion(inclusionProof(batch, 0)), anchor).ok).toBe(true);
    const list: DeviceList = signDeviceList(accountKp.secretKey, {
      account: acct,
      seq: 1n,
      issuedAt: T0,
      validUntil: T0 + DAY,
      cards: [deviceCardHash(cardBytes)],
    });
    const v = verifyReceipt({
      receipt: forged,
      card: cardBytes,
      accountPublicKey: accountKp.publicKey,
      now: T0 + 200n,
      list,
    });
    expect(v.ok ? "ok" : v.reason).toBe("signature_invalid");
  });

  it("one device can sign the same event with a different second as many times as it likes: the count is not a count of accesses", () => {
    const kp = mldsa87.keygen();
    const cardHash = rnd(32);
    const many = Array.from({ length: 20 }, (_, i) =>
      encodeReceipt(
        signReceipt(kp.secretKey, {
          roomId: room,
          docId: new Uint8Array(32).fill(1),
          contentId: new Uint8Array(16).fill(2),
          kind: 1,
          ts: T0 + BigInt(i),
          deviceCardHash: cardHash,
        }),
      ),
    );
    expect(buildReceiptBatch(many).count).toBe(20); // distinct bodies: every one counts
  });
});

describe("a device that has been taken out of the list", () => {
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
    displayName: "stolen phone",
  });
  const cardBytes = encodeDeviceCard(card);
  const cardHash = deviceCardHash(cardBytes);
  const body = (ts: bigint): ReceiptBody => ({
    roomId: new Uint8Array(32).fill(5),
    docId: rnd(32),
    contentId: rnd(16),
    kind: 2,
    ts,
    deviceCardHash: cardHash,
  });

  // RCPT-1: the first list (issued T0, valid to T0+3d) names the card. At T0+1d the owner publishes a newer list without it.
  // The phone's key is in someone else's hands: on day 5 they sign a receipt dated day 2.5 and hand the batcher the FIRST
  // list, which still covers day 2.5. Every check passes, though that list had run out two days earlier.
  it("a list that has itself run out at the batcher's clock does not vouch for a device", () => {
    const old = signDeviceList(accountKp.secretKey, {
      account: acct,
      seq: 1n,
      issuedAt: T0,
      validUntil: T0 + 3n * DAY,
      cards: [cardHash],
    });
    const v = verifyReceipt({
      receipt: encodeReceipt(signReceipt(receiptKp.secretKey, body(T0 + 2n * DAY + DAY / 2n))),
      card: cardBytes,
      accountPublicKey: accountKp.publicKey,
      now: T0 + 5n * DAY,
      list: old,
    });
    expect(v.ok).toBe(false);
  });
});

describe("a receipt judged at the time of its anchor", () => {
  // The batcher judges a receipt when it is SUBMITTED; a page judges it at the anchor's block time, up to a batching interval
  // (hourly) later. The 7-day age rule and the device list's own expiry are both measured against that later time, so an
  // honest receipt that was fine at submission can fail at the anchor.
  const acct = addressFromBytes(rnd(20)).bech32;
  const accountKp = mldsa87.keygen();
  const receiptKp = mldsa87.keygen();
  const room = new Uint8Array(32).fill(4);
  const card = signDeviceCard(accountKp.secretKey, {
    account: acct,
    deviceId: rnd(16),
    sigAlg: 2,
    mlsSigKey: mldsa87.keygen().publicKey,
    receiptKey: receiptKp.publicKey,
    manifestKey: new Uint8Array(0),
    caps: CAPS.receipts,
    issuedAt: T0 - 10n * DAY,
    expiresAt: T0 + 10n * DAY,
    seq: 1n,
    displayName: "phone",
  });
  const cardBytes = encodeDeviceCard(card);
  const hash = deviceCardHash(cardBytes);
  const listUntil = (validUntil: bigint) =>
    signDeviceList(accountKp.secretKey, {
      account: acct,
      seq: 1n,
      issuedAt: T0 - 10n * DAY,
      validUntil,
      cards: [hash],
    });
  const setup = (ts: bigint) => {
    const signed = encodeReceipt(
      signReceipt(receiptKp.secretKey, {
        roomId: room,
        docId: rnd(32),
        contentId: rnd(16),
        kind: 1,
        ts,
        deviceCardHash: hash,
      }),
    );
    const batch = buildReceiptBatch([signed]);
    return {
      signed,
      proof: encodeInclusion(inclusionProof(batch, 0)),
      anchor: {
        roomId: batch.roomId,
        root: batch.root,
        count: batch.count,
        fromTs: batch.fromTs,
        toTs: batch.toTs,
      },
    };
  };

  it("an ordinary receipt anchored soon after it was signed gives a verdict of ok", () => {
    const { proof, anchor } = setup(T0 - 100n);
    const v = verifyAnchoredReceipt({
      proof,
      anchor,
      anchoredAt: T0,
      card: cardBytes,
      accountPublicKey: accountKp.publicKey,
      list: listUntil(T0 + DAY),
    });
    expect(v.ok).toBe(true);
  });

  it("a receipt that was inside the 7 days when it was submitted is still ok when it is anchored an hour later", () => {
    const submitted = T0 - 1800n;
    const ts = submitted - 7n * DAY + 60n; // 60 s inside the limit at submission, 29 minutes past it at the anchor
    const { signed, proof, anchor } = setup(ts);
    const at = (now: bigint) =>
      verifyReceipt({
        receipt: signed,
        card: cardBytes,
        accountPublicKey: accountKp.publicKey,
        now,
        list: listUntil(T0 + DAY),
      });
    expect(at(submitted).ok).toBe(true); // the batcher accepted it
    const v = verifyAnchoredReceipt({
      proof,
      anchor,
      anchoredAt: T0,
      card: cardBytes,
      accountPublicKey: accountKp.publicKey,
      list: listUntil(T0 + DAY),
    });
    expect(v.ok).toBe(true);
  });

  it("a list that was current when the receipt was submitted but ran out before the anchor is not held against it", () => {
    const submitted = T0 - 1800n;
    const { proof, anchor } = setup(submitted - 100n);
    const v = verifyAnchoredReceipt({
      proof,
      anchor,
      anchoredAt: T0,
      card: cardBytes,
      accountPublicKey: accountKp.publicKey,
      list: listUntil(submitted + 600n), // valid at submission, over 20 minutes before the anchor
    });
    expect(v.ok).toBe(true);
  });
});
