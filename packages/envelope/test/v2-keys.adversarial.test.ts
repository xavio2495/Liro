import { mldsa87 } from "@qorechain/pqc";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { mldsaKeyFingerprint } from "../src/encoding.js";
import { fromHex, toHex } from "../src/v2/bytes.js";
import { type RoomContext, sealDocumentV2 } from "../src/v2/document.js";
import { TRAILER_TYPE } from "../src/v2/envelope.js";
import {
  CAPS,
  deviceCardHash,
  encodeDeviceCard,
  encodeDeviceList,
  signDeviceCard,
  signDeviceList,
} from "../src/v2/keys/device.js";
import { encodeRotationCert, signRotationCert } from "../src/v2/keys/rotation.js";
import type { SignerRef } from "../src/v2/manifest.js";
import {
  type ChainReaderV2,
  KEY_CHANGE_NOT_ON_CHAIN,
  KEY_CHANGE_UNVERIFIABLE,
  type VerifyInputV2,
  verifyV2,
} from "../src/v2/verify.js";
import { rnd } from "./support/v2-fixtures.js";

// A device card and list are signed by an ACCOUNT key. After the account rotates, a key that was rotated away (and may be
// the very key that leaked) must not be able to mint cards or lists that make a forged manifest verify. The attacker holds
// ONLY the old key; the rotation certificate is public, so it travels in the trailer.
const T0 = 1_800_000_000n;
const PIN = `0x${"6d".repeat(32)}`;
const ctx: RoomContext = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  contract: rnd(20),
  roomId: rnd(32),
  appId: "liro",
  purpose: "dataroom/doc",
};
const bundle = {
  title: "t",
  message: "m",
  files: [
    { name: "a.txt", mime: "text/plain", mtime: 1n, data: new TextEncoder().encode("hello") },
  ],
};
const a20 = rnd(20);
const address = addressFromBytes(a20).bech32;
const fp = (k: Uint8Array) => fromHex(mldsaKeyFingerprint(k).slice(2));
const k0 = mldsa87.keygen(); // the old, rotated-away key
const k1 = mldsa87.keygen(); // the account's current key

const rotation = (reason: 1 | 2 = 1) =>
  encodeRotationCert(
    signRotationCert(k0.secretKey, k1.secretKey, {
      account: address,
      oldKeyFp: fp(k0.publicKey),
      oldKey: k0.publicKey,
      newKeyFp: fp(k1.publicKey),
      newKey: k1.publicKey,
      effectiveTime: T0 + 1000n,
      reason,
      rotationSeq: 1n,
      rotationTxHash: rnd(32),
      rotationHeight: 500n,
    }),
  );

function chainFor(
  d: { manifestHash: Uint8Array },
  at: bigint,
  block = 450n,
  confirm?: (c: unknown) => Promise<unknown>,
): ChainReaderV2 {
  return {
    ...(confirm ? { rotationConfirmed: confirm as never } : {}),
    room: async () => ({ flags: 0 }),
    getDocument: async () => ({
      manifestHash: d.manifestHash,
      epoch: 0n,
      formatVersion: 2,
      status: 1,
      anchoredAt: at,
      anchoredBlock: block,
      registeredAt: at,
      registeredBlock: block,
    }),
    uploaderInterval: async (_r, acct) =>
      toHex(acct) === toHex(a20)
        ? { grantedAt: 1n, revokedAt: 0n, compromisedSince: 0n, regranted: false }
        : null,
  };
}
const verifyInput = (
  envelopeBytes: Uint8Array,
  docId: Uint8Array,
  reader: ChainReaderV2,
): VerifyInputV2 => ({
  envelopeBytes,
  docId,
  reader,
  keys: {
    resolve: async (ref) => (ref.kind === 3 ? ref.publicKey : k1.publicKey),
    account20: () => a20,
  },
  contract: { address: ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] },
  expected: {
    chainId: ctx.chainId,
    evmChainId: ctx.evmChainId,
    appId: ctx.appId,
    purpose: ctx.purpose,
  },
});

/** A manifest signed through a device card whose manifest key the signer controls. */
async function deviceDocument(o: {
  cardSignedBy: ReturnType<typeof mldsa87.keygen>;
  listSignedBy: ReturnType<typeof mldsa87.keygen>;
  cardIssuedAt: bigint;
  anchoredAt: bigint;
  withRotation: boolean;
}) {
  const device = mldsa87.keygen();
  const card = signDeviceCard(o.cardSignedBy.secretKey, {
    account: address,
    deviceId: rnd(16),
    sigAlg: 2,
    mlsSigKey: mldsa87.keygen().publicKey,
    receiptKey: mldsa87.keygen().publicKey,
    manifestKey: device.publicKey,
    caps: CAPS.signManifest,
    issuedAt: o.cardIssuedAt,
    expiresAt: o.cardIssuedAt + 20_000n,
    seq: 1n,
    displayName: "laptop",
  });
  const cardBytes = encodeDeviceCard(card);
  const hash = deviceCardHash(cardBytes);
  const list = encodeDeviceList(
    signDeviceList(o.listSignedBy.secretKey, {
      account: address,
      seq: 1n,
      issuedAt: o.cardIssuedAt,
      validUntil: o.cardIssuedAt + 20_000n,
      cards: [hash],
    }),
  );
  const ref: SignerRef = { kind: 2, account: address, deviceCardHash: hash };
  const d = await sealDocumentV2({
    ctx,
    signer: { ref, secretKey: device.secretKey },
    privacy: 1,
    bundle,
    recipients: [],
    links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
    bodyUris: [],
    trailer: [
      { type: TRAILER_TYPE.deviceCard, bytes: cardBytes },
      { type: TRAILER_TYPE.deviceList, bytes: list },
      ...(o.withRotation ? [{ type: TRAILER_TYPE.rotationCertificate, bytes: rotation() }] : []),
    ],
  });
  return verifyV2(verifyInput(d.envelopeBytes, d.docId, chainFor(d, o.anchoredAt)));
}
const sig = (r: Awaited<ReturnType<typeof verifyV2>>) =>
  r.checks.find((c) => c.id === "signature")?.status;

describe("device cards and lists signed by a key the account has rotated away", () => {
  it("control: a card and a list signed by the CURRENT key verify", async () => {
    const r = await deviceDocument({
      cardSignedBy: k1,
      listSignedBy: k1,
      cardIssuedAt: T0 + 1100n,
      anchoredAt: T0 + 1200n,
      withRotation: true,
    });
    expect(sig(r)).toBe("pass");
  }, 120_000);

  it("control: a card and a list the old key signed BEFORE the rotation verify for a document anchored before it", async () => {
    const r = await deviceDocument({
      cardSignedBy: k0,
      listSignedBy: k0,
      cardIssuedAt: T0 - 100n,
      anchoredAt: T0 + 500n,
      withRotation: true,
    });
    expect(sig(r)).toBe("pass");
  }, 120_000);

  it("the old key mints a fresh card and list AFTER the rotation: a manifest anchored after it does not verify", async () => {
    const r = await deviceDocument({
      cardSignedBy: k0,
      listSignedBy: k0,
      cardIssuedAt: T0 + 1100n,
      anchoredAt: T0 + 1200n,
      withRotation: true,
    });
    expect(sig(r), "an attacker holding only the retired key forged a device-signed document").toBe(
      "fail",
    );
    expect(r.ok).toBe(false);
  }, 120_000);

  it("the old key backdates the card and list to before the rotation: still not verified for a later anchor", async () => {
    const r = await deviceDocument({
      cardSignedBy: k0,
      listSignedBy: k0,
      cardIssuedAt: T0 - 100n,
      anchoredAt: T0 + 1200n,
      withRotation: true,
    });
    expect(
      sig(r),
      "backdating the card must not matter: the document was anchored after the old key was retired",
    ).toBe("fail");
    expect(r.ok).toBe(false);
  }, 120_000);
});

describe("a rotation's confirmed chain height beats the owner's claimed time", () => {
  // the certificate claims the old key was retired at T0 + 1000 and records rotation height 500
  const oldKeyDoc = async (
    at: bigint,
    block: bigint,
    confirm?: (c: unknown) => Promise<unknown>,
  ) => {
    const ref: SignerRef = { kind: 1, account: address };
    const d = await sealDocumentV2({
      ctx,
      signer: { ref, secretKey: k0.secretKey },
      privacy: 1,
      bundle,
      recipients: [],
      links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
      bodyUris: [],
      trailer: [{ type: TRAILER_TYPE.rotationCertificate, bytes: rotation() }],
    });
    return verifyV2(verifyInput(d.envelopeBytes, d.docId, chainFor(d, at, block, confirm)));
  };

  it("anchored after the claimed time but BEFORE the confirmed height: with confirmation it verifies, without it fails", async () => {
    expect(sig(await oldKeyDoc(T0 + 1200n, 450n, async () => "confirmed"))).toBe("pass");
    expect(sig(await oldKeyDoc(T0 + 1200n, 450n))).toBe("fail");
    expect(sig(await oldKeyDoc(T0 + 1200n, 450n, async () => "not-confirmed"))).toBe("fail");
  }, 120_000);

  it("anchored before the claimed time but AFTER the confirmed height: confirmation makes it fail; unconfirmed it passes with the claim warning", async () => {
    expect(sig(await oldKeyDoc(T0 + 500n, 600n, async () => "confirmed"))).toBe("fail");
    expect(sig(await oldKeyDoc(T0 + 500n, 600n))).toBe("pass");
  }, 120_000);

  it("three states: 'not-confirmed' FAILS even where the owner's claim would have passed; 'unverifiable' (or a throw) is partial with the plain sentence, never a pass", async () => {
    const detail = (r: Awaited<ReturnType<typeof oldKeyDoc>>) =>
      r.checks.find((c) => c.id === "signature")?.detail;
    // anchored before the claimed time: the claim alone would pass; the chain saying no must fail it
    const no = await oldKeyDoc(T0 + 500n, 600n, async () => "not-confirmed");
    expect(sig(no)).toBe("fail");
    expect(detail(no)).toBe(KEY_CHANGE_NOT_ON_CHAIN);
    expect(no.partial).toBe(false);
    const cannot = await oldKeyDoc(T0 + 500n, 600n, async () => "unverifiable");
    expect(sig(cannot)).toBe("skip");
    expect(detail(cannot)).toBe(
      "this key change is too old (or the network couldn't answer) to check",
    );
    expect(cannot.ok).toBe(false);
    expect(cannot.partial).toBe(true);
    const boom = async () => {
      throw new Error("rpc down");
    };
    const thrown = await oldKeyDoc(T0 + 1200n, 450n, boom);
    expect(sig(thrown)).toBe("skip");
    expect(detail(thrown)).toBe(KEY_CHANGE_UNVERIFIABLE);
    expect(thrown.partial).toBe(true);
    // a stray boolean or any other answer is not a confirmation
    for (const stray of [true, false, "yes", undefined, null]) {
      const r = await oldKeyDoc(T0 + 1200n, 450n, async () => stray);
      expect(sig(r), String(stray)).toBe("skip");
    }
  }, 120_000);
});
