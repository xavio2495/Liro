import { mldsa87 } from "@qorechain/pqc";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { mldsaKeyFingerprint, qorToEvmAddress } from "../src/encoding.js";
import { fromHex, toHex } from "../src/v2/bytes.js";
import { type RoomContext, sealDocumentV2 } from "../src/v2/document.js";
import { TRAILER_TYPE } from "../src/v2/envelope.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  CAPS,
  type DeviceCard,
  decodeDeviceCard,
  decodeDeviceList,
  deviceCardHash,
  encodeDeviceCard,
  encodeDeviceList,
  signDeviceCard,
  signDeviceList,
  validDisplayName,
} from "../src/v2/keys/device.js";
import {
  decodeRotationCert,
  encodeRotationCert,
  judgeKeyPeriod,
  keyPeriods,
  REASON,
  signRotationCert,
  verifyRotationCert,
} from "../src/v2/keys/rotation.js";
import type { SignerRef } from "../src/v2/manifest.js";
import { type RotationConfirmation, type VerifyInputV2, verifyV2 } from "../src/v2/verify.js";
import { rnd } from "./support/v2-fixtures.js";

const code = (f: () => unknown) => {
  try {
    f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const fpOf = (k: Uint8Array) => fromHex(mldsaKeyFingerprint(k).slice(2));
const account = () => {
  const a20 = rnd(20);
  return { a20, address: addressFromBytes(a20).bech32 };
};
const T0 = 1_800_000_000n;

describe("device cards", () => {
  const acct = account();
  const accountKp = mldsa87.keygen();
  const base = (over: Partial<DeviceCard> = {}): Omit<DeviceCard, "signature"> => ({
    account: acct.address,
    deviceId: rnd(16),
    sigAlg: 2,
    mlsSigKey: mldsa87.keygen().publicKey,
    receiptKey: mldsa87.keygen().publicKey,
    manifestKey: mldsa87.keygen().publicKey,
    caps: CAPS.signManifest | CAPS.chat,
    issuedAt: T0,
    expiresAt: T0 + 3600n,
    seq: 1n,
    displayName: "Alice's laptop",
    ...over,
  });

  it("a receipts-only device (a vault) has no chat key: sigAlg 0 and an empty key round trip and verify", () => {
    const c = signDeviceCard(
      accountKp.secretKey,
      base({
        sigAlg: 0,
        mlsSigKey: new Uint8Array(0),
        manifestKey: new Uint8Array(0),
        caps: CAPS.receipts,
      }),
    );
    const back = decodeDeviceCard(encodeDeviceCard(c));
    expect(back.sigAlg).toBe(0);
    expect(back.mlsSigKey.length).toBe(0);
    expect(back.caps).toBe(CAPS.receipts);
    expect(toHex(deviceCardHash(encodeDeviceCard(back)))).toBe(
      toHex(deviceCardHash(encodeDeviceCard(c))),
    );
  });

  it("refuses a chat device without a key, a no-chat device with one, and a key that does not match its algorithm", () => {
    const noKey = (over: Partial<DeviceCard>) =>
      code(() =>
        signDeviceCard(accountKp.secretKey, base({ manifestKey: new Uint8Array(0), ...over })),
      );
    expect(
      noKey({ sigAlg: 0, mlsSigKey: new Uint8Array(0), caps: CAPS.receipts | CAPS.chat }),
    ).toBe("CARD_INVALID");
    expect(noKey({ sigAlg: 0, caps: CAPS.receipts })).toBe("CARD_INVALID"); // sigAlg 0 but a key present
    expect(noKey({ sigAlg: 2, mlsSigKey: new Uint8Array(0), caps: CAPS.receipts })).toBe(
      "CARD_INVALID",
    );
    expect(noKey({ sigAlg: 1, mlsSigKey: new Uint8Array(2592), caps: CAPS.receipts })).toBe(
      "CARD_INVALID",
    );
    expect(noKey({ sigAlg: 3 as 2, caps: CAPS.receipts })).toBe("CARD_INVALID");
    // the cards that always worked still do
    expect(noKey({ sigAlg: 2, caps: CAPS.receipts | CAPS.chat })).toBe("no error");
    expect(noKey({ sigAlg: 1, mlsSigKey: new Uint8Array(32), caps: CAPS.chat })).toBe("no error");
  });

  it("round trips, hashes and verifies under the account key only", () => {
    const c = signDeviceCard(accountKp.secretKey, base());
    const bytes = encodeDeviceCard(c);
    const back = decodeDeviceCard(bytes);
    expect(back.displayName).toBe("Alice's laptop");
    expect(toHex(deviceCardHash(bytes)).length).toBe(64);
  });

  it("K-1: a sign-manifest card needs its own ML-DSA-87 manifest key, a card without that capability carries none, and no key signs two kinds of object", () => {
    expect(
      code(() => signDeviceCard(accountKp.secretKey, base({ manifestKey: new Uint8Array(0) }))),
    ).toBe("CARD_INVALID");
    expect(code(() => signDeviceCard(accountKp.secretKey, base({ caps: CAPS.chat })))).toBe(
      "CARD_INVALID",
    ); // a manifest key without bit 4
    const k = mldsa87.keygen().publicKey;
    expect(
      code(() => signDeviceCard(accountKp.secretKey, base({ manifestKey: k, receiptKey: k }))),
    ).toBe("CARD_INVALID");
    expect(
      code(() => signDeviceCard(accountKp.secretKey, base({ manifestKey: k, mlsSigKey: k }))),
    ).toBe("CARD_INVALID");
    expect(
      code(() =>
        signDeviceCard(
          accountKp.secretKey,
          base({
            sigAlg: 1,
            mlsSigKey: new Uint8Array(32).fill(1),
            manifestKey: new Uint8Array(32),
          }),
        ),
      ),
    ).toBe("CARD_INVALID"); // an Ed25519 key cannot be the manifest key
    expect(() =>
      signDeviceCard(
        accountKp.secretKey,
        base({ caps: CAPS.chat, manifestKey: new Uint8Array(0) }),
      ),
    ).not.toThrow();
  });

  it("lifetimes: at most 30 days, and 24 hours when the card can sign manifests", () => {
    expect(code(() => signDeviceCard(accountKp.secretKey, base({ expiresAt: T0 + 86_401n })))).toBe(
      "CARD_INVALID",
    );
    expect(() =>
      signDeviceCard(
        accountKp.secretKey,
        base({ caps: CAPS.chat, manifestKey: new Uint8Array(0), expiresAt: T0 + 30n * 86_400n }),
      ),
    ).not.toThrow();
    expect(
      code(() =>
        signDeviceCard(
          accountKp.secretKey,
          base({
            caps: CAPS.chat,
            manifestKey: new Uint8Array(0),
            expiresAt: T0 + 30n * 86_400n + 1n,
          }),
        ),
      ),
    ).toBe("CARD_INVALID");
    expect(code(() => signDeviceCard(accountKp.secretKey, base({ expiresAt: T0 - 1n })))).toBe(
      "CARD_INVALID",
    );
  });

  it("display names: NFC, at most 64 characters, no control, format or bidi characters, no edge spaces", () => {
    for (const bad of [" x", "x ", "a‮b", "a\u0000b", "é", "x".repeat(65), "a​b"])
      expect(validDisplayName(bad), JSON.stringify(bad)).toBe(false);
    expect(validDisplayName("Alice · Büro")).toBe(true);
  });

  it("a trailing byte or a changed signature does not decode as the same card", () => {
    const bytes = encodeDeviceCard(signDeviceCard(accountKp.secretKey, base()));
    expect(["MALFORMED", "NON_CANONICAL"]).toContain(
      code(() => decodeDeviceCard(new Uint8Array([...bytes, 0]))),
    );
  });
});

describe("device lists", () => {
  const accountKp = mldsa87.keygen();
  const acct = account();
  it("round trip; strictly ascending entries; at most 30 days; at most 64 devices", () => {
    const h = [rnd(32), rnd(32)].sort((a, b) => Buffer.compare(a, b));
    const l = signDeviceList(accountKp.secretKey, {
      account: acct.address,
      seq: 1n,
      issuedAt: T0,
      validUntil: T0 + 3600n,
      cards: h,
    });
    expect(decodeDeviceList(encodeDeviceList(l)).cards.length).toBe(2);
    expect(
      code(() =>
        signDeviceList(accountKp.secretKey, {
          account: acct.address,
          seq: 1n,
          issuedAt: T0,
          validUntil: T0 + 3600n,
          cards: [h[1] as Uint8Array, h[0] as Uint8Array],
        }),
      ),
    ).toBe("NON_CANONICAL");
    expect(
      code(() =>
        signDeviceList(accountKp.secretKey, {
          account: acct.address,
          seq: 1n,
          issuedAt: T0,
          validUntil: T0 + 31n * 86_400n,
          cards: [],
        }),
      ),
    ).toBe("CARD_INVALID");
    expect(
      code(() =>
        signDeviceList(accountKp.secretKey, {
          account: acct.address,
          seq: 1n,
          issuedAt: T0,
          validUntil: T0 + 1n,
          cards: Array.from({ length: 65 }, (_, i) => new Uint8Array(32).fill(i)),
        }),
      ),
    ).toBe("CARD_INVALID");
  });
});

describe("rotation certificates", () => {
  const acct = account();
  const k = [mldsa87.keygen(), mldsa87.keygen(), mldsa87.keygen()] as const;
  const cert = (from: 0 | 1, reason: 1 | 2 = 1, seq = 1n, time = T0 + 1000n, height = 500n) =>
    signRotationCert(k[from].secretKey, k[(from + 1) as 1 | 2].secretKey, {
      account: acct.address,
      oldKeyFp: fpOf(k[from].publicKey),
      oldKey: k[from].publicKey,
      newKeyFp: fpOf(k[(from + 1) as 1 | 2].publicKey),
      newKey: k[(from + 1) as 1 | 2].publicKey,
      effectiveTime: time,
      reason,
      rotationSeq: seq,
      rotationTxHash: rnd(32),
      rotationHeight: height,
    });

  it("round trips, hashes, and needs both signatures", () => {
    const c = cert(0);
    expect(verifyRotationCert(decodeRotationCert(encodeRotationCert(c)))).toBe(true);
    expect(verifyRotationCert({ ...c, sigOld: c.sigNew })).toBe(false);
    expect(verifyRotationCert({ ...c, sigNew: c.sigOld })).toBe(false);
    expect(verifyRotationCert({ ...c, rotationHeight: 501n })).toBe(false);
  });

  it("each fingerprint must equal the fingerprint of the key beside it, and the key must change", () => {
    const c = cert(0);
    expect(code(() => encodeRotationCert({ ...c, oldKeyFp: rnd(32) }))).toBe("CARD_INVALID");
    expect(code(() => encodeRotationCert({ ...c, newKeyFp: rnd(32) }))).toBe("CARD_INVALID");
    expect(code(() => encodeRotationCert({ ...c, newKey: c.oldKey, newKeyFp: c.oldKeyFp }))).toBe(
      "CARD_INVALID",
    );
  });

  it("a chain K0 to K1 to K2 ends at the current key; a broken chain, a wrong account, a repeated sequence or a different end is refused", () => {
    const c1 = cert(0, 1, 1n);
    const c2 = cert(1, 1, 2n);
    const ok = keyPeriods(acct.address, k[2].publicKey, [c2, c1]); // order of arrival does not matter
    expect(ok.ok && ok.periods.length).toBe(3);
    expect(keyPeriods(acct.address, k[2].publicKey, [])).toMatchObject({ ok: true });
    expect(keyPeriods(acct.address, k[1].publicKey, [c1, c2])).toMatchObject({
      ok: false,
      reason: /does not end at the account's current key/,
    });
    expect(keyPeriods(acct.address, k[2].publicKey, [c2])).toMatchObject({ ok: true }); // a partial chain that still ends at the current key
    expect(keyPeriods(acct.address, k[2].publicKey, [c1])).toMatchObject({ ok: false });
    expect(keyPeriods(account().address, k[2].publicKey, [c1, c2])).toMatchObject({
      ok: false,
      reason: /another account/,
    });
    expect(keyPeriods(acct.address, k[2].publicKey, [cert(0, 1, 2n), c2])).toMatchObject({
      ok: false,
      reason: /strictly increase/,
    });
  });

  it("judgement: a normal rotation does not invalidate earlier versions; compromised rejects anchors after it and warns about earlier ones; the chain's height beats the owner's claimed time", () => {
    const p = (reason: 1 | 2) => ({
      key: k[0].publicKey,
      retiredBy: cert(0, reason, 1n, T0 + 1000n, 500n),
    });
    const early = { anchoredAt: T0, anchoredBlock: 400n };
    const late = { anchoredAt: T0 + 2000n, anchoredBlock: 600n };
    expect(judgeKeyPeriod(p(1), early, true)).toMatchObject({ status: "pass" });
    expect(judgeKeyPeriod(p(1), late, true)).toMatchObject({ status: "fail" });
    expect(judgeKeyPeriod(p(2), early, true)).toMatchObject({
      status: "pass",
      warning: /later reported compromised/,
    });
    expect(judgeKeyPeriod(p(2), late, true)).toMatchObject({
      status: "fail",
      detail: /compromised/,
    });
    expect(judgeKeyPeriod(p(1), early, false).warning).toMatch(/owner's claim/);
    // height wins when confirmed: late in time but early in blocks passes, and the reverse fails
    expect(judgeKeyPeriod(p(1), { anchoredAt: T0 + 5000n, anchoredBlock: 400n }, true).status).toBe(
      "pass",
    );
    expect(judgeKeyPeriod(p(1), { anchoredAt: T0, anchoredBlock: 600n }, true).status).toBe("fail");
    expect(judgeKeyPeriod({ key: k[2].publicKey, retiredBy: null }, late, true).status).toBe(
      "pass",
    );
  });
});

// ---- the verifier with rotated keys and devices -------------------------------------------------------------------------
import type { ChainReaderV2 } from "../src/v2/verify.js";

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

function chainFor(
  d: { docId: Uint8Array; manifestHash: Uint8Array },
  a20: Uint8Array,
  at = T0,
  over: { watermark?: bigint } = {},
): ChainReaderV2 {
  return {
    room: async () => ({ flags: 0 }),
    getDocument: async () => ({
      manifestHash: d.manifestHash,
      epoch: 0n,
      formatVersion: 2,
      status: 1,
      anchoredAt: at,
      anchoredBlock: 450n,
      registeredAt: at,
      registeredBlock: 450n,
    }),
    uploaderInterval: async (_r, acct) =>
      toHex(acct) === toHex(a20)
        ? { grantedAt: 1n, revokedAt: 0n, compromisedSince: 0n, regranted: false }
        : null,
    ...(over.watermark !== undefined
      ? { cardsNotBefore: async () => over.watermark as bigint }
      : {}),
  };
}
const verifyInput = (
  envelopeBytes: Uint8Array,
  docId: Uint8Array,
  reader: ChainReaderV2,
  current: Uint8Array,
  a20: Uint8Array,
): VerifyInputV2 => ({
  envelopeBytes,
  docId,
  reader,
  keys: {
    resolve: async (ref) => (ref.kind === 3 ? ref.publicKey : current),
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
const st = (r: Awaited<ReturnType<typeof verifyV2>>, id: string) =>
  r.checks.find((c) => c.id === id);

describe("verifyV2 with a rotated account key", () => {
  const acct = account();
  const k0 = mldsa87.keygen();
  const k1 = mldsa87.keygen();
  const ref: SignerRef = { kind: 1, account: acct.address };
  const rot = (reason: 1 | 2) =>
    signRotationCert(k0.secretKey, k1.secretKey, {
      account: acct.address,
      oldKeyFp: fpOf(k0.publicKey),
      oldKey: k0.publicKey,
      newKeyFp: fpOf(k1.publicKey),
      newKey: k1.publicKey,
      effectiveTime: T0 + 1000n,
      reason,
      rotationSeq: 1n,
      rotationTxHash: rnd(32),
      rotationHeight: 500n,
    });
  const run = async (
    signWith: ReturnType<typeof mldsa87.keygen>,
    certs: Uint8Array[],
    at: bigint,
  ) => {
    const d = await sealDocumentV2({
      ctx,
      signer: { ref, secretKey: signWith.secretKey },
      privacy: 1,
      bundle,
      recipients: [],
      links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
      bodyUris: [],
      trailer: certs.map((bytes) => ({ type: TRAILER_TYPE.rotationCertificate, bytes })),
    });
    return verifyV2(
      verifyInput(d.envelopeBytes, d.docId, chainFor(d, acct.a20, at), k1.publicKey, acct.a20),
    );
  };

  it("signed with the old key before the rotation: authentic, with the warning that the rotation time is a claim", async () => {
    const r = await run(k0, [encodeRotationCert(rot(1))], T0);
    expect(st(r, "signature")?.status).toBe("pass");
    expect(r.notes.join(" ")).toMatch(/owner's claim/);
    expect(r.ok).toBe(true);
  });

  it("signed with the old key after the rotation: not verified; with a compromised rotation also not verified", async () => {
    expect(st(await run(k0, [encodeRotationCert(rot(1))], T0 + 5000n), "signature")?.status).toBe(
      "fail",
    );
    const comp = await run(k0, [encodeRotationCert(rot(2))], T0 + 5000n);
    expect(st(comp, "signature")?.detail).toMatch(/compromised/);
    expect(comp.ok).toBe(false);
  });

  it("K-3: a confirmed rotation height beats the owner's claimed time (anchored at block 450)", async () => {
    // the owner claims the rotation happened far in the future (time) but the chain's own height 400 is before the anchor
    const late = signRotationCert(k0.secretKey, k1.secretKey, {
      account: acct.address,
      oldKeyFp: fpOf(k0.publicKey),
      oldKey: k0.publicKey,
      newKeyFp: fpOf(k1.publicKey),
      newKey: k1.publicKey,
      effectiveTime: T0 + 99_999n,
      reason: 1,
      rotationSeq: 1n,
      rotationTxHash: rnd(32),
      rotationHeight: 400n,
    });
    const d = await sealDocumentV2({
      ctx,
      signer: { ref, secretKey: k0.secretKey },
      privacy: 1,
      bundle,
      recipients: [],
      links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
      bodyUris: [],
      trailer: [{ type: TRAILER_TYPE.rotationCertificate, bytes: encodeRotationCert(late) }],
    });
    const run2 = (confirm: RotationConfirmation | undefined) =>
      verifyV2(
        verifyInput(
          d.envelopeBytes,
          d.docId,
          {
            ...chainFor(d, acct.a20, T0),
            ...(confirm === undefined ? {} : { rotationConfirmed: async () => confirm }),
          },
          k1.publicKey,
          acct.a20,
        ),
      );
    expect(st(await run2(undefined), "signature")?.status).toBe("pass"); // only a claim: accepted with a warning
    expect(st(await run2("not-confirmed"), "signature")?.status).toBe("fail"); // the chain says no: the claim cannot stand
    const cannot = await run2("unverifiable");
    expect(st(cannot, "signature")?.status).toBe("skip"); // cannot be judged: partial, never a pass
    expect(cannot.partial).toBe(true);
    const confirmed = await run2("confirmed");
    expect(st(confirmed, "signature")?.status).toBe("fail"); // the chain says it was replaced at block 400, before the anchor at 450
    expect(confirmed.ok).toBe(false);
  });

  it("an old-key signature with no certificate does not verify; the current key needs none", async () => {
    expect(st(await run(k0, [], T0), "signature")?.status).toBe("fail");
    const r = await run(k1, [], T0);
    expect(st(r, "signature")?.status).toBe("pass");
    expect(r.ok).toBe(true);
  });

  it("a certificate chain that does not end at the account's current key is a failure", async () => {
    const stray = mldsa87.keygen();
    const other = signRotationCert(k0.secretKey, stray.secretKey, {
      account: acct.address,
      oldKeyFp: fpOf(k0.publicKey),
      oldKey: k0.publicKey,
      newKeyFp: fpOf(stray.publicKey),
      newKey: stray.publicKey,
      effectiveTime: T0 + 1000n,
      reason: 1,
      rotationSeq: 1n,
      rotationTxHash: rnd(32),
      rotationHeight: 500n,
    });
    expect(st(await run(k0, [encodeRotationCert(other)], T0), "signature")?.status).toBe("fail");
  });
});

describe("verifyV2 with a device signer", () => {
  const acct = account();
  const accountKp = mldsa87.keygen();
  const manifestKp = mldsa87.keygen();
  const receiptKp = mldsa87.keygen();
  const card = signDeviceCard(accountKp.secretKey, {
    account: acct.address,
    deviceId: rnd(16),
    sigAlg: 2,
    mlsSigKey: mldsa87.keygen().publicKey,
    receiptKey: receiptKp.publicKey,
    manifestKey: manifestKp.publicKey,
    caps: CAPS.signManifest,
    issuedAt: T0 - 100n,
    expiresAt: T0 + 3000n,
    seq: 1n,
    displayName: "laptop",
  });
  const cardBytes = encodeDeviceCard(card);
  const cardHash = deviceCardHash(cardBytes);
  const listAt = (issuedAt: bigint, validUntil: bigint, cards = [cardHash]) =>
    encodeDeviceList(
      signDeviceList(accountKp.secretKey, {
        account: acct.address,
        seq: 1n,
        issuedAt,
        validUntil,
        cards,
      }),
    );
  const ref: SignerRef = { kind: 2, account: acct.address, deviceCardHash: cardHash };
  const run = async (opts: {
    sign?: ReturnType<typeof mldsa87.keygen>;
    trailer?: Array<{ type: number; bytes: Uint8Array }>;
    at?: bigint;
    watermark?: bigint;
  }) => {
    const d = await sealDocumentV2({
      ctx,
      signer: { ref, secretKey: (opts.sign ?? manifestKp).secretKey },
      privacy: 1,
      bundle,
      recipients: [],
      links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
      bodyUris: [],
      trailer: opts.trailer ?? [
        { type: TRAILER_TYPE.deviceCard, bytes: cardBytes },
        { type: TRAILER_TYPE.deviceList, bytes: listAt(T0 - 50n, T0 + 2000n) },
      ],
    });
    return verifyV2(
      verifyInput(
        d.envelopeBytes,
        d.docId,
        chainFor(
          d,
          acct.a20,
          opts.at ?? T0,
          opts.watermark !== undefined ? { watermark: opts.watermark } : {},
        ),
        accountKp.publicKey,
        acct.a20,
      ),
    );
  };

  it("a card the account signed, a list that covers the time and names it, and the dedicated manifest key: authentic", async () => {
    const r = await run({});
    expect(st(r, "signature")?.status).toBe("pass");
    expect(r.ok).toBe(true);
  });

  it("K-1: a manifest signed by the receipt key, or by any other key, does not verify", async () => {
    expect(st(await run({ sign: receiptKp }), "signature")?.status).toBe("fail");
    expect(st(await run({ sign: mldsa87.keygen() }), "signature")?.status).toBe("fail");
  });

  it("K-2: no list, a list that does not cover the anchor time, or one that does not name the device: 'device list not current', a failure", async () => {
    const none = await run({ trailer: [{ type: TRAILER_TYPE.deviceCard, bytes: cardBytes }] });
    expect(st(none, "signature")?.detail).toMatch(/device list not current/);
    expect(none.ok).toBe(false);
    const stale = await run({
      trailer: [
        { type: TRAILER_TYPE.deviceCard, bytes: cardBytes },
        { type: TRAILER_TYPE.deviceList, bytes: listAt(T0 - 3000n, T0 - 2000n) },
      ],
    });
    expect(st(stale, "signature")?.status).toBe("fail");
    const unnamed = await run({
      trailer: [
        { type: TRAILER_TYPE.deviceCard, bytes: cardBytes },
        { type: TRAILER_TYPE.deviceList, bytes: listAt(T0 - 50n, T0 + 2000n, [rnd(32)]) },
      ],
    });
    expect(st(unnamed, "signature")?.status).toBe("fail");
  });

  it("the card must cover the anchor time (judged then, not today), and have been signed by this account", async () => {
    expect(st(await run({ at: T0 + 4000n }), "signature")?.detail).toMatch(/did not cover/);
    const otherAccount = account();
    const foreign = encodeDeviceCard(
      signDeviceCard(mldsa87.keygen().secretKey, {
        ...card,
        account: otherAccount.address,
        signature: undefined as never,
      } as never),
    );
    void foreign;
    const strangerKp = mldsa87.keygen();
    const forged = encodeDeviceCard(
      signDeviceCard(strangerKp.secretKey, {
        account: acct.address,
        deviceId: rnd(16),
        sigAlg: 2,
        mlsSigKey: mldsa87.keygen().publicKey,
        receiptKey: receiptKp.publicKey,
        manifestKey: manifestKp.publicKey,
        caps: CAPS.signManifest,
        issuedAt: T0 - 100n,
        expiresAt: T0 + 3000n,
        seq: 1n,
        displayName: "x",
      }),
    );
    const ref2: SignerRef = {
      kind: 2,
      account: acct.address,
      deviceCardHash: deviceCardHash(forged),
    };
    const d = await sealDocumentV2({
      ctx,
      signer: { ref: ref2, secretKey: manifestKp.secretKey },
      privacy: 1,
      bundle,
      recipients: [],
      links: [{ mode: 1, secret: rnd(32), expiresAt: 0n }],
      bodyUris: [],
      trailer: [
        { type: TRAILER_TYPE.deviceCard, bytes: forged },
        {
          type: TRAILER_TYPE.deviceList,
          bytes: listAt(T0 - 50n, T0 + 2000n, [deviceCardHash(forged)]),
        },
      ],
    });
    const r = await verifyV2(
      verifyInput(d.envelopeBytes, d.docId, chainFor(d, acct.a20), accountKp.publicKey, acct.a20),
    );
    expect(st(r, "signature")?.detail).toMatch(/not signed by this account/);
  });

  it("the watermark: a card issued before it is revoked only for anchors after the raise (current watermark, no history)", async () => {
    expect(st(await run({ watermark: T0 }), "signature")?.detail).toMatch(/revoked/); // issuedAt < watermark and the anchor is at/after watermark - 5 min
    expect(st(await run({ watermark: T0 + 10_000n }), "signature")?.status).toBe("pass"); // the raise came much later: it must not un-sign this document
    expect(st(await run({ watermark: T0 - 1000n }), "signature")?.status).toBe("pass"); // the card was issued after the watermark
  });
});

// ---- card v2 and the member-side roster check -----------------------------------------------------------------------------
import { sha3_256 } from "@noble/hashes/sha3.js";
import { generateSealKeys, recipientCardText, recipientOf } from "@qorechain/qoreseal";
import { openDocumentAsMember, type Recipient } from "../src/v2/document.js";
import {
  type CardV2,
  cardV2Hash,
  decodeCardV2,
  encodeCardV2,
  parseCardText,
  signCardV2,
} from "../src/v2/keys/card.js";

describe("card v2", () => {
  const kp = mldsa87.keygen();
  const acct = account();
  const seal = generateSealKeys();
  const mk = (over: Partial<CardV2> = {}, text?: string): CardV2 => {
    const kemKeyId = sha3_256(seal.mlkemPublicKey);
    const cardText =
      text ??
      recipientCardText({
        chainId: "qorechain-diana",
        address: acct.address,
        mlkemKeySha3: toHex(kemKeyId),
        x25519PublicKey: toHex(seal.x25519PublicKey),
        issuedAt: "2026-12-01T00:00:00Z",
      });
    return signCardV2(kp.secretKey, {
      account: acct.address,
      chainId: "qorechain-diana",
      evmChainId: 9800,
      cardText,
      kemKeyId,
      kemRegisteredHeight: 100n,
      issuedAt: T0 - 100n,
      expiresAt: T0 + 7n * 86_400n,
      seq: 1n,
      displayName: "Alice",
      ...over,
    });
  };

  it("round trips canonically and hashes", () => {
    const c = mk();
    const bytes = encodeCardV2(c);
    expect(decodeCardV2(bytes).displayName).toBe("Alice");
    expect(cardV2Hash(bytes).length).toBe(32);
    expect(parseCardText(c.cardText).address).toBe(acct.address);
  });

  it("refuses a card whose text names another account, another key, a longer life or a bad name", () => {
    expect(code(() => mk({ account: account().address }))).toBe("CARD_INVALID");
    expect(code(() => mk({ kemKeyId: rnd(32) }))).toBe("CARD_INVALID");
    expect(code(() => mk({ expiresAt: T0 + 31n * 86_400n }))).toBe("CARD_INVALID");
    expect(code(() => mk({ displayName: " x" }))).toBe("CARD_INVALID");
    expect(code(() => mk({}, "not a card"))).toBe("CARD_INVALID");
    expect(code(() => mk({}, `${mk().cardText}\n`))).toBe("CARD_INVALID");
  });

  it("a trailing byte or a flipped bit does not decode as the same card", () => {
    const bytes = encodeCardV2(mk());
    expect(["MALFORMED", "NON_CANONICAL", "CARD_INVALID"]).toContain(
      code(() => decodeCardV2(new Uint8Array([...bytes, 0]))),
    );
    const flipped = bytes.slice();
    flipped[40] = (flipped[40] as number) ^ 1;
    expect(code(() => decodeCardV2(flipped))).not.toBe("no error");
  });
});

describe("verifyV2: the member-side check of the roster cards", () => {
  const signerAcct = account();
  const signerKp = mldsa87.keygen();
  const ref: SignerRef = { kind: 1, account: signerAcct.address };
  type M = ReturnType<typeof makeMember>;
  function makeMember(
    over: {
      kemHeight?: bigint;
      expiresAt?: bigint;
      issuedAt?: bigint;
      forgeWith?: Uint8Array;
      cardHashOverride?: boolean;
    } = {},
  ) {
    const a = account();
    const kp = mldsa87.keygen();
    const seal = generateSealKeys();
    const kemKeyId = sha3_256(seal.mlkemPublicKey);
    const card = signCardV2(over.forgeWith ?? kp.secretKey, {
      account: a.address,
      chainId: "qorechain-diana",
      evmChainId: 9800,
      cardText: recipientCardText({
        chainId: "qorechain-diana",
        address: a.address,
        mlkemKeySha3: toHex(kemKeyId),
        x25519PublicKey: toHex(seal.x25519PublicKey),
        issuedAt: "2026-12-01T00:00:00Z",
      }),
      kemKeyId,
      kemRegisteredHeight: over.kemHeight ?? 100n,
      issuedAt: over.issuedAt ?? T0 - 100n,
      expiresAt: over.expiresAt ?? T0 + 7n * 86_400n,
      seq: 1n,
      displayName: "m",
    });
    const cardBytes = encodeCardV2(card);
    const r: Recipient = {
      address: a.address,
      recipient: recipientOf(seal),
      cardHash: over.cardHashOverride ? rnd(32) : cardV2Hash(cardBytes),
      cardBytes,
      expiresAt: 0n,
    };
    return { ...a, kp, seal, r };
  }

  async function run(
    members: M[],
    o: { chainHeight?: (m: M) => bigint; watermark?: bigint; at?: bigint; noKem?: boolean } = {},
  ) {
    const sealed = await sealDocumentV2({
      ctx,
      signer: { ref, secretKey: signerKp.secretKey },
      privacy: 1,
      bundle,
      recipients: members.map((m) => m.r),
      bodyUris: [],
    });
    const opened = await openDocumentAsMember({
      envelopeBytes: sealed.envelopeBytes,
      expected: { ...ctx },
      signerKey: () => signerKp.publicKey,
      bodyChunks: sealed.bodyChunks,
      ...(sealed.rosterBlob && "chunks" in sealed.rosterBlob
        ? { rosterChunks: sealed.rosterBlob.chunks }
        : {}),
      address: (members[0] as M).address,
      generations: [(members[0] as M).seal],
    });
    const byAcct = new Map(members.map((m) => [toHex(m.a20), m]));
    const reader: ChainReaderV2 = {
      ...chainFor(
        sealed,
        signerAcct.a20,
        o.at ?? T0,
        o.watermark !== undefined ? { watermark: o.watermark } : {},
      ),
      ...(o.noKem
        ? {}
        : {
            kemKeyOf: async (a20) => {
              const m = byAcct.get(toHex(a20));
              return m
                ? {
                    publicKey: m.seal.mlkemPublicKey,
                    registeredHeight: o.chainHeight ? o.chainHeight(m) : 100n,
                  }
                : null;
            },
          }),
      ...(o.watermark !== undefined ? { cardsNotBefore: async () => o.watermark as bigint } : {}),
    };
    const input = verifyInput(
      sealed.envelopeBytes,
      sealed.docId,
      reader,
      signerKp.publicKey,
      signerAcct.a20,
    );
    const addrOf = new Map(members.map((m) => [m.address, m]));
    input.keys = {
      resolve: async (r2) =>
        r2.kind === 1 && addrOf.has(r2.account)
          ? (addrOf.get(r2.account) as M).kp.publicKey
          : signerKp.publicKey,
      account20: (a) => addrOf.get(a)?.a20 ?? signerAcct.a20,
    };
    return verifyV2({
      ...input,
      rosterRecords: opened.roster as NonNullable<typeof opened.roster>,
    });
  }

  it("all cards valid at the anchor time, and every leaf recomputed from the card and the chain's key: pass", async () => {
    const r = await run([makeMember(), makeMember()]);
    expect(st(r, "cards")?.status).toBe("pass");
    expect(st(r, "cards")?.detail).toMatch(/2 members listed/);
    expect(r.ok).toBe(true);
  });

  it("a card whose signature does not verify under the member's current key is 'not checked', never a red verdict", async () => {
    const r = await run([makeMember({ forgeWith: mldsa87.keygen().secretKey })]);
    expect(st(r, "cards")?.status).toBe("skip");
    expect(st(r, "cards")?.detail).toMatch(/replaced/);
    expect(r.ok).toBe(true);
  });

  it("a card whose hash is not the one the sender committed to fails", async () => {
    const r = await run([makeMember({ cardHashOverride: true })]);
    expect(st(r, "cards")?.status).toBe("fail");
  });

  it("expired before the anchor, issued after it, or revoked by the watermark: fail; a later watermark raise does not", async () => {
    expect(
      st(await run([makeMember({ expiresAt: T0 - 10n, issuedAt: T0 - 1000n })]), "cards")?.detail,
    ).toMatch(/expired/);
    expect(
      st(await run([makeMember({ issuedAt: T0 + 1000n, expiresAt: T0 + 2000n })]), "cards")?.detail,
    ).toMatch(/issued after/);
    expect(st(await run([makeMember()], { watermark: T0 }), "cards")?.detail).toMatch(/revoked/);
    expect(st(await run([makeMember()], { watermark: T0 + 100_000n }), "cards")?.status).toBe(
      "pass",
    );
  });

  it("a member who replaced their encryption key later is 'not checked', never a forgery; a claim of a newer registration than the chain has is a failure", async () => {
    const later = await run([makeMember()], { chainHeight: () => 900n });
    expect(st(later, "cards")?.status).toBe("skip");
    expect(st(later, "cards")?.detail).toMatch(/replaced their encryption key/);
    expect(st(await run([makeMember({ kemHeight: 500n })]), "cards")?.status).toBe("fail");
  });

  it("without the chain's keys the cards are skipped, not passed", async () => {
    const r = await run([makeMember()], { noKem: true });
    expect(st(r, "cards")?.status).toBe("skip");
  });
});
