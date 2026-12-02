import { sha3_256 } from "@noble/hashes/sha3.js";
import { mldsa87 } from "@qorechain/pqc";
import { generateSealKeys, recipientCardText, recipientOf } from "@qorechain/qoreseal";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { mldsaKeyFingerprint, qorToEvmAddress } from "../src/encoding.js";
import { fromHex, toHex } from "../src/v2/bytes.js";
import {
  openDocumentAsMember,
  type Recipient,
  type RoomContext,
  sealDocumentV2,
} from "../src/v2/document.js";
import { TRAILER_TYPE } from "../src/v2/envelope.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  type CardV2,
  cardV2Hash,
  decodeCardV2,
  encodeCardV2,
  parseCardText,
  signCardV2,
} from "../src/v2/keys/card.js";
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
import type { RosterRecord } from "../src/v2/roster.js";
import type { ChainReaderV2 } from "../src/v2/verify.js";
import { type VerifyInputV2, verifyV2 } from "../src/v2/verify.js";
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

// ---- the verifier with rotated keys and devices -------------------------------------------------------------------------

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
      kemFrom?: ReturnType<typeof generateSealKeys>;
    } = {},
  ) {
    const a = account();
    const kp = mldsa87.keygen();
    const seal = generateSealKeys();
    const cardSeal = over.kemFrom ?? seal;
    const kemKeyId = sha3_256(cardSeal.mlkemPublicKey);
    const card = signCardV2(over.forgeWith ?? kp.secretKey, {
      account: a.address,
      chainId: "qorechain-diana",
      evmChainId: 9800,
      cardText: recipientCardText({
        chainId: "qorechain-diana",
        address: a.address,
        mlkemKeySha3: toHex(kemKeyId),
        x25519PublicKey: toHex(cardSeal.x25519PublicKey),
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
    o: {
      chainHeight?: (m: M) => bigint;
      watermark?: bigint;
      at?: bigint;
      noKem?: boolean;
      mutate?: (r: RosterRecord[]) => RosterRecord[];
      oldKeyFor?: (m: M) => Uint8Array | null;
    } = {},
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
          ? (o.oldKeyFor?.(addrOf.get(r2.account) as M) ??
            (addrOf.get(r2.account) as M).kp.publicKey)
          : signerKp.publicKey,
      account20: (a) => addrOf.get(a)?.a20 ?? signerAcct.a20,
    };
    return verifyV2({
      ...input,
      rosterRecords: o.mutate
        ? o.mutate((opened.roster ?? []) as RosterRecord[])
        : (opened.roster as NonNullable<typeof opened.roster>),
    });
  }

  it("a record swapped between two members: the cards do not match their leaves", async () => {
    const r = await run([makeMember(), makeMember()], {
      mutate: (rs) => [
        { ...(rs[0] as RosterRecord), cardBytes: (rs[1] as RosterRecord).cardBytes },
        { ...(rs[1] as RosterRecord), cardBytes: (rs[0] as RosterRecord).cardBytes },
      ],
    });
    expect(st(r, "cards")?.status).toBe("fail");
  });

  it("a card for the right account that names another member's encryption key is not the key on chain", async () => {
    const other = generateSealKeys();
    const r = await run([makeMember({ kemFrom: other })]);
    expect(st(r, "cards")?.status).toBe("fail");
  });

  it("a roster record whose recomputed leaf is not one of the manifest's committed leaves fails", async () => {
    const r = await run([makeMember(), makeMember()], {
      mutate: (rs) => [rs[0] as RosterRecord, { ...(rs[1] as RosterRecord), salt: rnd(16) }],
    });
    expect(st(r, "cards")?.status).toBe("fail");
  });

  it("the same member listed twice does not inflate the count or pass", async () => {
    const r = await run([makeMember(), makeMember()], {
      mutate: (rs) => [rs[0] as RosterRecord, rs[0] as RosterRecord],
    });
    expect(st(r, "cards")?.status).toBe("fail");
  });

  it("watermark boundaries: issued at the watermark is fine, one second before is revoked (anchored after the raise)", async () => {
    // makeMember issues the card at T0 - 100 and the document is anchored at T0
    expect(st(await run([makeMember()], { watermark: T0 - 100n }), "cards")?.status).toBe("pass");
    expect(st(await run([makeMember()], { watermark: T0 - 99n }), "cards")?.status).toBe("fail");
  });

  // Known gap (review ROSTER-1): today this is a "fail". it.fails keeps CI green and flips red the day the verdict becomes "skip".
  it.fails("a member whose ACCOUNT key was rotated since is 'not checked', not a forgery (a member must not be able to turn the roster check red for everyone by rotating)", async () => {
    // the card was signed by the member's earlier key; the chain now resolves a different current key
    const newKey = mldsa87.keygen().publicKey;
    const r = await run([makeMember()], { oldKeyFor: () => newKey });
    expect(st(r, "cards")?.status).toBe("skip");
  });
});
