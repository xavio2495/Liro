import { mldsa87 } from "@qorechain/pqc";
import { generateSealKeys, recipientOf } from "@qorechain/qoreseal";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import { qorToEvmAddress } from "../src/encoding.js";
import { fromHex } from "../src/v2/bytes.js";
import { type RoomContext, type SealedDocumentV2, sealDocumentV2 } from "../src/v2/document.js";
import { TRAILER_TYPE } from "../src/v2/envelope.js";
import { encodeHandover, signHandover } from "../src/v2/handover.js";
import { type SignerRef, signerHash } from "../src/v2/manifest.js";
import {
  type ChainReaderV2,
  ROOM_FLAGS,
  type RoleIntervalV2,
  type VerifyInputV2,
  verifyV2,
} from "../src/v2/verify.js";
import { rnd } from "./support/v2-fixtures.js";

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

interface Acct {
  address: string;
  account20: Uint8Array;
  kp: ReturnType<typeof mldsa87.keygen>;
  ref: SignerRef;
}
const acct = (): Acct => {
  const account20 = rnd(20);
  const address = addressFromBytes(account20).bech32;
  return { address, account20, kp: mldsa87.keygen(), ref: { kind: 1, account: address } };
};

class FakeChain implements ChainReaderV2 {
  flags = 0;
  roomExists = true;
  docs = new Map<string, Array<{ hash: Uint8Array; at: bigint; block: bigint }>>();
  roles = new Map<string, RoleIntervalV2>();
  noHistory = false;
  noRoles = false;
  async room() {
    return this.roomExists ? { flags: this.flags } : null;
  }
  private key = (d: Uint8Array) => Buffer.from(d).toString("hex");
  anchor(docId: Uint8Array, hash: Uint8Array, at = 1_800_000_000n) {
    const arr = this.docs.get(this.key(docId)) ?? [];
    arr.push({ hash, at, block: 100n + BigInt(arr.length) });
    this.docs.set(this.key(docId), arr);
  }
  async getDocument(_r: Uint8Array, docId: Uint8Array) {
    const arr = this.docs.get(this.key(docId));
    if (!arr?.length) return null;
    const last = arr[arr.length - 1] as (typeof arr)[number];
    return {
      manifestHash: last.hash,
      epoch: BigInt(arr.length - 1),
      formatVersion: 2,
      status: 1,
      anchoredAt: last.at,
      anchoredBlock: last.block,
      registeredAt: (arr[0] as (typeof arr)[number]).at,
      registeredBlock: (arr[0] as (typeof arr)[number]).block,
    };
  }
  get anchorAt() {
    if (this.noHistory) return undefined;
    return async (_r: Uint8Array, docId: Uint8Array, epoch: bigint) => {
      const a = this.docs.get(this.key(docId))?.[Number(epoch)];
      return a
        ? { manifestHash: a.hash, anchoredAt: a.at, anchoredBlock: a.block, status: 1 }
        : null;
    };
  }
  get uploaderInterval() {
    if (this.noRoles) return undefined;
    return async (_r: Uint8Array, account20: Uint8Array) =>
      this.roles.get(this.key(account20)) ?? {
        grantedAt: 0n,
        revokedAt: 0n,
        compromisedSince: 0n,
        regranted: false,
      };
  }
  grant(a: Acct, over: Partial<RoleIntervalV2> = {}) {
    this.roles.set(this.key(a.account20), {
      grantedAt: 1n,
      revokedAt: 0n,
      compromisedSince: 0n,
      regranted: false,
      ...over,
    });
  }
}

const owner = acct();
const members = [0, 1].map(() => {
  const keys = generateSealKeys();
  const a = acct();
  return {
    keys,
    a,
    r: {
      address: a.address,
      recipient: recipientOf(keys),
      cardHash: rnd(32),
      cardBytes: rnd(60),
      expiresAt: 0n,
    },
  };
});
const keyMap = new Map<string, Uint8Array>();
const reg = (a: Acct) => keyMap.set(a.address, a.kp.publicKey);
reg(owner);
const keys = {
  resolve: async (ref: SignerRef) =>
    ref.kind === 3 ? ref.publicKey : (keyMap.get(ref.account) ?? null),
  account20: (address: string) => fromHex(qorToEvmAddress(address).slice(2)),
};

async function seal(
  signer: Acct | { ref: SignerRef; kp: { secretKey: Uint8Array } },
  over: Partial<Parameters<typeof sealDocumentV2>[0]> = {},
) {
  return sealDocumentV2({
    ctx,
    signer: { ref: signer.ref, secretKey: signer.kp.secretKey },
    privacy: 1,
    bundle,
    recipients: [members[0]!.r],
    bodyUris: [],
    ...over,
  });
}
const input = (
  chain: ChainReaderV2,
  d: SealedDocumentV2,
  over: Partial<VerifyInputV2> = {},
): VerifyInputV2 => ({
  envelopeBytes: d.envelopeBytes,
  docId: d.docId,
  reader: chain,
  keys,
  contract: { address: ctx.contract, codeHash: PIN, pinnedCodeHashes: [PIN] },
  expected: {
    chainId: ctx.chainId,
    evmChainId: ctx.evmChainId,
    appId: ctx.appId,
    purpose: ctx.purpose,
  },
  ...over,
});
const status = (r: Awaited<ReturnType<typeof verifyV2>>, id: string) =>
  r.checks.find((c) => c.id === id)?.status;

// Regression (fixed in e202dd1): 6b order against SPEC-CONTRACT-V2 §8.5b.
describe("verifier 6b follows the order of CONTRACT 8.5b (dev-tester probes)", () => {
  it("an uploader who was re-granted is judged by the CURRENT stint when the version was anchored inside it (CONTRACT 8.5b rule 2)", async () => {
    const chain = new FakeChain();
    chain.grant(owner, { grantedAt: 5n, regranted: true }); // re-granted at time 5; the version is anchored at 1.8e9
    const d = await seal(owner);
    chain.anchor(d.docId, d.manifestHash);
    const r = await verifyV2(input(chain, d));
    expect(
      status(r, "authorised"),
      "rule 2 says authorised; only t < grantedAt with regranted is partial",
    ).toBe("pass");
  });

  it("compromised-since wins over the re-granted partial (CONTRACT 8.5b rule 1 comes first)", async () => {
    const chain = new FakeChain();
    chain.grant(owner, { grantedAt: 5n, regranted: true, compromisedSince: 1_700_000_000n });
    const d = await seal(owner);
    chain.anchor(d.docId, d.manifestHash);
    const r = await verifyV2(input(chain, d));
    expect(status(r, "authorised")).toBe("fail");
  });
});
