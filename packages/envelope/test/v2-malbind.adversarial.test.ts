import { mldsa87 } from "@qorechain/pqc";
import { generateSealKeys, recipientOf } from "@qorechain/qoreseal";
import { addressFromBytes } from "@qorechain/qoresign";
import { describe, expect, it } from "vitest";
import {
  type OpenCommon,
  openDocumentAsMember,
  type Recipient,
  type RoomContext,
  type SealedDocumentV2,
  sealDocumentV2,
} from "../src/v2/document.js";
import { type EntryPlaintext, findMyEntry, sealEntry } from "../src/v2/entries.js";
import { encodeEnvelopeV2 } from "../src/v2/envelope.js";
import { isV2Error } from "../src/v2/errors.js";
import { docCtx as makeDocCtx } from "../src/v2/ids.js";
import { encodeManifest, type SignerRef, signerHash } from "../src/v2/manifest.js";
import { signManifest } from "../src/v2/manifestSign.js";

// MAL-BIND: a malicious sender gives ONE member an entry that disagrees with what the signed manifest commits to
// (a different DEK, roster key, salt, card or expiry; an entry made for another epoch; someone else's entry). The sender
// re-signs the manifest, so signatures are fine: only the member-side binding checks can catch it. The victim must refuse
// with a precise error and must not decrypt anything; the other member is unaffected.
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const ACCOUNT = `qor1${"q".repeat(38)}`;
const ctx: RoomContext = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  contract: rnd(20),
  roomId: rnd(32),
  appId: "liro",
  purpose: "dataroom/doc",
};
const signerKeys = mldsa87.keygen();
const signerRef: SignerRef = { kind: 1, account: ACCOUNT };
const signer = { ref: signerRef, secretKey: signerKeys.secretKey };
const signerKey = (ref: SignerRef) =>
  ref.kind === 1 && ref.account === ACCOUNT ? signerKeys.publicKey : null;
const bundle = {
  title: "t",
  message: "m",
  files: [
    { name: "a.txt", mime: "text/plain", mtime: 1n, data: new TextEncoder().encode("hello") },
  ],
};
function member() {
  const keys = generateSealKeys();
  const address = addressFromBytes(rnd(20)).bech32;
  const r: Recipient = {
    address,
    recipient: recipientOf(keys),
    cardHash: rnd(32),
    cardBytes: rnd(80),
    expiresAt: 0n,
  };
  return { keys, r, address };
}
const code = async (f: () => Promise<unknown>) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const common = (d: SealedDocumentV2, envelopeBytes: Uint8Array): OpenCommon => ({
  envelopeBytes,
  expected: { ...ctx },
  signerKey,
  bodyChunks: d.bodyChunks,
  ...(d.rosterBlob && "chunks" in d.rosterBlob ? { rosterChunks: d.rosterBlob.chunks } : {}),
});

const HELLO = new TextEncoder().encode("hello");
const alice = member();
const bob = member();

async function sealed() {
  return sealDocumentV2({
    ctx,
    signer,
    privacy: 1,
    bundle,
    recipients: [alice.r, bob.r],
    bodyUris: [],
  });
}

/** Re-seal bob's entry with `edit` applied to its plaintext (under `epochShift` of the doc context), re-sign, re-wrap. */
function tamper(
  d: SealedDocumentV2,
  edit: (p: EntryPlaintext) => EntryPlaintext,
  o: { epochShift?: bigint; entryOf?: "alice" } = {},
): Uint8Array {
  const m = d.manifest;
  const dctxOf = (epoch: bigint) =>
    makeDocCtx({
      chainId: m.chainId,
      evmChainId: Number(m.evmChainId),
      contract: m.contract,
      roomId: m.roomId,
      docNonce: m.docNonce,
      epoch,
      signerHash: signerHash(m.signer),
      memberRoot: m.memberRoot,
      bodyCommit: m.bodyCommit,
      privacyMode: m.privacyMode,
      prevManifestHash: m.prevManifestHash,
    });
  const entries = m.members.map((x) => x.entry);
  const tags = m.members.map((x) => x.tag);
  const mine = findMyEntry({
    chainId: m.chainId,
    docCtx: dctxOf(m.epoch),
    address: bob.address,
    generations: [bob.keys],
    entries,
    tags,
  });
  if (!mine) throw new Error("the probe could not find bob's own entry");
  const hers = findMyEntry({
    chainId: m.chainId,
    docCtx: dctxOf(m.epoch),
    address: alice.address,
    generations: [alice.keys],
    entries,
    tags,
  });
  const entry =
    o.entryOf === "alice"
      ? (entries[(hers as { index: number }).index] as Uint8Array)
      : sealEntry({
          chainId: m.chainId,
          docCtx: dctxOf(m.epoch + (o.epochShift ?? 0n)),
          address: bob.address,
          recipient: bob.r.recipient,
          plaintext: edit(mine.plaintext),
        });
  const members = m.members.map((x, i) => (i === mine.index ? { ...x, entry } : x));
  const manifestBytes = encodeManifest({ ...m, members });
  return encodeEnvelopeV2({
    manifestBytes,
    signature: signManifest(signerKeys.secretKey, manifestBytes),
    trailer: [],
  });
}

const asBob = (d: SealedDocumentV2, env: Uint8Array) =>
  openDocumentAsMember({ ...common(d, env), address: bob.address, generations: [bob.keys] });
const asAlice = (d: SealedDocumentV2, env: Uint8Array) =>
  openDocumentAsMember({ ...common(d, env), address: alice.address, generations: [alice.keys] });

describe("MAL-BIND: a sender whose entry for one member disagrees with the signed manifest", () => {
  it("control: re-encoding and re-signing without a change still opens for both", async () => {
    const d = await sealed();
    const env = tamper(d, (p) => p);
    expect((await asBob(d, env)).files[0]?.data).toEqual(HELLO);
    expect((await asAlice(d, env)).files[0]?.data).toEqual(HELLO);
  }, 120_000);

  it("a different DEK in bob's entry: bob refuses on the key commitment, alice still opens", async () => {
    const d = await sealed();
    const env = tamper(d, (p) => ({ ...p, dek: rnd(32) }));
    expect(await code(() => asBob(d, env))).toBe("KEY_COMMITMENT_MISMATCH");
    expect((await asAlice(d, env)).files[0]?.data).toEqual(HELLO);
  }, 120_000);

  it("a different roster key in bob's entry: bob refuses on the roster key commitment", async () => {
    const d = await sealed();
    const env = tamper(d, (p) => ({ ...p, rk: rnd(32) }));
    expect(await code(() => asBob(d, env))).toBe("MEMBER_BINDING_FAILED");
    expect((await asAlice(d, env)).files[0]?.data).toEqual(HELLO);
  }, 120_000);

  it.each([
    ["salt", (p: EntryPlaintext) => ({ ...p, salt: rnd(16) })],
    ["card hash", (p: EntryPlaintext) => ({ ...p, cardHash: rnd(32) })],
    ["expiry", (p: EntryPlaintext) => ({ ...p, expiresAt: p.expiresAt + 1n })],
  ])(
    "a different %s in bob's entry: his own leaf is not in the signed root",
    async (_n, edit) => {
      const d = await sealed();
      const env = tamper(d, edit);
      expect(await code(() => asBob(d, env))).toBe("LEAF_NOT_IN_ROOT");
      expect((await asAlice(d, env)).files[0]?.data).toEqual(HELLO);
    },
    120_000,
  );

  it("an entry made for another epoch's context is not found: bob is told no entry is his", async () => {
    const d = await sealed();
    const env = tamper(d, (p) => p, { epochShift: 1n });
    expect(await code(() => asBob(d, env))).toBe("MEMBER_BINDING_FAILED");
  }, 120_000);

  it("alice's entry placed in bob's slot gives bob nothing", async () => {
    const d = await sealed();
    const env = tamper(d, (p) => p, { entryOf: "alice" });
    expect(await code(() => asBob(d, env))).toBe("MEMBER_BINDING_FAILED");
    expect((await asAlice(d, env)).files[0]?.data).toEqual(HELLO);
  }, 120_000);
});
