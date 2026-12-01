import { encodeEnvelope, type KeyResolver, manifestHash } from "@liro/envelope";
import { sealDocumentWithEntropy, testEntropyLength } from "@liro/envelope/testing";
import {
  deriveSealKeys,
  type RecipientCard,
  type SealKeyPair,
  signRecipientCard,
} from "@qorechain/qoreseal";
import {
  addressFromPublicKey,
  deriveClassicalKey,
  type PqKeyPair,
  pqKeyFromSeed,
} from "@qorechain/qoresign";
import type { Hex } from "../src/model.js";
import type { KeyReader, OnChainKeys } from "../src/rest.js";
import type { DocRecord, RoomReader } from "../src/verify.js";

export const CHAIN_ID = "qorechain-diana";
export const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);
const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

export interface Persona {
  address: string;
  seal: SealKeyPair;
  pq: PqKeyPair;
  card: RecipientCard;
}

export function persona(i: number, issuedAt = new Date(NOW - 86_400_000)): Persona {
  const classical = deriveClassicalKey({ mnemonic: MNEMONIC, index: i });
  const address = addressFromPublicKey(classical.publicKey, classical.type).bech32;
  const seal = deriveSealKeys({ mnemonic: MNEMONIC, index: i });
  const pq = pqKeyFromSeed(new Uint8Array(32).fill(i + 1));
  return {
    address,
    seal,
    pq,
    card: signRecipientCard({
      chainId: CHAIN_ID,
      address,
      keys: seal,
      classicalKey: classical,
      pqKey: pq,
      issuedAt,
    }),
  };
}

export const hex = (b: Uint8Array): Hex =>
  `0x${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;

export function keyReader(
  people: Persona[],
  opts: { broken?: boolean; omit?: string[] } = {},
): KeyReader {
  return {
    async get(address): Promise<OnChainKeys> {
      if (opts.broken) throw new Error("HTTP 503");
      const p = people.find((x) => x.address === address);
      if (!p || opts.omit?.includes(address)) return {};
      return { mldsa: p.pq.publicKey, kem: p.seal.mlkemPublicKey };
    },
  };
}

const resolverOf = (people: Persona[]): KeyResolver => ({
  resolve: async (address) => {
    const p = people.find((x) => x.address === address);
    return p
      ? {
          address,
          mlkemPublicKey: p.seal.mlkemPublicKey,
          mldsaPublicKey: p.pq.publicKey,
          card: p.card,
        }
      : null;
  },
});

export const DOC_ID = new Uint8Array(32).fill(0xd0);

export async function sealed(
  uploader: Persona,
  members: Persona[],
  over: { epoch?: bigint; plaintext?: string } = {},
) {
  const everyone = [uploader, ...members.filter((m) => m !== uploader)];
  const s = await sealDocumentWithEntropy(
    {
      context: {
        chainId: CHAIN_ID,
        appId: "liro",
        purpose: "dataroom/doc",
        docId: DOC_ID,
        epoch: over.epoch ?? 0n,
      },
      plaintext: new TextEncoder().encode(over.plaintext ?? "Term sheet"),
      recipients: members.map((m) => m.address),
      uploader: { address: uploader.address, secretKey: uploader.pq.secretKey },
      resolver: resolverOf(everyone),
      now: () => NOW,
    },
    new Uint8Array(testEntropyLength(members.length)).map((_, i) => (i * 7 + 3) & 0xff),
  );
  return { ...s, bytes: encodeEnvelope(s.envelope) };
}

/** The contract record for a sealed document, as getDocument would return it. */
export function recordFor(
  s: Awaited<ReturnType<typeof sealed>>,
  uploaderEvm: string,
  epoch?: bigint,
): DocRecord {
  const m = s.envelope.manifest;
  return {
    uploader: uploaderEvm,
    manifestHash: manifestHash(m),
    bodyHash: m.body.hash,
    uri: m.body.uri,
    memberSetDigest: m.memberSetDigest,
    epoch: epoch ?? m.epoch,
  };
}

export const readerOf = (rec: DocRecord | null | Error): RoomReader => ({
  getDocument: async () => {
    if (rec instanceof Error) throw rec;
    return rec;
  },
});

/** The contract identity of a genuine room: the code hash the page pins. Tests that need a mismatch override it. */
const PINNED = `0x${"6d".repeat(32)}`;
export const pinnedContract = {
  address: "0x201182cf11d32f379ad340202b4130b1cd12dea0",
  codeHash: PINNED,
  pinnedCodeHash: PINNED,
  isDefault: true,
};
