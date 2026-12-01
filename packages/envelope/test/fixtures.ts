import {
  deriveSealKeys,
  seal as qoreSeal,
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
import {
  type KeyResolver,
  manifestHash,
  type OpenDocumentParams,
  type RegistryEntry,
  type SealDocumentParams,
  type SealedDocument,
  sealDocument,
} from "../src/index.js";
import { sealDocumentWithEntropy, testEntropyLength } from "../src/testing.js";

export const CHAIN_ID = "qorechain-diana";
export const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);
const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

export interface Persona {
  name: string;
  address: string;
  seal: SealKeyPair;
  pq: PqKeyPair;
  card: RecipientCard;
}

/** Deterministic test persona #i: BIP-39 test mnemonic at account index i. Test keys only. */
export function persona(
  name: string,
  i: number,
  issuedAt: Date = new Date(NOW - 86_400_000),
): Persona {
  const classical = deriveClassicalKey({ mnemonic: MNEMONIC, index: i });
  const address = addressFromPublicKey(classical.publicKey, classical.type).bech32;
  const seal = deriveSealKeys({ mnemonic: MNEMONIC, index: i });
  const pq = pqKeyFromSeed(new Uint8Array(32).fill(i + 1));
  const card = signRecipientCard({
    chainId: CHAIN_ID,
    address,
    keys: seal,
    classicalKey: classical,
    pqKey: pq,
    issuedAt,
  });
  return { name, address, seal, pq, card };
}

export function registry(...people: Array<Persona & { omitCard?: boolean }>): KeyResolver {
  const map = new Map<string, RegistryEntry>();
  for (const p of people) {
    map.set(p.address, {
      address: p.address,
      mlkemPublicKey: p.seal.mlkemPublicKey,
      mldsaPublicKey: p.pq.publicKey,
      ...(p.omitCard ? {} : { card: p.card }),
    });
  }
  return { resolve: async (a) => map.get(a) ?? null };
}

export const entropy = (n: number, seed = 1): Uint8Array => {
  const out = new Uint8Array(testEntropyLength(n));
  for (let i = 0; i < out.length; i++) out[i] = (seed * 131 + i * 17 + (i >> 8)) & 0xff;
  return out;
};

export const DOC_ID = new Uint8Array(32).fill(0xd0);

export function baseParams(
  uploader: Persona,
  recipients: Persona[],
  over: Partial<TestSealParams> = {},
): TestSealParams {
  return {
    context: {
      chainId: CHAIN_ID,
      appId: "liro",
      purpose: "dataroom/doc",
      docId: DOC_ID,
      epoch: 1n,
    },
    plaintext: new TextEncoder().encode("Q3 term sheet: confidential"),
    recipients: recipients.map((r) => r.address),
    uploader: { address: uploader.address, secretKey: uploader.pq.secretKey },
    resolver: registry(uploader, ...recipients),
    now: () => NOW,
    testEntropy: entropy(recipients.length),
    ...over,
  };
}

/** Test parameters: the production ones plus fixed entropy, which only the testing entry point may use. */
export type TestSealParams = SealDocumentParams & { testEntropy?: Uint8Array };

/** Seal with the fixed entropy in `testEntropy` when given (reproducible), with real randomness otherwise. */
export function sealWith(params: TestSealParams): Promise<SealedDocument> {
  const { testEntropy, ...rest } = params;
  return testEntropy ? sealDocumentWithEntropy(rest, testEntropy) : sealDocument(rest);
}

export const sealTo = (
  uploader: Persona,
  recipients: Persona[],
  over: Partial<TestSealParams> = {},
): Promise<SealedDocument> => sealWith(baseParams(uploader, recipients, over));

/**
 * Default open arguments. The simulated contract record (anchor hash, docId, member-set digest) follows the
 * envelope being opened, as if the contract had anchored exactly that manifest; a test of the anchor itself
 * overrides `expected` explicitly.
 */
const entryCache = new Map<number, Uint8Array>();
/** A genuine hybrid QoreSeal entry (one recipient, a 32-byte key), distinct per `n`: what a real manifest member carries. */
export function realEntry(n: number): Uint8Array {
  let e = entryCache.get(n);
  if (!e) {
    const p = persona(`entry${n}`, 30 + n);
    e = qoreSeal({
      chainId: CHAIN_ID,
      purpose: `liro-test-entry-${n}`,
      recipients: [
        { mlkemPublicKey: p.seal.mlkemPublicKey, x25519PublicKey: p.seal.x25519PublicKey },
      ],
      plaintext: new Uint8Array(32).fill(n + 1),
      mode: "hybrid",
    });
    entryCache.set(n, e);
  }
  return e.slice();
}

/** The same entry with one bit flipped inside the wrapped key: still a valid hybrid envelope, but it will not unwrap. */
export function corruptedEntry(entry: Uint8Array): Uint8Array {
  const c = entry.slice();
  c[c.length - 5] = (c[c.length - 5] as number) ^ 1;
  return c;
}

/** Flip one bit of `a[i]` in place (a typed-array `^=` does not type-check under noUncheckedIndexedAccess). */
export function flip(a: Uint8Array, i: number): void {
  a[i] = (a[i] as number) ^ 1;
}

export function openArgs(
  sealed: SealedDocument,
  me: Persona,
  uploader: Persona,
  all: Persona[],
  over: Record<string, unknown> = {},
): OpenDocumentParams {
  const m = ((over.envelope as SealedDocument["envelope"] | undefined) ?? sealed.envelope).manifest;
  return {
    envelope: sealed.envelope,
    bodyCiphertext: sealed.bodyCiphertext,
    expected: {
      chainId: CHAIN_ID,
      appId: "liro",
      purpose: "dataroom/doc",
      expectedUploader: uploader.address,
      currentEpoch: 1n,
      docId: m.docId,
      expectedManifestHash: manifestHash(m),
      expectedMemberSetDigest: m.memberSetDigest,
    },
    me: { address: me.address, keys: me.seal },
    resolver: registry(uploader, ...all),
    ...over,
  } as OpenDocumentParams;
}
