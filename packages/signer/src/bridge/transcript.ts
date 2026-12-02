import { BIP39_ENGLISH } from "../bip39-words.js";
import { SignerError } from "../config.js";
import { equalCt, hash, kmac, writer } from "./crypto.js";

/**
 * The pairing transcript (SPEC-BRIDGE §4.1), as pure functions shared by the bridge and by the reference page client.
 * Every composite input is a length-framed Writer, so no field can slide into its neighbour. Page implementations mirror
 * these bytes exactly; test/bridge-vectors.test.ts holds the known answers.
 */
export const CODE_WORDS = 8;
const WORDS: ReadonlySet<string> = BIP39_ENGLISH;

/** NFKD, lower case, trim, split on whitespace runs; every word must be in the BIP-39 English list; single spaces. */
export function normaliseCode(code: string): string {
  const words = code.normalize("NFKD").toLowerCase().trim().split(/\s+/u);
  if (words.length !== CODE_WORDS || words.some((w) => !WORDS.has(w))) {
    throw new SignerError(
      "BAD_REQUEST",
      `the pairing code is ${CODE_WORDS} words from the BIP-39 list`,
    );
  }
  return words.join(" ");
}

const te = new TextEncoder();

/** K0 = KMAC256(K = utf8(normalise(C)), X = Writer{ fixed(32)(Np), fixed(32)(Nb), fixed(32)(H(pk)), str(origin) }). */
export function pairKey(
  code: string,
  np: Uint8Array,
  nb: Uint8Array,
  pk: Uint8Array,
  origin: string,
): Uint8Array {
  const x = writer()
    .fixed(np, 32, "Np")
    .fixed(nb, 32, "Nb")
    .fixed(hash(pk), 32, "H(pk)")
    .str(origin)
    .done();
  return kmac(te.encode(normaliseCode(code)), x, "pair-key");
}

/** proofP = KMAC256(K0, Writer{ str("page"), bytes(ct), fixed(32)(Np), fixed(32)(Nb) }). */
export function pageProof(
  k0: Uint8Array,
  ct: Uint8Array,
  np: Uint8Array,
  nb: Uint8Array,
): Uint8Array {
  const m = writer().str("page").bytes(ct).fixed(np, 32, "Np").fixed(nb, 32, "Nb").done();
  return kmac(k0, m, "proof-page");
}

/** sessionKey = KMAC256(K0, Writer{ bytes(ss), bytes(ct), fixed(32)(Np), fixed(32)(Nb) }). */
export function sessionKeyOf(
  k0: Uint8Array,
  ss: Uint8Array,
  ct: Uint8Array,
  np: Uint8Array,
  nb: Uint8Array,
): Uint8Array {
  const m = writer().bytes(ss).bytes(ct).fixed(np, 32, "Np").fixed(nb, 32, "Nb").done();
  return kmac(k0, m, "session");
}

export interface PairReply {
  sessionId: string;
  expiresAt: bigint;
  network: string;
  address: string;
  bridgeId: string;
}

/** The canonical reply: Writer{ str(sessionId), u64(expiresAt), str(network), str(address), str(bridgeId) }. */
export const replyBytes = (r: PairReply): Uint8Array =>
  writer().str(r.sessionId).u64(r.expiresAt).str(r.network).str(r.address).str(r.bridgeId).done();

/** proofB = KMAC256(sessionKey, Writer{ str("bridge"), fixed(32)(H(reply)), fixed(32)(proofP), fixed(32)(Np), fixed(32)(Nb) }). */
export function bridgeProof(
  sessionKey: Uint8Array,
  reply: PairReply,
  proofP: Uint8Array,
  np: Uint8Array,
  nb: Uint8Array,
): Uint8Array {
  const m = writer()
    .str("bridge")
    .fixed(hash(replyBytes(reply)), 32, "H(reply)")
    .fixed(proofP, 32, "proofP")
    .fixed(np, 32, "Np")
    .fixed(nb, 32, "Nb")
    .done();
  return kmac(sessionKey, m, "proof-bridge");
}

export { equalCt };
