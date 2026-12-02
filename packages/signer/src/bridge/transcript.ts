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

const pairInput = (np: Uint8Array, nb: Uint8Array, pk: Uint8Array, origin: string): Uint8Array =>
  writer().fixed(np, 32, "Np").fixed(nb, 32, "Nb").fixed(hash(pk), 32, "H(pk)").str(origin).done();

/** K0 = KMAC256(K = utf8(normalise(C)), X = Writer{ fixed(32)(Np), fixed(32)(Nb), fixed(32)(H(pk)), str(origin) }). */
export function pairKey(
  code: string,
  np: Uint8Array,
  nb: Uint8Array,
  pk: Uint8Array,
  origin: string,
): Uint8Array {
  return kmac(te.encode(normaliseCode(code)), pairInput(np, nb, pk, origin), "pair-key");
}

/** The secret in a one-click pairing link (SPEC-BRIDGE §4.4): 128 random bits, carried in the link's fragment. */
export const LINK_SECRET_BYTES = 16;

/**
 * K0 for a link pairing: the same input as `pairKey`, the 16-byte link secret as the key, and its OWN customization string,
 * so a secret from one mode can never answer the other.
 */
export function pairKeyLink(
  secret: Uint8Array,
  np: Uint8Array,
  nb: Uint8Array,
  pk: Uint8Array,
  origin: string,
): Uint8Array {
  if (secret.length !== LINK_SECRET_BYTES) {
    throw new SignerError("BAD_REQUEST", `the link secret is ${LINK_SECRET_BYTES} bytes`);
  }
  return kmac(secret, pairInput(np, nb, pk, origin), "pair-key-link");
}

/**
 * Four decimal digits both ends can show, from K0 (known only to a side that holds the secret). A check that the person
 * approves the pairing in front of them: NOT an authenticator (an attacker can grind a short code; the secret is what
 * authenticates).
 */
export function confirmDigits(
  k0: Uint8Array,
  ct: Uint8Array,
  np: Uint8Array,
  nb: Uint8Array,
): string {
  const m = writer().str("confirm").bytes(ct).fixed(np, 32, "Np").fixed(nb, 32, "Nb").done();
  const d = kmac(k0, m, "confirm", 32);
  const n =
    ((d[0] ?? 0) * 2 ** 24 + (d[1] ?? 0) * 2 ** 16 + (d[2] ?? 0) * 2 ** 8 + (d[3] ?? 0)) % 10_000;
  return String(n).padStart(4, "0");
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
