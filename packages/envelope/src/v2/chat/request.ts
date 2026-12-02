// A device-signed request to the chat relay (PLAN-CHAT §5): publishing or taking KeyPackages, sending or reading a welcome.
// Signed with the device's chat key over a message that names the relay it is meant for, so one relay cannot have a device
// sign for another. The message starts with a registered Writer string (its first byte is 0), which can never parse as an MLS
// signature input: those begin with a label of at least eight bytes.
import { sha256 } from "@noble/hashes/sha2.js";
import { mldsa87 } from "@qorechain/pqc";
import { domain } from "../../domains.js";
import { W } from "../codec.js";
import { V2Error } from "../errors.js";
import { MLDSA87_PK } from "../keys/device.js";

export const CHAT_REQUEST_OPS = {
  publishPackages: 1,
  takePackages: 2,
  welcomeSend: 3,
  welcomeFetch: 4,
  welcomeAck: 5,
} as const;
export type ChatRequestOp = keyof typeof CHAT_REQUEST_OPS;
export const MAX_CHAT_REQUEST_SKEW_SECONDS = 300n;
const bad = (m: string) => new V2Error("MALFORMED", m);

const RELAY_ORIGIN =
  /^https?:\/\/(\[[0-9a-f:]+\]|[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*)(:[1-9][0-9]{0,4})?$/;

export interface ChatRequest {
  op: ChatRequestOp;
  chainId: bigint;
  /** the relay's origin exactly as the client dials it, from the client's own configuration */
  relay: string;
  deviceId: Uint8Array;
  /** `deviceCardHash` of the card the device speaks for, which names the account: a request cannot be moved to another card */
  cardHash: Uint8Array;
  ts: bigint;
  nonce: Uint8Array;
  /** the request body; its SHA-256 is signed */
  body: Uint8Array;
}

/** `Writer{ str(domain), str(tag), u8(op), u64(chainId), str(relay), deviceId(16), cardHash(32), u64(ts), nonce(16), SHA-256(body) }`. */
export function chatRequestMessage(r: ChatRequest): Uint8Array {
  if (!Object.hasOwn(CHAT_REQUEST_OPS, r.op)) throw bad("an unknown chat request");
  // the origin as a URL normalises it (no default port): the relay verifies against its own, which is normalised
  if (
    typeof r.relay !== "string" ||
    r.relay.length > 200 ||
    !RELAY_ORIGIN.test(r.relay) ||
    !URL.canParse(r.relay) ||
    new URL(r.relay).origin !== r.relay
  )
    throw bad(
      "the relay is named by its origin: http(s)://host[:port], lowercase, nothing after it",
    );
  return new W()
    .str(domain("CHAT_REQUEST"))
    .str(domain("TAG_CHAT_REQUEST"))
    .u8(CHAT_REQUEST_OPS[r.op])
    .u64(r.chainId)
    .str(r.relay)
    .fixed(r.deviceId, 16, "deviceId")
    .fixed(r.cardHash, 32, "cardHash")
    .u64(r.ts)
    .fixed(r.nonce, 16, "nonce")
    .fixed(sha256(r.body), 32, "H(body)")
    .done();
}

/** The device's chat key, ML-DSA-87 (sigAlg 2, the default) or Ed25519 (sigAlg 1, the compatibility option). */
export type ChatSigAlg = 1 | 2;

/** Signs with an ML-DSA-87 chat key. An Ed25519 key signs `chatRequestMessage` itself (it may be non-extractable). */
export function signChatRequest(secretKey: Uint8Array, r: ChatRequest): Uint8Array {
  return mldsa87.sign(secretKey, chatRequestMessage(r), { hedged: true });
}

/**
 * Whether the signature is the device key's over this request, and the request is fresh (±300 s of `now`). The caller keeps
 * the nonces (a nonce seen twice is refused) and finds the device key in a card it has checked.
 */
export async function verifyChatRequest(i: {
  sigAlg: ChatSigAlg;
  publicKey: Uint8Array;
  signature: Uint8Array;
  request: ChatRequest;
  now: bigint;
}): Promise<boolean> {
  const { ts } = i.request;
  const skew = ts > i.now ? ts - i.now : i.now - ts;
  if (skew > MAX_CHAT_REQUEST_SKEW_SECONDS) return false;
  try {
    const msg = chatRequestMessage(i.request);
    if (i.sigAlg === 2) {
      if (i.publicKey.length !== MLDSA87_PK) return false;
      return mldsa87.verify(i.publicKey, msg, i.signature);
    }
    if (i.sigAlg === 1) {
      // WebCrypto's Ed25519 (Node 22 and current browsers): no library of our own
      const key = await crypto.subtle.importKey("raw", i.publicKey, "Ed25519", false, ["verify"]);
      return await crypto.subtle.verify("Ed25519", key, i.signature, msg);
    }
    return false;
  } catch {
    return false;
  }
}
