import { randomBytes } from "node:crypto";
import { mlkemEncapsulate } from "@qorechain/qoreseal";
import { SignerError } from "../config.js";
import { b64u, equalCt, unb64u } from "./crypto.js";
import {
  bridgeProof,
  confirmDigits,
  LINK_SECRET_BYTES,
  type PairReply,
  pageProof,
  pairKey,
  pairKeyLink,
  sessionKeyOf,
} from "./transcript.js";

/**
 * REFERENCE implementation of the PAGE side of pairing (SPEC-BRIDGE §4.1). The bridge never imports it: it exists so the
 * browser code in web/ can be ported from, and checked against, bytes this repository already tests. It sends nothing
 * secret before `proofB` verifies, and there is no unauthenticated mode.
 */
export interface PageStart {
  np: Uint8Array;
  body: { Np: string; mode?: "link" };
}

export function pageBegin(np: Uint8Array = new Uint8Array(randomBytes(32))): PageStart {
  return { np, body: { Np: b64u(np) } };
}

/** A one-click pairing (SPEC-BRIDGE §4.4): the same request, marked as a link pairing. */
export function pageBeginLink(np: Uint8Array = new Uint8Array(randomBytes(32))): PageStart {
  return { np, body: { Np: b64u(np), mode: "link" } };
}

/**
 * Reads `#liro-pair=<base64url secret>&port=<n>` from a page address. The page must then remove the fragment from the
 * address bar at once (history.replaceState) and keep the secret in memory only. Anything malformed is refused.
 */
export function parsePairFragment(hash: string): { secret: Uint8Array; port?: number } {
  const params = new URLSearchParams(hash.replace(/^#/, ""));
  const raw = params.get("liro-pair");
  if (!raw) throw new SignerError("BAD_REQUEST", "this link has no pairing secret");
  const secret = unb64u(raw, LINK_SECRET_BYTES);
  const p = params.get("port");
  if (p === null) return { secret };
  // plain decimal digits only: Number() would also read 0x1000, 1e4 and +41763 as ports
  const port = /^[1-9][0-9]{3,4}$/.test(p) ? Number(p) : 0;
  if (port < 1024 || port > 65535) {
    throw new SignerError("BAD_REQUEST", "the link's port is not a port");
  }
  return { secret, port };
}

/**
 * The page must not treat a link pairing as usable until the PERSON has typed the four digits the TERMINAL showed (SPEC-BRIDGE
 * §4.4, LINK-1). A link is a bearer: anyone who can make the person open a link of their own making, with their own secret
 * and port, would otherwise get the page to pair with THEIR listener. That listener cannot put digits on the person's own
 * terminal. Compares in constant time after trimming spaces.
 */
export function confirmationMatches(typed: string, expected: string): boolean {
  const a = Buffer.from(typed.trim());
  const b = Buffer.from(expected);
  return (
    /^[0-9]{4}$/.test(expected) &&
    a.length === b.length &&
    equalCt(new Uint8Array(a), new Uint8Array(b))
  );
}

export interface BridgeStartReply {
  pairingId: string;
  Nb: string;
  pk: string;
  bridgeId: string;
}

export interface PageFinish {
  body: { pairingId: string; ct: string; proofP: string };
  /** verifies the bridge's reply; throws NOT_YOUR_BRIDGE unless every field is covered by a valid proofB */
  verify(reply: {
    sessionId: string;
    expiresAt: string;
    network: string;
    address: string;
    bridgeId: string;
    proofB: string;
  }): {
    sessionKey: Uint8Array;
    reply: PairReply;
  };
}

export function pageFinish(
  origin: string,
  start: PageStart,
  reply: BridgeStartReply,
  typedCode: string,
  m?: Uint8Array,
): PageFinish {
  return finishWith(
    origin,
    start,
    reply,
    (nb, pk) => pairKey(typedCode, start.np, nb, pk, origin),
    m,
  );
}

/** The link variant: the 16-byte secret from the link replaces the typed words; also returns the four digits to show. */
export function pageFinishLink(
  origin: string,
  start: PageStart,
  reply: BridgeStartReply,
  secret: Uint8Array,
  m?: Uint8Array,
): PageFinish & { confirmation: string } {
  return finishWith(
    origin,
    start,
    reply,
    (nb, pk) => pairKeyLink(secret, start.np, nb, pk, origin),
    m,
    true,
  ) as PageFinish & {
    confirmation: string;
  };
}

function finishWith(
  origin: string,
  start: PageStart,
  reply: BridgeStartReply,
  makeK0: (nb: Uint8Array, pk: Uint8Array) => Uint8Array,
  m?: Uint8Array,
  withConfirmation = false,
): PageFinish & { confirmation?: string } {
  const nb = unb64u(reply.Nb, 32);
  const pk = unb64u(reply.pk, 1568);
  const { cipherText: ct, sharedSecret: ss } = mlkemEncapsulate(pk, m);
  const k0 = makeK0(nb, pk); // throws BAD_REQUEST on a malformed code: nothing is sent
  const proofP = pageProof(k0, ct, start.np, nb);
  return {
    ...(withConfirmation ? { confirmation: confirmDigits(k0, ct, start.np, nb) } : {}),
    body: { pairingId: reply.pairingId, ct: b64u(ct), proofP: b64u(proofP) },
    verify(r) {
      const sessionKey = sessionKeyOf(k0, ss, ct, start.np, nb);
      const rep: PairReply = {
        sessionId: r.sessionId,
        expiresAt: BigInt(r.expiresAt),
        network: r.network,
        address: r.address,
        bridgeId: r.bridgeId,
      };
      const expected = bridgeProof(sessionKey, rep, proofP, start.np, nb);
      let given: Uint8Array | undefined;
      try {
        given = unb64u(r.proofB, 32);
      } catch {
        given = undefined;
      }
      if (!given || !equalCt(expected, given) || r.bridgeId !== reply.bridgeId) {
        sessionKey.fill(0);
        throw new SignerError(
          "NOT_YOUR_BRIDGE",
          "the bridge's proof did not verify: this is not your bridge",
        );
      }
      return { sessionKey, reply: rep };
    },
  };
}
