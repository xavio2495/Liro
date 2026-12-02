import { randomBytes } from "node:crypto";
import { mlkemEncapsulate } from "@qorechain/qoreseal";
import { SignerError } from "../config.js";
import { b64u, equalCt, unb64u } from "./crypto.js";
import { bridgeProof, type PairReply, pageProof, pairKey, sessionKeyOf } from "./transcript.js";

/**
 * REFERENCE implementation of the PAGE side of pairing (SPEC-BRIDGE §4.1). The bridge never imports it: it exists so the
 * browser code in web/ can be ported from, and checked against, bytes this repository already tests. It sends nothing
 * secret before `proofB` verifies, and there is no unauthenticated mode.
 */
export interface PageStart {
  np: Uint8Array;
  body: { Np: string };
}

export function pageBegin(np: Uint8Array = new Uint8Array(randomBytes(32))): PageStart {
  return { np, body: { Np: b64u(np) } };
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
  const nb = unb64u(reply.Nb, 32);
  const pk = unb64u(reply.pk, 1568);
  const { cipherText: ct, sharedSecret: ss } = mlkemEncapsulate(pk, m);
  const k0 = pairKey(typedCode, start.np, nb, pk, origin); // throws BAD_REQUEST on a malformed code: nothing is sent
  const proofP = pageProof(k0, ct, start.np, nb);
  return {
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
