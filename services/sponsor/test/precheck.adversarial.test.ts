import { v2 } from "@liro/envelope";
import type { ClientId } from "@liro/service-kit";
import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import { build } from "../../../packages/envelope/test/support/v2-fixtures.js";
import { type AnchorChain, EnvelopePrecheck } from "../src/precheck.js";

// Probes of the anchor precheck (dev-tester): who may write the NEXT version of a document that is already anchored.
const client = { key: "c", aggregate: "c" } as ClientId;
const SPONSOR = "0x3333333333333333333333333333333333333333";
const CONTRACT = new Uint8Array(20).fill(0x11);
const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const fromHex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));

function signed(over: {
  epoch: bigint;
  prev?: Uint8Array;
  anonymous: boolean;
  kp: { publicKey: Uint8Array; secretKey: Uint8Array };
}) {
  const m = build({ epoch: over.epoch });
  m.contract = CONTRACT;
  if (over.prev) m.prevManifestHash = over.prev;
  if (over.anonymous) m.signer = { kind: 3, publicKey: over.kp.publicKey };
  const manifestBytes = v2.encodeManifest(m);
  const signature = v2.signManifest(over.kp.secretKey, manifestBytes);
  const envelope = v2.encodeEnvelopeV2({ manifestBytes, signature, trailer: [] });
  const hash = v2.manifestHashOfBytes(manifestBytes);
  const roomId = v2.toHex(m.roomId);
  const docId = m.epoch === 0n ? v2.toHex(v2.docIdEpoch0(m.roomId, hash)) : v2.toHex(m.docIdField);
  return { hash: v2.toHex(hash), body: { envelope: b64url(envelope), roomId, docId }, docId };
}

describe("an anonymous manifest after the first version of a drop", () => {
  // SPN-ANON-1: in a drop room the signer of a version is a bare key picked for that version. The sponsor admits an anonymous
  // manifest for EPOCH 1 of a document someone else dropped: it only needs proof of work, the right epoch number and the
  // public prevManifestHash. The chain then holds a stranger's version as the document's current one; readers say "sender
  // changed" (continuity, which is mandatory for anonymous documents), but the gateway serves only the current epoch, so the
  // real drop is no longer reachable. Whoever pays the proof of work can do this to any drop in the room.
  it.fails("a stranger cannot anchor epoch 1 over an anonymous drop", async () => {
    const owner = mldsa87.keygen();
    const stranger = mldsa87.keygen();
    const first = signed({ epoch: 0n, anonymous: true, kp: owner });
    const w: { doc: { status: number; epoch: bigint; manifestHash: string } } = {
      doc: { status: 1, epoch: 0n, manifestHash: first.hash },
    };
    const chain: AnchorChain = {
      getDocument: async () => w.doc,
      roleOf: async () => 8,
      getRoomFlags: async () => 32, // ANON_DROP
    };
    const pre = new EnvelopePrecheck({
      chain,
      expected: { chainId: "qorechain-diana", evmChainId: 9800, contract: `0x${"11".repeat(20)}` },
      relayer: SPONSOR,
      signerKey: async () => null,
      evmOf: () => SPONSOR,
      admitAnonymous: () => {},
    });
    const hijack = signed({ epoch: 1n, prev: fromHex(first.hash), anonymous: true, kp: stranger });
    const attempt = await pre.check(hijack.body, client).then(
      () => "accepted",
      (e) => (e as { code: string }).code,
    );
    expect(attempt).not.toBe("accepted");
  });
});
