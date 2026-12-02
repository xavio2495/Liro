import { v2 } from "@liro/envelope";
import { type ClientId, ManualClock } from "@liro/service-kit";
import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import { build } from "../../../packages/envelope/test/support/v2-fixtures.js";
import { AnchorService, AnchorStore, type AnchorTxPort } from "../src/anchor.js";
import { type AnchorChain, EnvelopePrecheck } from "../src/precheck.js";

const T0 = 1_800_000_000;
const SPONSOR = "0x3333333333333333333333333333333333333333";
const SIGNER_EVM = "0x4444444444444444444444444444444444444444";
const CONTRACT = new Uint8Array(20).fill(0x11);
const kp = mldsa87.keygen();
const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const client = (k = "c1") => ({ key: k, aggregate: k }) as ClientId;

function envelope(over: Parameters<typeof build>[0] = {}, badSig = false) {
  const m = build(over);
  m.contract = CONTRACT;
  const manifestBytes = v2.encodeManifest(m);
  const signature = v2.signManifest(kp.secretKey, manifestBytes);
  if (badSig) signature[5] ^= 1;
  const env = v2.encodeEnvelopeV2({ manifestBytes, signature, trailer: [] });
  const hash = v2.manifestHashOfBytes(manifestBytes);
  return {
    m,
    hash: v2.toHex(hash),
    body: {
      envelope: b64url(env),
      roomId: v2.toHex(m.roomId),
      docId: m.epoch === 0n ? v2.toHex(v2.docIdEpoch0(m.roomId, hash)) : v2.toHex(m.docIdField),
    },
  };
}

interface World {
  flags: number;
  doc: { status: number; epoch: bigint; manifestHash: string };
  signerKeyCalls: number;
  chainCalls: number;
}
const world = (): World => ({
  flags: 0,
  doc: { status: 0, epoch: 0n, manifestHash: "0".repeat(64) },
  signerKeyCalls: 0,
  chainCalls: 0,
});
function service(w: World, settings = {}) {
  const chain: AnchorChain = {
    async getDocument() {
      w.chainCalls++;
      return w.doc;
    },
    async roleOf(_r, a) {
      w.chainCalls++;
      return a === SPONSOR ? 8 : 1;
    },
    async getRoomFlags() {
      w.chainCalls++;
      return w.flags;
    },
  };
  const check = new EnvelopePrecheck({
    chain,
    expected: { chainId: "qorechain-diana", evmChainId: 9800, contract: `0x${"11".repeat(20)}` },
    relayer: SPONSOR,
    signerKey: async () => {
      w.signerKeyCalls++;
      return kp.publicKey;
    },
    evmOf: () => SIGNER_EVM,
  });
  const tx: AnchorTxPort = {
    async submit() {
      return { txHash: "T", block: 1 };
    },
    async isAnchored() {
      return false;
    },
  };
  return new AnchorService({
    store: new AnchorStore(":memory:"),
    check,
    tx,
    clock: new ManualClock(T0),
    settings,
  });
}
const code = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return (e as { code?: string }).code ?? `other:${String(e)}`;
  }
  return "ok";
};

describe("what the sponsor will pay to anchor", () => {
  it("control: a valid epoch-0 envelope from an uploader is accepted", async () => {
    expect(await code(service(world()).enqueue(envelope().body, client()))).toBe("ok");
  });

  // KNOWN GAP (reported to dev-3): the adapter simulates first, so a refused op costs no fee, but it still takes a queue slot,
  // a simulation, and (inside a batch) a split-on-revert search. The precheck can say no for free from the room flags.
  it.fails("a room whose flags the contract would refuse is refused before it reaches the queue", async () => {
    // the contract reverts RoomPaused / RoomMigrated; a reverted transaction still costs the sponsor its fee
    for (const [label, flags] of [
      ["paused", 1 << 15],
      ["migrated", 1 << 14],
    ] as const) {
      const w = world();
      w.flags = flags;
      expect(await code(service(w).enqueue(envelope().body, client())), label).not.toBe("ok");
    }
  });

  it.fails("an epoch of a retired document is refused (the contract answers Retired)", async () => {
    const e = envelope({ epoch: 1n });
    const w = world();
    w.doc = { status: 2, epoch: 0n, manifestHash: v2.toHex(e.m.prevManifestHash) };
    expect(await code(service(w).enqueue(e.body, client()))).not.toBe("ok");
  });
});

describe("work done for a request that is not (yet) counted against a client", () => {
  // KNOWN GAP (reported to dev-3): the per-client daily limit is counted only after the whole precheck succeeds, so
  // failing requests (a bad signature, a wrong role) are never limited. Each one costs a decode, an ML-DSA verification
  // and chain reads, and the endpoint has no other limiter. 1,000 failures from one address should not all be served.
  it.fails("one client sending bad-signature envelopes is throttled before the work runs", async () => {
    const w = world();
    const svc = service(w);
    const bad = envelope({}, true);
    let throttled = 0;
    for (let i = 0; i < 1000; i++) {
      const c = await code(svc.enqueue(bad.body, client("attacker")));
      if (c === "QUOTA_EXCEEDED" || c === "RATE_LIMITED") throttled++;
    }
    expect(throttled).toBeGreaterThan(0);
    expect(w.signerKeyCalls).toBeLessThan(1000);
  });
});
