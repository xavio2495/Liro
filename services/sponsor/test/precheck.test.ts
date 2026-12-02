import { v2 } from "@liro/envelope";
import type { ClientId } from "@liro/service-kit";
import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import { build } from "../../../packages/envelope/test/support/v2-fixtures.js";
import { type AnchorChain, EnvelopePrecheck } from "../src/precheck.js";

const client = { key: "c", aggregate: "c" } as ClientId;
const SPONSOR = "0x3333333333333333333333333333333333333333";
const SIGNER_ACCOUNT = `qor1${"q".repeat(38)}`;
const SIGNER_EVM = "0x4444444444444444444444444444444444444444";
const CONTRACT = new Uint8Array(20).fill(0x11);
const kp = mldsa87.keygen();
const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");

function make(
  over: Parameters<typeof build>[0] & {
    signerKind?: 3;
    tweak?: (m: ReturnType<typeof build>) => void;
  } = {},
) {
  const m = build(over);
  m.contract = CONTRACT;
  if (over.signerKind === 3) m.signer = { kind: 3, publicKey: kp.publicKey };
  over.tweak?.(m);
  const manifestBytes = v2.encodeManifest(m);
  const signature = v2.signManifest(kp.secretKey, manifestBytes);
  const envelope = v2.encodeEnvelopeV2({ manifestBytes, signature, trailer: [] });
  const hash = v2.manifestHashOfBytes(manifestBytes);
  const roomId = v2.toHex(m.roomId);
  const docId = m.epoch === 0n ? v2.toHex(v2.docIdEpoch0(m.roomId, hash)) : v2.toHex(m.docIdField);
  return {
    m,
    envelope,
    roomId,
    docId,
    hash: v2.toHex(hash),
    body: { envelope: b64url(envelope), roomId, docId },
  };
}

interface World {
  roles: Record<string, number>;
  flags: number;
  doc: { status: number; epoch: bigint; manifestHash: string };
  down: boolean;
  key: Uint8Array | null;
}
function chainOf(w: World): AnchorChain {
  const guard = () => {
    if (w.down) throw new Error("rpc down");
  };
  return {
    async getDocument() {
      guard();
      return w.doc;
    },
    async roleOf(_r, a) {
      guard();
      return w.roles[a] ?? 0;
    },
    async getRoomFlags() {
      guard();
      return w.flags;
    },
  };
}
const world = (): World => ({
  roles: { [SPONSOR]: 8, [SIGNER_EVM]: 1 },
  flags: 0,
  doc: { status: 0, epoch: 0n, manifestHash: "0".repeat(64) },
  down: false,
  key: kp.publicKey,
});
const pre = (w: World, extra = {}) =>
  new EnvelopePrecheck({
    chain: chainOf(w),
    expected: { chainId: "qorechain-diana", evmChainId: 9800, contract: `0x${"11".repeat(20)}` },
    relayer: SPONSOR,
    signerKey: async () => {
      if (w.down) throw new Error("rpc down");
      return w.key;
    },
    evmOf: () => SIGNER_EVM,
    ...extra,
  });

describe("EnvelopePrecheck", () => {
  it("turns a signed epoch-0 envelope from an uploader into the contract's op", async () => {
    const e = make();
    const op = await pre(world()).check(e.body, client);
    expect(op).toEqual({
      roomId: e.roomId,
      docId: e.docId,
      epoch: "0",
      manifestHash: e.hash,
      prevManifestHash: "0".repeat(64),
      formatVersion: 2,
      memberRoot: v2.toHex(e.m.memberRoot),
    });
  });

  it("refuses requests whose fields do not match the envelope", async () => {
    const e = make();
    const p = pre(world());
    await expect(p.check({ ...e.body, roomId: "9".repeat(64) }, client)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    await expect(p.check({ ...e.body, docId: "9".repeat(64) }, client)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    await expect(p.check({ ...e.body, epoch: 5 }, client)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    await expect(p.check({ ...e.body, extra: 1 }, client)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    await expect(p.check({ ...e.body, envelope: "not base64!" }, client)).rejects.toMatchObject({
      code: "BAD_REQUEST",
    });
    await expect(
      p.check({ ...e.body, envelope: b64url(new Uint8Array(100)) }, client),
    ).rejects.toMatchObject({ code: "BAD_REQUEST" });
    await expect(p.check(null, client)).rejects.toMatchObject({ code: "BAD_REQUEST" });
  });

  it("refuses another chain or contract", async () => {
    const e = make({
      tweak: (m) => {
        m.contract = new Uint8Array(20).fill(0x22);
      },
    });
    await expect(pre(world()).check(e.body, client)).rejects.toThrow(/another chain or contract/);
    const f = make({
      tweak: (m) => {
        m.chainId = "qorechain-vladi";
      },
    });
    await expect(pre(world()).check(f.body, client)).rejects.toThrow(/another chain or contract/);
  });

  it("refuses a manifest whose signature does not verify, and a signer with no registered key", async () => {
    const e = make();
    const w = world();
    w.key = mldsa87.keygen().publicKey;
    await expect(pre(w).check(e.body, client)).rejects.toMatchObject({ code: "FORBIDDEN" });
    w.key = null;
    await expect(pre(w).check(e.body, client)).rejects.toThrow(/no registered/);
  });

  it("refuses a signer who is not an uploader, and a sponsor that is not the room's relayer", async () => {
    const e = make();
    const w = world();
    w.roles[SIGNER_EVM] = 0;
    await expect(pre(w).check(e.body, client)).rejects.toThrow(/not an uploader/);
    const w2 = world();
    w2.roles[SPONSOR] = 1;
    await expect(pre(w2).check(e.body, client)).rejects.toThrow(/not the relayer/);
  });

  it("follows the chain's epoch order", async () => {
    const e1 = make({ epoch: 1n });
    const w = world();
    await expect(pre(w).check(e1.body, client)).rejects.toMatchObject({ code: "CONFLICT" }); // no epoch 0 on chain
    w.doc = { status: 1, epoch: 0n, manifestHash: "7".repeat(64) };
    await expect(pre(w).check(e1.body, client)).rejects.toThrow(/prevManifestHash/);
    const e1ok = make({
      epoch: 1n,
      tweak: (m) => {
        m.prevManifestHash = v2.fromHex("7".repeat(64));
      },
    });
    expect((await pre(w).check(e1ok.body, client)).epoch).toBe("1");
    w.doc = { status: 1, epoch: 4n, manifestHash: "7".repeat(64) };
    await expect(pre(w).check(e1ok.body, client)).rejects.toThrow(/next epoch is 5/);
  });

  it("lets an already-anchored identical op through (the queue recognises it as done)", async () => {
    const e = make();
    const w = world();
    w.doc = { status: 1, epoch: 0n, manifestHash: e.hash };
    expect((await pre(w).check(e.body, client)).manifestHash).toBe(e.hash);
  });

  it("treats a chain that cannot be read as unavailable, never as allowed", async () => {
    const e = make();
    const w = world();
    w.down = true;
    await expect(pre(w).check(e.body, client)).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });

  it("anonymous signers are accepted only in a drop room and only with the admission hook", async () => {
    const e = make({ signerKind: 3 });
    const w = world();
    await expect(pre(w).check(e.body, client)).rejects.toThrow(/anonymous/);
    w.flags = 32;
    await expect(pre(w).check(e.body, client)).rejects.toThrow(/anonymous/); // no hook
    let admitted = 0;
    const op = await pre(w, {
      admitAnonymous: () => {
        admitted++;
      },
    }).check(e.body, client);
    expect(op.roomId).toBe(e.roomId);
    expect(admitted).toBe(1);
    w.roles[SPONSOR] = 0;
    await expect(pre(w, { admitAnonymous: () => {} }).check(e.body, client)).rejects.toThrow(
      /relayer/,
    );
  });

  it("refuses a paused or migrated room and a retired document before anything is queued", async () => {
    const e = make();
    for (const flags of [1 << 15, 1 << 14]) {
      const w = world();
      w.flags = flags;
      await expect(pre(w).check(e.body, client)).rejects.toMatchObject({ code: "CONFLICT" });
    }
    const e1 = make({ epoch: 1n });
    const w = world();
    w.doc = { status: 2, epoch: 0n, manifestHash: v2.toHex(e1.m.prevManifestHash) };
    await expect(pre(w).check(e1.body, client)).rejects.toThrow(/retired/);
    w.doc = { status: 2 | 0x10, epoch: 0n, manifestHash: v2.toHex(e1.m.prevManifestHash) };
    await expect(pre(w).check(e1.body, client)).rejects.toThrow(/retired/); // the RELAYED flag bit does not hide it
  });
});
