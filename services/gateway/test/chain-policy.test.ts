import { v2 } from "@liro/envelope";
import { decodeEnvelopeV2 } from "@liro/envelope/pure";
import { ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { build } from "../../../packages/envelope/test/support/v2-fixtures.js";
import { StubChainReader } from "../src/chain.js";
import { ChainGatedPolicy } from "../src/chain-policy.js";
import { parseConfig } from "../src/config.js";
import type { DocRow, GatewayStore } from "../src/store.js";

void decodeEnvelopeV2;
const NOW = 1_800_000_000;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const BODY = "bodyblobbodyblobbodyblob22".replace(/[^a-z2-7]/g, "a");
const ENV = "envelopeenvelopeenvelope2".replace(/[^a-z2-7]/g, "a");

interface World {
  policy: ChainGatedPolicy;
  chain: StubChainReader;
  rows: DocRow[];
  clock: ManualClock;
  leaf: string;
  roomId: string;
  docId: string;
  manifestHash: string;
  reads: number;
  down: { chain: boolean; storage: boolean };
}

/** An anchored document of epoch `epoch` with a real manifest, registered in a fake store, known to a stub chain. */
function world(o: { epoch?: bigint; link?: { id: Uint8Array; expiresAt: bigint } } = {}): World {
  const epoch = o.epoch ?? 0n;
  const m = build({ epoch });
  let linkLeaf: Uint8Array | undefined;
  if (o.link) {
    // a link replaces one dummy leaf: its leaf is in the member list like any other
    linkLeaf = v2.leafHash(
      2,
      v2.linkCommit(o.link.id, new Uint8Array(32).fill(5)),
      o.link.expiresAt,
    );
    m.leaves = [...m.leaves.slice(1), linkLeaf].sort((a, b) => Buffer.compare(a, b));
    m.memberRoot = v2.memberRootCommitment(m.leaves);
    m.links = [
      { linkId: o.link.id, mode: 1, expiresAt: o.link.expiresAt, wrap: new Uint8Array(48) },
    ];
  }
  const manifestBytes = v2.encodeManifest(m);
  const envelope = v2.encodeEnvelopeV2({
    manifestBytes,
    signature: new Uint8Array(4627),
    trailer: [],
  });
  const hash = hex(v2.manifestHashOfBytes(manifestBytes));
  const roomId = hex(m.roomId);
  const docId =
    epoch === 0n
      ? hex(v2.docIdEpoch0(m.roomId, v2.manifestHashOfBytes(manifestBytes)))
      : hex(m.docIdField);
  const chain = new StubChainReader();
  chain.setDocument(roomId, docId, {
    manifestHash: hash,
    epoch,
    formatVersion: 2,
    status: 1,
    anchoredAt: 1n,
    anchoredBlock: 1n,
    registeredAt: 1n,
    registeredBlock: 1n,
  });
  const row: DocRow = {
    docId,
    epoch: Number(epoch),
    manifestHash: hash,
    uploadId: "u1",
    roomId,
    envelopeBlob: ENV,
    rosterBlob: null,
    bodyBlob: BODY,
    sidecars: [],
    sizePadded: 1,
    state: "anchored",
    createdAt: 1,
    expiresAt: NOW + 10_000,
    checkedAt: 1,
  };
  const w = { reads: 0, down: { chain: false, storage: false } } as World;
  w.rows = [row];
  const store = {
    getAnchoredDocsForBlob: async (id: string) =>
      w.rows.filter((r) => r.bodyBlob === id || r.envelopeBlob === id),
    getBlob: async (id: string) => (id === ENV ? { storageKey: "env-key" } : undefined),
  } as unknown as GatewayStore;
  const guarded = new Proxy(chain, {
    get(t, p, r) {
      const v = Reflect.get(t, p, r);
      if (typeof v !== "function") return v;
      return (...a: unknown[]) => {
        if (w.down.chain && ["getDocument", "getRoomFlags", "isRevoked"].includes(String(p)))
          throw new Error("rpc down");
        return v.apply(t, a);
      };
    },
  });
  w.clock = new ManualClock(NOW);
  w.chain = chain;
  w.policy = new ChainGatedPolicy({
    store,
    storage: {
      async read() {
        w.reads++;
        if (w.down.storage) throw new Error("storage down");
        return new Response(envelope).body as ReadableStream<Uint8Array>;
      },
    },
    chain: guarded,
    clock: w.clock,
  });
  w.leaf = hex(linkLeaf ?? (m.leaves[0] as Uint8Array));
  w.roomId = roomId;
  w.docId = docId;
  w.manifestHash = hash;
  return w;
}
const ask = (
  w: World,
  proof: unknown,
  kind: "member" | "link" | "request" = "member",
  blob = BODY,
) => w.policy.check({ blob: { blobId: blob }, kind, proof, token: new Uint8Array(32).fill(5) });

describe("the chain-gated access policy", () => {
  it("lets a member of the current version in", async () => {
    const w = world();
    await expect(ask(w, { leaf: w.leaf })).resolves.toBeUndefined();
    await expect(ask(w, { leaf: w.leaf, epoch: 0, docId: w.docId })).resolves.toBeUndefined();
  });

  it("refuses a leaf that is not in the version's member list", async () => {
    const w = world();
    await expect(ask(w, { leaf: "ab".repeat(32) })).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("refuses a revoked leaf, from the next request on", async () => {
    const w = world();
    await ask(w, { leaf: w.leaf });
    w.chain.revoke(w.roomId, w.docId, w.leaf);
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({
      code: "FORBIDDEN",
      message: expect.stringContaining("revoked"),
    });
  });

  it("refuses a replaced version: the chain moved on to a later epoch", async () => {
    const w = world({ epoch: 0n });
    w.chain.setDocument(w.roomId, w.docId, {
      manifestHash: "9".repeat(64),
      epoch: 1n,
      formatVersion: 2,
      status: 1,
      anchoredAt: 2n,
      anchoredBlock: 2n,
      registeredAt: 1n,
      registeredBlock: 1n,
    });
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({
      code: "FORBIDDEN",
      message: expect.stringContaining("replaced"),
    });
  });

  it("refuses a proof that names another epoch than the current one", async () => {
    const w = world({ epoch: 0n });
    await expect(ask(w, { leaf: w.leaf, epoch: 1 })).rejects.toMatchObject({
      message: expect.stringContaining("replaced"),
    });
  });

  it("refuses a registration whose manifest is not the one the chain anchored", async () => {
    const w = world();
    w.chain.setDocument(w.roomId, w.docId, {
      manifestHash: "8".repeat(64),
      epoch: 0n,
      formatVersion: 2,
      status: 1,
      anchoredAt: 1n,
      anchoredBlock: 1n,
      registeredAt: 1n,
      registeredBlock: 1n,
    });
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("refuses a document the chain does not know, and a retired one", async () => {
    const unknown = world();
    unknown.chain.setDocument(unknown.roomId, unknown.docId, {
      manifestHash: "0".repeat(64),
      epoch: 0n,
      formatVersion: 0,
      status: 0,
      anchoredAt: 0n,
      anchoredBlock: 0n,
      registeredAt: 0n,
      registeredBlock: 0n,
    });
    await expect(ask(unknown, { leaf: unknown.leaf })).rejects.toMatchObject({ code: "FORBIDDEN" });
    const retired = world();
    retired.chain.setDocument(retired.roomId, retired.docId, {
      manifestHash: retired.manifestHash,
      epoch: 0n,
      formatVersion: 2,
      status: 2,
      anchoredAt: 1n,
      anchoredBlock: 1n,
      registeredAt: 1n,
      registeredBlock: 1n,
    });
    await expect(ask(retired, { leaf: retired.leaf })).rejects.toMatchObject({ code: "GONE" });
  });

  it("refuses while the room is paused or has moved to another contract, and serves again when unpaused", async () => {
    const w = world();
    w.chain.setFlags(w.roomId, 1 << 15);
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({
      message: expect.stringContaining("paused"),
    });
    w.chain.setFlags(w.roomId, 1 << 14);
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({
      message: expect.stringContaining("moved"),
    });
    w.chain.setFlags(w.roomId, 0);
    await expect(ask(w, { leaf: w.leaf })).resolves.toBeUndefined();
  });

  it("fails closed when the chain cannot be read: 503, never a grant", async () => {
    const w = world();
    w.down.chain = true;
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({ code: "UNAVAILABLE" });
    w.down.chain = false;
    await expect(ask(w, { leaf: w.leaf })).resolves.toBeUndefined();
  });

  it("fails closed when the envelope cannot be read", async () => {
    const w = world();
    w.down.storage = true;
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });

  it("refuses a blob that belongs to no anchored document, and a missing or malformed proof", async () => {
    const w = world();
    await expect(ask(w, { leaf: w.leaf }, "member", "z".repeat(26))).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    await expect(ask(w, undefined)).rejects.toMatchObject({ code: "FORBIDDEN" });
    for (const bad of [
      { leaf: "xyz" },
      { leaf: w.leaf, epoch: -1 },
      { leaf: w.leaf, docId: "no" },
      { leaf: w.leaf, extra: 1 },
      [w.leaf],
    ])
      await expect(ask(w, bad)).rejects.toMatchObject({
        code: expect.stringMatching(/BAD_REQUEST|FORBIDDEN/),
      });
  });

  it("does not look at a file request (an upload slot for a non-member)", async () => {
    const w = world();
    await expect(ask(w, undefined, "request", "q".repeat(26))).resolves.toBeUndefined();
  });

  it("reads the envelope once per version (the member list is kept)", async () => {
    const w = world();
    await ask(w, { leaf: w.leaf });
    await ask(w, { leaf: w.leaf });
    expect(w.reads).toBe(1);
  });

  it("only a doc named by the proof is considered, and a doc the blob is not part of cannot grant", async () => {
    const w = world();
    await expect(ask(w, { leaf: w.leaf, docId: "7".repeat(64) })).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
  });
});

describe("a link through the chain-gated policy", () => {
  const id = new Uint8Array(16).fill(3);
  const linkId = hex(id);

  it("lets a link in while it has not expired, and refuses it after, and without naming it", async () => {
    const w = world({ link: { id, expiresAt: BigInt(NOW + 100) } });
    await expect(ask(w, { leaf: w.leaf, linkId }, "link")).resolves.toBeUndefined();
    await expect(ask(w, { leaf: w.leaf }, "link")).rejects.toMatchObject({ code: "FORBIDDEN" });
    w.clock.advance(200);
    await expect(ask(w, { leaf: w.leaf, linkId }, "link")).rejects.toMatchObject({ code: "GONE" });
  });

  it("computes the link's leaf from the token the request presented, so another token with the same link id gets nowhere", async () => {
    const w = world({ link: { id, expiresAt: 0n } });
    await expect(
      w.policy.check({
        blob: { blobId: BODY },
        kind: "link",
        proof: { leaf: w.leaf, linkId },
        token: new Uint8Array(32).fill(6), // not the link's fetch token
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(
      w.policy.check({ blob: { blobId: BODY }, kind: "link", proof: { leaf: w.leaf, linkId } }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" }); // no token at all
  });

  it("refuses a link that was revoked (stop sharing)", async () => {
    const w = world({ link: { id, expiresAt: 0n } });
    await ask(w, { leaf: w.leaf, linkId }, "link");
    w.chain.revoke(w.roomId, w.docId, w.leaf);
    await expect(ask(w, { leaf: w.leaf, linkId }, "link")).rejects.toMatchObject({
      message: expect.stringContaining("revoked"),
    });
  });

  it("refuses a link id that is not one of the document's", async () => {
    const w = world({ link: { id, expiresAt: 0n } });
    await expect(ask(w, { leaf: w.leaf, linkId: "4".repeat(32) }, "link")).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
  });
});

describe("configuration of the policy", () => {
  const env = {
    LIRO_PROFILE: "dev",
    PUBLIC_BASE_URL: "http://localhost:8787",
    ALLOWED_ORIGINS: "https://app.example.eu",
  };
  const chain = {
    CHAIN_RPC_URLS: "https://rpc.example",
    ROOMS_ADDRESS: `0x${"11".repeat(20)}`,
    CHAIN_ID: "9800",
    ROOMS_CODE_HASHES: `0x${"ab".repeat(32)}`,
  };
  it("is the chain's when a chain is configured, the verifier's otherwise, and cannot be chain-gated without a chain", () => {
    expect(parseConfig({ ...env, ...chain }).accessPolicy).toBe("chain");
    expect(parseConfig(env).accessPolicy).toBe("verifier");
    expect(() => parseConfig({ ...env, ACCESS_POLICY: "chain" })).toThrow(/needs the chain/);
    expect(() => parseConfig({ ...env, ACCESS_POLICY: "other" })).toThrow(/ACCESS_POLICY/);
  });
  it("refuses the verifier-only policy in production when a chain is configured", () => {
    expect(() =>
      parseConfig({ ...env, ...chain, LIRO_PROFILE: "production", ACCESS_POLICY: "verifier" }),
    ).toThrow();
  });
});
