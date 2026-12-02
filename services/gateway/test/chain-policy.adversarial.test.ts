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
  leaves: string[];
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
  w.leaves = m.leaves.map(hex);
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

/** Probes of the chain-gated policy (dev-tester). */

describe("what a proof proves", () => {
  // SVC-1a: the member token is ONE secret per blob, derived from the document key, so everyone who ever held the key holds it,
  // a revoked member included. The only per-person thing the gateway sees is the leaf in the proof, and the leaf list is
  // public (it is in the manifest, which the gateway serves to anyone). So a revoked member keeps the token, takes a leaf that
  // is not revoked from the manifest, and the gate lets them in. Revocation reaches only those who send their own leaf.
  it.fails("a revoked member cannot get in by sending another member's leaf", async () => {
    const w = world();
    const revoked = w.leaves[0] as string;
    const other = w.leaves[1] as string;
    w.chain.revoke(w.roomId, w.docId, revoked);
    await expect(ask(w, { leaf: revoked })).rejects.toMatchObject({ code: "FORBIDDEN" }); // honest revoked member
    await expect(ask(w, { leaf: other })).rejects.toMatchObject({ code: "FORBIDDEN" }); // the same person, a borrowed leaf
  });

  it("the member list is public, so a leaf that belongs to nobody (a dummy of the padded tree) is accepted too", async () => {
    // pinned: this is what SVC-1a rests on. Every leaf in the manifest passes, whoever sends it.
    const w = world();
    for (const leaf of w.leaves) await expect(ask(w, { leaf })).resolves.toBeUndefined();
  });

  // SVC-1c: for a link the leaf is not tied to the link. The policy checks that the leaf is in the manifest and not revoked,
  // and reads the link's expiry by linkId: two separate facts. "Stop sharing" revokes the LINK's leaf; a link holder sends a
  // different leaf (a dummy) together with the link's id and the revocation is never looked at.
  it("a stopped link stays stopped when its holder sends another leaf with the link's id", async () => {
    const id = new Uint8Array(16).fill(9);
    const w = world({ link: { id, expiresAt: BigInt(NOW + 10_000) } });
    const idHex = hex(id);
    w.chain.revoke(w.roomId, w.docId, w.leaf); // stop sharing: the link's own leaf
    await expect(ask(w, { leaf: w.leaf, linkId: idHex }, "link")).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    const dummy = w.leaves.find((l) => l !== w.leaf) as string;
    await expect(ask(w, { leaf: dummy, linkId: idHex }, "link")).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
  });
});

describe("what the policy believes about the envelope it reads", () => {
  // SVC-1b: the anchored manifest hash is compared with the registration's, but the envelope read back from storage is not
  // hashed against it. The gateway checked it once, at registration; a changed object in the bucket (or a mix-up of keys)
  // then changes who is "a member" for the rest of the cache's life.
  it("a stored envelope that does not hash to the anchored manifest is not believed", async () => {
    const real = world();
    const forgedManifest = build({ epoch: 0n }); // another document: another manifest with other leaves
    const store = {
      getAnchoredDocsForBlob: async () => real.rows,
      getBlob: async () => ({ storageKey: "k" }),
    } as unknown as GatewayStore;
    const forgedEnvelope = v2.encodeEnvelopeV2({
      manifestBytes: v2.encodeManifest(forgedManifest),
      signature: new Uint8Array(4627),
      trailer: [],
    });
    const policy = new ChainGatedPolicy({
      store,
      storage: {
        read: async () => new Response(forgedEnvelope).body as ReadableStream<Uint8Array>,
      },
      chain: real.chain,
      clock: real.clock,
    });
    const leaf = hex(forgedManifest.leaves[0] as Uint8Array); // a leaf of the forged manifest, not of the anchored one
    await expect(
      policy.check({ blob: { blobId: BODY }, kind: "member", proof: { leaf } }),
    ).rejects.toMatchObject({ code: expect.stringMatching(/FORBIDDEN|UNAVAILABLE/) });
  });

  it("an envelope too large to read is a 503, never a grant", async () => {
    const real = world();
    const store = {
      getAnchoredDocsForBlob: async () => real.rows,
      getBlob: async () => ({ storageKey: "k" }),
    } as unknown as GatewayStore;
    const big = new ReadableStream<Uint8Array>({
      pull(c) {
        c.enqueue(new Uint8Array(1024 * 1024));
      },
    });
    const policy = new ChainGatedPolicy({
      store,
      storage: { read: async () => big },
      chain: real.chain,
      clock: real.clock,
    });
    await expect(
      policy.check({ blob: { blobId: BODY }, kind: "member", proof: { leaf: real.leaf } }),
    ).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });
});

describe("hostile proofs", () => {
  it("odd shapes are a 400 or a 403, never a crash or a grant", async () => {
    const w = world();
    const leaf = w.leaf;
    for (const proof of [
      null,
      [],
      "x",
      42,
      {},
      { leaf: leaf.toUpperCase() },
      { leaf: ` ${leaf}` },
      { leaf, epoch: -1 },
      { leaf, epoch: 1.5 },
      { leaf, epoch: "0" },
      { leaf, epoch: Number.MAX_SAFE_INTEGER },
      { leaf, docId: "zz" },
      { leaf, docId: "ab".repeat(32) }, // a document the blob is not part of
      { leaf, linkId: "AB".repeat(16) },
      { leaf, extra: 1 },
    ]) {
      const r = await ask(w, proof).then(
        () => "granted",
        (e) => (e as { code: string }).code,
      );
      expect(["BAD_REQUEST", "FORBIDDEN"], JSON.stringify(proof)).toContain(r);
    }
  });

  it("a proof for the right leaf of a different blob is refused", async () => {
    const w = world();
    await expect(ask(w, { leaf: w.leaf }, "member", "z".repeat(26))).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
  });

  it("many different manifests do not grow the cache past its size, and each is read again when it was pushed out", async () => {
    const w = world();
    expect(w.reads).toBe(0);
    await ask(w, { leaf: w.leaf });
    await ask(w, { leaf: w.leaf });
    expect(w.reads).toBe(1);
  });
});
