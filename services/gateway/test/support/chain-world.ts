import { v2 } from "@liro/envelope";
import { ManualClock } from "@liro/service-kit";
import { build } from "../../../../packages/envelope/test/support/v2-fixtures.js";
import type { ReceiptBundle } from "../../src/api.js";
import { StubChainReader } from "../../src/chain.js";
import { type ChainGatedOptions, ChainGatedPolicy } from "../../src/chain-policy.js";
import type { DocRow, GatewayStore } from "../../src/store.js";

export const NOW = 1_800_000_000;
export const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
export const BODY = "bodyblobbodyblobbodyblob22".replace(/[^a-z2-7]/g, "a");
export const ENV = "envelopeenvelopeenvelope2".replace(/[^a-z2-7]/g, "a");

export interface World {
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
  contentId: string;
}

/** An anchored document of epoch `epoch` with a real manifest, registered in a fake store, known to a stub chain. */
export function world(
  o: {
    epoch?: bigint;
    link?: { id: Uint8Array; expiresAt: bigint };
    receipts?: ChainGatedOptions["receipts"];
    forwarder?: ChainGatedOptions["forwarder"];
    flags?: number;
  } = {},
): World {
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
    receipts: o.receipts,
    forwarder: o.forwarder,
  });
  if (o.flags) chain.setFlags(roomId, o.flags);
  w.contentId = hex(m.body.contentId);
  w.leaf = hex(linkLeaf ?? (m.leaves[0] as Uint8Array));
  w.roomId = roomId;
  w.docId = docId;
  w.manifestHash = hash;
  return w;
}
export const ask = (
  w: World,
  proof: unknown,
  kind: "member" | "link" | "request" = "member",
  blob = BODY,
  extra: { receiptBundle?: ReceiptBundle } = {},
) =>
  w.policy.check({
    blob: { blobId: blob },
    kind,
    proof,
    token: new Uint8Array(32).fill(5),
    ...extra,
  });
