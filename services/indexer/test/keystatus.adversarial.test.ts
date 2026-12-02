import { liroKeyStatusAbi } from "@liro/abi";
import { encodeAbiParameters, encodeEventTopics } from "viem";
import { describe, expect, it } from "vitest";
import { type ChainLog, HistoryChangedError, type LogSource } from "../src/ingest.js";
import {
  decodeKeyStatusLog,
  KeyStatusFoldError,
  KeyStatusIngestor,
  KeyStatusVerificationError,
} from "../src/keystatus.js";
import { IndexerStore } from "../src/store.js";

const A = "0x1111111111111111111111111111111111111111" as const;
const B = "0x2222222222222222222222222222222222222222" as const;
const hash = (n: number) => `0x${n.toString(16).padStart(64, "0")}` as `0x${string}`;
const START = 50;

let counter = 0;
const raised = (account: `0x${string}`, t: bigint, block: number, logIndex = 0): ChainLog => ({
  block,
  blockHash: hash(block),
  logIndex,
  txHash: hash(1000 + counter++),
  topics: encodeEventTopics({
    abi: liroKeyStatusAbi,
    eventName: "CardsNotBeforeRaised",
    args: { account },
  }) as `0x${string}`[],
  data: encodeAbiParameters([{ type: "uint64" }], [t]),
});
const rotation = (account: `0x${string}`, fp: number, block: number, logIndex = 0): ChainLog => ({
  block,
  blockHash: hash(block),
  logIndex,
  txHash: hash(2000 + counter++),
  topics: encodeEventTopics({
    abi: liroKeyStatusAbi,
    eventName: "RotationRecorded",
    args: { account },
  }) as `0x${string}`[],
  data: encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }], [hash(fp), hash(fp + 1)]),
});

function source(all: ChainLog[], latest: number) {
  const s: LogSource & { logs: ChainLog[]; latest: number; penalised: number } = {
    logs: all,
    latest,
    penalised: 0,
    async latestBlock() {
      return s.latest;
    },
    async blockHash(b) {
      return hash(b);
    },
    async getLogs(from, to) {
      return s.logs.filter((l) => l.block >= from && l.block <= to);
    },
    penalize() {
      s.penalised++;
    },
  };
  return s;
}
/** The contract's watermark at a block, from a list of raises. */
const stateOf = (all: ChainLog[]) => ({
  async cardsNotBefore(account: string, block: bigint) {
    let t = 0n;
    for (const l of all) {
      if (BigInt(l.block) > block) continue;
      const d = decodeKeyStatusLog(l);
      if (d.kind === "raised" && `0x${d.account}` === account.toLowerCase())
        t = BigInt(d.t as number);
    }
    return t;
  },
});
const make = (
  all: ChainLog[],
  latest = 60,
  extra: Partial<ConstructorParameters<typeof KeyStatusIngestor>[0]> = {},
) => {
  const store = new IndexerStore(":memory:");
  const src = source(all, latest);
  const ing = new KeyStatusIngestor({
    store,
    source: src,
    state: stateOf(all),
    startBlock: START,
    ...extra,
  });
  return { store, src, ing };
};

/** Probes of the key-status ingestor by dev-tester: a node that hides a whole range, and logs outside the range asked for. */
describe("key-status ingestor: recovery after a node lied", () => {
  // KS-1: a node that returns NOTHING for a range with a raise in it: the range has no event, so no check runs, and the
  // cursor moves on. Once the re-read window has passed, honest answers can never bring the raise back, and the next event
  // of any account makes the all-accounts check fail for ever. (The rooms indexer repairs this case with a one-off rewind.)
  // Fixed (KS-1): a range with no event is checked against the contract too once accounts are stored, so a node that hides
  // a range is refused at once (nothing stored, cursor kept) and honest answers repair it.
  it("an indexer whose node hid a whole range refuses it and recovers once honest answers come", async () => {
    const first = raised(A, 100n, 51);
    const hidden = raised(A, 300n, 55);
    const later = raised(B, 90n, 90);
    const all = [first, hidden, later];
    const store = new IndexerStore(":memory:");
    const src = source(all, 80);
    src.getLogs = async (from, to) =>
      all.filter((l) => l.block >= from && l.block <= to && l !== hidden);
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      state: stateOf(all),
      startBlock: START,
      span: 5,
    });
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusVerificationError);
    expect(store.ksWatermark(A.slice(2)).t).toBe(100);
    expect(Number(store.getMeta("ks_cursor"))).toBeLessThan(55);
    // honest from now on; the chain moves on and another account raises
    src.getLogs = async (from, to) => all.filter((l) => l.block >= from && l.block <= to);
    src.latest = 95;
    await expect(ing.step()).resolves.toBeDefined();
    expect(store.ksWatermark(A.slice(2)).t).toBe(300);
    expect(store.ksWatermark(B.slice(2)).t).toBe(90);
  });

  // The stall of KS-1 cannot happen any more, but a store damaged some other way is still named by the audit.
  it("the audit names an account whose stored watermark is not the contract's", async () => {
    const first = raised(A, 100n, 51);
    const hidden = raised(A, 300n, 55);
    const all = [first, hidden];
    const store = new IndexerStore(":memory:");
    const ing = new KeyStatusIngestor({
      store,
      source: source([first], 80),
      state: stateOf(all),
      startBlock: START,
      span: 5,
    });
    await ing.step().catch(() => undefined);
    store.setMeta("ks_cursor", "80"); // a store that claims to be further than what it holds
    expect((await ing.audit()).suspect).toEqual([A.slice(2)]);
  });

  // KS-2: the ingestor never checks that a log lies inside the range it asked for. A node can plant a rotation record at a
  // block that has not happened yet; with no state behind a rotation it stays, and when the chain reaches that block with
  // a real event at the same position, every later pass stops on "block differs from what was stored".
  it("a log outside the requested range is not stored", async () => {
    const planted = rotation(A, 9, 70);
    const store = new IndexerStore(":memory:");
    const src = source([planted], 60);
    src.getLogs = async () => [planted]; // asked for 50..60, answers with block 70
    const ing = new KeyStatusIngestor({ store, source: src, startBlock: START });
    await ing.step().catch(() => undefined);
    expect(store.ksEvents(A.slice(2), "rotation", { block: 0, logIndex: 0 }, 10)).toEqual([]);
  });

  it("a planted future record does not stop ingestion when the chain reaches that block", async () => {
    const planted = rotation(A, 9, 70);
    const real = rotation(B, 5, 70); // the real event at the very same position
    const store = new IndexerStore(":memory:");
    const src = source([planted], 60);
    src.getLogs = async () => [planted];
    const ing = new KeyStatusIngestor({ store, source: src, startBlock: START });
    await ing.step().catch(() => undefined);
    const honest = source([real], 80);
    const ing2 = new KeyStatusIngestor({ store, source: honest, startBlock: START });
    await expect(ing2.step()).resolves.toBeDefined();
  });

  it("a real raise from a block that has not happened yet cannot be smuggled into an earlier range", async () => {
    const early = raised(A, 100n, 51);
    const future = raised(A, 300n, 70);
    const store = new IndexerStore(":memory:");
    const src = source([early, future], 60);
    src.getLogs = async () => [early, future];
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      state: stateOf([early, future]),
      startBlock: START,
    });
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusVerificationError);
    expect(store.ksAccounts()).toEqual([]);
  });

  it("the same log twice in one answer stores nothing", async () => {
    const r = rotation(A, 3, 52);
    const store = new IndexerStore(":memory:");
    const src = source([r], 60);
    src.getLogs = async () => [r, r];
    const ing = new KeyStatusIngestor({ store, source: src, startBlock: START });
    await expect(ing.step()).rejects.toBeDefined();
    expect(store.getMeta("ks_cursor")).toBeUndefined();
    expect(store.ksEvents(A.slice(2), "rotation", { block: 0, logIndex: 0 }, 10)).toEqual([]);
  });

  it("a raise whose watermark exceeds what the contract allows to be stored is refused", async () => {
    const huge = raised(A, 2n ** 60n, 52);
    const store = new IndexerStore(":memory:");
    const ing = new KeyStatusIngestor({ store, source: source([huge], 60), startBlock: START });
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusFoldError);
    expect(store.ksAccounts()).toEqual([]);
  });

  it("a topic with dirty high bytes still names the account in its low 20 bytes, and an account the chain does not know is refused", async () => {
    const r = raised(A, 100n, 52);
    const dirty: ChainLog = {
      ...r,
      topics: [r.topics[0] as `0x${string}`, `0x${"ab".repeat(12)}${A.slice(2)}`],
    };
    const store = new IndexerStore(":memory:");
    const ing = new KeyStatusIngestor({
      store,
      source: source([dirty], 60),
      state: stateOf([r]),
      startBlock: START,
    });
    // either refused outright or filed under the real account: never under a different one
    const out = await ing.step().then(
      () => "stored",
      () => "refused",
    );
    expect(store.ksAccounts().filter((a) => a !== A.slice(2))).toEqual([]);
    expect(["stored", "refused"]).toContain(out);
  });
});

describe("key-status ingestor: second views and idle polls", () => {
  // KS-5: the witness's endpoint is read BEFORE it answers. A witness whose preferred node is down moves to another one
  // while it fetches, and that may be the very node the first answer came from: compared as if independent.
  it.fails("a witness that fails over onto the primary's node while fetching does not count as a second view", async () => {
    const logs = [raised(A, 100n, 51)];
    const store = new IndexerStore(":memory:");
    const src = source(logs, 60);
    src.endpointId = () => "node-1";
    const witness = source(logs, 60);
    let id = "node-2";
    witness.endpointId = () => id;
    const inner = witness.getLogs;
    witness.getLogs = async (from, to) => {
      id = "node-1"; // node-2 did not answer: the source moved on to node-1
      return inner(from, to);
    };
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      state: stateOf(logs),
      witnesses: [witness],
      startBlock: START,
    });
    await ing.step();
    expect(ing.status().unwitnessedRanges).toBe(1);
  });

  // KS-4: every poll re-reads the last 12 blocks and, since f1204b7, asks the contract for EVERY stored account again,
  // even when nothing is new: one call per 256 accounts per poll, for ever.
  it.fails("a poll that finds nothing new does not ask the contract about every account again", async () => {
    const logs = [raised(A, 100n, 51), raised(B, 90n, 52)];
    const store = new IndexerStore(":memory:");
    let asks = 0;
    const real = stateOf(logs);
    const ing = new KeyStatusIngestor({
      store,
      source: source(logs, 60),
      state: {
        cardsNotBefore: async (a, b) => {
          asks++;
          return real.cardsNotBefore(a, b);
        },
      },
      startBlock: START,
    });
    await ing.step();
    asks = 0;
    await ing.step(); // the same chain, nothing new
    expect(asks).toBe(0);
  });
});
