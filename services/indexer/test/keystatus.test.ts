import { liroKeyStatusAbi } from "@liro/abi";
import { ManualClock } from "@liro/service-kit";
import { encodeAbiParameters, encodeEventTopics } from "viem";
import { describe, expect, it } from "vitest";
import { createIndexerApp } from "../src/app.js";
import { parseIndexerConfig } from "../src/config.js";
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

describe("key-status events", () => {
  it("raises and rotations are stored in chain order and the watermark is the highest raise", async () => {
    const logs = [
      raised(A, 100n, 51),
      rotation(A, 7, 52),
      raised(A, 250n, 53),
      raised(B, 90n, 53, 1),
    ];
    const { store, ing } = make(logs);
    expect((await ing.step()).events).toBe(4);
    expect(store.ksWatermark(A.slice(2)).t).toBe(250);
    expect(store.ksWatermark(B.slice(2)).t).toBe(90);
    const rot = store.ksEvents(A.slice(2), "rotation", { block: 0, logIndex: 0 }, 10);
    expect(rot).toHaveLength(1);
    expect(rot[0]?.fingerprint).toBe(hash(7).slice(2));
    expect(rot[0]?.certHash).toBe(hash(8).slice(2));
  });

  it("a second pass over the same chain stores nothing new and moves on", async () => {
    const logs = [raised(A, 100n, 51), rotation(A, 7, 52)];
    const { store, ing, src } = make(logs);
    await ing.step();
    src.latest = 80;
    expect((await ing.step()).events).toBe(0);
    expect(store.getMeta("ks_cursor")).toBe("80");
  });

  it("an event the contract does not declare stops ingestion", async () => {
    const odd: ChainLog = { ...raised(A, 1n, 51), topics: [hash(99), hash(1)] };
    const { store, ing } = make([odd]);
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusFoldError);
    expect(store.getMeta("ks_cursor")).toBeUndefined();
  });

  it("a log with the right topic but a body that does not decode is refused", async () => {
    const bad: ChainLog = { ...raised(A, 1n, 51), data: "0x1234" };
    const { ing } = make([bad]);
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusFoldError);
  });

  it("a raise that does not raise the watermark cannot have come from the contract", async () => {
    const logs = [raised(A, 100n, 51), raised(A, 100n, 52)];
    const { store, ing } = make(logs);
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusFoldError);
    expect(store.ksAccounts()).toEqual([]);
  });
});

describe("a node that does not tell the whole truth", () => {
  it("an altered watermark is refused before anything is stored", async () => {
    const real = [raised(A, 100n, 51)];
    const store = new IndexerStore(":memory:");
    const src = source([raised(A, 999n, 51)], 60); // the node says 999
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      state: stateOf(real),
      startBlock: START,
    });
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusVerificationError);
    expect(store.ksAccounts()).toEqual([]);
    expect(store.getMeta("ks_cursor")).toBeUndefined();
    expect(src.penalised).toBe(1);
  });

  it("a range a node left empty is refused when the account has a raise in it, and the cursor stays", async () => {
    const first = raised(A, 100n, 51);
    const second = raised(A, 300n, 55);
    const all = [first, second];
    const store = new IndexerStore(":memory:");
    const src = source(all, 53);
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      state: stateOf(all),
      startBlock: START,
      span: 5,
    });
    await ing.step();
    expect(store.ksWatermark(A.slice(2)).t).toBe(100);
    src.logs = [first]; // a node that hides the second raise
    src.latest = 60;
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusVerificationError);
    expect(Number(store.getMeta("ks_cursor"))).toBeLessThan(55);
    src.logs = all; // honest again
    await ing.step();
    expect(store.ksWatermark(A.slice(2)).t).toBe(300);
  });

  it("an altered watermark is repaired by the next honest answer", async () => {
    const real = [raised(A, 100n, 51)];
    const store = new IndexerStore(":memory:");
    const src = source([raised(A, 999n, 51)], 60);
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      state: stateOf(real),
      startBlock: START,
    });
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusVerificationError);
    src.logs = real;
    expect((await ing.step()).events).toBe(1);
    expect(store.ksWatermark(A.slice(2)).t).toBe(100);
  });

  // The honest limit, stated as a test: a raise that a later raise replaced can be left out without any state to show it,
  // so the stored RAISE HISTORY may be incomplete while the watermark (which is what a client uses) is right.
  it("a superseded raise that a node left out leaves the watermark right but the history short", async () => {
    const first = raised(A, 100n, 51);
    const second = raised(A, 300n, 56);
    const all = [first, second];
    const store = new IndexerStore(":memory:");
    const src = source(all, 60);
    src.getLogs = async (from, to) =>
      all.filter((l) => l.block >= from && l.block <= to && l !== first);
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      state: stateOf(all),
      startBlock: START,
      span: 5,
    });
    await ing.step();
    expect(store.ksWatermark(A.slice(2)).t).toBe(300);
    expect(store.ksEvents(A.slice(2), "raised", { block: 0, logIndex: 0 }, 10)).toHaveLength(1);
  });

  it("a re-read of a block that now holds a different event stops ingestion", async () => {
    const logs = [raised(A, 100n, 58)];
    const { store, ing, src } = make(logs, 60);
    await ing.step();
    src.logs = [{ ...logs[0], txHash: hash(7777) } as ChainLog];
    src.latest = 61;
    await expect(ing.step()).rejects.toBeInstanceOf(HistoryChangedError);
    expect(store.ksWatermark(A.slice(2)).t).toBe(100);
  });

  it("another endpoint that returns different logs for a range stops it, rotations included", async () => {
    const logs = [raised(A, 100n, 51), rotation(A, 7, 52)];
    const { store, src } = make(logs);
    const witness = source([logs[0] as ChainLog], 60); // leaves the rotation out
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      state: stateOf(logs),
      witnesses: [witness],
      startBlock: START,
    });
    await expect(ing.step()).rejects.toMatchObject({
      name: "KeyStatusVerificationError",
      reason: "witness",
    });
    expect(store.ksAccounts()).toEqual([]);
    expect(src.penalised).toBe(1);
  });

  it("agreeing endpoints are accepted; an endpoint that cannot answer is not trusted either", async () => {
    const logs = [raised(A, 100n, 51), rotation(A, 7, 52)];
    const a = make(logs);
    const ok = new KeyStatusIngestor({
      store: a.store,
      source: a.src,
      state: stateOf(logs),
      witnesses: [source(logs, 60)],
      startBlock: START,
    });
    expect((await ok.step()).events).toBe(2);
    const b = make(logs);
    const down = source(logs, 60);
    down.getLogs = async () => {
      throw new Error("down");
    };
    const ing = new KeyStatusIngestor({
      store: b.store,
      source: b.src,
      witnesses: [down],
      startBlock: START,
    });
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusVerificationError);
    expect(b.store.ksAccounts()).toEqual([]);
  });

  it("the contract cannot be asked: nothing is stored and the range is read again later", async () => {
    const logs = [raised(A, 100n, 51)];
    const store = new IndexerStore(":memory:");
    const src = source(logs, 60);
    let down = true;
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      state: {
        async cardsNotBefore(a, b) {
          if (down) throw new Error("rpc down");
          return stateOf(logs).cardsNotBefore(a, b);
        },
      },
      startBlock: START,
    });
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusVerificationError);
    expect(store.ksAccounts()).toEqual([]);
    down = false;
    expect((await ing.step()).events).toBe(1);
  });
});

describe("witnesses and batching", () => {
  it("a witness that is the same node as the first answer is skipped and the range counts as unwitnessed", async () => {
    const logs = [raised(A, 100n, 51), rotation(A, 7, 52)];
    const { store, src } = make(logs);
    const same = source([logs[0] as ChainLog], 60); // would disagree, if it were consulted
    src.endpointId = () => "node-1";
    same.endpointId = () => "node-1";
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      state: stateOf(logs),
      witnesses: [same],
      startBlock: START,
    });
    expect((await ing.step()).events).toBe(2);
    expect(ing.status().unwitnessedRanges).toBe(1);
  });

  it("a different node is consulted", async () => {
    const logs = [raised(A, 100n, 51), rotation(A, 7, 52)];
    const { store, src } = make(logs);
    const other = source([logs[0] as ChainLog], 60);
    src.endpointId = () => "node-1";
    other.endpointId = () => "node-2";
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      witnesses: [other],
      startBlock: START,
    });
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusVerificationError);
  });

  it("the stored accounts are read in batches when the state source can", async () => {
    const accounts = Array.from(
      { length: 300 },
      (_, i) => `0x${(i + 1).toString(16).padStart(40, "0")}` as `0x${string}`,
    );
    const logs = accounts.map((a, i) => raised(a, 10n, 51 + Math.floor(i / 100), i % 100));
    const store = new IndexerStore(":memory:");
    const calls: number[] = [];
    const base = stateOf(logs);
    const ing = new KeyStatusIngestor({
      store,
      source: source(logs, 60),
      state: {
        cardsNotBefore: base.cardsNotBefore,
        async cardsNotBeforeMany(a, b) {
          calls.push(a.length);
          return Promise.all(a.map((x) => base.cardsNotBefore(x, b)));
        },
      },
      startBlock: START,
      span: 100,
    });
    await ing.step();
    expect(store.ksAccounts()).toHaveLength(300);
    expect(Math.max(...calls)).toBeLessThanOrEqual(256);
    expect(calls.length).toBeLessThanOrEqual(3);
  });

  it("a node that answers a log outside the asked range is refused and nothing is stored", async () => {
    const stray = rotation(A, 9, 70);
    const src = source([], 60);
    src.getLogs = async () => [stray];
    const store = new IndexerStore(":memory:");
    const ing = new KeyStatusIngestor({ store, source: src, startBlock: START });
    await expect(ing.step()).rejects.toBeInstanceOf(KeyStatusVerificationError);
    expect(store.getMeta("ks_cursor")).toBeUndefined();
    expect(src.penalised).toBe(1);
  });
});

describe("the routes", () => {
  const app = async () => {
    const logs = [
      raised(A, 100n, 51),
      rotation(A, 7, 52),
      rotation(A, 9, 52, 1),
      raised(A, 250n, 53),
    ];
    const { store, ing } = make(logs);
    await ing.step();
    return createIndexerApp({
      store,
      status: () => ({
        cursor: 60,
        latest: 60,
        lagBlocks: 0,
        suspectRooms: [],
        lastError: null,
        verifyErrors: 0,
        getLogsErrors: 0,
      }),
      keyStatus: { status: () => ing.status() },
      maxLagBlocks: 100,
      trustedCidrs: [],
      perClientPerMinute: 1000,
      clock: new ManualClock(1_800_000_000),
      peerAddress: () => "203.0.113.5",
    });
  };
  const get = async (a: Awaited<ReturnType<typeof app>>, path: string) => {
    const r = await a.request(path);
    return { status: r.status, body: (await r.json()) as Record<string, unknown> };
  };

  it("answers the watermark and the rotations, and accepts any address case", async () => {
    const a = await app();
    const w = await get(a, `/v1/keystatus/${A.toUpperCase().replace("0X", "0x")}`);
    expect(w.status).toBe(200);
    expect(w.body).toMatchObject({ account: A, cardsNotBefore: 250, block: 53 });
    const r = await get(a, `/v1/keystatus/${A}/rotations`);
    expect((r.body.rotations as unknown[]).length).toBe(2);
    const later = await get(a, `/v1/keystatus/${A}/rotations?afterBlock=52&afterIndex=0`);
    expect((later.body.rotations as unknown[]).length).toBe(1);
    const wholeBlock = await get(a, `/v1/keystatus/${A}/rotations?afterBlock=52`);
    expect((wholeBlock.body.rotations as unknown[]).length).toBe(0);
    const unknown = await get(a, `/v1/keystatus/${B}`);
    expect(unknown.body).toMatchObject({ cardsNotBefore: 0 });
  });

  it("refuses a malformed account, and answers 404 when the stream is not followed", async () => {
    const a = await app();
    expect((await get(a, "/v1/keystatus/0x12")).status).toBe(400);
    const store = new IndexerStore(":memory:");
    const bare = createIndexerApp({
      store,
      status: () => ({
        cursor: 0,
        latest: 0,
        lagBlocks: 0,
        suspectRooms: [],
        lastError: null,
        verifyErrors: 0,
        getLogsErrors: 0,
      }),
      maxLagBlocks: 100,
      trustedCidrs: [],
      perClientPerMinute: 1000,
      clock: new ManualClock(1_800_000_000),
      peerAddress: () => "203.0.113.5",
    });
    expect((await get(bare, `/v1/keystatus/${A}`)).status).toBe(404);
  });
});

describe("configuration", () => {
  const base = {
    CHAIN_RPC_URLS: "https://rpc.example",
    ROOMS_ADDRESS: A,
    CHAIN_ID: "9800",
    ROOMS_CODE_HASHES: `0x${"a".repeat(64)}`,
    START_BLOCK: "10",
  };
  it("is off unless an address is given, and then wants a start block", () => {
    expect(parseIndexerConfig(base).keyStatus).toBeNull();
    expect(() => parseIndexerConfig({ ...base, KEYSTATUS_ADDRESS: B })).toThrow(
      /KEYSTATUS_START_BLOCK/,
    );
    expect(() =>
      parseIndexerConfig({ ...base, KEYSTATUS_ADDRESS: "0x12", KEYSTATUS_START_BLOCK: "1" }),
    ).toThrow(/KEYSTATUS_ADDRESS/);
    expect(
      parseIndexerConfig({ ...base, KEYSTATUS_ADDRESS: B, KEYSTATUS_START_BLOCK: "12" }).keyStatus,
    ).toEqual({
      address: B,
      codeHashes: undefined,
      startBlock: 12,
    });
  });
});

describe("unwitnessed ranges are counted over the last day", () => {
  it("a configured witness that is the same node counts, and the count fades after a day; no witness configured: nothing to warn about", async () => {
    const logs = [raised(A, 100n, 51)];
    const clock = new ManualClock(1_800_000_000);
    const store = new IndexerStore(":memory:");
    const src = source(logs, 60);
    src.endpointId = () => "n1";
    const same = source(logs, 60);
    same.endpointId = () => "n1";
    const ing = new KeyStatusIngestor({
      store,
      source: src,
      state: stateOf(logs),
      witnesses: [same],
      startBlock: START,
      clock,
    });
    await ing.step();
    expect(ing.status().unwitnessedRanges).toBe(1);
    clock.advance(86_401);
    expect(ing.status().unwitnessedRanges).toBe(0);
    const alone = make(logs);
    await alone.ing.step();
    expect(alone.ing.status().unwitnessedRanges).toBe(0);
  });
});
