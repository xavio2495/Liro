import { ApiError, type ClientId, ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import {
  type AnchorOp,
  AnchorService,
  AnchorStore,
  AnchorSubmitError,
  type AnchorTxPort,
  batchCalldataBytes,
} from "../src/anchor.js";

const T0 = 1_800_000_000;
const client = (k = "c1"): ClientId => ({ key: k, aggregate: k }) as ClientId;
const hex = (c: string) => c.repeat(64);
const opOf = (n: number): AnchorOp => ({
  roomId: hex("a"),
  docId: n.toString(16).padStart(64, "0"),
  epoch: "0",
  manifestHash: hex("b"),
  prevManifestHash: "0".repeat(64),
  formatVersion: 2,
  memberRoot: hex("c"),
});

class FakeTx implements AnchorTxPort {
  sent: AnchorOp[][] = [];
  anchored = new Set<string>();
  /** doc ids that make any batch containing them revert */
  poison = new Set<string>();
  fail: AnchorSubmitError | null = null;
  maxOps = Infinity;
  async submit(ops: AnchorOp[]) {
    this.sent.push(ops);
    if (this.fail) throw this.fail;
    if (ops.length > this.maxOps) throw new AnchorSubmitError("too_large", "body too big");
    if (ops.some((o) => this.poison.has(o.docId)))
      throw new AnchorSubmitError("revert", "reverted");
    for (const o of ops) this.anchored.add(o.docId);
    return { txHash: `T${this.sent.length}`, block: 100 + this.sent.length };
  }
  async isAnchored(op: AnchorOp) {
    return this.anchored.has(op.docId);
  }
}

function mk(settings = {}) {
  const clock = new ManualClock(T0);
  const tx = new FakeTx();
  const store = new AnchorStore(":memory:");
  const included: string[] = [];
  const svc = new AnchorService({
    store,
    tx,
    clock,
    settings,
    check: {
      async check(body) {
        const b = body as { n?: number; deny?: boolean };
        if (b.deny) throw new ApiError("FORBIDDEN", "not an uploader");
        return opOf(b.n ?? 0);
      },
    },
    onIncluded: (r) => included.push(r.id),
  });
  return { svc, tx, clock, store, included };
}

describe("anchor queue", () => {
  it("queues, then sends one op as one transaction and reports it included", async () => {
    const { svc, tx, included } = mk();
    const q = await svc.enqueue({ n: 1 }, client());
    expect(q.state).toBe("queued");
    expect(await svc.drain()).toEqual({ included: 1, failed: 0, retried: 0 });
    expect(tx.sent).toHaveLength(1);
    expect(svc.status(q.id)).toMatchObject({ state: "included", txHash: "T1", block: 101 });
    expect(included).toEqual([q.id]);
  });

  it("is idempotent: the same op returns the same id and is sent once", async () => {
    const { svc, tx } = mk();
    const a = await svc.enqueue({ n: 1 }, client());
    const b = await svc.enqueue({ n: 1 }, client());
    expect(b.id).toBe(a.id);
    await svc.drain();
    const c = await svc.enqueue({ n: 1 }, client());
    expect(c).toMatchObject({ id: a.id, state: "included" });
    expect(tx.sent.flat()).toHaveLength(1);
  });

  it("a refused check queues nothing", async () => {
    const { svc, store } = mk();
    await expect(svc.enqueue({ deny: true }, client())).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    expect(store.queuedCount()).toBe(0);
  });

  it("batches by count and by calldata bytes", async () => {
    const { svc, tx } = mk({ maxBatch: 3 });
    for (let i = 1; i <= 7; i++) await svc.enqueue({ n: i }, client(`k${i}`));
    await svc.drain();
    expect(tx.sent.map((b) => b.length)).toEqual([3, 3, 1]);

    const byBytes = mk({ maxCalldataBytes: batchCalldataBytes(2), maxBatch: 50 });
    for (let i = 1; i <= 5; i++) await byBytes.svc.enqueue({ n: i }, client(`k${i}`));
    await byBytes.svc.drain();
    expect(byBytes.tx.sent.map((b) => b.length)).toEqual([2, 2, 1]);
  });

  it("splits a batch that reverts so only the bad op fails", async () => {
    const { svc, tx } = mk();
    const ids: string[] = [];
    for (let i = 1; i <= 4; i++) ids.push((await svc.enqueue({ n: i }, client(`k${i}`))).id);
    tx.poison.add(opOf(3).docId);
    const t = await svc.drain();
    expect(t).toMatchObject({ included: 3, failed: 1 });
    expect(svc.status(ids[2] as string)).toMatchObject({ state: "failed", reason: "reverted" });
    expect(svc.status(ids[0] as string).state).toBe("included");
  });

  it("splits a batch the node says is too large, and fails a single op that is too large", async () => {
    const { svc, tx } = mk();
    for (let i = 1; i <= 4; i++) await svc.enqueue({ n: i }, client(`k${i}`));
    tx.maxOps = 2;
    expect(await svc.drain()).toMatchObject({ included: 4, failed: 0 });
    const one = mk();
    const q = await one.svc.enqueue({ n: 9 }, client());
    one.tx.fail = new AnchorSubmitError("too_large", "x");
    await one.svc.drain();
    expect(one.svc.status(q.id).reason).toMatch(/too large/);
  });

  it("a revert because someone else anchored it first counts as included", async () => {
    const { svc, tx } = mk();
    const q = await svc.enqueue({ n: 5 }, client());
    tx.poison.add(opOf(5).docId);
    tx.anchored.add(opOf(5).docId);
    await svc.drain();
    expect(svc.status(q.id).state).toBe("included");
  });

  it("keeps ops when the chain is unavailable, backs off, and gives up on the very old", async () => {
    const { svc, tx, clock } = mk({ maxQueueAge: 1000 });
    const q = await svc.enqueue({ n: 1 }, client());
    tx.fail = new AnchorSubmitError("unavailable", "rpc down");
    expect(await svc.drain()).toMatchObject({ retried: 1 });
    expect(svc.status(q.id).state).toBe("queued");
    const calls = tx.sent.length;
    expect(await svc.drain()).toMatchObject({ included: 0, retried: 0 }); // not due yet
    expect(tx.sent.length).toBe(calls);
    clock.advance(300);
    tx.fail = null;
    expect(await svc.drain()).toMatchObject({ included: 1 });

    const old = mk({ maxQueueAge: 100 });
    const o = await old.svc.enqueue({ n: 2 }, client());
    old.tx.fail = new AnchorSubmitError("unavailable", "down");
    old.clock.advance(500);
    await old.svc.drain();
    expect(old.svc.status(o.id)).toMatchObject({ state: "failed" });
  });

  it("after a crash a submitted op is recognised as landed, or queued again, never sent blindly", async () => {
    const { svc, tx, store, clock } = mk();
    const q = await svc.enqueue({ n: 1 }, client());
    const q2 = await svc.enqueue({ n: 2 }, client("other"));
    store.update(q.id, { state: "submitted" });
    store.update(q2.id, { state: "submitted" });
    tx.anchored.add(opOf(1).docId);
    await svc.drain();
    expect(svc.status(q.id).state).toBe("included");
    expect(svc.status(q2.id).state).toBe("queued"); // not on chain yet: it waits a grace period first
    expect(tx.sent).toHaveLength(0);
    clock.advance(61);
    await svc.drain();
    expect(svc.status(q2.id).state).toBe("included");
    expect(tx.sent.flat().map((o) => o.docId)).toEqual([opOf(2).docId]);
  });

  it("limits per client and per day, and bounds the queue", async () => {
    const { svc } = mk({ perClientPerDay: 2, maxQueued: 3 });
    await svc.enqueue({ n: 1 }, client());
    await svc.enqueue({ n: 2 }, client());
    await expect(svc.enqueue({ n: 3 }, client())).rejects.toMatchObject({ code: "QUOTA_EXCEEDED" });
    await svc.enqueue({ n: 3 }, client("b"));
    await expect(svc.enqueue({ n: 4 }, client("c"))).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });

  it("a failed op can be queued again by a retry", async () => {
    const { svc, tx } = mk();
    const q = await svc.enqueue({ n: 1 }, client());
    tx.poison.add(opOf(1).docId);
    await svc.drain();
    expect(svc.status(q.id).state).toBe("failed");
    tx.poison.clear();
    const again = await svc.enqueue({ n: 1 }, client("z"));
    expect(again).toMatchObject({ id: q.id, state: "queued" });
    await svc.drain();
    expect(svc.status(q.id).state).toBe("included");
  });

  it("status refuses ids that are not ours", () => {
    const { svc } = mk();
    expect(() => svc.status("nope")).toThrow(/no such/);
    expect(() => svc.status("0".repeat(24))).toThrow(/no such/);
  });

  it("counts every request before the check runs, so failures cannot be repeated without limit", async () => {
    let checks = 0;
    const clock = new ManualClock(T0);
    const svc = new AnchorService({
      store: new AnchorStore(":memory:"),
      tx: new FakeTx(),
      clock,
      settings: { failuresPerHour: 3, attemptsPerHour: 100 },
      check: {
        async check(body) {
          checks++;
          if ((body as { bad?: boolean }).bad) throw new ApiError("FORBIDDEN", "no");
          return opOf(1);
        },
      },
    });
    for (let i = 0; i < 3; i++)
      await expect(svc.enqueue({ bad: true }, client("x"))).rejects.toMatchObject({
        code: "FORBIDDEN",
      });
    await expect(svc.enqueue({ bad: true }, client("x"))).rejects.toMatchObject({
      code: "RATE_LIMITED",
    });
    expect(checks).toBe(3); // the fourth never reached the check
    // another client is unaffected, and the window frees up
    await svc.enqueue({}, client("honest"));
    clock.advance(3601);
    await expect(svc.enqueue({ bad: true }, client("x"))).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
  });

  it("our own chain trouble is not held against the client", async () => {
    const svc = new AnchorService({
      store: new AnchorStore(":memory:"),
      tx: new FakeTx(),
      clock: new ManualClock(T0),
      settings: { failuresPerHour: 2 },
      check: {
        async check() {
          throw new ApiError("UNAVAILABLE", "chain down");
        },
      },
    });
    for (let i = 0; i < 6; i++)
      await expect(svc.enqueue({}, client())).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });

  it("an op whose answer was lost is checked against the chain before any resend, and not sent if it landed", async () => {
    const { svc, tx, clock } = mk();
    const q = await svc.enqueue({ n: 1 }, client());
    tx.fail = new AnchorSubmitError("unavailable", "receipt timeout");
    await svc.drain();
    tx.fail = null;
    tx.anchored.add(opOf(1).docId); // it landed after all
    const sent = tx.sent.length;
    clock.advance(700);
    await svc.drain();
    expect(tx.sent.length).toBe(sent);
    expect(svc.status(q.id).state).toBe("included");
  });

  it("a chain that cannot be read means wait, not resend", async () => {
    const { svc, tx, clock } = mk();
    const q = await svc.enqueue({ n: 1 }, client());
    tx.fail = new AnchorSubmitError("unavailable", "timeout");
    await svc.drain();
    tx.fail = null;
    tx.isAnchored = async () => {
      throw new Error("rpc down");
    };
    const sent = tx.sent.length;
    clock.advance(700);
    await svc.drain();
    expect(tx.sent.length).toBe(sent);
    expect(svc.status(q.id).state).toBe("queued");
  });

  it("stops at the day's fee budget, keeps the ops queued, and sends them on the next UTC day", async () => {
    const clock = new ManualClock(1_800_000_000);
    const tx = new FakeTx();
    const fees: number[] = [];
    const real = tx.submit.bind(tx);
    tx.submit = async (ops) => {
      const r = await real(ops);
      return { ...r, feeUqor: 40_000 };
    };
    const logs: string[] = [];
    const svc = new AnchorService({
      store: new AnchorStore(":memory:"),
      tx,
      clock,
      settings: { maxBatch: 1, maxSpendPerDayUqor: 100_000, spendWarnPct: 50 },
      check: { check: async (b) => opOf((b as { n: number }).n) },
      log: (e) => logs.push(e),
    });
    for (let i = 1; i <= 5; i++) await svc.enqueue({ n: i }, client(`k${i}`));
    const t = await svc.drain();
    // 40k, 80k, 120k: the third send crosses the limit, the fourth never starts
    expect(t.included).toBe(3);
    expect(svc.budget()).toMatchObject({
      spentUqor: 120_000,
      limitUqor: 100_000,
      stopped: true,
      queued: 2,
    });
    expect(logs).toContain("anchor_budget_warning");
    expect(logs).toContain("anchor_budget_stopped");
    expect((await svc.drain()).included).toBe(0);
    expect(tx.sent.length).toBe(3);
    fees.push(0);
    clock.advance(86_400);
    expect(svc.budget()).toMatchObject({ spentUqor: 0, stopped: false });
    expect((await svc.drain()).included).toBe(2);
  });

  it("counts the fee of a window that was opened even when the call then fails", async () => {
    const svc = new AnchorService({
      store: new AnchorStore(":memory:"),
      tx: {
        submit: async () => {
          throw new AnchorSubmitError("unavailable", "rpc down", 21_000);
        },
        isAnchored: async () => false,
      },
      clock: new ManualClock(1_800_000_000),
      settings: { maxSpendPerDayUqor: 1_000_000 },
      check: { check: async () => opOf(1) },
    });
    await svc.enqueue({}, client());
    await svc.drain();
    expect(svc.budget().spentUqor).toBe(21_000);
  });

  it("has no limit when none is set (development)", async () => {
    const { svc } = mk();
    expect(svc.budget()).toMatchObject({ limitUqor: 0, ratio: 0, stopped: false });
  });

  it("a clock set back does not refill the day's budget, and the spend survives a restart", async () => {
    const clock = new ManualClock(1_800_000_000);
    const store = new AnchorStore(":memory:");
    const mkSvc = () => {
      const tx = new FakeTx();
      const real = tx.submit.bind(tx);
      tx.submit = async (ops) => ({ ...(await real(ops)), feeUqor: 60_000 });
      return new AnchorService({
        store,
        tx,
        clock,
        settings: { maxBatch: 1, maxSpendPerDayUqor: 100_000 },
        check: { check: async (b) => opOf((b as { n: number }).n) },
      });
    };
    const a = mkSvc();
    await a.enqueue({ n: 1 }, client());
    await a.drain();
    expect(a.budget().spentUqor).toBe(60_000);
    // a new process over the same store sees the same day's spend
    const b = mkSvc();
    expect(b.budget().spentUqor).toBe(60_000);
    clock.advance(-2 * 86_400);
    expect(b.budget().spentUqor).toBe(60_000); // not refilled by going back in time
  });
});
