import { ApiError, type ClientId, ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import {
  type AnchorOp,
  AnchorService,
  AnchorStore,
  AnchorSubmitError,
  type AnchorTxPort,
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

/** A chain where a transaction can land and the answer still be lost, as with a receipt timeout. */
class LossyTx implements AnchorTxPort {
  submits: AnchorOp[][] = [];
  landed = new Set<string>();
  /** the next submits land on chain but then throw "unavailable" */
  loseAnswers = 0;
  /** `isAnchored` itself cannot be answered */
  blind = false;
  async submit(ops: AnchorOp[]) {
    this.submits.push(ops);
    // a second send of an op the chain already holds reverts on the real chain, and costs its fee
    if (ops.some((o) => this.landed.has(o.docId)))
      throw new AnchorSubmitError("revert", "WrongEpoch");
    for (const o of ops) this.landed.add(o.docId);
    if (this.loseAnswers > 0) {
      this.loseAnswers--;
      throw new AnchorSubmitError("unavailable", "timed out waiting for the receipt");
    }
    return { txHash: `T${this.submits.length}`, block: 100 + this.submits.length };
  }
  async isAnchored(op: AnchorOp) {
    if (this.blind) throw new Error("rpc down");
    return this.landed.has(op.docId);
  }
}

function mk(settings = {}) {
  const clock = new ManualClock(T0);
  const tx = new LossyTx();
  const store = new AnchorStore(":memory:");
  const svc = new AnchorService({
    store,
    tx,
    clock,
    settings,
    check: {
      async check(body) {
        const b = body as { n?: number; deny?: boolean };
        if (b.deny) throw new ApiError("FORBIDDEN", "no");
        return opOf(b.n ?? 0);
      },
    },
  });
  return { svc, tx, clock, store };
}

describe("a transaction that landed while its answer was lost", () => {
  // KNOWN GAP (reported to dev-3): on "unavailable" the op goes back to the queue without asking the chain whether it
  // landed. A receipt timeout is exactly the case where it did, so the next pass sends it a second time, the contract
  // reverts it (WrongEpoch) and the sponsor pays the fee of a transaction that could only fail.
  it("is not sent a second time: the chain is asked before a retry", async () => {
    const { svc, tx, clock } = mk();
    const q = await svc.enqueue({ n: 1 }, client());
    tx.loseAnswers = 1;
    await svc.drain();
    clock.advance(700);
    await svc.drain();
    expect(tx.submits.flat().filter((o) => o.docId === opOf(1).docId)).toHaveLength(1);
    expect(svc.status(q.id).state).toBe("included");
  });

  it("when the chain is unreadable after a revert, the op is failed, not marked included", async () => {
    const { svc, tx } = mk();
    const q = await svc.enqueue({ n: 2 }, client());
    tx.landed.add(opOf(2).docId); // someone else anchored it
    tx.blind = true; // and we cannot check
    await svc.drain();
    expect(svc.status(q.id).state).toBe("failed");
  });

  it("a crash with an op in flight and a blind chain leaves it in flight, never sends it twice", async () => {
    const { svc, tx, store, clock } = mk();
    const q = await svc.enqueue({ n: 3 }, client());
    store.update(q.id, { state: "submitted" });
    tx.blind = true;
    await svc.drain();
    expect(tx.submits).toHaveLength(0);
    expect(svc.status(q.id).state).toBe("submitted");
    tx.blind = false;
    await svc.drain(); // the chain does not hold it yet: it waits a grace period (its first transaction may be in the mempool)
    expect(tx.submits).toHaveLength(0);
    clock.advance(61);
    await svc.drain(); // then it is asked about again and sent once
    expect(tx.submits.flat()).toHaveLength(1);
    expect(svc.status(q.id).state).toBe("included");
  });

  it("an op that already landed elsewhere does not stop the rest of its batch, and the splitting is bounded", async () => {
    const { svc, tx } = mk({ maxBatch: 8 });
    const ids: string[] = [];
    for (let i = 1; i <= 8; i++) ids.push((await svc.enqueue({ n: i }, client(`k${i}`))).id);
    tx.landed.add(opOf(5).docId); // op 5 reverts whenever it is sent, and the chain already holds it
    const r = await svc.drain();
    expect(r).toMatchObject({ included: 8, failed: 0 });
    expect(ids.map((id) => svc.status(id).state)).toEqual(Array(8).fill("included"));
    expect(tx.submits.length).toBeLessThanOrEqual(2 * 8); // a halving search, not one send per op per round
  });
});
