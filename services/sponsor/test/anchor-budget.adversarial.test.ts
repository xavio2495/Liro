import { ApiError, type ClientId, ManualClock } from "@liro/service-kit";
import type { Hex } from "viem";
import { describe, expect, it } from "vitest";
import {
  type AnchorOp,
  AnchorService,
  AnchorStore,
  AnchorSubmitError,
  type AnchorTxPort,
} from "../src/anchor.js";
import { type AnchorSignerLib, SignerAnchorTx } from "../src/anchor-tx.js";

const DAY = 86_400;
const T0 = 1_800_000_000 - (1_800_000_000 % DAY) + 3600; // an hour into a UTC day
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

/** a chain whose every send costs `fee` and lands */
class PayingTx implements AnchorTxPort {
  sent = 0;
  constructor(private readonly fee = 40_000) {}
  async submit() {
    this.sent++;
    return { txHash: `T${this.sent}`, block: 100 + this.sent, feeUqor: this.fee };
  }
  async isAnchored() {
    return false;
  }
}

function svc(
  clock: ManualClock,
  tx: AnchorTxPort,
  store = new AnchorStore(":memory:"),
  limit = 100_000,
) {
  const logs: string[] = [];
  const s = new AnchorService({
    store,
    tx,
    clock,
    settings: { maxBatch: 1, maxSpendPerDayUqor: limit },
    check: {
      async check(body) {
        const b = body as { n?: number };
        if (b.n === undefined) throw new ApiError("BAD_REQUEST", "n");
        return opOf(b.n);
      },
    },
    log: (e) => void logs.push(e),
  });
  return { s, logs, store };
}

describe("the daily fee budget", () => {
  it("the stop comes before any send, and what is queued is sent on the next UTC day", async () => {
    const clock = new ManualClock(T0);
    const tx = new PayingTx(60_000);
    const { s } = svc(clock, tx);
    for (let i = 1; i <= 4; i++) await s.enqueue({ n: i }, client(`k${i}`));
    await s.drain();
    expect(tx.sent).toBe(2); // 60k then 120k >= 100k: stopped after the second
    await s.drain();
    expect(tx.sent).toBe(2); // still stopped; nothing sent or simulated
    clock.advance(DAY);
    await s.drain();
    expect(tx.sent).toBe(4);
  });

  it("the spend and the stop survive a restart on the same store", async () => {
    const clock = new ManualClock(T0);
    const store = new AnchorStore(":memory:");
    const a = svc(clock, new PayingTx(60_000), store);
    for (let i = 1; i <= 3; i++) await a.s.enqueue({ n: i }, client(`k${i}`));
    await a.s.drain();
    const tx2 = new PayingTx(60_000);
    const b = svc(clock, tx2, store); // a new process on the same file
    expect(b.s.budget()).toMatchObject({ stopped: true });
    await b.s.drain();
    expect(tx2.sent).toBe(0);
  });

  it("the 80% warning is logged once, not on every send", async () => {
    const clock = new ManualClock(T0);
    const { s, logs } = svc(clock, new PayingTx(10_000), new AnchorStore(":memory:"), 200_000);
    for (let i = 1; i <= 18; i++) await s.enqueue({ n: i }, client(`k${i}`));
    await s.drain();
    expect(logs.filter((l) => l === "anchor_budget_warning")).toHaveLength(1);
  });

  // KNOWN GAP (reported to dev-3): the day is max(clock day, newest day with any spend). One reading of a clock that is far
  // ahead (a wrong RTC, a bad NTP step) books a spend on that far-future day; when the clock is right again every later
  // real day is still counted against that future day, and the sponsor stays stopped until real time reaches it.
  it.fails("one clock reading far in the future does not stop anchoring for the days after the clock is right again", async () => {
    const clock = new ManualClock(T0);
    const tx = new PayingTx(60_000);
    const { s } = svc(clock, tx);
    await s.enqueue({ n: 1 }, client("k1"));
    clock.advance(400 * DAY); // the clock jumps forward
    await s.drain(); // one send, booked on a day 400 days away
    (clock as unknown as { now: () => number }).now = () => T0; // back to the real time
    for (let day = 1; day <= 5; day++) {
      (clock as unknown as { now: () => number }).now = () => T0 + day * DAY;
      await s.enqueue({ n: 100 + day }, client(`d${day}`));
      await s.drain();
    }
    expect(tx.sent).toBeGreaterThanOrEqual(5); // a real new day gets a fresh budget
  });
});

describe("what counts as spent", () => {
  // KNOWN GAP (reported to dev-3): when the transaction is mined and reverts (TX_REVERTED), its fee is spent. The adapter
  // reports only the fee of a window it opened, so a mined revert is not counted and the budget under-counts exactly the
  // transactions that fail.
  it.fails("a mined revert counts its fee against the day's budget", async () => {
    const lib: AnchorSignerLib = {
      async planEvmCall(req) {
        return {
          contract: req.to,
          windowCostUqor: 1n,
          data: req.data,
          expectedFeeUqor: 25_000n,
        } as never;
      },
      async sendEvmCall() {
        throw Object.assign(new Error("the transaction reverted"), { code: "TX_REVERTED" });
      },
      async readEvmWindow() {
        return {
          found: true,
          live: true,
          nativeOnly: false,
          allowedTargets: [],
          remainingTxs: 10n,
          remainingValue: 10n ** 18n,
          remainingBlocks: 5000n,
        } as never;
      },
      windowNeedsRotation: () => ({ open: false, reason: "ok" }),
      async planWindowFor() {
        return { plan: { simulation: { status: "ok" } } } as never;
      },
      async broadcastWindow() {
        return { code: 0, txHash: "W" } as never;
      },
    };
    const port = new SignerAnchorTx({
      lib,
      net: {},
      key: { address: "qor1sponsor", evmAddress: "0x2222222222222222222222222222222222222222" },
      contract: "0x1111111111111111111111111111111111111111" as Hex,
      codeHashes: [`0x${"9".repeat(64)}`],
      anchoredHash: async () => null,
    });
    const clock = new ManualClock(T0);
    const { s } = svc(clock, port);
    await s.enqueue({ n: 1 }, client());
    await s.drain();
    expect(s.budget().spentUqor).toBeGreaterThanOrEqual(25_000);
    expect(AnchorSubmitError).toBeDefined();
  });
});
