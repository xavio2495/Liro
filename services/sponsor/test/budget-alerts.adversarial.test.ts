import { type AlertPayload, ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import type { AnchorBudget } from "../src/anchor.js";
import { BudgetAlerts } from "../src/budget-alerts.js";

const T0 = 1_800_000_000; // a UTC day boundary is at a multiple of 86,400
const DAY0 = Math.floor(T0 / 86_400) * 86_400;
const budget = (over: Partial<AnchorBudget> = {}): AnchorBudget =>
  ({
    limitUqor: 1000,
    spentUqor: 100,
    ratio: 0.1,
    stopped: false,
    queued: 0,
    ...over,
  }) as AnchorBudget;

function rig(o: { down?: () => boolean; now?: number } = {}) {
  const sent: AlertPayload[] = [];
  const clock = new ManualClock(o.now ?? DAY0 + 3600);
  const sink = {
    async send(a: AlertPayload) {
      if (o.down?.()) throw new Error("relay down");
      sent.push(a);
    },
  };
  // what a restarted sponsor finds again: the store behind it outlives the process
  const kept = new Set<string>();
  const told = {
    has: (d: number, l: string) => kept.has(`${d}:${l}`),
    mark: (d: number, l: string) => void kept.add(`${d}:${l}`),
  };
  return { sent, clock, make: () => new BudgetAlerts({ sink, clock, told }) };
}

describe("budget alerts", () => {
  it("tells a warning once a day, a stop once a day, and only the stronger of the two when both are due", async () => {
    const r = rig();
    const a = r.make();
    expect(await a.check(budget({ ratio: 0.5 }))).toBe(0);
    expect(await a.check(budget({ ratio: 0.85, spentUqor: 850 }))).toBe(1);
    expect(await a.check(budget({ ratio: 0.9, spentUqor: 900 }))).toBe(0);
    expect(await a.check(budget({ ratio: 1, spentUqor: 1000, stopped: true }))).toBe(1);
    expect(await a.check(budget({ ratio: 1, spentUqor: 1000, stopped: true }))).toBe(0);
    expect(r.sent.map((x) => x.kind)).toEqual(["sponsor_budget_warning", "sponsor_budget_stopped"]);
    const fresh = rig();
    const b = fresh.make();
    await b.check(budget({ ratio: 1, stopped: true }));
    await b.check(budget({ ratio: 0.9 })); // the warning is not told after the stop
    expect(fresh.sent.map((x) => x.kind)).toEqual(["sponsor_budget_stopped"]);
  });

  it("tells again on the next UTC day, and not at all with no limit or odd numbers", async () => {
    const r = rig({ now: DAY0 + 86_399 });
    const a = r.make();
    await a.check(budget({ ratio: 1, stopped: true }));
    r.clock.advance(2); // past midnight UTC
    await a.check(budget({ ratio: 1, stopped: true }));
    expect(r.sent).toHaveLength(2);
    const none = rig();
    const n = none.make();
    expect(await n.check(budget({ limitUqor: 0, ratio: 5, stopped: true }))).toBe(0);
    expect(await n.check(budget({ ratio: Number.NaN }))).toBe(0);
    expect(none.sent).toEqual([]);
  });

  it("a send that fails is tried again on the next check, not after a day", async () => {
    let down = true;
    const r = rig({ down: () => down });
    const a = r.make();
    expect(await a.check(budget({ ratio: 1, stopped: true }))).toBe(0);
    down = false;
    expect(await a.check(budget({ ratio: 1, stopped: true }))).toBe(1);
  });

  // BUD-A1: what has been told is kept in memory only. The sponsor restarts (a deploy, a crash loop) several times in a day;
  // each restart tells the stop again, and a crash loop mails the operators for as long as it runs, spending the same mail
  // budget the indexer's and the relay's own health alerts share.
  it("a stop told today is not told again by a restarted sponsor", async () => {
    const r = rig();
    await r.make().check(budget({ ratio: 1, stopped: true }));
    await r.make().check(budget({ ratio: 1, stopped: true })); // the process started again
    await r.make().check(budget({ ratio: 1, stopped: true }));
    expect(r.sent).toHaveLength(1);
  });
});
