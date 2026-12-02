import { ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import type { AnchorBudget } from "../src/anchor.js";
import { BudgetAlerts } from "../src/budget-alerts.js";
import { parseSponsorConfig } from "../src/config.js";

const b = (spent: number, limit = 1000, queued = 0): AnchorBudget => ({
  spentUqor: spent,
  limitUqor: limit,
  ratio: limit > 0 ? spent / limit : 0,
  stopped: limit > 0 && spent >= limit,
  queued,
});

function rig(down = () => false) {
  const sent: { kind: string; severity: string; message: string }[] = [];
  const clock = new ManualClock(1_800_000_000);
  const a = new BudgetAlerts({
    clock,
    sink: {
      async send(x) {
        if (down()) throw new Error("down");
        sent.push(x);
      },
    },
  });
  return { a, sent, clock };
}

describe("budget alerts", () => {
  it("is quiet under the warning level, warns once at 80%, and says the stop once", async () => {
    const r = rig();
    expect(await r.a.check(b(700))).toBe(0);
    expect(await r.a.check(b(800))).toBe(1);
    expect(await r.a.check(b(900))).toBe(0);
    expect(await r.a.check(b(1000))).toBe(1);
    expect(await r.a.check(b(1100))).toBe(0);
    expect(r.sent.map((x) => [x.kind, x.severity])).toEqual([
      ["sponsor_budget_warning", "warning"],
      ["sponsor_budget_stopped", "critical"],
    ]);
    expect(r.sent[1]?.message).toContain("1000 of 1000 uqor");
  });

  it("goes straight to the stop when the budget jumps past the limit, without a warning after it", async () => {
    const r = rig();
    await r.a.check(b(1000));
    await r.a.check(b(850));
    expect(r.sent.map((x) => x.kind)).toEqual(["sponsor_budget_stopped"]);
  });

  it("tells again the next UTC day, and tries again when the relay was down", async () => {
    let down = true;
    const r = rig(() => down);
    expect(await r.a.check(b(900))).toBe(0);
    down = false;
    expect(await r.a.check(b(900))).toBe(1);
    expect(await r.a.check(b(900))).toBe(0);
    r.clock.advance(86_400);
    expect(await r.a.check(b(900))).toBe(1);
    expect(r.sent).toHaveLength(2);
  });

  it("has nothing to say when there is no limit", async () => {
    const r = rig();
    expect(await r.a.check(b(10 ** 9, 0))).toBe(0);
  });
});

describe("the alert relay in the sponsor's configuration", () => {
  const env = { LIRO_PROFILE: "dev", ALLOWED_ORIGINS: "https://app.example.eu" };
  it("is off by default, and wants an https URL with a long secret", () => {
    expect(parseSponsorConfig(env).alerts).toBeNull();
    const url = "https://relay.example/v1/internal/alerts";
    expect(
      parseSponsorConfig({ ...env, ALERT_RELAY_URL: url, ALERT_RELAY_SECRET: "s".repeat(40) })
        .alerts,
    ).toEqual({
      url,
      secret: "s".repeat(40),
    });
    expect(() => parseSponsorConfig({ ...env, ALERT_RELAY_URL: url })).toThrow(
      /ALERT_RELAY_SECRET/,
    );
    expect(() =>
      parseSponsorConfig({
        ...env,
        ALERT_RELAY_URL: "ftp://x",
        ALERT_RELAY_SECRET: "s".repeat(40),
      }),
    ).toThrow();
    expect(() =>
      parseSponsorConfig({
        ...env,
        ALERT_RELAY_URL: "https://u:p@r.example/x",
        ALERT_RELAY_SECRET: "s".repeat(40),
      }),
    ).toThrow(/credentials/);
  });
});

describe("what was told survives a restart", () => {
  it("is kept in the anchor store by day and level, and old days are forgotten", async () => {
    const { AnchorStore } = await import("../src/anchor.js");
    const s = new AnchorStore(":memory:");
    expect(s.toldHas(20_000, "stopped")).toBe(false);
    s.toldMark(20_000, "stopped");
    s.toldMark(20_000, "stopped"); // twice is harmless
    expect(s.toldHas(20_000, "stopped")).toBe(true);
    expect(s.toldHas(20_000, "warning")).toBe(false);
    expect(s.toldHas(20_001, "stopped")).toBe(false);
    s.toldMark(20_020, "warning");
    expect(s.toldHas(20_000, "stopped")).toBe(false);
  });
});
