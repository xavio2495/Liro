import { ManualClock, MemoryOnce } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { runTick } from "../src/ops.js";

// Probes of the scheduler's tick (dev-tester): two ticks must never do the same work at the same time.
function rig() {
  const clock = new ManualClock(1_800_000_000);
  const once = new MemoryOnce();
  let running = 0;
  let peak = 0;
  const gates: Array<() => void> = [];
  const gw = {
    clock,
    once,
    sweepAll: async () => {
      running++;
      peak = Math.max(peak, running);
      await new Promise<void>((r) => gates.push(r));
      running--;
      return "swept";
    },
    service: { runVerifier: async () => "verified" },
    deliver: async () => "delivered",
    receiptForwarder: undefined,
  };
  return { gw, clock, gates, peak: () => peak };
}
const tick = (r: ReturnType<typeof rig>) => runTick(r.gw as never, () => {});
const settle = () => new Promise((res) => setTimeout(res, 5));

describe("the tick", () => {
  it("a second tick that starts inside the lock does nothing", async () => {
    const r = rig();
    const a = tick(r);
    await settle();
    expect(await tick(r)).toEqual({ skipped: "another tick is running" });
    r.gates.shift()?.();
    expect(await a).toMatchObject({ sweep: "swept", verify: "verified" });
    // and the lock is free again afterwards
    const b = tick(r);
    await settle();
    r.gates.shift()?.();
    expect(await b).toMatchObject({ sweep: "swept" });
  });

  it("a step that fails does not stop the others, and the lock is released", async () => {
    const r = rig();
    r.gw.sweepAll = async () => {
      throw new Error("db down");
    };
    expect(await tick(r)).toMatchObject({
      sweep: "error",
      verify: "verified",
      outbox: "delivered",
    });
    expect(await tick(r)).toMatchObject({ verify: "verified" });
  });

  // OPS-1: the lock lasts 55 seconds and a tick that runs longer loses it; a second tick then starts while the first is still
  // working, and when the FIRST finishes it releases the lock the SECOND holds, so a third tick starts while the second is still
  // running. The release is by key, not by owner. Two ticks doing the same sweep and delivery at once is what the lock is for.
  it("a tick that overran its lock does not release the lock of the tick that took over", async () => {
    const r = rig();
    const first = tick(r);
    await settle(); // the first tick holds the lock and is inside sweepAll
    r.clock.advance(60); // its lock has run out
    const second = tick(r);
    await settle(); // the second took over: both are inside sweepAll now
    r.gates.shift()?.(); // the first finishes and releases
    await first;
    const third = await tick(r); // the second is still running: this must be skipped
    expect(third).toEqual({ skipped: "another tick is running" });
    for (const g of r.gates.splice(0)) g();
    await second;
  });
});

describe("single-use marks with a holder", () => {
  it("only the holder frees a mark, a mark can be taken again after its time, and a free mark is taken by the first claimer", async () => {
    const once = new MemoryOnce();
    expect(await once.claim("k", 100, 10, "a")).toBe(true);
    expect(await once.claim("k", 100, 20, "b")).toBe(false);
    await once.release("k", "b"); // not the holder: nothing changes
    expect(await once.claim("k", 100, 30, "c")).toBe(false);
    await once.release("k", "a");
    expect(await once.claim("k", 200, 40, "c")).toBe(true);
    expect(await once.claim("k", 300, 250, "d")).toBe(true); // the time of c ran out
    await once.release("k", "c"); // c no longer holds it
    expect(await once.claim("k", 400, 260, "e")).toBe(false);
  });
});
