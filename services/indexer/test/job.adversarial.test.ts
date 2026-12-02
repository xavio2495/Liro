import { MemoryOnce, type Once } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { type JobDeps, runJob } from "../src/job.js";
import { MirrorError } from "../src/mirror.js";

// Probes of the indexer job (dev-tester): what a run does when the copy disagrees, and how often it says so.
function deps(over: Partial<JobDeps> = {}, once: Once = new MemoryOnce()) {
  const meta = new Map<string, string>();
  const alerts: string[] = [];
  let now = 1_800_000_000;
  const d: JobDeps = {
    once,
    mirror: { sync: async () => ({ events: 0 }) },
    store: { getMeta: (k) => meta.get(k), setMeta: (k, v) => void meta.set(k, v) },
    pass: async () => {},
    status: () => ({ lagBlocks: 0, lastError: null }) as never,
    audit: async () => {},
    seconds: 5,
    holder: `h${Math.random()}`,
    nowSeconds: () => now,
    log: () => {},
    alert: async (kind) => {
      alerts.push(kind);
    },
    ...over,
  };
  return { d, alerts, advance: (s: number) => void (now += s) };
}

describe("the job", () => {
  it("a run that finds the lock held leaves at once with success, and a finished run frees its lock", async () => {
    const once = new MemoryOnce();
    await once.claim("indexer-job", 1_800_000_300, 1_800_000_000, "someone");
    const a = deps({}, once);
    expect(await runJob(a.d)).toBe(0);
    const b = deps({}, new MemoryOnce());
    expect(await runJob(b.d)).toBe(0);
    expect(await runJob(deps({}, b.d.once).d)).toBe(0);
  });

  it("a copy that disagrees fails the run with a critical alert and still frees the lock", async () => {
    const once = new MemoryOnce();
    const a = deps(
      {
        mirror: {
          sync: async () => {
            throw new MirrorError("mirror_mismatch", "the stored event differs");
          },
        },
      },
      once,
    );
    expect(await runJob(a.d)).toBe(1);
    expect(a.alerts).toEqual(["mirror_mismatch"]);
    expect(await once.claim("indexer-job", 1_800_000_900, 1_800_000_010, "next")).toBe(true);
  });

  it("a stale view fails the run quietly (no alert): the newer run's copy is the one that counts", async () => {
    const a = deps({ mirror: { sync: async () => ({ events: 0, stale: true as const }) } });
    expect(await runJob(a.d)).toBe(1);
    expect(a.alerts).toEqual([]);
  });

  // JOB-1: the run knows nothing about the runs before it (its working store is in memory, the lock is released), so a copy that
  // stays in disagreement is told again by EVERY run: once a minute, until someone repairs it. The relay's budget for the
  // services' own alerts is 60 mails an hour: this one condition would spend all of it.
  it("a copy that stays in disagreement is told once an hour, not at every run", async () => {
    const once = new MemoryOnce();
    const alerts: string[] = [];
    for (let i = 0; i < 10; i++) {
      const a = deps(
        {
          mirror: {
            sync: async () => {
              throw new MirrorError("mirror_mismatch", "the stored event differs");
            },
          },
          alert: async (k) => {
            alerts.push(k);
          },
          nowSeconds: () => 1_800_000_000 + i * 60,
        },
        once,
      );
      await runJob(a.d);
    }
    expect(alerts.length).toBeLessThanOrEqual(1);
  });
});
