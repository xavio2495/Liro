// One catch-up run of the indexer as a scheduled job: take the lock, ingest until caught up or out of time (copying to Postgres
// after every pass), record the status the read API shows, release the lock. A second run that starts while this one works finds
// the lock held and leaves at once. Returns the process exit code.
import type { Once } from "@liro/service-kit";
import { safeMessage } from "@liro/service-kit";
import type { IngestStatus } from "./ingest.js";
import { MirrorError, type PgMirror } from "./mirror.js";
import type { IndexerStore } from "./store.js";

const LOCK = "indexer-job";
/** How long a run may hold the lock: a run that outlives it is no longer protected from the next one (the job's own timeout is shorter). */
const LOCK_SECONDS = 300;
/** The identity and stored-data checks call the chain's node several times: not on every run. */
const AUDIT_EVERY_SECONDS = 600;
/** The same alert is sent at most this often. */
const ALERT_EVERY_SECONDS = 3600;

class StaleView extends Error {}

export interface JobDeps {
  once: Once;
  mirror: Pick<PgMirror, "sync">;
  store: Pick<IndexerStore, "getMeta" | "setMeta">;
  pass: () => Promise<void>;
  status: () => IngestStatus;
  audit: () => Promise<void>;
  /** Seconds this run may keep catching up. */
  seconds: number;
  /** A name for this run, so it frees only its own lock. */
  holder: string;
  nowSeconds: () => number;
  nowMs?: () => number;
  log: (event: string, fields?: Record<string, string | number>) => void;
  /** Told when the copy and this store disagree (an alert for the operator). */
  alert?: (kind: string, message: string) => Promise<void>;
}

export async function runJob(d: JobDeps): Promise<number> {
  const { once, mirror, store, status } = d;
  const ms = d.nowMs ?? Date.now;
  if (!(await once.claim(LOCK, d.nowSeconds() + LOCK_SECONDS, d.nowSeconds(), d.holder))) {
    d.log("job_skipped", { why: "another run holds the lock" });
    return 0;
  }
  const t0 = ms();
  let code = 0;
  try {
    for (let i = 0; i < 500 && ms() - t0 < d.seconds * 1000; i++) {
      await d.pass();
      if ((await mirror.sync()).stale) throw new StaleView(); // each pass is durable before the next begins
      const s = status();
      if (s.lagBlocks === 0 || s.lastError) break;
    }
    if (d.nowSeconds() - Number(store.getMeta("audit_at") ?? "0") > AUDIT_EVERY_SECONDS) {
      await d.audit();
      store.setMeta("audit_at", String(d.nowSeconds()));
    }
    store.setMeta("job_status", JSON.stringify({ ...status(), at: d.nowSeconds() }));
    if ((await mirror.sync()).stale) throw new StaleView();
    d.log("job_done", { seconds: Math.round((ms() - t0) / 1000), lag: status().lagBlocks });
    if (status().lastError) code = 1;
  } catch (e) {
    if (e instanceof MirrorError) {
      d.log("mirror_mismatch", { error: safeMessage(e, 200) });
      // a copy that stays in disagreement fails every run: the operator is told once an hour, not once a minute
      if (
        d.alert &&
        (await once.claim(
          `alert:${e.kind}`,
          d.nowSeconds() + ALERT_EVERY_SECONDS,
          d.nowSeconds(),
          d.holder,
        ))
      )
        await d.alert(e.kind, safeMessage(e, 200)).catch(() => {});
    } else if (e instanceof StaleView) {
      // a newer run has already stored more than this one saw: nothing was written, the next run starts from the copy
      d.log("job_stale", { why: "the copy is ahead of this run" });
    } else d.log("job_error", { error: safeMessage(e, 160) });
    code = 1;
  } finally {
    await once.release(LOCK, d.holder);
  }
  return code;
}
