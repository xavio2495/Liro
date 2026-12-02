// The ops service: the same image as the public gateway, a different door. It is NOT public: on Cloud Run it runs with internal
// ingress and requires an IAM invoker, so the only callers are the scheduler's service account (the tick) and an operator who
// has been given the invoker role (the takedown, which is also signed with the admin secret). Nothing here serves a blob.
import { type Clock, randomId } from "@liro/service-kit";
import { Hono } from "hono";
import { createAdminApp } from "./admin.js";
import type { createGateway } from "./gateway.js";

type Gateway = ReturnType<typeof createGateway>;
type Log = (event: string, fields?: Record<string, string | number>) => void;

/** How long one tick's lock lasts without a heartbeat: a second tick that starts inside this time does nothing. */
const TICK_LOCK_SECONDS = 55;
const TICK_BEAT_SECONDS = 15;

export async function runTick(
  gw: Pick<Gateway, "sweepAll" | "deliver" | "service" | "receiptForwarder" | "once" | "clock">,
  log: Log,
): Promise<Record<string, unknown>> {
  const now = gw.clock.now();
  // a token of our own: a tick that overran its lock must not free the lock of the one that took over
  const me = randomId();
  if (!(await gw.once.claim("tick", now + TICK_LOCK_SECONDS, now, me)))
    return { skipped: "another tick is running" };
  // a heartbeat: while the tick works (a large file's hash can take minutes) its lock is pushed forward; if the process dies
  // the lock runs out on its own within TICK_LOCK_SECONDS
  const beat = setInterval(() => {
    gw.once.extend("tick", gw.clock.now() + TICK_LOCK_SECONDS, me).catch(() => {});
  }, TICK_BEAT_SECONDS * 1000);
  const out: Record<string, unknown> = {};
  const attempt = async (name: string, fn: () => Promise<unknown>): Promise<void> => {
    try {
      out[name] = await fn();
    } catch {
      out[name] = "error";
      log("tick_step_error", { step: name });
    }
  };
  try {
    await attempt("sweep", () => gw.sweepAll());
    await attempt("verify", () => gw.service.runVerifier());
    await attempt("outbox", () => gw.deliver());
    if (gw.receiptForwarder)
      await attempt("receipts", () => gw.receiptForwarder?.flush() ?? Promise.resolve());
  } finally {
    clearInterval(beat);
    await gw.once.release("tick", me);
  }
  return out;
}

export function createOpsApp(o: {
  gw: Gateway;
  adminSecret: string | null;
  clock: Clock;
  log: Log;
}): Hono {
  const app = new Hono();
  app.get("/healthz", (c) => c.body(null, 204));
  app.post("/v1/ops/tick", async (c) => c.json(await runTick(o.gw, o.log)));
  if (o.adminSecret) {
    app.route(
      "/",
      createAdminApp({ store: o.gw.store, secret: o.adminSecret, clock: o.clock, log: o.log }),
    );
  }
  return app;
}
