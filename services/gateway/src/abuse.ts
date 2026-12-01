// Admission control for anonymous traffic (SPEC-SERVICES §2.7): proof of work, per-client and aggregate quotas, a global
// bucket, and a separate capacity pool so a flood of anonymous drops can never take room capacity. All counters are in
// memory and per process; the only thing persisted is a daily-salted tag on open uploads.
import { createHmac, randomBytes } from "node:crypto";
import type { ClientId } from "./clientip.js";
import type { Clock } from "./clock.js";
import { ApiError } from "./errors.js";
import { Pow, requiredBits } from "./pow.js";
import type { GatewayStore } from "./store.js";

const DAY = 86_400;
const HOUR = 3_600;

export interface AbuseConfig {
  /** Leading zero bits for a 64 MiB upload; 0 turns proof of work off. Scales with the size. */
  powBits: number;
  bytesPerDay: number;
  uploadsPerHour: number;
  openUploads: number;
  pendingBytes: number;
  /** Aggregate (IPv4 /24, IPv6 /48) limits are the per-client limits times this. */
  aggregateMultiplier: number;
  globalUploadsPerMinute: number;
  publicRequestsPerMinute: number;
  /** Whole-gateway capacity in bytes; 0 = unlimited (not for production). */
  maxTotalBytes: number;
  /** Share of `maxTotalBytes` that anonymous drops may use. */
  anonymousShare: number;
}

interface Slot {
  start: number;
  n: number;
}

class Windows {
  private readonly m = new Map<string, Slot>();

  private slot(key: string, window: number, now: number): Slot {
    const s = this.m.get(key);
    if (!s || now - s.start >= window) {
      const fresh = { start: now, n: 0 };
      this.m.set(key, fresh);
      return fresh;
    }
    return s;
  }

  /** Seconds until the window frees up if adding `amount` would exceed `limit`, else 0. */
  wait(key: string, amount: number, window: number, limit: number, now: number): number {
    const s = this.slot(key, window, now);
    return s.n + amount > limit ? Math.max(1, s.start + window - now) : 0;
  }

  add(key: string, amount: number, window: number, now: number): void {
    this.slot(key, window, now).n += amount;
  }

  gc(now: number, maxWindow: number): void {
    for (const [k, s] of this.m) if (now - s.start >= maxWindow) this.m.delete(k);
  }
}

export class AbuseGuard {
  private readonly w = new Windows();
  private readonly pow: Pow;
  private readonly secret: Buffer;
  private lastPoolWarn = 0;
  private chain: Promise<void> = Promise.resolve();
  /** Admitted but not yet committed to the store, per client tag. */
  private readonly inflight = new Map<string, { n: number; bytes: number }>();

  constructor(
    private readonly cfg: AbuseConfig,
    private readonly store: GatewayStore,
    private readonly clock: Clock,
    private readonly log: (
      event: string,
      fields?: Record<string, string | number>,
    ) => void = () => {},
    secret?: Buffer,
  ) {
    this.secret = secret ?? randomBytes(32);
    this.pow = new Pow(this.secret);
  }

  /** A short tag for "this client today". The salt changes every day, so tags cannot be followed across days. */
  tag(c: ClientId): string {
    const day = Math.floor(this.clock.now() / DAY);
    const salt = createHmac("sha256", this.secret).update(`ip-salt-${day}`).digest();
    return createHmac("sha256", salt).update(c.key).digest("hex").slice(0, 16);
  }

  get powEnabled(): boolean {
    return this.cfg.powBits > 0;
  }

  issuePow(totalBytes: number) {
    return this.pow.issue(requiredBits(this.cfg.powBits, totalBytes), this.clock.now());
  }

  /**
   * Admission is serialised: check, reserve and count happen under one lock, so parallel requests cannot all pass the
   * same check. The reservation stands in for the upload row until `createUpload` has committed it (release it in a
   * `finally`). Throws when this anonymous upload must not start now; nothing is counted or spent unless every check passes.
   */
  async admitUpload(
    client: ClientId,
    totalBytes: number,
    pow: { challenge: string; x: string } | undefined,
  ): Promise<{ release(): void }> {
    return this.locked(async () => {
      const now = this.clock.now();
      const c = this.cfg;
      const tag = this.tag(client);
      const bits = requiredBits(c.powBits, totalBytes);
      const spent = bits > 0 ? this.pow.check(pow, bits, now) : null;

      const k = c.aggregateMultiplier;
      const checks: { key: string; amount: number; window: number; limit: number; what: string }[] =
        [
          { key: "g:up", amount: 1, window: 60, limit: c.globalUploadsPerMinute, what: "uploads" },
          {
            key: `b:${client.key}`,
            amount: totalBytes,
            window: DAY,
            limit: c.bytesPerDay,
            what: "daily volume",
          },
          {
            key: `b:${client.aggregate}`,
            amount: totalBytes,
            window: DAY,
            limit: c.bytesPerDay * k,
            what: "daily volume",
          },
          {
            key: `u:${client.key}`,
            amount: 1,
            window: HOUR,
            limit: c.uploadsPerHour,
            what: "hourly uploads",
          },
          {
            key: `u:${client.aggregate}`,
            amount: 1,
            window: HOUR,
            limit: c.uploadsPerHour * k,
            what: "hourly uploads",
          },
        ];
      for (const ch of checks) {
        const wait = this.w.wait(ch.key, ch.amount, ch.window, ch.limit, now);
        if (wait > 0) throw new ApiError("QUOTA_EXCEEDED", `${ch.what} limit reached`, wait);
      }
      // Reservations first, then the store: an upload that commits between the two is counted twice (safe), never zero times.
      const held = this.inflight.get(tag) ?? { n: 0, bytes: 0 };
      const heldTotal = [...this.inflight.values()].reduce((a, r) => a + r.bytes, 0);
      if ((await this.store.countOpenUploads(tag)) + held.n >= c.openUploads) {
        throw new ApiError("QUOTA_EXCEEDED", "too many unfinished uploads", 60);
      }
      if ((await this.store.pendingBytes(tag)) + held.bytes + totalBytes > c.pendingBytes) {
        throw new ApiError("QUOTA_EXCEEDED", "too many unfinished bytes", 60);
      }
      await this.checkPool(totalBytes + heldTotal, now);

      for (const ch of checks) this.w.add(ch.key, ch.amount, ch.window, now);
      if (spent) this.pow.consume(spent);
      this.inflight.set(tag, { n: held.n + 1, bytes: held.bytes + totalBytes });
      let released = false;
      return {
        release: () => {
          if (released) return;
          released = true;
          const cur = this.inflight.get(tag);
          if (!cur) return;
          const next = { n: cur.n - 1, bytes: cur.bytes - totalBytes };
          if (next.n <= 0) this.inflight.delete(tag);
          else this.inflight.set(tag, next);
        },
      };
    });
  }

  private async locked<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.chain;
    let done!: () => void;
    this.chain = new Promise<void>((r) => {
      done = r;
    });
    await prev;
    try {
      return await fn();
    } finally {
      done();
    }
  }

  /** The anonymous pool: warns at 70%, refuses new anonymous drops at 90%. Room capacity is never touched. */
  private async checkPool(totalBytes: number, now: number): Promise<void> {
    if (this.cfg.maxTotalBytes <= 0) return;
    const cap = this.cfg.maxTotalBytes * this.cfg.anonymousShare;
    const used = await this.store.totalBytes("drop");
    if (used + totalBytes > cap * 0.9)
      throw new ApiError("QUOTA_EXCEEDED", "anonymous capacity is full for now", 3600);
    if (used + totalBytes > cap * 0.7 && now - this.lastPoolWarn > HOUR) {
      this.lastPoolWarn = now;
      this.log("pool_70", { used, cap });
    }
  }

  /** Cheap per-client throttle for the public read endpoints. */
  rate(client: ClientId): void {
    const now = this.clock.now();
    const limit = this.cfg.publicRequestsPerMinute;
    for (const [key, lim] of [
      [`r:${client.key}`, limit],
      [`r:${client.aggregate}`, limit * this.cfg.aggregateMultiplier],
    ] as const) {
      const wait = this.w.wait(key, 1, 60, lim, now);
      if (wait > 0) throw new ApiError("RATE_LIMITED", "too many requests", wait);
    }
    this.w.add(`r:${client.key}`, 1, 60, now);
    this.w.add(`r:${client.aggregate}`, 1, 60, now);
  }

  gc(): void {
    const now = this.clock.now();
    this.w.gc(now, DAY);
    this.pow.gc(now);
  }
}
