// Fixed-window counters, in memory and per process: the building block of every quota in the services.
interface Slot {
  start: number;
  n: number;
}

export class Windows {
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
