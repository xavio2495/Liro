// The operator's audit log (SPEC-SERVICES §3.4): every takedown and restore, append-only and tamper-evident. Each line carries
// the hash of the line before it, so editing or removing a past line breaks every hash after it, and SQL triggers refuse an
// UPDATE or DELETE in the first place. Nothing in a line is private: a time, an action, a document id, the kind of report, and
// the operator's name; never the reporter and never content. The head hash can be published (or anchored) with the monthly count,
// so the operator cannot quietly rewrite history after the fact.
import { sha256Hex } from "@liro/service-kit";
import type { AuditRow, RelayStore } from "./store.js";

export const GENESIS = "0".repeat(64);
const line = (r: Pick<AuditRow, "at" | "action" | "docId" | "kind" | "operator">): string =>
  `${r.at}|${r.action}|${r.docId}|${r.kind}|${r.operator}`;
export const hashOf = (
  prev: string,
  r: Pick<AuditRow, "at" | "action" | "docId" | "kind" | "operator">,
): string => sha256Hex(`${prev}|${line(r)}`);

export interface Transparency {
  month: string;
  withdrawn: number;
  restored: number;
  byKind: Record<string, number>;
  /** Entries in the whole log and the hash of the last one: publish both with the figures. */
  entries: number;
  head: string;
}

export class AuditLog {
  constructor(private readonly store: RelayStore) {}

  /** Refuses what is not plain text: called before anything is blocked or written. */
  static check(e: { docId: string; kind: string; operator: string }): void {
    if (!/^[A-Za-z0-9._@-]{1,64}$/.test(e.operator))
      throw new RangeError("operator name is not plain text");
    if (!/^[0-9a-f]{64}$/.test(e.docId))
      throw new RangeError("docId must be 64 lowercase hex characters");
    if (!/^[a-z]{1,16}$/.test(e.kind)) throw new RangeError("kind is not plain text");
  }

  append(e: {
    at: number;
    action: "withdraw" | "restore";
    docId: string;
    kind: string;
    operator: string;
  }): AuditRow {
    AuditLog.check(e);
    // another command may append between our read of the head and our write: the store refuses a stale head, we read again
    for (let attempt = 0; ; attempt++) {
      const prev = this.store.auditLast()?.hash ?? GENESIS;
      try {
        return this.store.auditAppend({ ...e, prev, hash: hashOf(prev, e) });
      } catch (err) {
        if (attempt >= 4) throw err;
      }
    }
  }

  /** Recomputes every hash from the start: where it first breaks, if it does. */
  verify(): { ok: true; entries: number; head: string } | { ok: false; brokenAt: number } {
    let prev = GENESIS;
    let n = 0;
    for (const r of this.store.auditAll()) {
      if (r.prev !== prev || r.hash !== hashOf(prev, r)) return { ok: false, brokenAt: r.seq };
      prev = r.hash;
      n++;
    }
    return { ok: true, entries: n, head: prev };
  }

  /** The figures for one UTC month (YYYY-MM) and the log's current head. */
  transparency(month: string): Transparency {
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) throw new RangeError("month is YYYY-MM");
    const out: Transparency = {
      month,
      withdrawn: 0,
      restored: 0,
      byKind: {},
      entries: 0,
      head: GENESIS,
    };
    for (const r of this.store.auditAll()) {
      out.entries++;
      out.head = r.hash;
      if (new Date(r.at * 1000).toISOString().slice(0, 7) !== month) continue;
      if (r.action === "withdraw") {
        out.withdrawn++;
        out.byKind[r.kind] = (out.byKind[r.kind] ?? 0) + 1;
      } else out.restored++;
    }
    return out;
  }
}
