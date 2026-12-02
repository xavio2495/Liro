import { describe, expect, it } from "vitest";
import { AuditLog, GENESIS, hashOf } from "../src/audit.js";
import { RelayStore } from "../src/store.js";
import { takedown } from "../src/takedown.js";

// Probes of the operator's audit log and takedown order (dev-tester).
const DOC = "d".repeat(64);
const entry = (at: number, docId = DOC) => ({
  at,
  action: "withdraw" as const,
  docId,
  kind: "spam",
  operator: "ops",
});

describe("the audit log", () => {
  it("is append-only: an update or a delete is refused by the database, and a clean log verifies", () => {
    const store = new RelayStore(":memory:");
    const log = new AuditLog(store);
    log.append(entry(1));
    log.append(entry(2));
    expect(log.verify()).toMatchObject({ ok: true, entries: 2 });
    const db = (store as unknown as { db: { exec(s: string): void } }).db;
    expect(() => db.exec("UPDATE audit SET kind = 'other' WHERE seq = 1")).toThrow(/append-only/);
    expect(() => db.exec("DELETE FROM audit WHERE seq = 2")).toThrow(/append-only/);
    store.close();
  });

  it("an edit made behind the triggers (dropped) is found at the first changed line", () => {
    const store = new RelayStore(":memory:");
    const log = new AuditLog(store);
    for (let i = 1; i <= 4; i++) log.append(entry(i));
    const db = (store as unknown as { db: { exec(s: string): void } }).db;
    db.exec("DROP TRIGGER audit_no_update");
    db.exec("UPDATE audit SET kind = 'other' WHERE seq = 2");
    expect(log.verify()).toEqual({ ok: false, brokenAt: 2 });
    store.close();
  });

  it("refuses operator names, document ids and kinds that are not plain text", () => {
    const store = new RelayStore(":memory:");
    const log = new AuditLog(store);
    for (const bad of [
      { ...entry(1), operator: "ops\nroot" },
      { ...entry(1), operator: "x".repeat(65) },
      { ...entry(1), docId: "D".repeat(64) },
      { ...entry(1), kind: "spam!" },
    ])
      expect(() => log.append(bad)).toThrow(RangeError);
    expect(store.auditAll()).toEqual([]);
    store.close();
  });

  // GTD-4: nothing in the table says that an entry's `prev` must be the hash of the entry before it. Two operator commands run at
  // the same moment in two processes can both read the same last line and both append: the log then holds a fork and `verify`
  // reports tampering where there was none, which an operator would read as an attack and nobody could repair.
  it.fails("a line computed from a head that has moved on is refused", () => {
    const store = new RelayStore(":memory:");
    const log = new AuditLog(store);
    const first = log.append(entry(1));
    log.append(entry(2)); // the head has moved on
    const stale = { ...entry(3, "e".repeat(64)), prev: first.hash, hash: "" };
    stale.hash = hashOf(first.hash, stale);
    expect(() => store.auditAppend(stale)).toThrow();
    expect(log.verify().ok).toBe(true);
    store.close();
  });

  it("the monthly figures count only that month and carry the head, and an empty log has the genesis head", () => {
    const store = new RelayStore(":memory:");
    const log = new AuditLog(store);
    expect(log.transparency("2026-12")).toMatchObject({ entries: 0, head: GENESIS });
    log.append(entry(1_796_300_000));
    log.append({ ...entry(1_796_400_000), action: "restore" });
    const t = log.transparency("2026-12");
    expect(t.withdrawn).toBe(1);
    expect(t.entries).toBe(2);
    expect(() => log.transparency("2026-13")).toThrow(RangeError);
    store.close();
  });
});

describe("the order of a takedown", () => {
  // GTD-5: the document is blocked BEFORE the audit line is written, and the line is where a bad document id is refused. A
  // refused command leaves its block behind with no line saying who asked.
  it.fails("a takedown that is refused leaves no block behind", async () => {
    const store = new RelayStore(":memory:");
    let blocked = false;
    const real = store.blockDoc.bind(store);
    store.blockDoc = (...a: Parameters<typeof real>) => {
      blocked = true;
      return real(...a);
    };
    const r = await takedown(
      { config: { gatewayAdmin: null }, store, now: () => 1, operator: "ops" },
      "not-a-doc-id",
      "spam",
    ).then(
      () => "done",
      () => "refused",
    );
    expect(r).toBe("refused");
    expect(blocked).toBe(false);
    store.close();
  });
});
