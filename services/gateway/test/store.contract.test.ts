// The same script, run against the SQLite store and the Postgres store (a real Postgres engine, in process): every answer must
// be identical. The gateway's other tests run on SQLite; this is what ties the hosted store to them.
import { afterAll, describe, expect, it } from "vitest";
import {
  type BlobRow,
  type DocRow,
  type GatewayStore,
  SqliteStore,
  type UploadRow,
  type VerifierRow,
} from "../src/store.js";
import { pgStore } from "./support/pg.js";

const T = 1_800_000_000;
const DAY = 86_400;
const id = (n: number, p = "a") => `${p}${String(n).padStart(25, "2")}`.slice(0, 26);
const hex = (c: string) => c.repeat(64);

const blob = (n: number, uploadId: string, over: Partial<BlobRow> = {}): BlobRow => ({
  blobId: id(n),
  uploadId,
  role: n === 1 ? "body" : n === 2 ? "envelope" : "sidecar",
  size: n === 1 ? 6_000_000_000 : 600,
  sha256: null,
  storageKey: `blobs/${id(n)}`,
  providerUploadId: null,
  state: "pending",
  mode: n === 1 ? "multipart" : "single",
  partSize: 16_777_216,
  partCount: n === 1 ? 358 : 1,
  createdAt: T + n,
  expiresAt: null,
  ttlDays: 7,
  blobClass: "drop",
  downloadLimit: null,
  downloadsUsed: 0,
  deleteHash: hex("d"),
  watchHash: n === 1 ? hex("w") : null,
  purgeAt: null,
  reminded: false,
  takedown: null,
  ...over,
});

const upload = (uid: string, ip: string | null, over: Partial<UploadRow> = {}): UploadRow => ({
  id: uid,
  capHash: hex("c"),
  state: "open",
  createdAt: T,
  expiresAt: T + DAY,
  roomId: hex("r"),
  ipKey: ip,
  ...over,
});

const doc = (over: Partial<DocRow> = {}): DocRow => ({
  docId: hex("1"),
  epoch: 0,
  manifestHash: hex("2"),
  uploadId: "up1",
  roomId: hex("r"),
  envelopeBlob: id(2),
  rosterBlob: null,
  bodyBlob: id(1),
  sidecars: [id(3)],
  sizePadded: 600,
  state: "unanchored",
  createdAt: T,
  expiresAt: T + 3600,
  checkedAt: T,
  takedown: null,
  ...over,
});

/** Every step's answer, in order. Plain data only, so two stores can be compared with toEqual. */
async function script(s: GatewayStore): Promise<unknown[]> {
  const out: unknown[] = [];
  const log = (label: string, v: unknown) => out.push([label, v ?? null]);

  const vs: VerifierRow[] = [
    { blobId: id(1), kind: "link", id: "k1", hash: hex("1") },
    { blobId: id(1), kind: "member", id: "m1", hash: hex("2") },
  ];
  await s.createUpload(upload("up1", "tag1"), [blob(1, "up1"), blob(2, "up1"), blob(3, "up1")], vs);
  await s.createUpload(upload("up2", "tag1"), [blob(4, "up2")], []);
  log("upload", await s.getUpload("up1"));
  log("no upload", await s.getUpload("nope"));
  log("blobs of up1", await s.getBlobsByUpload("up1"));
  log("blob big", await s.getBlob(id(1)));
  log(
    "pending",
    (await s.blobsInState("pending", 10)).map((b) => b.blobId),
  );
  log("verifiers", await s.getVerifiers(id(1), "link"));
  log("open uploads", await s.countOpenUploads("tag1"));
  log("pending bytes", await s.pendingBytes("tag1"));
  log("drop bytes", await s.totalBytes("drop"));

  for (const n of [1, 2, 3])
    await s.updateBlob(id(n), { state: "ready", expiresAt: T + n * 100, reminded: false });
  log("ready bytes", await s.totalReadyBytes());
  log("cas ok", await s.updateBlobIf(id(1), ["ready"], { downloadLimit: 2 }));
  log("cas refused", await s.updateBlobIf(id(1), ["pending"], { downloadLimit: 9 }));
  log("empty patch", await s.updateBlobIf(id(1), ["ready"], {}));
  await s.setUploadState("up1", "completed");
  log("up1 after complete (client tag dropped)", await s.getUpload("up1"));
  log("open uploads after", await s.countOpenUploads("tag1"));

  // downloads: a limit of 2, a session that re-signs for free
  const m = (session: string | undefined, newSession: string, now: number) =>
    s.mintDownload({
      blobId: id(1),
      verifierHash: hex("1"),
      session,
      newSession,
      now,
      sessionTtl: 600,
    });
  const a = await m(undefined, "s1", T + 10);
  log("mint 1", a);
  log("mint 2 (same session)", await m("s1", "s2", T + 20));
  log("mint 3 (new)", await m(undefined, "s3", T + 30));
  log("mint 4 (limit)", await m(undefined, "s4", T + 40));
  log("live session", await s.hasLiveSession(id(1), hex("1"), "s1", T + 50));
  log("expired session", await s.hasLiveSession(id(1), hex("1"), "s1", T + 5000));

  // expiry
  log(
    "due expired",
    (await s.dueExpired(T + 250, 10)).map((b) => b.blobId),
  );
  log(
    "reminders",
    (await s.dueReminders(T + 100, 300, 10)).map((b) => b.blobId),
  );
  log("claim", await s.claimExpired(id(1), T + 150));
  log("claim again", await s.claimExpired(id(1), T + 150));
  log("claim not due", await s.claimExpired(id(3), T + 150));
  log(
    "expired uploads",
    (await s.expiredUploads(T + 2 * DAY, 10)).map((u) => u.id),
  );

  // outbox
  await s.addEvent("download", id(1), T + 60);
  await s.addEvent("expired", id(2), T + 61);
  const ev = await s.pendingEvents(10);
  log("events", ev);
  await s.markDelivered([ev[0]?.seq ?? 0], T + 70);
  log(
    "events after delivery",
    (await s.pendingEvents(10)).map((e) => e.kind),
  );
  await s.markDelivered([], T + 70);

  // documents
  log("insert doc", await s.insertDoc(doc(), 2));
  log("insert doc again", await s.insertDoc(doc(), 2));
  log("insert doc 2", await s.insertDoc(doc({ manifestHash: hex("3"), uploadId: "up3" }), 2));
  log("insert doc full", await s.insertDoc(doc({ manifestHash: hex("4"), uploadId: "up4" }), 2));
  log("doc rows", await s.getDocRows(hex("1")));
  log("live unanchored", (await s.liveUnanchoredDocs(T + 10, 10)).length);
  await s.markDocChecked(doc(), T + 99);
  log("anchor", await s.anchorDoc(doc()));
  log("anchor late candidate", await s.anchorDoc(doc({ manifestHash: hex("3"), uploadId: "up3" })));
  log("anchor gone", await s.anchorDoc(doc({ manifestHash: hex("9"), uploadId: "up9" })));
  log("docs for sidecar", await s.getAnchoredDocsForBlob(id(3)));
  log("docs for body", (await s.getAnchoredDocsForBlob(id(1))).length);
  log("docs for stranger", (await s.getAnchoredDocsForBlob(id(20))).length);

  // takedown and restore
  await s.updateBlob(id(2), { state: "ready", expiresAt: T + DAY });
  await s.updateBlob(id(3), { state: "ready", expiresAt: T + DAY });
  log("takedown", await s.takedownDoc(hex("1"), "spam", T + 200));
  log("takedown twice", await s.takedownDoc(hex("1"), "spam", T + 201));
  log("blob while held", (await s.getBlob(id(3)))?.takedown);
  log("restore", await s.restoreDoc(hex("1"), T + 300));
  log("restore twice", await s.restoreDoc(hex("1"), T + 301));
  log(
    "events of takedown",
    (await s.pendingEvents(20)).map((e) => [e.kind, e.detail ?? null]),
  );

  // vouchers: per voucher, per issuer a day, and the open pool
  const v = (bytes: number, now: number, issuer = true, open = false) =>
    s.takeVoucherBytes(
      "v1",
      1000,
      T + DAY,
      bytes,
      now,
      issuer ? { name: "iss", bytesPerDay: 700 } : undefined,
      open ? { bytesPerDay: 900 } : undefined,
    );
  log("voucher 400", await v(400, T));
  log("voucher 300", await v(300, T + 1));
  log("voucher issuer cap", await v(10, T + 2));
  log("voucher no issuer, over its own max", await v(400, T + 3, false));
  log("voucher next day", await v(100, T + DAY + 5));
  log(
    "voucher open pool",
    await s.takeVoucherBytes("v2", 5000, T + DAY, 800, T, undefined, { bytesPerDay: 900 }),
  );
  log(
    "voucher open pool over",
    await s.takeVoucherBytes("v3", 5000, T + DAY, 200, T, undefined, { bytesPerDay: 900 }),
  );

  // purge: tombstones, old sessions, delivered events, closed uploads with no blobs
  await s.updateBlob(id(4), { state: "expired", purgeAt: T + 400 });
  log("purge early", await s.purge(T + 399));
  log("purge", await s.purge(T + 401));
  log("blob after purge", await s.getBlob(id(4)));
  log("docs purge", await s.purgeDocs(T + 7200));
  await s.deleteDoc(doc());
  log("doc rows after delete", (await s.getDocRows(hex("1"))).length);
  return out;
}

describe("the Postgres store answers like the SQLite store", () => {
  const closers: (() => Promise<void> | void)[] = [];
  afterAll(async () => {
    for (const c of closers) await c();
  });

  it("gives identical answers to the same script", async () => {
    const sqlite = new SqliteStore(":memory:");
    closers.push(() => sqlite.close());
    const pg = await pgStore();
    closers.push(pg.close);
    const a = await script(sqlite);
    const b = await script(pg.store);
    expect(a.length).toBeGreaterThan(55);
    for (let i = 0; i < a.length; i++) expect(b[i], String((a[i] as unknown[])[0])).toEqual(a[i]);
  });

  it("a sixty-gigabyte blob and a time past 2038 are not squeezed into 32 bits", async () => {
    const pg = await pgStore();
    closers.push(pg.close);
    await pg.store.createUpload(
      upload("u9", null, { createdAt: 4_000_000_000, expiresAt: 4_100_000_000 }),
      [blob(1, "u9", { size: 60_000_000_000, createdAt: 4_000_000_000 })],
      [],
    );
    const b = await pg.store.getBlob(id(1));
    expect(b?.size).toBe(60_000_000_000);
    expect(b?.createdAt).toBe(4_000_000_000);
    expect(await pg.store.totalBytes("drop")).toBe(60_000_000_000);
  });

  it("a counter is exact when many requests race for the last bytes of a voucher", async () => {
    const pg = await pgStore();
    closers.push(pg.close);
    const results = await Promise.all(
      Array.from({ length: 8 }, () => pg.store.takeVoucherBytes("race", 500, T + DAY, 100, T)),
    );
    expect(results.filter(Boolean)).toHaveLength(5);
  });
});
