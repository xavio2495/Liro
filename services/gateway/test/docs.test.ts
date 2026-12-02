import { createHash } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import type { PresignedRequest } from "../src/api.js";
import { type DocumentRecord, StubChainReader } from "../src/chain.js";
import { bytes, type Harness, makeHarness, sha256, token } from "./support/harness.js";

const DAY = 86_400;
const DOC = "d".repeat(64);
const ROOM = "a".repeat(64);
const live: Harness[] = [];
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});

const record = (manifestHash: string, epoch = 0): DocumentRecord => ({
  manifestHash,
  epoch: BigInt(epoch),
  formatVersion: 2,
  status: 1,
  anchoredAt: 1n,
  anchoredBlock: 1n,
  registeredAt: 1n,
  registeredBlock: 1n,
});

function mk(
  o: {
    chain?: StubChainReader;
    hasher?: boolean;
    none?: boolean;
    env?: Record<string, string>;
  } = {},
) {
  const chain = o.chain ?? new StubChainReader();
  const h = makeHarness({
    env: o.env,
    overrides: {
      chain,
      ...(o.hasher ? { manifestHashOf: (b: Uint8Array) => sha256(b) } : {}),
      ...(o.none ? { manifestHashOf: null } : {}),
    },
  });
  live.push(h);
  return { h, chain };
}

interface Transfer {
  uploadId: string;
  cap: string;
  envelope: { blobId: string; data: Uint8Array };
  body: { blobId: string; data: Uint8Array };
  roster?: { blobId: string };
  sidecar?: { blobId: string };
}

/** A whole transfer in one upload: envelope + body (+ roster, + sidecar), all single-request blobs. */
async function transfer(
  h: Harness,
  o: {
    envelope?: Uint8Array;
    roster?: boolean;
    sidecar?: boolean;
    roomId?: string;
    complete?: boolean;
  } = {},
): Promise<Transfer> {
  const envelope = o.envelope ?? bytes(600, 11);
  const body = bytes(2000, 12);
  const specs: { role: string; data: Uint8Array }[] = [
    { role: "envelope", data: envelope },
    { role: "body", data: body },
  ];
  if (o.roster) specs.push({ role: "roster", data: bytes(300, 13) });
  if (o.sidecar) specs.push({ role: "sidecar", data: bytes(100, 14) });
  const init = await h.call("POST", "/v1/uploads", {
    body: {
      ...(o.roomId ? { roomId: o.roomId } : {}),
      blobs: specs.map((s) => ({
        role: s.role,
        size: s.data.length,
        sha256: sha256(s.data),
        deleteVerifier: token().h,
      })),
    },
  });
  expect(init.status).toBe(201);
  for (const [i, s] of specs.entries()) {
    expect((await h.send(init.json.blobs[i].partUrls[0] as PresignedRequest, s.data)).status).toBe(
      200,
    );
  }
  if (o.complete !== false) {
    const done = await h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
      bearer: init.json.uploadCap,
      body: { blobs: init.json.blobs.map((b: { blobId: string }) => ({ blobId: b.blobId })) },
    });
    expect(done.status).toBe(200);
  }
  const id = (role: string) =>
    init.json.blobs.find((b: { role: string }) => b.role === role)?.blobId as string;
  return {
    uploadId: init.json.uploadId,
    cap: init.json.uploadCap,
    envelope: { blobId: id("envelope"), data: envelope },
    body: { blobId: id("body"), data: body },
    roster: o.roster ? { blobId: id("roster") } : undefined,
    sidecar: o.sidecar ? { blobId: id("sidecar") } : undefined,
  };
}

const hashOf = (t: Transfer): string => createHash("sha256").update(t.envelope.data).digest("hex");

function register(
  h: Harness,
  t: Transfer,
  o: { epoch?: number; manifestHash?: string; doc?: string; cap?: string; extra?: object } = {},
) {
  return h.call("POST", `/v1/d/${o.doc ?? DOC}/register`, {
    bearer: o.cap ?? t.cap,
    body: {
      roomId: ROOM,
      epoch: o.epoch ?? 0,
      manifestHash: o.manifestHash ?? hashOf(t),
      envelopeBlobId: t.envelope.blobId,
      bodyBlobId: t.body.blobId,
      sizePadded: t.body.data.length,
      ...(t.roster ? { rosterBlobId: t.roster.blobId } : {}),
      ...(t.sidecar ? { sidecars: [t.sidecar.blobId] } : {}),
      ...o.extra,
    },
  });
}

describe("register and resolve", () => {
  it("registers a transfer as unanchored, resolves it, and serves the public bytes uncached", async () => {
    const { h } = mk();
    const t = await transfer(h, { roster: true, sidecar: true });
    const reg = await register(h, t);
    expect(reg.status).toBe(201);
    expect(reg.json).toMatchObject({ anchored: false, expiresAt: h.clock.now() + DAY });

    const res = await h.call("GET", `/v1/d/${DOC}`);
    expect(res.status).toBe(200);
    expect(res.json).toMatchObject({
      roomId: ROOM,
      network: "qorechain-diana",
      anchored: false,
      current: 0,
    });
    expect(res.json.epochs[0]).toMatchObject({
      epoch: 0,
      anchored: false,
      envelopeBlobId: t.envelope.blobId,
      rosterBlobId: t.roster?.blobId,
      sidecars: [t.sidecar?.blobId],
      bodyBlobId: t.body.blobId,
      sizePadded: 2000,
    });

    const env = await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/envelope`));
    expect(env.status).toBe(200);
    expect(new Uint8Array(await env.arrayBuffer())).toEqual(t.envelope.data);
    expect(env.headers.get("cache-control")).toBe("no-store"); // [R-3] unanchored
    const roster = await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/roster?epoch=0`));
    expect(roster.status).toBe(200);
  });

  it("repeats idempotently from the same upload", async () => {
    const { h } = mk();
    const t = await transfer(h);
    expect((await register(h, t)).status).toBe(201);
    expect((await register(h, t)).status).toBe(200);
  });

  it("flips to anchored when the chain's anchor matches, and says so in resolve", async () => {
    const { h, chain } = mk();
    const t = await transfer(h);
    await register(h, t);
    h.clock.advance(31);
    expect((await h.gw.docs.reconcile()).anchored).toBe(0); // nothing on chain yet
    chain.setDocument(ROOM, DOC, record(hashOf(t)));
    h.clock.advance(120);
    expect((await h.gw.docs.reconcile()).anchored).toBe(1);
    expect((await h.call("GET", `/v1/d/${DOC}`)).json.anchored).toBe(true);
  });

  it("is anchored at once when the chain already has the document at registration time", async () => {
    const { h, chain } = mk();
    const t = await transfer(h);
    chain.setDocument(ROOM, DOC, record(hashOf(t)));
    expect((await register(h, t)).json.anchored).toBe(true);
  });

  it("drops a candidate whose manifest hash the chain contradicts", async () => {
    const { h, chain } = mk();
    const real = await transfer(h);
    const junk = await transfer(h, { envelope: bytes(600, 99) });
    await register(h, junk, { manifestHash: "9".repeat(64) });
    await register(h, real);
    chain.setDocument(ROOM, DOC, record(hashOf(real)));
    h.clock.advance(31);
    const r = await h.gw.docs.reconcile();
    expect(r).toMatchObject({ anchored: 1, dropped: 1 });
    const res = await h.call("GET", `/v1/d/${DOC}`);
    expect(res.json.epochs).toHaveLength(1);
    expect(res.json.epochs[0].envelopeBlobId).toBe(real.envelope.blobId);
  });

  it("has no first-writer-wins: a stranger registering first cannot make the sender's call fail", async () => {
    const { h } = mk();
    const stranger = await transfer(h, { envelope: bytes(600, 77) });
    const sender = await transfer(h);
    expect((await register(h, stranger)).status).toBe(201); // junk under its own declared hash
    expect((await register(h, sender)).status).toBe(201); // the sender is not told 409
  });

  it("shows the oldest candidate before anchoring, so a later arrival does not shadow the sender", async () => {
    const { h } = mk();
    const sender = await transfer(h);
    await register(h, sender);
    h.clock.advance(5);
    const late = await transfer(h, { envelope: bytes(600, 55) });
    await register(h, late, { manifestHash: hashOf(sender) }); // same declared hash, different bytes
    const res = await h.call("GET", `/v1/d/${DOC}`);
    expect(res.json.epochs[0].envelopeBlobId).toBe(sender.envelope.blobId);
  });

  it("with the envelope hash function, junk under the right declared hash is refused outright", async () => {
    const { h } = mk({ hasher: true });
    const sender = await transfer(h);
    const junk = await transfer(h, { envelope: bytes(600, 55) });
    const r = await register(h, junk, { manifestHash: hashOf(sender) });
    expect(r.status).toBe(422);
    expect(r.json.error.code).toBe("HASH_MISMATCH");
    expect((await register(h, sender)).status).toBe(201);
  });

  it("caps pending candidates per document", async () => {
    const { h } = mk({ env: { MAX_DOC_CANDIDATES: "2" } });
    const ts = [await transfer(h), await transfer(h), await transfer(h)];
    expect((await register(h, ts[0] as Transfer)).status).toBe(201);
    expect((await register(h, ts[1] as Transfer)).status).toBe(201);
    expect((await register(h, ts[2] as Transfer)).status).toBe(409);
  });

  it("forgets an unanchored registration after 24 hours", async () => {
    const { h } = mk();
    const t = await transfer(h);
    await register(h, t);
    h.clock.advance(DAY - 1);
    expect((await h.call("GET", `/v1/d/${DOC}`)).status).toBe(200);
    h.clock.advance(2);
    expect((await h.call("GET", `/v1/d/${DOC}`)).status).toBe(404);
    expect((await h.gw.docs.reconcile()).purged).toBe(1);
  });

  it("lists every epoch and serves a chosen epoch's envelope (older epochs anchor through the events)", async () => {
    const { h, chain } = mk();
    const e0 = await transfer(h, { envelope: bytes(500, 1) });
    const e1 = await transfer(h, { envelope: bytes(500, 2) });
    chain.setAnchoredHash(ROOM, DOC, 0, hashOf(e0));
    chain.setDocument(ROOM, DOC, record(hashOf(e1), 1));
    expect((await register(h, e0, { epoch: 0 })).json.anchored).toBe(true);
    expect((await register(h, e1, { epoch: 1 })).json.anchored).toBe(true);
    const res = await h.call("GET", `/v1/d/${DOC}`);
    expect(res.json.current).toBe(1);
    expect(res.json.epochs.map((e: { epoch: number }) => e.epoch)).toEqual([0, 1]);
    const old = await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/envelope?epoch=0`));
    expect(new Uint8Array(await old.arrayBuffer())).toEqual(e0.envelope.data);
    const cur = await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/envelope`));
    expect(new Uint8Array(await cur.arrayBuffer())).toEqual(e1.envelope.data);
  });

  it("leaves a candidate pending when the chain cannot be read, and does not re-check inside the back-off", async () => {
    const chain = new StubChainReader();
    let calls = 0;
    let fail = true;
    const real = chain.getDocument.bind(chain);
    chain.getDocument = async (r, d) => {
      calls++;
      if (fail) throw new Error("rpc down");
      return real(r, d);
    };
    const { h } = mk({ chain });
    const t = await transfer(h);
    await register(h, t); // one check at registration
    expect(calls).toBe(1);
    h.clock.advance(10);
    await h.gw.docs.reconcile();
    expect(calls).toBe(1); // inside the 30 s back-off
    h.clock.advance(25);
    const r = await h.gw.docs.reconcile();
    expect(calls).toBe(2);
    expect(r).toMatchObject({ anchored: 0, dropped: 0 }); // trouble never drops a candidate
    fail = false;
    chain.setDocument(ROOM, DOC, record(hashOf(t)));
    h.clock.advance(31);
    expect((await h.gw.docs.reconcile()).anchored).toBe(1);
  });
});

describe("cache headers [R-3]", () => {
  it("is immutable only when anchored and the gateway could check the envelope hash", async () => {
    const { h, chain } = mk({ hasher: true });
    const t = await transfer(h);
    await register(h, t);
    const before = await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/envelope`));
    expect(before.headers.get("cache-control")).toBe("no-store");
    chain.setDocument(ROOM, DOC, record(hashOf(t)));
    h.clock.advance(31);
    await h.gw.docs.reconcile();
    const after = await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/envelope`));
    expect(after.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
  });

  it("stays no-store when anchored but no envelope hash function is configured", async () => {
    const { h, chain } = mk();
    const t = await transfer(h);
    chain.setDocument(ROOM, DOC, record(hashOf(t)));
    await register(h, t);
    const r = await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/envelope`));
    expect(r.headers.get("cache-control")).toBe("no-store");
  });
});

describe("register is off until the envelope hash exists [S-1]", () => {
  it("answers 503 and stores nothing in a production-like profile with no hash function", async () => {
    const { h } = mk({ env: { DOC_REGISTER_UNVERIFIED: "false" }, none: true });
    const t = await transfer(h);
    const r = await register(h, t);
    expect(r.status).toBe(503);
    expect((await h.call("GET", `/v1/d/${DOC}`)).status).toBe(404);
  });

  it("is on when the hash function is configured, and a flip reads the chain", async () => {
    const { h, chain } = mk({ hasher: true, env: { DOC_REGISTER_UNVERIFIED: "false" } });
    const t = await transfer(h);
    expect((await register(h, t)).status).toBe(201);
    let reads = 0;
    const real = chain.getDocument.bind(chain);
    chain.getDocument = async (a, b) => {
      reads++;
      return real(a, b);
    };
    chain.setDocument(ROOM, DOC, record(hashOf(t)));
    h.clock.advance(31);
    await h.gw.docs.reconcile();
    expect(reads).toBe(1);
    const res = await h.call("GET", `/v1/d/${DOC}`);
    expect(res.json.anchored).toBe(true);
  });
});

describe("register is guarded", () => {
  it("needs the capability of the upload that holds the blobs", async () => {
    const { h } = mk();
    const mine = await transfer(h);
    const other = await transfer(h);
    expect((await register(h, mine, { cap: other.cap })).status).toBe(404); // someone else's cap
    expect((await register(h, mine, { cap: token().token })).status).toBe(404);
    const res = await h.call("POST", `/v1/d/${DOC}/register`, { body: {} });
    expect(res.status).toBe(401);
    // a valid cap cannot attach blobs of another upload
    const r = await h.call("POST", `/v1/d/${DOC}/register`, {
      bearer: mine.cap,
      body: {
        roomId: ROOM,
        epoch: 0,
        manifestHash: hashOf(mine),
        envelopeBlobId: mine.envelope.blobId,
        bodyBlobId: other.body.blobId,
        sizePadded: 2000,
      },
    });
    expect(r.status).toBe(403);
  });

  it("checks roles, sizes, readiness and the room the upload was started for", async () => {
    const { h } = mk();
    const t = await transfer(h);
    const swapped = await h.call("POST", `/v1/d/${DOC}/register`, {
      bearer: t.cap,
      body: {
        roomId: ROOM,
        epoch: 0,
        manifestHash: hashOf(t),
        envelopeBlobId: t.body.blobId,
        bodyBlobId: t.envelope.blobId,
        sizePadded: 600,
      },
    });
    expect(swapped.status).toBe(400);
    expect((await register(h, t, { extra: { sizePadded: 1999 } })).status).toBe(400);
    expect((await register(h, t, { extra: { unknown: 1 } })).status).toBe(400);
    expect((await register(h, t, { doc: "short" })).status).toBe(404);

    const open = await transfer(h, { complete: false });
    expect((await register(h, open)).status).toBe(409);

    const scoped = await transfer(h, { roomId: "b".repeat(64) });
    expect((await register(h, scoped)).status).toBe(400); // registers for ROOM, started for another
  });

  it("answers 404 for unknown documents, a missing roster, a bad epoch and an expired envelope", async () => {
    const { h } = mk();
    expect((await h.call("GET", `/v1/d/${DOC}`)).status).toBe(404);
    expect((await h.call("GET", "/v1/d/nothex")).status).toBe(404);
    const t = await transfer(h);
    await register(h, t);
    expect((await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/roster`))).status).toBe(404);
    expect(
      (await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/envelope?epoch=x`))).status,
    ).toBe(400);
    expect(
      (await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/envelope?epoch=5`))).status,
    ).toBe(404);
  });
});
