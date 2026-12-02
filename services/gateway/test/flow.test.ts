// The cross-service flow of SPEC-SERVICES §7, end to end in one process with no network: the REAL gateway, sponsor and relay apps
// talk to each other through in-process fetches and share ONE fake chain. The envelope is a real, signed v2 envelope, so the
// gateway's registration, the sponsor's precheck and the gateway's chain-gated access policy all read the same bytes.
//   send to members: upload -> register -> sponsor anchors -> the chain records it -> the gateway sees it anchored ->
//   the relay (asked through the gateway) will notify -> a member downloads (chain-gated) -> a download notice reaches the sender;
//   then stop sharing: revoke -> a re-keyed epoch -> the old version is refused.
import { createHash } from "node:crypto";
import { v2 } from "@liro/envelope";
import { ManualClock } from "@liro/service-kit";
import { mldsa87 } from "@qorechain/pqc";
import { afterEach, describe, expect, it } from "vitest";
import { build } from "../../../packages/envelope/test/support/v2-fixtures.js";
import { parseRelayConfig } from "../../relay/src/config.js";
import { MemoryMailer } from "../../relay/src/mail.js";
import { createRelay } from "../../relay/src/relay.js";
import { RelayStore } from "../../relay/src/store.js";
import { restore, takedown } from "../../relay/src/takedown.js";
import { AnchorStore } from "../../sponsor/src/anchor.js";
import { parseSponsorConfig } from "../../sponsor/src/config.js";
import { EnvelopePrecheck } from "../../sponsor/src/precheck.js";
import { createSponsor } from "../../sponsor/src/sponsor.js";
import { SponsorStore } from "../../sponsor/src/store.js";
import { createAdminApp } from "../src/admin.js";
import { StubChainReader } from "../src/chain.js";
import { bytes, type Harness, makeHarness, T0, token } from "./support/harness.js";

const APP = "https://app.example.eu";
const WEBHOOK_SECRET = "w".repeat(40);
const SPONSOR_EVM = `0x${"33".repeat(20)}`;
const SIGNER_EVM = `0x${"44".repeat(20)}`;
const CONTRACT = new Uint8Array(20).fill(0x11);
const signer = mldsa87.keygen();
const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const live: (() => void)[] = [];
afterEach(() => {
  for (const f of live.splice(0)) f();
});

/** A real signed envelope of a document in `room` at an epoch. */
function document(
  room: Uint8Array,
  o: { epoch?: bigint; prev?: Uint8Array; docField?: Uint8Array } = {},
) {
  const m = build({ epoch: o.epoch ?? 0n });
  m.roomId = room;
  m.contract = CONTRACT;
  if (o.epoch && o.epoch > 0n) {
    m.prevManifestHash = o.prev as Uint8Array;
    m.docIdField = o.docField as Uint8Array;
  }
  const manifestBytes = v2.encodeManifest(m);
  const signature = v2.signManifest(signer.secretKey, manifestBytes);
  const envelope = v2.encodeEnvelopeV2({ manifestBytes, signature, trailer: [] });
  const hash = v2.manifestHashOfBytes(manifestBytes);
  const docId = m.epoch === 0n ? v2.docIdEpoch0(m.roomId, hash) : m.docIdField;
  return {
    m,
    envelope,
    hash: hex(hash),
    docId: hex(docId),
    manifestBytes,
    leaf: hex(m.leaves[0] as Uint8Array),
  };
}

function world() {
  const chain = new StubChainReader();
  const clock = new ManualClock(T0);
  const room = new Uint8Array(32).fill(0xab);
  const roomId = hex(room);
  chain.setRole(roomId, SPONSOR_EVM, 8);
  chain.setRole(roomId, SIGNER_EVM, 1);
  const mailer = new MemoryMailer();

  // the relay, which reaches the gateway "over HTTP" through the gateway's own app
  const relayStore = new RelayStore(":memory:");
  const holder: { gw?: Harness; relay?: ReturnType<typeof createRelay> } = {};
  const relay = createRelay(
    parseRelayConfig({
      LIRO_PROFILE: "dev",
      ALLOWED_ORIGINS: APP,
      GATEWAY_WEBHOOK_SECRET: WEBHOOK_SECRET,
      GATEWAY_URL: "http://gw.test",
      REQUIRE_ANCHORED_LINKS: "true",
    }),
    {
      clock,
      mailer,
      store: relayStore,
      peerAddress: () => "198.51.100.9",
      fetch: ((u: string | URL | Request, init?: RequestInit) =>
        (holder.gw as Harness).gw.app.fetch(new Request(u, init))) as typeof fetch,
    },
  );
  holder.relay = relay;

  // the gateway: the chain policy is on (a chain is configured), its relay webhook goes to the relay app
  const gw = makeHarness({
    env: {
      CHAIN_RPC_URLS: "http://rpc.example",
      ROOMS_ADDRESS: `0x${hex(CONTRACT)}`,
      CHAIN_ID: "9800",
      RELAY_WEBHOOK_URL: "http://relay.test/v1/internal/events",
      RELAY_WEBHOOK_SECRET: WEBHOOK_SECRET,
    },
    overrides: {
      chain,
      relayFetch: ((u: string | URL | Request, init?: RequestInit) =>
        relay.app.fetch(new Request(u, init))) as typeof fetch,
    },
  });
  holder.gw = gw;

  // the sponsor: anchoring a manifest makes the chain record it
  const sponsorConfig = parseSponsorConfig({
    LIRO_PROFILE: "dev",
    ALLOWED_ORIGINS: APP,
    ROOMS_ADDRESS: `0x${hex(CONTRACT)}`,
    CHAIN_RPC_URLS: "http://rpc.example",
    ROOMS_CODE_HASHES: `0x${"ab".repeat(32)}`,
    CHAIN_ID: "9800",
  });
  const sponsor = createSponsor({
    config: sponsorConfig,
    chain: { keysOf: async () => ({ pqc: false, kem: false }), allowanceOf: async () => null },
    tx: { grant: async () => ({ txHash: "G" }), revoke: async () => ({ txHash: "R" }) },
    granterAddress: `qor1${"q".repeat(37)}qp`,
    store: new SponsorStore(":memory:"),
    clock,
    anchor: {
      store: new AnchorStore(":memory:"),
      check: new EnvelopePrecheck({
        chain,
        expected: { chainId: "qorechain-diana", evmChainId: 9800, contract: `0x${hex(CONTRACT)}` },
        relayer: SPONSOR_EVM,
        signerKey: async () => signer.publicKey,
        evmOf: () => SIGNER_EVM,
        now: () => clock.now(),
      }),
      tx: {
        async submit(ops) {
          for (const op of ops)
            chain.setDocument(op.roomId, op.docId, {
              manifestHash: op.manifestHash,
              epoch: BigInt(op.epoch),
              formatVersion: 2,
              status: 1,
              anchoredAt: BigInt(clock.now()),
              anchoredBlock: 100n,
              registeredAt: BigInt(clock.now()),
              registeredBlock: 100n,
            });
          return { txHash: `0x${"ee".repeat(32)}`, block: 100, feeUqor: 1000 };
        },
        isAnchored: async (op) =>
          (await chain.getAnchoredHash(op.roomId, op.docId, Number(op.epoch))) === op.manifestHash,
      },
    },
  });
  live.push(() => {
    gw.cleanup();
    relayStore.close();
  });
  gw.clock.set(T0);
  return { chain, clock, roomId, room, mailer, relay, relayStore, gw, sponsor };
}
type World = ReturnType<typeof world>;

/** The sender's upload: the envelope and the body in one upload, member + watch verifiers on the body. Returns what a page keeps. */
async function send(w: World, doc: ReturnType<typeof document>) {
  const body = bytes(2000, 12);
  const fetchTok = token();
  const watch = token();
  const del = token();
  const init = await w.gw.call("POST", "/v1/uploads", {
    body: {
      roomId: w.roomId,
      blobs: [
        {
          role: "envelope",
          size: doc.envelope.length,
          sha256: sha256(doc.envelope),
          deleteVerifier: token().h,
        },
        {
          role: "body",
          size: body.length,
          sha256: sha256(body),
          deleteVerifier: del.h,
          watchVerifier: watch.h,
          fetchVerifiers: [{ kind: "member", id: "k", h: fetchTok.h }],
        },
      ],
    },
  });
  if (init.status !== 201) throw new Error(`init ${init.status} ${JSON.stringify(init.json)}`);
  const [e, b] = init.json.blobs as { blobId: string; partUrls: never[] }[];
  expect(
    (await w.gw.send((e as { partUrls: never[] }).partUrls[0] as never, doc.envelope)).status,
  ).toBe(200);
  expect((await w.gw.send((b as { partUrls: never[] }).partUrls[0] as never, body)).status).toBe(
    200,
  );
  const done = await w.gw.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
    bearer: init.json.uploadCap,
    body: { blobs: init.json.blobs.map((x: { blobId: string }) => ({ blobId: x.blobId })) },
  });
  expect(done.status).toBe(200);
  const reg = await w.gw.call("POST", `/v1/d/${doc.docId}/register`, {
    bearer: init.json.uploadCap,
    body: {
      roomId: w.roomId,
      epoch: Number(doc.m.epoch),
      manifestHash: doc.hash,
      envelopeBlobId: (e as { blobId: string }).blobId,
      bodyBlobId: (b as { blobId: string }).blobId,
      sizePadded: body.length,
    },
  });
  return {
    registered: reg,
    bodyBlobId: (b as { blobId: string }).blobId,
    fetch: fetchTok,
    watch,
  };
}

const anchorRequest = (w: World, doc: ReturnType<typeof document>) =>
  w.sponsor.app.request("/v1/anchor", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ envelope: b64url(doc.envelope), roomId: w.roomId, docId: doc.docId }),
  });

const mint = (
  w: World,
  s: { bodyBlobId: string; fetch: { token: string } },
  leaf: string,
  session?: string,
) =>
  w.gw.call("POST", `/v1/blobs/${s.bodyBlobId}/token`, {
    body: {
      kind: "member",
      token: s.fetch.token,
      proof: { leaf },
      ...(session ? { session } : {}),
    },
  });

describe("send to members, end to end", () => {
  it("upload -> register -> the sponsor anchors -> the chain records it -> the gateway serves it", async () => {
    const w = world();
    const doc = document(w.room);
    const s = await send(w, doc);
    expect(s.registered.status).toBe(201);
    expect(s.registered.json.anchored).toBe(false);

    // not on chain yet: the gateway refuses a member download (the document is not anchored)
    expect((await mint(w, s, doc.leaf)).status).toBe(403);

    // the sponsor checks the real envelope (signature, roles, epoch) and queues it, then sends it
    const queued = await anchorRequest(w, doc);
    expect(queued.status).toBe(202);
    const drained = await w.sponsor.anchor?.drain();
    expect(drained?.included).toBe(1);
    const status = await (
      await w.sponsor.app.request(`/v1/status/${((await queued.json()) as { id: string }).id}`)
    ).json();
    expect(status).toMatchObject({ state: "included", block: 100 });
    expect(await w.chain.getAnchoredHash(w.roomId, doc.docId, 0)).toBe(doc.hash);

    // the gateway reconciles with the chain and flips the registration to anchored
    w.gw.clock.advance(120);
    expect((await w.gw.gw.docs.reconcile()).anchored).toBe(1);
    expect((await w.gw.call("GET", `/v1/d/${doc.docId}`)).json).toMatchObject({
      anchored: true,
      current: 0,
    });

    // and now a member (a leaf in the manifest) can fetch, a stranger's leaf cannot
    const ok = await mint(w, s, doc.leaf);
    expect(ok.status).toBe(200);
    expect(ok.json.url.url).toBeDefined();
    expect((await mint(w, s, "ab".repeat(32))).status).toBe(403);
  });

  it("the sponsor refuses what the chain would refuse: a stranger as signer, a paused room, an epoch out of order", async () => {
    const w = world();
    const doc = document(w.room);
    w.chain.setRole(w.roomId, SIGNER_EVM, 0);
    expect((await anchorRequest(w, doc)).status).toBe(403); // the signer is not an uploader
    w.chain.setRole(w.roomId, SIGNER_EVM, 1);
    w.chain.setFlags(w.roomId, 1 << 15);
    expect((await anchorRequest(w, doc)).status).toBe(409); // paused
    w.chain.setFlags(w.roomId, 0);
    const second = document(w.room, {
      epoch: 1n,
      prev: v2.fromHex(doc.hash),
      docField: v2.fromHex(doc.docId),
    });
    expect((await anchorRequest(w, second)).status).toBe(409); // epoch 1 before epoch 0 exists
  });

  it("the relay mails only for a document the chain has: asked through the gateway", async () => {
    const w = world();
    const doc = document(w.room);
    await send(w, doc);
    const verify = async () => {
      await w.relay.app.fetch(
        new Request("http://relay.test/v1/senders/verify", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "alice@example.org" }),
        }),
      );
      const code = /(\d{6})/.exec(w.mailer.sent.at(-1)?.text ?? "")?.[1];
      const res = await w.relay.app.fetch(
        new Request("http://relay.test/v1/senders/confirm", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "alice@example.org", code }),
        }),
      );
      return ((await res.json()) as { senderToken: string }).senderToken;
    };
    const senderToken = await verify();
    const notify = () =>
      w.relay.app.fetch(
        new Request("http://relay.test/v1/transfers/notify", {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${senderToken}` },
          body: JSON.stringify({
            mode: "password",
            linkUrl: `${APP}/d/${doc.docId}`,
            recipients: ["bob@example.org"],
          }),
        }),
      );
    // not anchored: the relay asked the gateway and refuses
    expect((await notify()).status).toBe(400);
    expect(w.mailer.sent.filter((m) => m.to === "bob@example.org")).toHaveLength(0);
    // anchor it, let the gateway see it, and the relay now mails Bob
    await anchorRequest(w, doc);
    await w.sponsor.anchor?.drain();
    w.gw.clock.advance(120);
    await w.gw.gw.docs.reconcile();
    expect((await notify()).status).toBe(202);
    expect(w.mailer.sent.filter((m) => m.to === "bob@example.org")).toHaveLength(1);
    expect(w.mailer.sent.at(-1)?.text).toContain(`${APP}/d/${doc.docId}`);
  });

  it("a download reaches the sender as a notice: gateway outbox -> relay webhook -> mail", async () => {
    const w = world();
    const doc = document(w.room);
    const s = await send(w, doc);
    await anchorRequest(w, doc);
    await w.sponsor.anchor?.drain();
    w.gw.clock.advance(120);
    await w.gw.gw.docs.reconcile();
    // the sender asks the relay to watch the blob (with the watch token only they hold)
    await w.relay.app.fetch(
      new Request("http://relay.test/v1/senders/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: "alice@example.org" }),
      }),
    );
    const code = /(\d{6})/.exec(w.mailer.sent.at(-1)?.text ?? "")?.[1];
    const conf = await (
      await w.relay.app.fetch(
        new Request("http://relay.test/v1/senders/confirm", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "alice@example.org", code }),
        }),
      )
    ).json();
    const watch = await w.relay.app.fetch(
      new Request("http://relay.test/v1/watch", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${(conf as { senderToken: string }).senderToken}`,
        },
        body: JSON.stringify({
          blobId: s.bodyBlobId,
          watchToken: s.watch.token,
          events: ["download"],
        }),
      }),
    );
    expect(watch.status).toBe(204);
    const before = w.mailer.sent.length;
    expect((await mint(w, s, doc.leaf)).status).toBe(200);
    // the gateway's outbox is delivered to the relay's webhook (signed), which records the notice
    expect((await w.gw.gw.deliver()).delivered).toBeGreaterThan(0);
    w.clock.advance(700); // the relay batches download notices
    expect((await w.relay.service.flush()).sent).toBe(1);
    const notice = w.mailer.sent.slice(before).find((m) => m.to === "alice@example.org");
    expect(notice?.subject).toMatch(/download|opened|fetched/i);
  });
});

describe("stop sharing, end to end", () => {
  it("a revoked leaf is refused at once; a re-keyed epoch cuts the old version off for every leaf", async () => {
    const w = world();
    const doc = document(w.room);
    const s = await send(w, doc);
    await anchorRequest(w, doc);
    await w.sponsor.anchor?.drain();
    w.gw.clock.advance(120);
    await w.gw.gw.docs.reconcile();
    expect((await mint(w, s, doc.leaf)).status).toBe(200);

    // revoke first (the honest reader's own leaf)
    w.chain.revoke(w.roomId, doc.docId, doc.leaf);
    const refused = await mint(w, s, doc.leaf);
    expect(refused.status).toBe(403);
    expect(refused.json.error.message).toContain("revoked");

    // then the re-keyed epoch 1 is anchored (a new body blob, registered): the old blob is refused even with an unrevoked leaf
    const rekey = document(w.room, {
      epoch: 1n,
      prev: v2.fromHex(doc.hash),
      docField: v2.fromHex(doc.docId),
    });
    const s2 = await send(w, rekey);
    expect(s2.registered.status).toBe(201);
    expect((await anchorRequest(w, rekey)).status).toBe(202);
    await w.sponsor.anchor?.drain();
    w.gw.clock.advance(120);
    await w.gw.gw.docs.reconcile();
    const stranger = doc.m.leaves[1] as Uint8Array;
    const old = await mint(w, s, hex(stranger));
    expect(old.status).toBe(403);
    expect(old.json.error.message).toContain("replaced");
    // the new version serves a member of it
    expect((await mint(w, s2, rekey.leaf)).status).toBe(200);
  });
});

describe("an operator takedown, end to end", () => {
  it("the operator's command (relay) -> the gateway's private endpoint -> the file is gone -> the sender is mailed; restore reverses it", async () => {
    const w = world();
    const doc = document(w.room);
    const s = await send(w, doc);
    await anchorRequest(w, doc);
    await w.sponsor.anchor?.drain();
    w.gw.clock.advance(120);
    await w.gw.gw.docs.reconcile();
    expect((await mint(w, s, doc.leaf)).status).toBe(200);

    // the sender watches the body through the relay
    await w.relay.app.fetch(
      new Request("http://relay.test/v1/senders/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: "alice@example.org" }),
      }),
    );
    const code = /(\d{6})/.exec(w.mailer.sent.at(-1)?.text ?? "")?.[1];
    const conf = (await (
      await w.relay.app.fetch(
        new Request("http://relay.test/v1/senders/confirm", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "alice@example.org", code }),
        }),
      )
    ).json()) as { senderToken: string };
    await w.relay.app.fetch(
      new Request("http://relay.test/v1/watch", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${conf.senderToken}`,
        },
        body: JSON.stringify({
          blobId: s.bodyBlobId,
          watchToken: s.watch.token,
          events: ["download"],
        }),
      }),
    );

    // the operator acts through the relay's command, which signs a request to the gateway's private app
    const secret = "o".repeat(40);
    const admin = createAdminApp({ store: w.gw.gw.store, secret, clock: w.gw.clock });
    const deps = {
      config: { gatewayAdmin: { url: "http://gw-admin.test", secret } },
      store: w.relayStore,
      now: () => w.gw.clock.now(),
      operator: "ops",
      fetchImpl: ((u: string, init: RequestInit) =>
        admin.fetch(new Request(u, init))) as unknown as typeof fetch,
    };
    const res = await takedown(deps, doc.docId, "phishing");
    expect(res.gateway).toMatchObject({ docs: 1 });
    expect((await mint(w, s, doc.leaf)).status).toBe(410);
    expect((await w.gw.call("GET", `/v1/d/${doc.docId}`)).status).toBe(404);

    // the gateway's outbox carries it to the relay, which mails the sender with the kind of report
    const before = w.mailer.sent.length;
    await w.gw.gw.deliver();
    w.clock.advance(700);
    await w.relay.service.flush();
    const told = w.mailer.sent.slice(before).find((m) => m.to === "alice@example.org");
    expect(told?.subject).toBe("A file you shared was taken offline");
    expect(told?.text).toContain("reported as phishing");

    // and restore puts it back
    w.gw.clock.advance(5);
    expect((await restore(deps, doc.docId)).gateway).toMatchObject({ docs: 1 });
    expect((await mint(w, s, doc.leaf)).status).toBe(200);
  });
});
