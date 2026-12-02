import { afterEach, describe, expect, it } from "vitest";
import { encodeEnvelopeV2 } from "../../../packages/envelope/src/v2/envelope.js";
import { encodeManifest, manifestHashOfBytes } from "../../../packages/envelope/src/v2/manifest.js";
import { CHUNK_SIZE, padme, sizePadded } from "../../../packages/envelope/src/v2/pure.js";
import { build } from "../../../packages/envelope/test/support/v2-fixtures.js";
import { StubChainReader } from "../src/chain.js";
import { envelopeSizePolicy } from "../src/envelope-policy.js";
import { bytes, type Harness, makeHarness, sha256, token } from "./support/harness.js";

const THUMB_CLASSES = [16 * 1024, 64 * 1024, 256 * 1024]; // SPEC-ENVELOPE-V2 §6.2 (not exported by the pure entry)
const INDEX_CLASSES = [4096, 16_384, 65_536, 262_144, 1 << 20, 4 << 20]; // SPEC-ENVELOPE-V2 §6.1
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const SIG = new Uint8Array(4627);
const manifestBytes = encodeManifest(build());
const realEnvelope = encodeEnvelopeV2({ manifestBytes, signature: SIG, trailer: [] });
const REAL_HASH = hex(manifestHashOfBytes(manifestBytes));
const live: Harness[] = [];
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});

// The page sends previews and the file index as role "sidecar" and the body as "body": what it produces must pass the
// production policy, or every real upload is refused with SIZE_NOT_PADDED.
describe("the production size policy accepts what the page produces", () => {
  it("every preview class and every file-index class is a valid sidecar", () => {
    for (const c of THUMB_CLASSES)
      expect(envelopeSizePolicy("sidecar", c + 16), `thumb ${c}`).toBe(true);
    for (const c of INDEX_CLASSES)
      expect(envelopeSizePolicy("sidecar", sizePadded(c)), `index ${c}`).toBe(true);
  });

  it("every padded body around the chunk boundaries is a valid body", () => {
    for (const plain of [
      1,
      15,
      16,
      17,
      4095,
      CHUNK_SIZE - 1,
      CHUNK_SIZE,
      CHUNK_SIZE + 1,
      3 * CHUNK_SIZE + 7,
      50_000_000,
    ]) {
      const size = sizePadded(padme(Math.max(plain, 16)));
      expect(envelopeSizePolicy("body", size), `plain ${plain} -> ${size}`).toBe(true);
    }
  });
});

describe("the production size policy refuses what is not padded", () => {
  const bad = [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 2];
  it("garbage sizes are refused for every role without throwing", () => {
    for (const role of ["body", "envelope", "roster", "sidecar", "request"] as const)
      for (const n of bad) expect(envelopeSizePolicy(role, n), `${role} ${n}`).toBe(false);
  });

  it("one byte either side of a valid body size is refused", () => {
    const ok = sizePadded(padme(1_000_000));
    expect(envelopeSizePolicy("body", ok)).toBe(true);
    expect(envelopeSizePolicy("body", ok - 1)).toBe(false);
    expect(envelopeSizePolicy("body", ok + 1)).toBe(false);
  });

  it("envelopes cap at 8 MiB and requests at 1 MiB", () => {
    expect(envelopeSizePolicy("envelope", 8 * 1024 * 1024)).toBe(true);
    expect(envelopeSizePolicy("envelope", 8 * 1024 * 1024 + 1)).toBe(false);
    expect(envelopeSizePolicy("request", 1024 * 1024)).toBe(true);
    expect(envelopeSizePolicy("request", 1024 * 1024 + 1)).toBe(false);
  });
});

describe("registering the same document twice (a send resumed in two tabs)", () => {
  const ROOM = "a".repeat(64);
  const DOC = "d".repeat(64);
  const make = () => {
    const h = makeHarness({ env: { DOC_REGISTER_UNVERIFIED: "false" } });
    live.push(h);
    return h;
  };
  async function upload(h: Harness, envelope: Uint8Array, seed: number) {
    const body = bytes(2000, seed);
    const init = await h.call("POST", "/v1/uploads", {
      body: {
        blobs: [
          {
            role: "envelope",
            size: envelope.length,
            sha256: sha256(envelope),
            deleteVerifier: token().h,
          },
          { role: "body", size: body.length, sha256: sha256(body), deleteVerifier: token().h },
        ],
      },
    });
    await h.send(init.json.blobs[0].partUrls[0], envelope);
    await h.send(init.json.blobs[1].partUrls[0], body);
    await h.call("POST", `/v1/uploads/${init.json.uploadId}/complete`, {
      bearer: init.json.uploadCap,
      body: { blobs: init.json.blobs.map((b: { blobId: string }) => ({ blobId: b.blobId })) },
    });
    return {
      cap: init.json.uploadCap as string,
      env: init.json.blobs[0].blobId as string,
      body: init.json.blobs[1].blobId as string,
      size: body.length,
    };
  }
  const register = (h: Harness, u: Awaited<ReturnType<typeof upload>>, room = ROOM) =>
    h.call("POST", `/v1/d/${DOC}/register`, {
      bearer: u.cap,
      body: {
        roomId: room,
        epoch: 0,
        manifestHash: REAL_HASH,
        envelopeBlobId: u.env,
        bodyBlobId: u.body,
        sizePadded: u.size,
      },
    });

  it("the second registration of the same upload is not a server error", async () => {
    const h = make();
    const u = await upload(h, realEnvelope, 3);
    expect((await register(h, u)).status).toBe(201);
    const second = await register(h, u);
    expect(second.status, JSON.stringify(second.json)).toBeLessThan(500);
    expect((await h.call("GET", `/v1/d/${DOC}`)).status).toBe(200);
  });

  const anchorOnChain = (h: Harness) =>
    (h.gw.chain as StubChainReader).setDocument(ROOM, DOC, {
      manifestHash: REAL_HASH,
      epoch: 0n,
      formatVersion: 2,
      status: 1,
      anchoredAt: 1n,
      anchoredBlock: 1n,
      registeredAt: 1n,
      registeredBlock: 1n,
    });

  // GW-1 (fixed): reconcile walks a snapshot, so a later pass over a row the first anchoring already removed must change nothing.
  it("a later candidate (another room, or another body) never displaces the first one once the chain anchors", async () => {
    const h = make();
    const first = await upload(h, realEnvelope, 3);
    expect((await register(h, first)).status).toBe(201);
    h.clock.advance(1);
    const otherRoom = await upload(h, realEnvelope, 4);
    expect((await register(h, otherRoom, "b".repeat(64))).status).toBeLessThan(500);
    h.clock.advance(1);
    const otherBody = await upload(h, realEnvelope, 5); // same room, same envelope, a different body
    expect((await register(h, otherBody)).status).toBeLessThan(500);
    anchorOnChain(h);
    h.clock.advance(31);
    await h.gw.docs.reconcile();
    const res = await h.call("GET", `/v1/d/${DOC}`);
    expect(res.status, JSON.stringify(res.json)).toBe(200);
    const view = res.json;
    expect(view.roomId).toBe(ROOM);
    expect(view.anchored).toBe(true);
    expect(view.epochs).toHaveLength(1);
    expect(view.epochs[0].bodyBlobId, "the first registered upload is the one served").toBe(
      first.body,
    );
    expect(view.epochs[0].envelopeBlobId).toBe(first.env);
  });

  it("a registration for an epoch that another upload already anchored says so, and is not promoted", async () => {
    const h = make();
    const first = await upload(h, realEnvelope, 3);
    expect((await register(h, first)).json.anchored).toBe(false);
    anchorOnChain(h);
    h.clock.advance(31);
    await h.gw.docs.reconcile();
    const late = await upload(h, realEnvelope, 4);
    const res = await register(h, late);
    expect(res.status, JSON.stringify(res.json)).toBeLessThan(500);
    expect(res.json).toMatchObject({ anchored: false, alreadyAnchored: true });
    const view = await h.call("GET", `/v1/d/${DOC}`);
    expect(view.json.epochs[0].bodyBlobId).toBe(first.body);
    // the first sender repeating its own registration is simply anchored
    const again = await register(h, first);
    expect(again.json).toMatchObject({ anchored: true });
    expect(again.json.alreadyAnchored).toBeUndefined();
  });
});
