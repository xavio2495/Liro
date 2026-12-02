import { afterEach, describe, expect, it } from "vitest";
import { encodeEnvelopeV2 } from "../../../packages/envelope/src/v2/envelope.js";
import { encodeManifest, manifestHashOfBytes } from "../../../packages/envelope/src/v2/manifest.js";
import { padme, sizePadded } from "../../../packages/envelope/src/v2/pure.js";
import { build } from "../../../packages/envelope/test/support/v2-fixtures.js";
import { StubChainReader } from "../src/chain.js";
import { envelopeManifestHash, envelopeSizePolicy } from "../src/envelope-policy.js";
import { bytes, type Harness, makeHarness, sha256, token } from "./support/harness.js";

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const SIG = new Uint8Array(4627); // the decoder frames the signature; it does not verify it
const manifestBytes = encodeManifest(build());
const realEnvelope = encodeEnvelopeV2({ manifestBytes, signature: SIG, trailer: [] });
const REAL_HASH = hex(manifestHashOfBytes(manifestBytes));
const live: Harness[] = [];
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});

describe("envelope size and hash policy (the envelope package's pure functions)", () => {
  it("accepts exactly the sizes the envelope spec calls padded, and caps requests", () => {
    const ok = sizePadded(padme(1_000_000));
    expect(envelopeSizePolicy("body", ok)).toBe(true);
    expect(envelopeSizePolicy("body", ok + 1)).toBe(false);
    expect(envelopeSizePolicy("body", 0)).toBe(false);
    expect(envelopeSizePolicy("envelope", 5000)).toBe(true);
    expect(envelopeSizePolicy("envelope", 9 * 1024 * 1024)).toBe(false);
    expect(envelopeSizePolicy("request", 2 * 1024 * 1024)).toBe(false);
  });

  it("hashes a real envelope the way the contract anchors it, and throws on anything else", () => {
    expect(envelopeManifestHash(realEnvelope)).toBe(REAL_HASH);
    expect(() => envelopeManifestHash(bytes(600))).toThrow();
    expect(() => envelopeManifestHash(new Uint8Array(0))).toThrow();
  });
});

describe("registration with the real hash check", () => {
  const ROOM = "a".repeat(64);
  const DOC = "d".repeat(64);
  const make = () => {
    // production-like: unverified registration off, so createGateway uses the real function
    const h = makeHarness({ env: { DOC_REGISTER_UNVERIFIED: "false" } });
    live.push(h);
    return h;
  };
  async function upload(h: Harness, envelope: Uint8Array) {
    const body = bytes(2000, 3);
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
  const register = (h: Harness, u: Awaited<ReturnType<typeof upload>>, manifestHash: string) =>
    h.call("POST", `/v1/d/${DOC}/register`, {
      bearer: u.cap,
      body: {
        roomId: ROOM,
        epoch: 0,
        manifestHash,
        envelopeBlobId: u.env,
        bodyBlobId: u.body,
        sizePadded: u.size,
      },
    });

  it("registers a real envelope under its true manifest hash", async () => {
    const h = make();
    expect((await register(h, await upload(h, realEnvelope), REAL_HASH)).status).toBe(201);
  });

  it("refuses junk bytes under a real, public manifest hash (422) and never stores them", async () => {
    const h = make();
    const r = await register(h, await upload(h, bytes(700, 9)), REAL_HASH);
    expect(r.status).toBe(422);
    expect(r.json.error.code).toBe("HASH_MISMATCH");
    expect((await h.call("GET", `/v1/d/${DOC}`)).status).toBe(404);
  });

  it("refuses a real envelope declared under a different hash", async () => {
    const h = make();
    expect((await register(h, await upload(h, realEnvelope), "9".repeat(64))).status).toBe(422);
  });

  it("serves the registered envelope as immutable once the chain anchors it", async () => {
    const h = make();
    const u = await upload(h, realEnvelope);
    expect((await register(h, u, REAL_HASH)).status).toBe(201);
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
    h.clock.advance(31);
    await h.gw.docs.reconcile();
    const r = await h.app.fetch(new Request(`http://gw.test/v1/d/${DOC}/envelope`));
    expect(r.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
  });
});
