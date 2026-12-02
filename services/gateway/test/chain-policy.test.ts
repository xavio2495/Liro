import { v2 } from "@liro/envelope";
import { decodeEnvelopeV2 } from "@liro/envelope/pure";
import { ManualClock } from "@liro/service-kit";
import { describe, expect, it } from "vitest";
import { build } from "../../../packages/envelope/test/support/v2-fixtures.js";
import { StubChainReader } from "../src/chain.js";
import { ChainGatedPolicy } from "../src/chain-policy.js";
import { parseConfig } from "../src/config.js";
import type { DocRow, GatewayStore } from "../src/store.js";

void decodeEnvelopeV2;

import { ask, BODY, hex, NOW, world } from "./support/chain-world.js";

describe("the chain-gated access policy", () => {
  it("lets a member of the current version in", async () => {
    const w = world();
    await expect(ask(w, { leaf: w.leaf })).resolves.toBeUndefined();
    await expect(ask(w, { leaf: w.leaf, epoch: 0, docId: w.docId })).resolves.toBeUndefined();
  });

  it("refuses a leaf that is not in the version's member list", async () => {
    const w = world();
    await expect(ask(w, { leaf: "ab".repeat(32) })).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("refuses a revoked leaf, from the next request on", async () => {
    const w = world();
    await ask(w, { leaf: w.leaf });
    w.chain.revoke(w.roomId, w.docId, w.leaf);
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({
      code: "FORBIDDEN",
      message: expect.stringContaining("revoked"),
    });
  });

  it("refuses a replaced version: the chain moved on to a later epoch", async () => {
    const w = world({ epoch: 0n });
    w.chain.setDocument(w.roomId, w.docId, {
      manifestHash: "9".repeat(64),
      epoch: 1n,
      formatVersion: 2,
      status: 1,
      anchoredAt: 2n,
      anchoredBlock: 2n,
      registeredAt: 1n,
      registeredBlock: 1n,
    });
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({
      code: "FORBIDDEN",
      message: expect.stringContaining("replaced"),
    });
  });

  it("refuses a proof that names another epoch than the current one", async () => {
    const w = world({ epoch: 0n });
    await expect(ask(w, { leaf: w.leaf, epoch: 1 })).rejects.toMatchObject({
      message: expect.stringContaining("replaced"),
    });
  });

  it("refuses a registration whose manifest is not the one the chain anchored", async () => {
    const w = world();
    w.chain.setDocument(w.roomId, w.docId, {
      manifestHash: "8".repeat(64),
      epoch: 0n,
      formatVersion: 2,
      status: 1,
      anchoredAt: 1n,
      anchoredBlock: 1n,
      registeredAt: 1n,
      registeredBlock: 1n,
    });
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("refuses a document the chain does not know, and a retired one", async () => {
    const unknown = world();
    unknown.chain.setDocument(unknown.roomId, unknown.docId, {
      manifestHash: "0".repeat(64),
      epoch: 0n,
      formatVersion: 0,
      status: 0,
      anchoredAt: 0n,
      anchoredBlock: 0n,
      registeredAt: 0n,
      registeredBlock: 0n,
    });
    await expect(ask(unknown, { leaf: unknown.leaf })).rejects.toMatchObject({ code: "FORBIDDEN" });
    const retired = world();
    retired.chain.setDocument(retired.roomId, retired.docId, {
      manifestHash: retired.manifestHash,
      epoch: 0n,
      formatVersion: 2,
      status: 2,
      anchoredAt: 1n,
      anchoredBlock: 1n,
      registeredAt: 1n,
      registeredBlock: 1n,
    });
    await expect(ask(retired, { leaf: retired.leaf })).rejects.toMatchObject({ code: "GONE" });
  });

  it("refuses while the room is paused or has moved to another contract, and serves again when unpaused", async () => {
    const w = world();
    w.chain.setFlags(w.roomId, 1 << 15);
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({
      message: expect.stringContaining("paused"),
    });
    w.chain.setFlags(w.roomId, 1 << 14);
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({
      message: expect.stringContaining("moved"),
    });
    w.chain.setFlags(w.roomId, 0);
    await expect(ask(w, { leaf: w.leaf })).resolves.toBeUndefined();
  });

  it("fails closed when the chain cannot be read: 503, never a grant", async () => {
    const w = world();
    w.down.chain = true;
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({ code: "UNAVAILABLE" });
    w.down.chain = false;
    await expect(ask(w, { leaf: w.leaf })).resolves.toBeUndefined();
  });

  it("fails closed when the envelope cannot be read", async () => {
    const w = world();
    w.down.storage = true;
    await expect(ask(w, { leaf: w.leaf })).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });

  it("refuses a blob that belongs to no anchored document, and a missing or malformed proof", async () => {
    const w = world();
    await expect(ask(w, { leaf: w.leaf }, "member", "z".repeat(26))).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
    await expect(ask(w, undefined)).rejects.toMatchObject({ code: "FORBIDDEN" });
    for (const bad of [
      { leaf: "xyz" },
      { leaf: w.leaf, epoch: -1 },
      { leaf: w.leaf, docId: "no" },
      { leaf: w.leaf, extra: 1 },
      [w.leaf],
    ])
      await expect(ask(w, bad)).rejects.toMatchObject({
        code: expect.stringMatching(/BAD_REQUEST|FORBIDDEN/),
      });
  });

  it("does not look at a file request (an upload slot for a non-member)", async () => {
    const w = world();
    await expect(ask(w, undefined, "request", "q".repeat(26))).resolves.toBeUndefined();
  });

  it("reads the envelope once per version (the member list is kept)", async () => {
    const w = world();
    await ask(w, { leaf: w.leaf });
    await ask(w, { leaf: w.leaf });
    expect(w.reads).toBe(1);
  });

  it("only a doc named by the proof is considered, and a doc the blob is not part of cannot grant", async () => {
    const w = world();
    await expect(ask(w, { leaf: w.leaf, docId: "7".repeat(64) })).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
  });
});

describe("a link through the chain-gated policy", () => {
  const id = new Uint8Array(16).fill(3);
  const linkId = hex(id);

  it("lets a link in while it has not expired, and refuses it after, and without naming it", async () => {
    const w = world({ link: { id, expiresAt: BigInt(NOW + 100) } });
    await expect(ask(w, { leaf: w.leaf, linkId }, "link")).resolves.toBeUndefined();
    await expect(ask(w, { leaf: w.leaf }, "link")).rejects.toMatchObject({ code: "FORBIDDEN" });
    w.clock.advance(200);
    await expect(ask(w, { leaf: w.leaf, linkId }, "link")).rejects.toMatchObject({ code: "GONE" });
  });

  it("computes the link's leaf from the token the request presented, so another token with the same link id gets nowhere", async () => {
    const w = world({ link: { id, expiresAt: 0n } });
    await expect(
      w.policy.check({
        blob: { blobId: BODY },
        kind: "link",
        proof: { leaf: w.leaf, linkId },
        token: new Uint8Array(32).fill(6), // not the link's fetch token
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(
      w.policy.check({ blob: { blobId: BODY }, kind: "link", proof: { leaf: w.leaf, linkId } }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" }); // no token at all
  });

  it("refuses a link that was revoked (stop sharing)", async () => {
    const w = world({ link: { id, expiresAt: 0n } });
    await ask(w, { leaf: w.leaf, linkId }, "link");
    w.chain.revoke(w.roomId, w.docId, w.leaf);
    await expect(ask(w, { leaf: w.leaf, linkId }, "link")).rejects.toMatchObject({
      message: expect.stringContaining("revoked"),
    });
  });

  it("refuses a link id that is not one of the document's", async () => {
    const w = world({ link: { id, expiresAt: 0n } });
    await expect(ask(w, { leaf: w.leaf, linkId: "4".repeat(32) }, "link")).rejects.toMatchObject({
      code: "FORBIDDEN",
    });
  });
});

describe("configuration of the policy", () => {
  const env = {
    LIRO_PROFILE: "dev",
    PUBLIC_BASE_URL: "http://localhost:8787",
    ALLOWED_ORIGINS: "https://app.example.eu",
  };
  const chain = {
    CHAIN_RPC_URLS: "https://rpc.example",
    ROOMS_ADDRESS: `0x${"11".repeat(20)}`,
    CHAIN_ID: "9800",
    ROOMS_CODE_HASHES: `0x${"ab".repeat(32)}`,
  };
  it("is the chain's when a chain is configured, the verifier's otherwise, and cannot be chain-gated without a chain", () => {
    expect(parseConfig({ ...env, ...chain }).accessPolicy).toBe("chain");
    expect(parseConfig(env).accessPolicy).toBe("verifier");
    expect(() => parseConfig({ ...env, ACCESS_POLICY: "chain" })).toThrow(/needs the chain/);
    expect(() => parseConfig({ ...env, ACCESS_POLICY: "other" })).toThrow(/ACCESS_POLICY/);
  });
  it("refuses the verifier-only policy in production when a chain is configured", () => {
    expect(() =>
      parseConfig({ ...env, ...chain, LIRO_PROFILE: "production", ACCESS_POLICY: "verifier" }),
    ).toThrow();
  });
});
