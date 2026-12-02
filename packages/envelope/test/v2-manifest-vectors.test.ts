import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { fromHex, toHex } from "../src/v2/bytes.js";
import {
  decodeManifest,
  encodeManifest,
  type ManifestV2,
  manifestHashOfBytes,
} from "../src/v2/manifest.js";
import { signedBytes } from "../src/v2/manifestSign.js";

// The independent Python reference writes the canonical manifest bytes, the anchor hash and the bytes a signature covers; the
// TypeScript encoder must produce the same, and its decoder must accept them back.
interface J {
  [k: string]: any;
}
const cases = (
  JSON.parse(readFileSync(join(import.meta.dirname, "vectors", "v2", "manifest.json"), "utf8")) as {
    cases: Array<{ id: string; inputs: { manifest: J }; expected: J }>;
  }
).cases;
const hx = fromHex;

function toManifest(j: J): ManifestV2 {
  return {
    chainId: j.chainId,
    evmChainId: BigInt(j.evmChainId),
    contract: hx(j.contract),
    roomId: hx(j.roomId),
    docIdField: hx(j.docIdField),
    docNonce: hx(j.docNonce),
    appId: j.appId,
    purpose: j.purpose,
    epoch: BigInt(j.epoch),
    prevManifestHash: hx(j.prevManifestHash),
    privacyMode: j.privacyMode,
    signer: { kind: 1, account: j.signer.account },
    memberRoot: hx(j.memberRoot),
    bucket: j.bucket,
    leaves: (j.leaves as string[]).map(hx),
    members: (j.members as J[]).map((m) => ({
      tag: hx(m.tag),
      entry: hx(m.entry),
      ...(m.open
        ? {
            open: {
              address: m.open.address,
              keyHash: hx(m.open.keyHash),
              salt: hx(m.open.salt),
              cardHash: hx(m.open.cardHash),
              expiresAt: BigInt(m.open.expiresAt),
            },
          }
        : {}),
    })),
    links: (j.links as J[]).map((l) => ({
      linkId: hx(l.linkId),
      mode: l.mode,
      expiresAt: BigInt(l.expiresAt),
      ...(l.argon2
        ? { argon2: { mKiB: l.argon2.mKiB, t: l.argon2.t, p: l.argon2.p, salt: hx(l.argon2.salt) } }
        : {}),
      wrap: hx(l.wrap),
    })),
    body: {
      contentId: hx(j.body.contentId),
      bodyAuthor: hx(j.body.bodyAuthor),
      salt: hx(j.body.salt),
      chunkSize: j.body.chunkSize,
      chunkCount: j.body.chunkCount,
      sizePadded: BigInt(j.body.sizePadded),
      root: hx(j.body.root),
      indexHash: hx(j.body.indexHash),
      uris: j.body.uris as string[],
    },
    sidecars: [],
    roster: {
      kind: j.roster.kind,
      sizePadded: BigInt(j.roster.sizePadded),
      root: hx(j.roster.root),
      uris: j.roster.uris as string[],
    },
    rosterRoot: hx(j.rosterRoot),
    rosterKeyCommit: hx(j.rosterKeyCommit),
    bodyCommit: hx(j.bodyCommit),
  };
}

describe("manifest.json (the independent vectors)", () => {
  for (const c of cases) {
    it(c.id, () => {
      const m = toManifest(c.inputs.manifest);
      const bytes = encodeManifest(m);
      expect(toHex(bytes)).toBe(c.expected.manifestBytes);
      expect(toHex(manifestHashOfBytes(bytes))).toBe(c.expected.manifestHash);
      expect(toHex(signedBytes(bytes))).toBe(c.expected.signedBytes);
      expect(toHex(encodeManifest(decodeManifest(bytes)))).toBe(c.expected.manifestBytes);
    });
  }
});
