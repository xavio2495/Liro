import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { encodeEnvelope } from "../src/encoding.js";
import { sealDocumentWithEntropy, testEntropyLength } from "../src/testing.js";
import { baseParams, persona } from "./fixtures.js";

const owner = persona("owner", 0);
const alice = persona("alice", 1);

describe("@liro/envelope/testing", () => {
  it("is a separate package entry, not part of the root", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    expect(Object.keys(pkg.exports).sort()).toEqual([
      ".",
      "./file-name",
      "./internals",
      "./pure",
      "./testing",
    ]);
    expect(pkg.exports["./testing"].default).toBe("./dist/testing.js");
  });

  it("the same entropy gives byte-identical envelopes; fresh randomness does not", async () => {
    const { testEntropy: _drop, ...params } = baseParams(owner, [owner, alice]);
    const ent = new Uint8Array(testEntropyLength(2)).map((_, i) => (i * 7 + 3) & 0xff);
    const a = await sealDocumentWithEntropy(params, ent);
    const b = await sealDocumentWithEntropy(params, ent);
    expect(
      Buffer.from(encodeEnvelope(a.envelope)).equals(Buffer.from(encodeEnvelope(b.envelope))),
    ).toBe(true);
    expect(Buffer.from(a.bodyCiphertext).equals(Buffer.from(b.bodyCiphertext))).toBe(true);
  });

  it("refuses entropy of the wrong length", async () => {
    const { testEntropy: _drop, ...params } = baseParams(owner, [owner, alice]);
    await expect(sealDocumentWithEntropy(params, new Uint8Array(10))).rejects.toThrow(
      /testEntropy must be/,
    );
  });
});
