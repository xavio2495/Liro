import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { toHex } from "../src/v2/bytes.js";
import { h } from "../src/v2/crypto.js";
import { hashPure } from "../src/v2/hash.js";
import * as pure from "../src/v2/pure.js";

// `@liro/envelope/pure` is for a service or a worker that needs the size classes and the manifest hash of an envelope without
// QoreSeal, QoreSign or any PQC library. This test walks the static import graph from the entry file and fails if it reaches
// a @qorechain package, a node: built-in, or the v1 code.
const SRC = join(import.meta.dirname, "..", "src");

function graph(entry: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const queue = [entry];
  while (queue.length) {
    const file = queue.pop() as string;
    if (out.has(file)) continue;
    const text = readFileSync(file, "utf8");
    const specs = [...text.matchAll(/(?:import|export)\s[^"']*?from\s+["']([^"']+)["']/g)].map(
      (m) => m[1] as string,
    );
    out.set(file, specs);
    for (const s of specs) {
      if (s.startsWith("."))
        queue.push(resolve(dirname(file), s.replace(/\.js$/, ".ts")).replace(/\.json$/, ".json"));
    }
  }
  return out;
}

describe("the pure subpath", () => {
  const g = graph(join(SRC, "v2", "pure.ts"));
  const all = [...g.entries()];

  it("imports nothing from @qorechain, no node: built-in, and none of the v1 or QoreSeal-dependent modules", () => {
    const bad: string[] = [];
    for (const [file, specs] of all) {
      for (const s of specs) {
        if (
          s.startsWith("@qorechain/") ||
          s.startsWith("node:") ||
          /(^|\/)(encoding|native|document|verify|entries|links|members|body|stream|roster|schedule|handover|liropack|bundle|envelopeAny|manifestSign)\.js$/.test(
            s,
          )
        ) {
          bad.push(`${file.slice(SRC.length + 1)} imports ${s}`);
        }
      }
    }
    expect(bad).toEqual([]);
  });

  it("only depends on noble hashes outside the package", () => {
    const external = new Set<string>();
    for (const [, specs] of all) for (const s of specs) if (!s.startsWith(".")) external.add(s);
    expect([...external].every((s) => s.startsWith("@noble/hashes/"))).toBe(true);
  });

  it("the pure hash equals the Node-native hash for every length around the SHAKE rate", () => {
    for (const n of [0, 1, 135, 136, 137, 300]) {
      const f = new Uint8Array(n).map((_, i) => (i * 7 + 1) & 0xff);
      expect(toHex(hashPure("MEMBER", f, f.slice(0, 5)))).toBe(
        toHex(h("MEMBER", f, f.slice(0, 5))),
      );
    }
  });

  it("exposes the gateway's functions and the canonical decoders", () => {
    for (const name of [
      "isPaddedSize",
      "manifestHashOfEnvelope",
      "decodeManifest",
      "decodeEnvelopeV2",
      "padme",
    ]) {
      expect(typeof (pure as Record<string, unknown>)[name], name).toBe("function");
    }
    expect("sealBody" in pure).toBe(false);
    expect("signManifest" in pure).toBe(false);
  });
});

describe("the link leaf is available from the pure subpath (the gateway computes it itself)", () => {
  it("exports LEAF_KIND, linkCommit and leafHash, and the leaf is the 74-byte keccak preimage of SPEC-ENVELOPE-V2 §7.2", async () => {
    const { keccak_256 } = await import("@noble/hashes/sha3.js");
    expect(pure.LEAF_KIND).toEqual({ member: 1, link: 2, dummy: 3 });
    const linkId = new Uint8Array(16).fill(7);
    const token = new Uint8Array(32).fill(9);
    const commit = pure.linkCommit(linkId, token);
    expect(commit.length).toBe(32);
    const leaf = pure.leafHash(pure.LEAF_KIND.link, commit, 1_900_000_000n);
    const pre = new Uint8Array(74);
    pre[0] = 0;
    pre.set(new TextEncoder().encode("liro/v2/leaf"), 1);
    pre[13] = 2;
    pre.set(commit, 14);
    new DataView(pre.buffer).setBigUint64(46, 1_900_000_000n);
    expect(Buffer.from(leaf).toString("hex")).toBe(Buffer.from(keccak_256(pre)).toString("hex"));
    // another token, another link id or another expiry gives another leaf
    expect(
      Buffer.from(
        pure.leafHash(2, pure.linkCommit(linkId, new Uint8Array(32).fill(8)), 1_900_000_000n),
      ).toString("hex"),
    ).not.toBe(Buffer.from(leaf).toString("hex"));
    expect(() => pure.linkCommit(new Uint8Array(15), token)).toThrow(RangeError);
  });
});
