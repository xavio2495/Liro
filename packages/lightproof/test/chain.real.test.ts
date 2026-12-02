import { describe, expect, it } from "vitest";
import {
  bytesToHex,
  ChainTrustError,
  headerHash,
  type LightBlockSource,
  nativeCommitVerifier,
  TrustedHeaderChain,
  timeMs,
} from "../src/index.js";
import { block, clone, real } from "./headers-support.js";

const C = real.checkpoint;
const DAY = 86_400_000;

/** answers from the capture: a header and the validator set of a height, as the node did */
function source(blocks: Record<string, ReturnType<typeof block>> = real.blocks): LightBlockSource {
  const setAt = (h: number) => {
    const b = blocks[String(h)];
    if (b) return b.validators;
    return blocks[String(h - 1)]?.nextValidators;
  };
  return {
    async signedHeader(h) {
      const b = blocks[String(h)];
      if (!b) throw new Error(`not captured: ${h}`);
      return clone(b.signedHeader);
    },
    async validatorSet(h) {
      const v = setAt(h);
      if (!v) throw new Error(`not captured: validators ${h}`);
      return { validators: clone(v) };
    },
    latestHeight: async () => Math.max(...real.heights),
  };
}

const lastHeight = Math.max(...real.heights);
const nowAfterAll = timeMs(block(lastHeight).signedHeader.header.time) + 60_000;

function chain(
  over: { blocks?: typeof real.blocks; now?: number; trustingPeriodMs?: number } = {},
) {
  return new TrustedHeaderChain({
    checkpoint: {
      chainId: real.chainId,
      height: C,
      hash: bytesToHex(headerHash(block(C).signedHeader.header)),
    },
    verifier: nativeCommitVerifier,
    source: source(over.blocks),
    trustingPeriodMs: over.trustingPeriodMs ?? 14 * DAY,
    now: () => over.now ?? nowAfterAll,
  });
}

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return "ok";
  } catch (e) {
    if (e instanceof ChainTrustError) return e.code;
    throw e;
  }
}

describe("the header chain on real diana blocks, with the native verifier", () => {
  it("the checkpoint, an adjacent step and a skip over a thousand blocks, each with the app hash of its header", async () => {
    const c = chain();
    for (const h of [C, C + 1, C + 1000, C + 10000, lastHeight]) {
      const got = await c.headerAt(h);
      expect(bytesToHex(got.appHash)).toBe(block(h).signedHeader.header.app_hash.toLowerCase());
      expect(got.warnings).toEqual([]);
    }
    expect(c.trustedHeight).toBe(lastHeight);
  });

  it("a header below the newest trusted one, by the hash chain", async () => {
    const c = chain();
    await c.headerAt(C + 12);
    const got = await c.headerAt(C + 3);
    expect(bytesToHex(got.appHash)).toBe(block(C + 3).signedHeader.header.app_hash.toLowerCase());
  });

  it("a header whose app hash was changed is refused", async () => {
    const blocks = clone(real.blocks);
    const h = (blocks[String(C + 1000)] as ReturnType<typeof block>).signedHeader.header;
    h.app_hash = `${h.app_hash.slice(0, -1)}${h.app_hash.endsWith("0") ? "1" : "0"}`;
    expect(await code(chain({ blocks }).headerAt(C + 1000))).toBe("INVALID");
  });

  it("a commit with only half of the validators signing is refused (2 of 4 is not more than two thirds)", async () => {
    const blocks = clone(real.blocks);
    const sigs = (blocks[String(C + 1000)] as ReturnType<typeof block>).signedHeader.commit
      .signatures;
    for (const s of sigs.slice(0, 2)) {
      s.block_id_flag = 1;
      s.signature = null;
      s.validator_address = "";
    }
    expect(await code(chain({ blocks }).headerAt(C + 1000))).toBe("INVALID");
  });

  it("one forged signature out of four: accepted (3 of 4 is a quorum) and reported as a warning", async () => {
    const blocks = clone(real.blocks);
    const sig = (blocks[String(C + 1000)] as ReturnType<typeof block>).signedHeader.commit
      .signatures[0];
    if (!sig?.signature) throw new Error("fixture has no signature");
    const raw = Uint8Array.from(atob(sig.signature), (x) => x.charCodeAt(0));
    raw[3] = (raw[3] as number) ^ 1;
    sig.signature = btoa(String.fromCharCode(...raw));
    const got = await chain({ blocks }).headerAt(C + 1000);
    expect(got.warnings).toEqual([{ height: C + 1000, kind: "invalid-signatures", count: 1 }]);
  });

  it("two forged signatures out of four: refused", async () => {
    const blocks = clone(real.blocks);
    for (const i of [0, 1]) {
      const sig = (blocks[String(C + 1000)] as ReturnType<typeof block>).signedHeader.commit
        .signatures[i];
      if (!sig?.signature) throw new Error("fixture has no signature");
      const raw = Uint8Array.from(atob(sig.signature), (x) => x.charCodeAt(0));
      raw[3] = (raw[3] as number) ^ 1;
      sig.signature = btoa(String.fromCharCode(...raw));
    }
    expect(await code(chain({ blocks }).headerAt(C + 1000))).toBe("INVALID");
  });

  it("a pinned hash that is not the block at the checkpoint height", async () => {
    const c = new TrustedHeaderChain({
      checkpoint: { chainId: real.chainId, height: C, hash: "00".repeat(32) },
      verifier: nativeCommitVerifier,
      source: source(),
      trustingPeriodMs: 14 * DAY,
      now: () => nowAfterAll,
    });
    expect(await code(c.headerAt(C + 1))).toBe("INVALID");
  });

  it("after the trusting period nothing more is trusted", async () => {
    const c = chain({ now: nowAfterAll + 30 * DAY });
    expect(await code(c.headerAt(C + 1))).toBe("EXPIRED");
  });

  it("a chain id that is not the one pinned", async () => {
    const blocks = clone(real.blocks);
    (blocks[String(C + 1)] as ReturnType<typeof block>).signedHeader.header.chain_id =
      "qorechain-vladi";
    expect(await code(chain({ blocks }).headerAt(C + 1))).toBe("INVALID");
  });
});
