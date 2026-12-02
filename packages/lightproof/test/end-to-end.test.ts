import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  bytesToHex,
  fromHex,
  headerHash,
  LightReader,
  nativeCommitVerifier,
  type RpcHeader,
  rpcLightBlockSource,
  type SignedHeader,
  TrustedHeaderChain,
  timeMs,
} from "../src/index.js";
import { capture, fixtureSource } from "./support.js";

const here = dirname(fileURLToPath(import.meta.url));
const raw = JSON.parse(readFileSync(join(here, "fixtures", "diana-proofs.json"), "utf8")) as {
  header: {
    blockHeader: RpcHeader;
    commit: SignedHeader["commit"];
    validators: {
      validators: SignedHeader extends never ? never : import("../src/index.js").RpcValidator[];
    };
  };
};
// the capture stores the node's signed_header (header + commit) under `commit`
const signed = raw.header.commit as unknown as SignedHeader;
const validators = raw.header.validators.validators;

describe("proofs read through a verified header chain, on the captured diana data", () => {
  // the pinned checkpoint is the block whose app hash the proofs are checked against
  const chain = new TrustedHeaderChain({
    checkpoint: {
      chainId: capture.chainId,
      height: capture.header.height,
      hash: bytesToHex(headerHash(signed.header)),
    },
    verifier: nativeCommitVerifier,
    // the validator set did not change: it is also the set of the next height
    source: {
      signedHeader: async () => structuredClone(signed),
      validatorSet: async () => ({ validators: structuredClone(validators) }),
      latestHeight: async () => capture.header.height,
    },
    trustingPeriodMs: 14 * 86_400_000,
    now: () => timeMs(signed.header.time) + 60_000,
  });

  it("the pin binds the whole header: the app hash the reader uses is the one the header carries", async () => {
    const h = await chain.headerAt(capture.header.height);
    expect(bytesToHex(h.appHash)).toBe(capture.header.appHash);
    expect(bytesToHex(headerHash(signed.header))).toBe(signed.commit.block_id.hash.toLowerCase());
  });

  it("a reader whose headers come from the chain verifies a code hash and refuses a forged one", async () => {
    const reader = new LightReader({
      chainId: capture.chainId,
      headers: chain,
      proofs: fixtureSource(),
    });
    const rooms = "0xad586c2d03d6e077483e208228511a9c1e0a2c7c";
    const ok = await reader.codeHash(rooms, capture.stateHeight);
    expect(bytesToHex(ok.value as Uint8Array)).toBe(
      "5ba947bfa8e26f8a53a1351a0a67d923fee248d8380c4c056b586e6ba20efdd3",
    );
    expect(ok.warnings).toEqual([]);
    const liar = new LightReader({
      chainId: capture.chainId,
      headers: chain,
      proofs: {
        async storeProof(store, key, height) {
          const p = await fixtureSource().storeProof(store, key, height);
          return { ...p, value: fromHex("11".repeat(32)) };
        },
      },
    });
    await expect(liar.codeHash(rooms, capture.stateHeight)).rejects.toThrow();
  });
});

describe("the RPC light block source", () => {
  it("fetches a signed header and a validator set across pages, and the latest height", async () => {
    const calls: string[] = [];
    const fake = (async (url: string) => {
      calls.push(url);
      const u = new URL(url);
      if (u.pathname === "/commit") return Response.json({ result: { signed_header: signed } });
      if (u.pathname === "/status")
        return Response.json({ result: { sync_info: { latest_block_height: "77" } } });
      const page = Number(u.searchParams.get("page"));
      const all = [...validators, ...validators]; // 8 entries over two pages of 4
      return Response.json({
        result: { validators: all.slice((page - 1) * 4, page * 4), total: String(all.length) },
      });
    }) as unknown as typeof fetch;
    const src = rpcLightBlockSource({ cometRpc: "https://rpc.example", fetch: fake });
    expect((await src.signedHeader(5)).header.chain_id).toBe(capture.chainId);
    expect((await src.validatorSet(5)).validators.length).toBe(8);
    expect(await src.latestHeight()).toBe(77);
    expect(calls.some((c) => c.includes("page=2"))).toBe(true);
  });

  it("surfaces an RPC error", async () => {
    const fake = (async () =>
      Response.json({ error: { data: "height is not available" } })) as unknown as typeof fetch;
    const src = rpcLightBlockSource({ cometRpc: "https://rpc.example", fetch: fake });
    await expect(src.signedHeader(1)).rejects.toThrow(/not available/);
  });
});
