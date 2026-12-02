import { describe, expect, it } from "vitest";
import {
  fromHex,
  latestHeight,
  rpcLightBlockSource,
  rpcProofSource,
  storeProofFromEthGetProof,
  verifyStoreProof,
} from "../src/index.js";
import { capture, entry, header, storeProofOf } from "./support.js";

const b64 = (hex: string): string => Buffer.from(hex, "hex").toString("base64");

/** A fetch that answers abci_query the way CometBFT does, from the capture. */
function fakeFetch(seen: string[], tamper?: (r: Record<string, unknown>) => void): typeof fetch {
  return (async (url: string) => {
    seen.push(url);
    const u = new URL(url);
    if (u.pathname === "/status") {
      return Response.json({
        result: { sync_info: { latest_block_height: String(capture.stateHeight + 9) } },
      });
    }
    const data = (u.searchParams.get("data") ?? "").replace(/^0x/, "");
    const e = capture.entries.find((x) => x.via === "abci_query" && x.key === data);
    if (!e) return Response.json({ result: { response: { code: 1, log: "not in the fixture" } } });
    const response: Record<string, unknown> = {
      code: 0,
      value: e.value === null ? null : b64(e.value),
      proofOps: {
        ops: [
          { type: "ics23:iavl", key: b64(e.key), data: b64(e.proofs[0]) },
          {
            type: "ics23:simple",
            key: b64(Buffer.from(e.store).toString("hex")),
            data: b64(e.proofs[1]),
          },
        ],
      },
    };
    tamper?.(response);
    return Response.json({ result: { response } });
  }) as unknown as typeof fetch;
}

describe("the RPC proof source", () => {
  const e = entry("code hash of LiroRooms");

  it("asks for a proof at a height and returns what verifies", async () => {
    const seen: string[] = [];
    const src = rpcProofSource({ cometRpc: "https://rpc.example", fetch: fakeFetch(seen) });
    const p = await src.storeProof("evm", fromHex(e.key), capture.stateHeight);
    expect(seen[0]).toContain("prove=true");
    expect(seen[0]).toContain(`height=${capture.stateHeight}`);
    expect(decodeURIComponent(seen[0] as string)).toContain('"/store/evm/key"');
    expect(() => verifyStoreProof(p, header.appHash)).not.toThrow();
  });

  it("refuses an answer without two proof operations, or of another kind", async () => {
    const one = rpcProofSource({
      cometRpc: "https://rpc.example",
      fetch: fakeFetch([], (r) => {
        (r.proofOps as { ops: unknown[] }).ops.pop();
      }),
    });
    await expect(one.storeProof("evm", fromHex(e.key), capture.stateHeight)).rejects.toThrow(
      /two proof/,
    );
    const kind = rpcProofSource({
      cometRpc: "https://rpc.example",
      fetch: fakeFetch([], (r) => {
        ((r.proofOps as { ops: { type: string }[] }).ops[0] as { type: string }).type =
          "ics23:other";
      }),
    });
    await expect(kind.storeProof("evm", fromHex(e.key), capture.stateHeight)).rejects.toThrow(
      /types/,
    );
  });

  it("surfaces a node error, and reports the latest height", async () => {
    const src = rpcProofSource({ cometRpc: "https://rpc.example", fetch: fakeFetch([]) });
    await expect(src.storeProof("evm", new Uint8Array([1, 2, 3]), 5)).rejects.toThrow(/code 1/);
    expect(await latestHeight({ cometRpc: "https://rpc.example", fetch: fakeFetch([]) })).toBe(
      capture.stateHeight + 9,
    );
  });

  it("turns an eth_getProof answer into the same store proof", () => {
    const g = entry("eth_getProof LiroCouncil slot 2");
    const addr = fromHex(g.address);
    const slot = fromHex(g.slot as string);
    const p = storeProofFromEthGetProof(addr, slot, {
      value: "0x2",
      proof: g.proofs.map((x) => `0x${x}`),
    });
    expect(p.store).toBe("evm");
    expect(p.value).toEqual(storeProofOf(g).value);
    expect(() => verifyStoreProof(p, header.appHash)).not.toThrow();
    expect(() => storeProofFromEthGetProof(addr, slot, { value: "0x2", proof: ["0x00"] })).toThrow(
      /two proofs/,
    );
  });
});

describe("the light block source asks once for what never changes", () => {
  function counted(): { f: typeof fetch; urls: string[]; fail: { next: boolean } } {
    const urls: string[] = [];
    const fail = { next: false };
    const f = (async (url: string) => {
      urls.push(url);
      if (fail.next) {
        fail.next = false;
        return new Response("down", { status: 500 });
      }
      const u = new URL(url);
      if (u.pathname === "/status")
        return Response.json({ result: { sync_info: { latest_block_height: "77" } } });
      if (u.pathname === "/commit")
        return Response.json({ result: { signed_header: { header: {}, commit: {} } } });
      return Response.json({ result: { validators: [], total: "0" } });
    }) as unknown as typeof fetch;
    return { f, urls, fail };
  }

  it("a header and a validator set of a height are fetched once, however often they are asked for", async () => {
    const c = counted();
    const src = rpcLightBlockSource({ cometRpc: "https://rpc.example", fetch: c.f });
    await Promise.all([
      src.signedHeader(5),
      src.signedHeader(5),
      src.validatorSet(5),
      src.validatorSet(5),
    ]);
    await src.signedHeader(5);
    await src.validatorSet(5);
    expect(c.urls.filter((u) => u.includes("/commit")).length).toBe(1);
    expect(c.urls.filter((u) => u.includes("/validators")).length).toBe(1);
    await src.signedHeader(6);
    expect(c.urls.filter((u) => u.includes("/commit")).length).toBe(2);
  });

  it("a failed fetch is not remembered", async () => {
    const c = counted();
    const src = rpcLightBlockSource({ cometRpc: "https://rpc.example", fetch: c.f });
    c.fail.next = true;
    await expect(src.signedHeader(5)).rejects.toThrow(/500/);
    await expect(src.signedHeader(5)).resolves.toBeDefined();
  });

  it("the latest height is shared for a moment inside one verification, and asked again after it", async () => {
    const c = counted();
    const src = rpcLightBlockSource({
      cometRpc: "https://rpc.example",
      fetch: c.f,
      latestTtlMs: 40,
    });
    await Promise.all([src.latestHeight(), src.latestHeight()]);
    await src.latestHeight();
    expect(c.urls.filter((u) => u.includes("/status")).length).toBe(1);
    await new Promise((r) => setTimeout(r, 60));
    await src.latestHeight();
    expect(c.urls.filter((u) => u.includes("/status")).length).toBe(2);
  });

  it("with no waiting allowed every call asks the node", async () => {
    const c = counted();
    const src = rpcLightBlockSource({
      cometRpc: "https://rpc.example",
      fetch: c.f,
      latestTtlMs: 0,
    });
    await src.latestHeight();
    await src.latestHeight();
    expect(c.urls.filter((u) => u.includes("/status")).length).toBe(2);
  });
});
