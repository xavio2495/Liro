import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  bytesToHex,
  headerHash,
  liveProbe,
  type ProbeExpectation,
  type RpcValidator,
  type SignedHeader,
  timeMs,
} from "../src/index.js";
import { real } from "./headers-support.js";
import { capture, entry } from "./support.js";

const here = dirname(fileURLToPath(import.meta.url));
const raw = JSON.parse(readFileSync(join(here, "fixtures", "diana-proofs.json"), "utf8")) as {
  header: { commit: SignedHeader; validators: { validators: RpcValidator[] } };
};
const signed = raw.header.commit;
const validators = raw.header.validators.validators;
const b64 = (hex: string): string => Buffer.from(hex, "hex").toString("base64");

const COUNCIL = "0x9198aa824f59a5db0ed31aacbd522882706067f2";
const ROOMS = "0xad586c2d03d6e077483e208228511a9c1e0a2c7c";

/** a node that serves the captured header, validators and proofs, over both RPCs */
function node(over: { hide?: (key: string) => boolean; down?: boolean } = {}): typeof fetch {
  return (async (url: string, init?: RequestInit) => {
    if (over.down) throw new Error("connection refused");
    const u = new URL(url);
    if (init?.method === "POST") {
      const body = JSON.parse(String(init.body));
      const slots = body.params[1] as string[];
      return Response.json({
        result: {
          storageProof: slots.map((s) => {
            const e = capture.entries.find(
              (x) => x.via === "eth_getProof" && x.slot === s.replace(/^0x/, ""),
            );
            if (!e) throw new Error("not in the fixture");
            return {
              key: s,
              value: e.value ? `0x${e.value}` : "0x0",
              proof: e.proofs.map((p) => `0x${p}`),
            };
          }),
        },
      });
    }
    if (u.pathname === "/status") {
      return Response.json({
        result: { sync_info: { latest_block_height: String(capture.stateHeight + 2) } },
      });
    }
    if (u.pathname === "/commit") return Response.json({ result: { signed_header: signed } });
    if (u.pathname === "/validators")
      return Response.json({ result: { validators, total: String(validators.length) } });
    const data = (u.searchParams.get("data") ?? "").replace(/^0x/, "");
    const e = capture.entries.find((x) => x.via === "abci_query" && x.key === data);
    if (!e) return Response.json({ result: { response: { code: 1, log: "unknown" } } });
    const hidden = over.hide?.(data);
    return Response.json({
      result: {
        response: {
          code: 0,
          value: hidden || e.value === null ? null : b64(e.value),
          proofOps: {
            ops: [
              { type: "ics23:iavl", key: "", data: b64(e.proofs[0]) },
              { type: "ics23:simple", key: "", data: b64(e.proofs[1]) },
            ],
          },
        },
      },
    });
  }) as unknown as typeof fetch;
}

const expectation = (over: Partial<ProbeExpectation> = {}): ProbeExpectation => ({
  contracts: [
    {
      name: "LiroRooms",
      address: ROOMS,
      codeHashes: [`0x${entry("code hash of LiroRooms").value}`],
    },
    {
      name: "LiroCouncil",
      address: COUNCIL,
      codeHashes: [`0x${entry("code hash of LiroCouncil").value}`],
    },
  ],
  registered: { address: "0xacf7cf8d774dd0287c76a944a669c44f89321d7f", kemKeyBytes: 1568 },
  words: [
    { name: "council owner count", address: COUNCIL, slot: 0n, value: 3n },
    { name: "council threshold", address: COUNCIL, slot: 2n, value: 2n },
  ],
  ...over,
});

const options = (e: ProbeExpectation, f: typeof fetch, nowOffsetMs = 60_000) => ({
  chainId: capture.chainId,
  checkpoint: {
    chainId: capture.chainId,
    height: capture.header.height,
    hash: bytesToHex(headerHash(signed.header)),
  },
  cometRpc: "https://rpc.example",
  evmRpc: "https://evm.example",
  trustingPeriodSeconds: 14 * 86_400,
  expect: e,
  fetch: f,
  now: () => timeMs(signed.header.time) + nowOffsetMs,
});

describe("the live probe", () => {
  it("passes when the chain is as pinned, and says what was verified", async () => {
    const r = await liveProbe(options(expectation(), node()));
    expect(r.checks.filter((c) => !c.ok)).toEqual([]);
    expect(r.status).toBe("ok");
    expect(r.checks.length).toBeGreaterThanOrEqual(9);
    expect(r.summary).toMatch(/Verified against block headers/);
  });

  it("a contract whose code is not the pinned one is a change", async () => {
    const r = await liveProbe(
      options(
        expectation({
          contracts: [{ name: "LiroRooms", address: ROOMS, codeHashes: ["0x" + "00".repeat(32)] }],
        }),
        node(),
      ),
    );
    expect(r.status).toBe("changed");
    expect(r.checks.find((c) => !c.ok)?.name).toMatch(/LiroRooms code hash/);
  });

  it("a registry entry that is no longer where the layout says is a change", async () => {
    const gone = (k: string) => k.startsWith(Buffer.from("pqc/kem/").toString("hex"));
    const r = await liveProbe(options(expectation(), node({ hide: gone })));
    // the chain's proof says the key is present; a node that hides the value contradicts its own proof
    expect(r.status).toBe("changed");
    expect(r.checks.some((c) => !c.ok && /verification/.test(c.name))).toBe(true);
  });

  it("a storage word that holds another value than the layout says is a change", async () => {
    const r = await liveProbe(
      options(
        expectation({
          words: [{ name: "council threshold", address: COUNCIL, slot: 2n, value: 3n }],
        }),
        node(),
      ),
    );
    expect(r.status).toBe("changed");
    expect(r.checks.some((c) => !c.ok && /council threshold/.test(c.name))).toBe(true);
  });

  it("a pinned checkpoint older than the trusting period is reported as expired, not as a chain problem", async () => {
    const C = real.checkpoint;
    const blocks = real.blocks;
    const far: typeof fetch = (async (url: string) => {
      const u = new URL(url);
      const h = Number(u.searchParams.get("height"));
      if (u.pathname === "/status")
        return Response.json({ result: { sync_info: { latest_block_height: String(C + 13) } } });
      if (u.pathname === "/commit")
        return Response.json({ result: { signed_header: blocks[String(h)]?.signedHeader } });
      if (u.pathname === "/validators") {
        const v = blocks[String(h)]?.validators ?? blocks[String(h - 1)]?.nextValidators;
        return Response.json({ result: { validators: v, total: String(v?.length) } });
      }
      return Response.json({
        result: { response: { code: 1, log: "no proofs needed: the chain refuses first" } },
      });
    }) as unknown as typeof fetch;
    const r = await liveProbe({
      chainId: real.chainId,
      checkpoint: {
        chainId: real.chainId,
        height: C,
        hash: bytesToHex(headerHash(blocks[String(C)]?.signedHeader.header as never)),
      },
      cometRpc: "https://rpc.example",
      evmRpc: "https://evm.example",
      trustingPeriodSeconds: 14 * 86_400,
      expect: expectation(),
      fetch: far,
      now: () => timeMs(blocks[String(C)]?.signedHeader.header.time as string) + 30 * 86_400_000,
    });
    expect(r.status).toBe("expired");
    expect(r.checks.some((c) => !c.ok && /checkpoint/.test(c.name))).toBe(true);
  });

  it("a node that does not answer is reported as unreachable, not as a change", async () => {
    const r = await liveProbe(options(expectation(), node({ down: true })));
    expect(r.status).toBe("unreachable");
  });

  it("with no registry entry and no storage words it still proves the header chain and a code hash", async () => {
    const r = await liveProbe(
      options({ contracts: [expectation().contracts[0] as never], words: [] }, node()),
    );
    expect(r.status).toBe("ok");
    expect(r.checks.map((c) => c.name)).toContain(
      "the header chain reaches the tip from the pinned checkpoint",
    );
  });
});
