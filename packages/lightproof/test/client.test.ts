import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  bytesToHex,
  createLightClient,
  gatewayReport,
  headerHash,
  memoryCheckpointStore,
  openLightClient,
  type RpcValidator,
  type SignedHeader,
  timeMs,
  trustReport,
} from "../src/index.js";
import { capture, entry } from "./support.js";

const here = dirname(fileURLToPath(import.meta.url));
const raw = JSON.parse(readFileSync(join(here, "fixtures", "diana-proofs.json"), "utf8")) as {
  header: { commit: SignedHeader; validators: { validators: RpcValidator[] } };
};
const signed = raw.header.commit;
const validators = raw.header.validators.validators;
const b64 = (hex: string): string => Buffer.from(hex, "hex").toString("base64");

/** a node that serves the captured header, validators and proofs */
function node(over: { latest?: number; tamperProof?: boolean } = {}): typeof fetch {
  return (async (url: string) => {
    const u = new URL(url);
    if (u.pathname === "/status") {
      return Response.json({
        result: {
          sync_info: { latest_block_height: String(over.latest ?? capture.stateHeight + 2) },
        },
      });
    }
    if (u.pathname === "/commit") return Response.json({ result: { signed_header: signed } });
    if (u.pathname === "/validators") {
      return Response.json({ result: { validators, total: String(validators.length) } });
    }
    const data = (u.searchParams.get("data") ?? "").replace(/^0x/, "");
    const e = capture.entries.find((x) => x.via === "abci_query" && x.key === data);
    if (!e) return Response.json({ result: { response: { code: 1, log: "unknown" } } });
    const value = over.tamperProof && e.value ? `${e.value.slice(0, -2)}00` : e.value;
    return Response.json({
      result: {
        response: {
          code: 0,
          value: value === null ? null : b64(value),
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

const options = (extra: Record<string, unknown> = {}) => ({
  chainId: capture.chainId,
  checkpoint: {
    chainId: capture.chainId,
    height: capture.header.height,
    hash: bytesToHex(headerHash(signed.header)),
  },
  cometRpc: "https://rpc.example",
  now: () => timeMs(signed.header.time) + 60_000,
  fetch: node(),
  ...extra,
});

describe("the light client facade", () => {
  it("reads a code hash end to end and describes it honestly", async () => {
    const lc = createLightClient(options());
    const height = await lc.latestStateHeight();
    expect(height).toBe(capture.stateHeight);
    const v = await lc.reader.codeHash("0xad586c2d03d6e077483e208228511a9c1e0a2c7c", height);
    expect(bytesToHex(v.value as Uint8Array)).toBe(entry("code hash of LiroRooms").value);
    const report = trustReport(v, lc.witnessCount);
    expect(report.level).toBe("verified-against-block-headers");
    expect(report.summary).toContain(`height ${capture.header.height}`);
    expect(report.summary).toContain("block time");
    expect(report.caveats.join(" ")).toMatch(/not post-quantum/);
    expect(report.caveats.join(" ")).toMatch(/Events and logs/);
    expect(report.caveats.join(" ")).toMatch(/No independent witness/);
    expect(report.warnings).toEqual([]);
  });

  it("a forged value from the node is refused", async () => {
    const lc = createLightClient(options({ fetch: node({ tamperProof: true }) }));
    await expect(
      lc.reader.codeHash("0xad586c2d03d6e077483e208228511a9c1e0a2c7c", capture.stateHeight),
    ).rejects.toThrow();
  });

  it("a trusting period above 20 days is refused", () => {
    expect(() => createLightClient(options({ trustingPeriodSeconds: 21 * 86_400 }))).toThrow(
      RangeError,
    );
  });

  it("with an independent witness configured the caveat about the single operator goes away", async () => {
    const lc = createLightClient(options({ witnessRpcs: ["https://my-own-node.example"] }));
    expect(lc.witnessCount).toBe(1);
    const v = await lc.reader.codeHash(
      "0xad586c2d03d6e077483e208228511a9c1e0a2c7c",
      capture.stateHeight,
    );
    expect(trustReport(v, lc.witnessCount).caveats.join(" ")).not.toMatch(/No independent witness/);
  });

  it("the gateway report does not look like verification", () => {
    const r = gatewayReport();
    expect(r.level).toBe("trusted-the-gateway");
    expect(r.summary).toMatch(/Not verified/);
    expect(r.summary).not.toMatch(/Verified against/);
  });

  it("a warning on a header shows up in the report", () => {
    const r = trustReport({
      stateHeight: 10,
      warnings: [{ height: 11, kind: "invalid-signatures", count: 1 }],
    });
    expect(r.warnings[0]).toMatch(/invalid signature/);
  });
});

describe("starting from the last verified header", () => {
  const pinned = { ...options().checkpoint, time: signed.header.time };

  it("a stored header newer than the pin and inside the trusting period is the start", async () => {
    const store = memoryCheckpointStore();
    await store.save({
      chainId: capture.chainId,
      height: capture.header.height + 5,
      hash: "ab".repeat(32),
      timeMs: timeMs(signed.header.time) + 5_000,
    });
    const lc = await openLightClient({ ...options(), checkpoint: pinned, store });
    expect(lc.startedFrom).toBe("stored");
  });

  it("nothing stored, or a stored header past the trusting period, starts from the pin", async () => {
    const empty = await openLightClient({
      ...options(),
      checkpoint: pinned,
      store: memoryCheckpointStore(),
    });
    expect(empty.startedFrom).toBe("pinned");
    const old = memoryCheckpointStore();
    await old.save({
      chainId: capture.chainId,
      height: capture.header.height + 5,
      hash: "ab".repeat(32),
      timeMs: timeMs(signed.header.time) - 30 * 86_400_000,
    });
    expect(
      (await openLightClient({ ...options(), checkpoint: pinned, store: old })).startedFrom,
    ).toBe("pinned");
  });

  it("persist() stores what the chain verified, and does it once", async () => {
    const store = memoryCheckpointStore();
    const lc = await openLightClient({ ...options(), checkpoint: pinned, store });
    expect(await lc.persist()).toBe(false); // nothing verified yet
    await lc.reader.codeHash(
      "0xad586c2d03d6e077483e208228511a9c1e0a2c7c",
      await lc.latestStateHeight(),
    );
    expect(await lc.persist()).toBe(true);
    expect((await store.load(capture.chainId))?.height).toBe(capture.header.height);
    expect(await lc.persist()).toBe(false);
  });
});
