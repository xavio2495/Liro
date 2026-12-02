/**
 * Opt-in, read-only smoke test of the whole light-client path against the live public networks:
 *   LIRO_LIVE=1 npx vitest run packages/lightproof/test/live.smoke.test.ts
 * It sends nothing and signs nothing. Without LIRO_LIVE=1 it is reported as skipped (not run), on purpose: the suite
 * must not depend on a network. The nightly job runs the same probe as a script (scripts/live-probe.mjs).
 */
import { describe, expect, it } from "vitest";
import { PROFILES } from "../../envelope/src/profiles.js";
import { createLightClient, liveProbe, rooms, trustReport } from "../src/index.js";

const live = process.env.LIRO_LIVE === "1";

describe.skipIf(!live)("live: the light client against diana and vladi (read-only)", () => {
  const diana = PROFILES.diana;
  const lc = diana.lightClient;
  const v2 = diana.deployments.v2;

  it("the probe passes: pinned code, registry layouts, storage layout, headers to the tip", async () => {
    if (!lc || !v2 || !diana.endpoints.rpc || !diana.endpoints.evmRpc)
      throw new Error("diana profile incomplete");
    const r = await liveProbe({
      chainId: diana.chainId,
      checkpoint: { chainId: diana.chainId, ...lc.checkpoint },
      cometRpc: diana.endpoints.rpc,
      evmRpc: diana.endpoints.evmRpc,
      trustingPeriodSeconds: lc.trustingPeriodSeconds,
      expect: {
        contracts: [
          { name: "LiroRooms", address: v2.rooms.address, codeHashes: v2.rooms.codeHashes },
          {
            name: "LiroKeyStatus",
            address: v2.keyStatus.address,
            codeHashes: v2.keyStatus.codeHashes,
          },
        ],
        registered: { address: "0xacf7cf8d774dd0287c76a944a669c44f89321d7f", kemKeyBytes: 1568 },
        words: [],
      },
    });
    if (r.status === "expired")
      throw new Error("the pinned diana checkpoint is older than the trusting period: refresh it");
    expect(r.checks.filter((c) => !c.ok)).toEqual([]);
    expect(r.status).toBe("ok");
  }, 60_000);

  it("reads an unknown room and an unknown document through the views, and describes the result honestly", async () => {
    if (!lc || !v2 || !diana.endpoints.rpc || !diana.endpoints.evmRpc)
      throw new Error("diana profile incomplete");
    const client = createLightClient({
      chainId: diana.chainId,
      checkpoint: { chainId: diana.chainId, ...lc.checkpoint },
      cometRpc: diana.endpoints.rpc,
      evmRpc: diana.endpoints.evmRpc,
      trustingPeriodSeconds: lc.trustingPeriodSeconds,
    });
    const h = await client.latestStateHeight();
    const read = client.reader.slotReader(v2.rooms.address, h);
    const unknownRoom = `0x${"ab".repeat(32)}`;
    expect(await rooms.getRoom(read, unknownRoom)).toBeNull();
    const doc = await rooms.getDocument(read, unknownRoom, `0x${"cd".repeat(32)}`);
    expect(doc.epoch).toBe(0);
    expect(doc.manifestHash).toBe(`0x${"00".repeat(32)}`);
    const watermark = await rooms.cardsNotBefore(
      client.reader.slotReader(v2.keyStatus.address, h),
      v2.rooms.address,
    );
    expect(watermark).toBe(0);
    const w = await client.reader.codeHash(v2.rooms.address, h);
    const report = trustReport(w, client.witnessCount);
    expect(report.level).toBe("verified-against-block-headers");
    expect(report.caveats.join(" ")).toMatch(/No independent witness/);
  }, 60_000);

  it("vladi: block headers verify from the pinned mainnet checkpoint (read-only; there is no deployment to read)", async () => {
    const v = PROFILES.vladi;
    if (!v.lightClient || !v.endpoints.rpc || !v.endpoints.evmRpc)
      throw new Error("vladi profile incomplete");
    const r = await liveProbe({
      chainId: v.chainId,
      checkpoint: { chainId: v.chainId, ...v.lightClient.checkpoint },
      cometRpc: v.endpoints.rpc,
      evmRpc: v.endpoints.evmRpc,
      trustingPeriodSeconds: v.lightClient.trustingPeriodSeconds,
      expect: { contracts: [], words: [] },
    });
    if (r.status === "expired")
      throw new Error("the pinned vladi checkpoint is older than the trusting period: refresh it");
    expect(r.status).toBe("ok");
  }, 60_000);
});
