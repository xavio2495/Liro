import { evmToQorAddress, v2 } from "@liro/envelope";
import { mldsa87 } from "@qorechain/pqc";
import { afterEach, describe, expect, it } from "vitest";
import { StubChainReader } from "../src/chain.js";
import { type Harness, makeHarness, T0 } from "./support/harness.js";

const ROOM = "ab".repeat(32);
const ISSUER_EVM = `0x${"07".repeat(20)}`;
const ISSUER = evmToQorAddress(ISSUER_EVM);
const kp = mldsa87.keygen();
const REST = "https://rest.example";
const live: Harness[] = [];
afterEach(() => {
  for (const h of live.splice(0)) h.cleanup();
});

const voucher = (
  o: { maxBytes?: bigint; id?: number; room?: string; expiresAt?: number; key?: Uint8Array } = {},
) =>
  Buffer.from(
    v2.encodeVoucher(
      v2.signVoucher(o.key ?? kp.secretKey, {
        voucherId: new Uint8Array(16).fill(o.id ?? 1),
        roomId: v2.fromHex(o.room ?? ROOM),
        issuer: ISSUER,
        maxBytes: o.maxBytes ?? 1_000_000n,
        maxOps: 10,
        issuedAt: BigInt(T0 - 100),
        expiresAt: BigInt(o.expiresAt ?? T0 + 86_400),
      }),
    ),
  ).toString("base64url");

function mk(o: { role?: number; key?: boolean; env?: Record<string, string> } = {}) {
  const chain = new StubChainReader();
  chain.setRole(ROOM, ISSUER_EVM, o.role ?? 1);
  const rest = (async () =>
    new Response(
      JSON.stringify(
        o.key === false
          ? { found: false }
          : { found: true, account: { public_key: Buffer.from(kp.publicKey).toString("base64") } },
      ),
    )) as unknown as typeof fetch;
  const h = makeHarness({
    env: {
      QORE_REST: REST,
      POW_BITS: "8",
      ANON_BYTES_PER_DAY: "1000",
      ...o.env,
    },
    overrides: { chain, fetch: rest },
  });
  live.push(h);
  return Object.assign(h, { chain });
}
const init = (h: Harness, extra: Record<string, unknown>, size = 500, ttlDays?: number) =>
  h.call("POST", "/v1/uploads", {
    body: {
      blobs: [
        { role: "body", size, deleteVerifier: "a".repeat(64), ...(ttlDays ? { ttlDays } : {}) },
      ],
      ...extra,
    },
  });

/** Probes of vouchers at the gateway (dev-tester). */
describe("the voucher counter", () => {
  it("concurrent uploads cannot spend more than the voucher holds", async () => {
    const h = mk();
    const v = voucher({ maxBytes: 1000n, id: 3 });
    const results = await Promise.all(
      Array.from({ length: 6 }, () => init(h, { roomId: ROOM, voucher: v }, 300)),
    );
    expect(results.filter((r) => r.status === 201)).toHaveLength(3);
    expect(
      results.filter((r) => r.status !== 201).every((r) => r.status === 429 || r.status === 403),
    ).toBe(true);
  });

  it("a voucher for 2^64 - 1 bytes is a budget, not an overflow", async () => {
    const h = mk();
    const v = voucher({ maxBytes: (1n << 64n) - 1n, id: 4 });
    for (let i = 0; i < 3; i++)
      expect((await init(h, { roomId: ROOM, voucher: v }, 500)).status).toBe(201);
  });

  it("an issuer who lost the role stops funding uploads at once, and a voucher for another room never works", async () => {
    const h = mk();
    const v = voucher({ id: 5 });
    expect((await init(h, { roomId: ROOM, voucher: v })).status).toBe(201);
    h.gw as unknown as { chain?: StubChainReader };
    h.chain.setRole(ROOM, ISSUER_EVM, 0);
    const other = "cd".repeat(32);
    expect((await init(h, { roomId: other, voucher: v })).status).toBe(403);
    expect((await init(h, { roomId: ROOM, voucher: v })).status).toBe(403); // the issuer is no uploader now
  });

  it("odd voucher fields are a 4xx, never a crash: a room id that is not hex, a voucher that is not a string, one cut short", async () => {
    const h = mk();
    for (const extra of [
      { roomId: "zz", voucher: voucher() },
      { roomId: ROOM, voucher: 5 },
      { roomId: ROOM, voucher: voucher().slice(0, 100) },
      { roomId: ROOM, voucher: "A".repeat(12_001) },
      { voucher: voucher() },
    ]) {
      const r = await init(h, extra);
      expect(r.status, JSON.stringify(extra).slice(0, 60)).toBeGreaterThanOrEqual(400);
      expect(r.status).toBeLessThan(500);
    }
  });
});

describe("who may give out budget", () => {
  // GVC-V1: anybody can create a room and so be its admin, and an admin may sign as many vouchers as it likes. A voucher
  // replaces the proof of work and the per-client volume, so with self-made vouchers one client uploads without any of the
  // anonymous limits, into the long storage class (up to 365 days), bounded only by the gateway-wide upload rate. Nothing
  // bounds what ONE issuer may hand out in total.
  it("one issuer's vouchers together cannot buy more storage than an anonymous client could", async () => {
    const h = mk();
    let stored = 0;
    for (let i = 0; i < 6; i++) {
      const r = await init(h, { roomId: ROOM, voucher: voucher({ id: 20 + i }) }, 600);
      if (r.status === 201) stored += 600;
    }
    // anonymous clients get 1000 bytes a day in this harness; a bounded issuer total of a few times that is expected
    expect(stored).toBeLessThan(3000);
  });

  // GVC-V2: the issuer's daily cap is per issuer, and with no VOUCHER_ISSUERS list (the default) any account that is admin of
  // any room is an issuer. A client makes more accounts and rooms, and each brings a fresh cap: nothing is left to bound the
  // total but the gateway-wide upload rate.
  it.fails("many issuers without a list cannot together buy more than one issuer could", async () => {
    const h = mk();
    const issuerVoucher = (n: number) => {
      const evm = `0x${n.toString(16).padStart(2, "0").repeat(20)}`;
      h.chain.setRole(ROOM, evm, 1);
      return Buffer.from(
        v2.encodeVoucher(
          v2.signVoucher(kp.secretKey, {
            voucherId: new Uint8Array(16).fill(n),
            roomId: v2.fromHex(ROOM),
            issuer: evmToQorAddress(evm),
            maxBytes: 1_000_000n,
            maxOps: 10,
            issuedAt: BigInt(T0 - 100),
            expiresAt: BigInt(T0 + 86_400),
          }),
        ),
      ).toString("base64url");
    };
    let stored = 0;
    for (let n = 0x30; n < 0x38; n++) {
      const r = await init(h, { roomId: ROOM, voucher: issuerVoucher(n) }, 1500);
      if (r.status === 201) stored += 1500;
    }
    // one issuer gets 2 x the anonymous 1,000 bytes a day here; eight of them together should not be eight times that
    expect(stored).toBeLessThan(6000);
  });
});
