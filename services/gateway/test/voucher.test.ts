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
  return h;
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

describe("a room-signed voucher at the gateway", () => {
  it("pays for an upload that an anonymous one could not make: no proof of work, no per-client quota, the long class for a named issuer", async () => {
    const h = mk({ env: { VOUCHER_ISSUERS: ISSUER } });
    // anonymous: proof of work required first
    expect((await init(h, {})).status).toBe(429);
    const ok = await init(h, { roomId: ROOM, voucher: voucher() }, 500, 90);
    expect(ok.status).toBe(201);
    const blob = await h.gw.store.getBlob(ok.json.blobs[0].blobId);
    expect(blob?.blobClass).toBe("room");
    expect(blob?.ttlDays).toBe(90);
    // more than the anonymous daily volume of 1000 bytes
    const big = await init(h, { roomId: ROOM, voucher: voucher() }, 600);
    expect(big.status).toBe(201);
  });

  it("long lifetimes are for vouchers of issuers the operator named, and nobody else", async () => {
    const h = mk();
    expect((await init(h, { roomId: ROOM }, 100, 90)).status).toBe(400);
    // a voucher of an issuer nobody named pays for a short-lived drop only
    expect((await init(h, { roomId: ROOM, voucher: voucher() }, 100, 90)).status).toBe(400);
    const ok = await init(h, { roomId: ROOM, voucher: voucher() }, 100, 7);
    expect(ok.status).toBe(201);
    expect((await h.gw.store.getBlob(ok.json.blobs[0].blobId))?.blobClass).toBe("drop");
  });

  it("honours only the issuers the operator named, when it named any", async () => {
    const h = mk({ env: { VOUCHER_ISSUERS: evmToQorAddress(`0x${"08".repeat(20)}`) } });
    const r = await init(h, { roomId: ROOM, voucher: voucher() });
    expect(r.status).toBe(403);
    expect(r.json.error.message).toContain("does not honour");
  });

  it("one issuer's vouchers together are bounded per day", async () => {
    const h = mk({ env: { VOUCHER_ISSUER_BYTES_PER_DAY: "1000" } });
    expect((await init(h, { roomId: ROOM, voucher: voucher({ id: 31 }) }, 600)).status).toBe(201);
    const second = await init(h, { roomId: ROOM, voucher: voucher({ id: 32 }) }, 600);
    expect(second.status).toBe(429);
    expect(second.json.error.message).toContain("issuer has no bytes left");
  });

  it("counts the bytes against the voucher and refuses past maxBytes, per issuer and voucherId", async () => {
    const h = mk();
    const v = voucher({ maxBytes: 1000n, id: 3 });
    expect((await init(h, { roomId: ROOM, voucher: v }, 600)).status).toBe(201);
    const over = await init(h, { roomId: ROOM, voucher: v }, 600);
    expect(over.status).toBe(429);
    expect(over.json.error.message).toContain("no bytes left");
    // another voucher is another budget
    expect(
      (await init(h, { roomId: ROOM, voucher: voucher({ maxBytes: 1000n, id: 4 }) }, 600)).status,
    ).toBe(201);
  });

  it("is refused when the issuer is not an uploader or admin now, has no key, signed it wrongly, or it is for another room or expired", async () => {
    const q = async (h: Harness, v: string, what: RegExp) => {
      const r = await init(h, { roomId: ROOM, voucher: v });
      expect(r.status, r.json?.error?.message).toBe(403);
      expect(r.json.error.message).toMatch(what);
    };
    await q(mk({ role: 0 }), voucher(), /not the admin or an uploader/);
    await q(mk({ role: 8 }), voucher(), /not the admin or an uploader/);
    await q(mk({ key: false }), voucher(), /no registered key/);
    await q(mk(), voucher({ key: mldsa87.keygen().secretKey }), /signature_invalid/);
    await q(mk(), voucher({ room: "cd".repeat(32) }), /wrong_room/);
    await q(mk(), voucher({ expiresAt: T0 - 10 }), /expired/);
    await q(mk(), "AAAA", /malformed/);
  });

  it("a voucher needs the room, and a gateway without the chain's REST takes no vouchers", async () => {
    const h = mk();
    expect((await init(h, { voucher: voucher() })).status).toBe(400);
    const none = makeHarness({ env: { POW_BITS: "0" } });
    live.push(none);
    expect((await init(none, { roomId: ROOM, voucher: voucher() })).status).toBe(400);
  });

  it("is a 503 when the chain cannot be read", async () => {
    const chain = new StubChainReader();
    chain.roleOf = async () => {
      throw new Error("rpc down");
    };
    const h = makeHarness({
      env: { QORE_REST: REST, POW_BITS: "0" },
      overrides: {
        chain,
        fetch: (async () =>
          new Response(JSON.stringify({ found: false }))) as unknown as typeof fetch,
      },
    });
    live.push(h);
    expect((await init(h, { roomId: ROOM, voucher: voucher() })).status).toBe(503);
  });
});

describe("vouchers of issuers nobody named", () => {
  it("are bounded all together per day, and production takes none unless told to", async () => {
    const { parseConfig } = await import("../src/config.js");
    const env = {
      LIRO_PROFILE: "dev",
      PUBLIC_BASE_URL: "http://localhost:8787",
      ALLOWED_ORIGINS: "https://app.example.eu",
    };
    expect(parseConfig(env).voucher.open).toBe(true);
    const prod = {
      ...env,
      LIRO_PROFILE: "production",
      PUBLIC_BASE_URL: "https://gw.example.eu",
      MAX_TOTAL_BYTES: "1000000000",
      POW_BITS: "16",
      TRUSTED_PROXIES: "10.0.0.0/8",
      RELAY_WEBHOOK_URL: "https://relay.example.eu/v1/internal/events",
      RELAY_WEBHOOK_SECRET: "s".repeat(40),
      STORAGE: "s3",
      S3_ENDPOINT: "https://s3.example.eu",
      S3_REGION: "eu",
      S3_BUCKET: "b",
      S3_ACCESS_KEY_ID: "k",
      S3_SECRET_ACCESS_KEY: "s",
    };
    const open = (extra: Record<string, string> = {}) => {
      try {
        return parseConfig({ ...prod, ...extra }).voucher.open;
      } catch (e) {
        return `refused: ${(e as Error).message.slice(0, 60)}`;
      }
    };
    expect(open()).toBe(false);
    expect(open({ VOUCHER_OPEN: "1" })).toBe(true);
    // the service-wide ceiling for unnamed issuers is a bit over one issuer's cap by default
    const d = parseConfig(env).voucher;
    expect(d.openBytesPerDay).toBeGreaterThan(d.issuerBytesPerDay);
    expect(d.openBytesPerDay).toBeLessThan(2 * d.issuerBytesPerDay);
  });

  it("a gate that is not open and has no named issuers takes no voucher", async () => {
    const { VoucherGate } = await import("../src/voucher-gate.js");
    const gate = new VoucherGate({
      issuers: null,
      issuerBytesPerDay: 1000,
      openBytesPerDay: 1500,
      open: false,
      accountKey: async () => kp.publicKey,
      chain: new StubChainReader(),
      store: { takeVoucherBytes: async () => true },
      clock: { now: () => T0 },
    });
    await expect(gate.inspect(voucher(), ROOM)).rejects.toMatchObject({
      message: expect.stringContaining("does not take vouchers"),
    });
  });
});
