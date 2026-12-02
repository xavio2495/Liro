import { toBech32 } from "@cosmjs/encoding";
import { v2 } from "@liro/envelope";
import { type ClientId, ManualClock } from "@liro/service-kit";
import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import { build } from "../../../packages/envelope/test/support/v2-fixtures.js";
import { AnchorService, AnchorStore } from "../src/anchor.js";
import { type AnchorChain, EnvelopePrecheck } from "../src/precheck.js";

const client = { key: "c", aggregate: "c" } as ClientId;
const SPONSOR = "0x3333333333333333333333333333333333333333";
const SIGNER_ACCOUNT = `qor1${"q".repeat(38)}`;
const SIGNER_EVM = "0x4444444444444444444444444444444444444444";
const CONTRACT = new Uint8Array(20).fill(0x11);
const kp = mldsa87.keygen();
const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");

function make(
  over: Parameters<typeof build>[0] & {
    signerKind?: 3;
    tweak?: (m: ReturnType<typeof build>) => void;
  } = {},
) {
  const m = build(over);
  m.contract = CONTRACT;
  if (over.signerKind === 3) m.signer = { kind: 3, publicKey: kp.publicKey };
  over.tweak?.(m);
  const manifestBytes = v2.encodeManifest(m);
  const signature = v2.signManifest(kp.secretKey, manifestBytes);
  const envelope = v2.encodeEnvelopeV2({ manifestBytes, signature, trailer: [] });
  const hash = v2.manifestHashOfBytes(manifestBytes);
  const roomId = v2.toHex(m.roomId);
  const docId = m.epoch === 0n ? v2.toHex(v2.docIdEpoch0(m.roomId, hash)) : v2.toHex(m.docIdField);
  return {
    m,
    envelope,
    roomId,
    docId,
    hash: v2.toHex(hash),
    body: { envelope: b64url(envelope), roomId, docId },
  };
}

interface World {
  roles: Record<string, number>;
  flags: number;
  doc: { status: number; epoch: bigint; manifestHash: string };
  down: boolean;
  key: Uint8Array | null;
}
function chainOf(w: World): AnchorChain {
  const guard = () => {
    if (w.down) throw new Error("rpc down");
  };
  return {
    async getDocument() {
      guard();
      return w.doc;
    },
    async roleOf(_r, a) {
      guard();
      return w.roles[a] ?? 0;
    },
    async getRoomFlags() {
      guard();
      return w.flags;
    },
  };
}
const world = (): World => ({
  roles: { [SPONSOR]: 8, [SIGNER_EVM]: 1 },
  flags: 0,
  doc: { status: 0, epoch: 0n, manifestHash: "0".repeat(64) },
  down: false,
  key: kp.publicKey,
});
const pre = (w: World, extra = {}) =>
  new EnvelopePrecheck({
    chain: chainOf(w),
    expected: { chainId: "qorechain-diana", evmChainId: 9800, contract: `0x${"11".repeat(20)}` },
    relayer: SPONSOR,
    signerKey: async () => {
      if (w.down) throw new Error("rpc down");
      return w.key;
    },
    evmOf: () => SIGNER_EVM,
    ...extra,
  });

const ISSUER = toBech32("qor", Buffer.alloc(20, 7));
const ISSUER_EVM = `0x${"07".repeat(20)}`;
const issuerKp = mldsa87.keygen();
const NOW = 1_800_000_000;

function setup(
  over: {
    issuerRole?: number;
    admin?: string | null;
    issuerKey?: Uint8Array | null;
    issuers?: ReadonlySet<string>;
  } = {},
) {
  const w = world();
  w.roles[ISSUER_EVM] = over.issuerRole ?? 1;
  const chain = {
    ...chainOf(w),
    getRoom: async () =>
      over.admin === null ? null : { admin: over.admin ?? `0x${"99".repeat(20)}` },
  };
  const p = new EnvelopePrecheck({
    chain,
    expected: { chainId: "qorechain-diana", evmChainId: 9800, contract: `0x${"11".repeat(20)}` },
    relayer: SPONSOR,
    signerKey: async (account) =>
      account === ISSUER
        ? over.issuerKey === undefined
          ? issuerKp.publicKey
          : over.issuerKey
        : w.key,
    evmOf: (account) => (account === ISSUER ? ISSUER_EVM : SIGNER_EVM),
    now: () => NOW,
    ...(over.issuers ? { voucherIssuers: over.issuers } : {}),
  });
  return { w, p };
}
const voucher = (
  roomHex: string,
  o: { maxOps?: number; expiresAt?: number; issuer?: string; id?: number; key?: Uint8Array } = {},
) =>
  b64url(
    v2.encodeVoucher(
      v2.signVoucher((o.key ? { secretKey: o.key } : issuerKp).secretKey, {
        voucherId: new Uint8Array(16).fill(o.id ?? 1),
        roomId: v2.fromHex(roomHex),
        issuer: o.issuer ?? ISSUER,
        maxBytes: 1_000_000n,
        maxOps: o.maxOps ?? 2,
        issuedAt: BigInt(NOW - 100),
        expiresAt: BigInt(o.expiresAt ?? NOW + 3600),
      }),
    ),
  );

describe("a room-signed voucher", () => {
  it("is accepted from an uploader or the room's admin, and is attached to the op", async () => {
    const e = make();
    const up = setup();
    const op = await up.p.check({ ...e.body, voucher: voucher(e.roomId) }, client);
    expect(up.p.voucherOf(op)).toEqual({
      issuer: ISSUER,
      open: true,
      key: `${ISSUER}:${"01".repeat(16)}`,
      maxOps: 2,
      expiresAt: NOW + 3600,
    });
    const admin = setup({ issuerRole: 0, admin: ISSUER_EVM });
    const op2 = await admin.p.check({ ...e.body, voucher: voucher(e.roomId) }, client);
    expect(admin.p.voucherOf(op2)?.maxOps).toBe(2);
    // no voucher: nothing attached
    const none = await up.p.check(e.body, client);
    expect(up.p.voucherOf(none)).toBeUndefined();
  });

  it("is refused when its issuer is neither admin nor uploader NOW, has no key, signed it wrongly, or it is for another room or expired", async () => {
    const e = make();
    const refused = async (s: ReturnType<typeof setup>, v: string, what: RegExp) => {
      await expect(s.p.check({ ...e.body, voucher: v }, client)).rejects.toMatchObject({
        code: "FORBIDDEN",
        message: expect.stringMatching(what),
      });
    };
    await refused(setup({ issuerRole: 0 }), voucher(e.roomId), /not the admin or an uploader/);
    await refused(setup({ issuerRole: 8 }), voucher(e.roomId), /not the admin or an uploader/); // a relayer is not enough
    await refused(setup({ issuerKey: null }), voucher(e.roomId), /no registered key/);
    await refused(
      setup(),
      voucher(e.roomId, { key: mldsa87.keygen().secretKey }),
      /signature_invalid/,
    );
    await refused(setup(), voucher("ee".repeat(32)), /wrong_room/);
    await refused(setup(), voucher(e.roomId, { expiresAt: NOW - 10 }), /expired/);
    await refused(setup(), "AAAA", /malformed/);
  });

  it("is a 400 when it is not base64url or far too large, and a 503 when the chain cannot be read", async () => {
    const e = make();
    const s = setup();
    for (const bad of [5, "not base64!", "A".repeat(12_001)])
      await expect(s.p.check({ ...e.body, voucher: bad }, client)).rejects.toMatchObject({
        code: "BAD_REQUEST",
      });
    s.w.down = true;
    await expect(
      s.p.check({ ...e.body, voucher: voucher(e.roomId) }, client),
    ).rejects.toMatchObject({ code: "UNAVAILABLE" });
  });
});

describe("what the queue does with a voucher", () => {
  const rig = (maxOps: number) => {
    const e = [make(), make(), make(), make()];
    const s = setup();
    const store = new AnchorStore(":memory:");
    const svc = new AnchorService({
      store,
      check: s.p,
      tx: { submit: async () => ({ txHash: "T", block: 1 }), isAnchored: async () => false },
      clock: new ManualClock(NOW),
      settings: { perClientPerDay: 1 },
    });
    return { e, s, store, svc, maxOps };
  };

  it("counts each operation against the voucher and refuses past maxOps, and a repeat of a held op costs nothing", async () => {
    const r = rig(2);
    const v = (e: ReturnType<typeof make>) => ({
      ...e.body,
      voucher: voucher(e.roomId, { maxOps: 2, id: 5 }),
    });
    // the per-client quota is 1 a day, but a voucher is the room's budget: two ops pass
    await r.svc.enqueue(v(r.e[0] as ReturnType<typeof make>), client);
    const second = await r.svc.enqueue(v(r.e[1] as ReturnType<typeof make>), client);
    expect(second.state).toBe("queued");
    // the same op again: held, not counted
    await r.svc.enqueue(v(r.e[1] as ReturnType<typeof make>), client);
    expect(r.store.voucherUsed(`${ISSUER}:${"05".repeat(16)}`)).toBe(2);
    await expect(r.svc.enqueue(v(r.e[2] as ReturnType<typeof make>), client)).rejects.toMatchObject(
      {
        code: "QUOTA_EXCEEDED",
        message: expect.stringContaining("no operations left"),
      },
    );
    // without the voucher the per-client quota of 1 applies: 1 already used by none (the quota counts only no-voucher ops)
    await r.svc.enqueue((r.e[3] as ReturnType<typeof make>).body, client);
  });

  it("counts per issuer and voucherId, so another voucher is another budget", async () => {
    const r = rig(1);
    const a = r.e[0] as ReturnType<typeof make>;
    const b = r.e[1] as ReturnType<typeof make>;
    await r.svc.enqueue({ ...a.body, voucher: voucher(a.roomId, { maxOps: 1, id: 1 }) }, client);
    await r.svc.enqueue({ ...b.body, voucher: voucher(b.roomId, { maxOps: 1, id: 2 }) }, client);
    expect(r.store.voucherUsed(`${ISSUER}:${"01".repeat(16)}`)).toBe(1);
    expect(r.store.voucherUsed(`${ISSUER}:${"02".repeat(16)}`)).toBe(1);
  });

  it("takeVoucher is atomic and forgets vouchers that expired long ago", () => {
    const s = new AnchorStore(":memory:");
    expect(s.takeVoucher("k", 2, 1000, 10)).toBe(true);
    expect(s.takeVoucher("k", 2, 1000, 10)).toBe(true);
    expect(s.takeVoucher("k", 2, 1000, 10)).toBe(false);
    expect(s.voucherUsed("k")).toBe(2);
    expect(s.takeVoucher("k", 2, 1000, 1000 + 86_401)).toBe(true); // expired and forgotten: a fresh count
    expect(s.voucherUsed("k")).toBe(1);
  });
});

describe("what one issuer may hand out", () => {
  it("is bounded per day across all its vouchers, and an allowlist can limit who may issue", async () => {
    const s = new AnchorStore(":memory:");
    const cap = { name: "qor1issuer", perDay: 3 };
    for (let i = 0; i < 3; i++) expect(s.takeVoucher(`v${i}`, 5, NOW + 9999, NOW, cap)).toBe(true);
    // a fourth voucher of the same issuer the same day: the issuer's cap is spent
    expect(s.takeVoucher("v9", 5, NOW + 9999, NOW, cap)).toBe(false);
    // another issuer is unaffected, and the next UTC day starts afresh
    expect(s.takeVoucher("w1", 5, NOW + 9999, NOW, { name: "qor1other", perDay: 3 })).toBe(true);
    expect(s.takeVoucher("v9", 5, NOW + 99_999, NOW + 86_400, cap)).toBe(true);
    const e = make();
    const gated = setup({ issuers: new Set(["qor1someoneelse"]) }).p;
    await expect(
      gated.check({ ...e.body, voucher: voucher(e.roomId) }, client),
    ).rejects.toMatchObject({ message: expect.stringContaining("does not honour") });
  });
});

describe("vouchers of issuers nobody named", () => {
  it("are bounded all together per day, and not taken at all in production unless told to", async () => {
    const s = new AnchorStore(":memory:");
    const open = { perDay: 2 };
    expect(s.takeVoucher("a", 5, NOW + 9999, NOW, { name: "i1", perDay: 9 }, open)).toBe(true);
    expect(s.takeVoucher("b", 5, NOW + 9999, NOW, { name: "i2", perDay: 9 }, open)).toBe(true);
    // a third issuer finds the shared ceiling spent
    expect(s.takeVoucher("c", 5, NOW + 9999, NOW, { name: "i3", perDay: 9 }, open)).toBe(false);
    // a named issuer is not under the open ceiling
    expect(s.takeVoucher("d", 5, NOW + 9999, NOW, { name: "i4", perDay: 9 })).toBe(true);
    const e = make();
    const off = setup();
    (off.p as unknown as { o: { voucherOpen: boolean } }).o.voucherOpen = false;
    await expect(
      off.p.check({ ...e.body, voucher: voucher(e.roomId) }, client),
    ).rejects.toMatchObject({
      message: expect.stringContaining("does not take vouchers"),
    });
  });

  it("production takes none without a named list or ANCHOR_VOUCHER_OPEN=1", async () => {
    const { parseSponsorConfig } = await import("../src/config.js");
    const base = {
      LIRO_PROFILE: "production",
      ALLOWED_ORIGINS: "https://app.example.eu",
      MAX_SPEND_PER_DAY_UQOR: "1000000",
      ANCHOR_MAX_SPEND_PER_DAY_UQOR: "1000000",
      ONBOARD_SPEND_LIMIT_UQOR: "200000",
      RELAY_SECRET: "x".repeat(40),
      ROOMS_ADDRESS: `0x${"11".repeat(20)}`,
      CHAIN_RPC_URLS: "https://rpc.example",
      ROOMS_CODE_HASHES: `0x${"ab".repeat(32)}`,
      CHAIN_ID: "9800",
    };
    const get = (extra: Record<string, string> = {}) =>
      parseSponsorConfig({ ...base, ...extra }).anchor;
    expect(get()?.voucherOpen).toBe(false);
    expect(get({ ANCHOR_VOUCHER_OPEN: "1" })?.voucherOpen).toBe(true);
    expect(parseSponsorConfig({ ...base, LIRO_PROFILE: "dev" }).anchor?.voucherOpen).toBe(true);
  });
});
