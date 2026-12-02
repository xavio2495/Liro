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
  over: { issuerRole?: number; admin?: string | null; issuerKey?: Uint8Array | null } = {},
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

/** Probes of vouchers (dev-tester). */
describe("who may give out budget", () => {
  const rigMany = (n: number) => {
    const e = Array.from({ length: n }, () => make());
    const s = setup();
    const store = new AnchorStore(":memory:");
    const svc = new AnchorService({
      store,
      check: s.p,
      tx: { submit: async () => ({ txHash: "T", block: 1 }), isAnchored: async () => false },
      clock: new ManualClock(NOW),
      settings: { perClientPerDay: 1, maxPerDay: 1000 },
    });
    return { e, s, store, svc };
  };

  it("one voucher counts ops per issuer and voucherId; another issuer with the same id is another counter", async () => {
    const r = rigMany(2);
    const a = r.e[0] as ReturnType<typeof make>;
    await r.svc.enqueue({ ...a.body, voucher: voucher(a.roomId, { maxOps: 1, id: 3 }) }, client);
    expect(r.store.voucherUsed(`${ISSUER}:${"03".repeat(16)}`)).toBe(1);
    expect(r.store.voucherUsed(`qor1other:${"03".repeat(16)}`)).toBe(0);
  });

  // SPN-V1: anybody can create a room and so be its admin, and an admin may sign as many vouchers as it likes, each with its
  // own id and its own budget. A voucher replaces the per-client quota (and a drop room's proof of work), so one client with
  // self-made vouchers is limited only by the sponsor's whole-day cap: the quota that kept one client from taking the day
  // for everyone is gone for anyone who pays the gas of a createRoom. Nothing bounds what one issuer may hand out.
  it("one issuer's vouchers together cannot take more of the day than a client could", async () => {
    const r = rigMany(8);
    let taken = 0;
    for (const [i, e] of r.e.entries()) {
      const out = await r.svc
        .enqueue({ ...e.body, voucher: voucher(e.roomId, { maxOps: 1, id: i + 10 }) }, client)
        .then(
          () => true,
          () => false,
        );
      if (out) taken++;
    }
    // the per-client quota is 1 a day; a per-issuer bound of a few times that is what is expected
    expect(taken).toBeLessThan(5);
  });

  // SPN-V2: the issuer's own cap (and, at the gateway, the long class) is per ISSUER, and an issuer is just an account that is
  // admin of some room. With no list of honoured issuers (the default) a client simply makes more accounts, so the per-issuer
  // cap stops nothing: the only ceiling left is the whole-day cap of the sponsor, which one client can then take alone.
  it.fails("many issuers without a list cannot together take the day from everyone else", async () => {
    const r = rigMany(8);
    let taken = 0;
    for (const [i, e] of r.e.entries()) {
      const issuer = toBech32("qor", Buffer.alloc(20, 0x20 + i));
      const out = await r.svc
        .enqueue(
          {
            ...e.body,
            voucher: voucher(e.roomId, { maxOps: 1, id: 1, issuer, key: kp.secretKey }),
          },
          client,
        )
        .then(
          () => true,
          () => false,
        );
      if (out) taken++;
    }
    // one client, a per-client quota of 1: a service-wide bound for vouchers of unnamed issuers is expected to bite
    expect(taken).toBeLessThan(5);
  });
});
