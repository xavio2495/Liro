import { v2 } from "@liro/envelope";
import { beforeAll, describe, expect, it } from "vitest";
import { issueCardV2 } from "../src/card-v2.js";
import type { Network } from "../src/config.js";
import { deriveIdentity, type Identity } from "../src/keys.js";
import {
  buildAccessRequest,
  checkAccessRequest,
  memberSigMessage,
  newSecret,
  openAccessRequest,
  reqCommit,
  SEALED_REQUEST_BYTES,
} from "../src/pay-request.js";

const NET = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  profile: "diana",
} as unknown as Network;
const M1 =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const M2 = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const NOW = new Date("2026-12-02T10:00:00Z");
const ESCROW = new Uint8Array(20).fill(0xe5);
const OFFER = new Uint8Array(32).fill(0x0f);
const ORDER = new Uint8Array(32).fill(0x0d);

let owner: Identity;
let member: Identity;
let card: { bytes: Uint8Array; hash: string };
const stateFor = (id: Identity) => ({
  pqc: { registered: true as const, publicKey: id.pqc.publicKey },
  kem: { registered: true as const, publicKey: id.seal.mlkemPublicKey, registeredHeight: 5n },
});
beforeAll(async () => {
  owner = await deriveIdentity(M1);
  member = await deriveIdentity(M2);
  card = issueCardV2({ id: member, net: NET, state: stateFor(member), seq: 1n, now: NOW });
});

const build = (over: Record<string, unknown> = {}) => {
  const secret = newSecret();
  const commit = reqCommit(OFFER, v2.cardV2Hash(card.bytes), secret);
  const sealed = buildAccessRequest({
    chainId: "qorechain-diana",
    evmChainId: 9800,
    escrow: ESCROW,
    orderId: ORDER,
    secret,
    memberCard: card.bytes,
    memberSecretKey: member.pqc.secretKey,
    owner: {
      mlkemPublicKey: owner.seal.mlkemPublicKey,
      x25519PublicKey: owner.seal.x25519PublicKey,
    },
    commit,
    ...over,
  } as Parameters<typeof buildAccessRequest>[0]);
  return { secret, commit, sealed };
};
const openIt = (sealed: Uint8Array, over: Record<string, unknown> = {}) =>
  openAccessRequest({
    chainId: "qorechain-diana",
    escrow: ESCROW,
    orderId: ORDER,
    keys: owner.seal,
    sealed,
    ...over,
  } as Parameters<typeof openAccessRequest>[0]);
const check = (
  r: NonNullable<ReturnType<typeof openIt>>,
  orderCommit: Uint8Array,
  over: Record<string, unknown> = {},
) =>
  checkAccessRequest(r, {
    evmChainId: 9800,
    escrow: ESCROW,
    offerId: OFFER,
    orderCommit,
    memberPublicKey: (a) => (a === member.address ? member.pqc.publicKey : null),
    ...over,
  });

describe("the access request of a paid offer", () => {
  it("is one fixed size, whatever the member's card (the constant is the measured seal overhead)", () => {
    const { sealed } = build();
    expect(sealed.length).toBe(SEALED_REQUEST_BYTES);
    expect(sealed.length).toBeLessThanOrEqual(32 * 1024);
    // the card of a member with a long name is larger, and the sealed request is the same size
    const long = issueCardV2({
      id: member,
      net: NET,
      state: stateFor(member),
      seq: 2n,
      now: NOW,
      displayName: "N".repeat(64),
    });
    expect(long.bytes.length).toBeGreaterThan(card.bytes.length);
    const secret = newSecret();
    const other = buildAccessRequest({
      chainId: "qorechain-diana",
      evmChainId: 9800,
      escrow: ESCROW,
      orderId: ORDER,
      secret,
      memberCard: long.bytes,
      memberSecretKey: member.pqc.secretKey,
      owner: {
        mlkemPublicKey: owner.seal.mlkemPublicKey,
        x25519PublicKey: owner.seal.x25519PublicKey,
      },
      commit: reqCommit(OFFER, v2.cardV2Hash(long.bytes), secret),
    });
    expect(other.length).toBe(SEALED_REQUEST_BYTES);
  });

  it("opens for the owner, and the owner's checks pass when the order holds the same commitment", () => {
    const { sealed, secret, commit } = build();
    const r = openIt(sealed);
    expect(r).not.toBeNull();
    expect(Buffer.from((r as NonNullable<typeof r>).secret)).toEqual(Buffer.from(secret));
    const v = check(r as NonNullable<typeof r>, commit);
    expect(v.ok).toBe(true);
    if (v.ok) expect(v.card.account).toBe(member.address);
  });

  it("is useless to anyone who does not hold the owner's key", () => {
    const { sealed } = build();
    expect(openIt(sealed, { keys: member.seal })).toBeNull();
  });

  it("cannot be moved to another order, another escrow or another network", () => {
    const { sealed } = build();
    expect(openIt(sealed, { orderId: new Uint8Array(32).fill(1) })).toBeNull();
    expect(openIt(sealed, { escrow: new Uint8Array(20).fill(1) })).toBeNull();
    expect(openIt(sealed, { chainId: "qorechain-vladi" })).toBeNull();
  });

  it("is refused when the order's commitment is different (someone who only saw OrderPaid has no secret)", () => {
    const { sealed } = build();
    const r = openIt(sealed) as NonNullable<ReturnType<typeof openIt>>;
    const guess = reqCommit(OFFER, v2.cardV2Hash(card.bytes), newSecret());
    expect(check(r, guess)).toMatchObject({
      ok: false,
      reason: expect.stringMatching(/commitment/),
    });
  });

  it("is refused when the member's own key did not sign it (a request built for somebody else's card)", () => {
    const { sealed, commit } = build({ memberSecretKey: owner.pqc.secretKey });
    const r = openIt(sealed) as NonNullable<ReturnType<typeof openIt>>;
    expect(check(r, commit)).toMatchObject({
      ok: false,
      reason: expect.stringMatching(/signature/),
    });
  });

  it("is refused for an account the chain has no key for, and for a signature made for another order or escrow", () => {
    const { sealed, commit } = build();
    const r = openIt(sealed) as NonNullable<ReturnType<typeof openIt>>;
    expect(check(r, commit, { memberPublicKey: () => null })).toMatchObject({ ok: false });
    expect(check(r, commit, { escrow: new Uint8Array(20).fill(7) })).toMatchObject({ ok: false });
    expect(check(r, commit, { evmChainId: 9801 })).toMatchObject({ ok: false });
  });

  it("commitment and signed message are domain separated and depend on every input", () => {
    const h = v2.cardV2Hash(card.bytes);
    const s = newSecret();
    const c = reqCommit(OFFER, h, s);
    expect(c.length).toBe(32);
    expect(reqCommit(new Uint8Array(32).fill(9), h, s)).not.toEqual(c);
    expect(reqCommit(OFFER, new Uint8Array(32).fill(9), s)).not.toEqual(c);
    expect(reqCommit(OFFER, h, newSecret())).not.toEqual(c);
    const m = memberSigMessage(9800, ESCROW, ORDER, c);
    expect(memberSigMessage(9801, ESCROW, ORDER, c)).not.toEqual(m);
    expect(() => reqCommit(OFFER.subarray(1), h, s)).toThrow();
  });
});
