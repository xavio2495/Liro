import { createHash } from "node:crypto";
import { mldsa87 } from "@qorechain/pqc";
import { describe, expect, it } from "vitest";
import { domain } from "../src/domains.js";
import { toHex } from "../src/v2/bytes.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  MAX_PAY_INBOX_SKEW_SECONDS,
  payInboxAckExtra,
  payInboxFetchExtra,
  payInboxItemHash,
  payInboxMessage,
  signPayInboxRequest,
  verifyPayInboxRequest,
} from "../src/v2/keys/payInbox.js";
import { rnd } from "./support/v2-fixtures.js";

const code = (f: () => unknown) => {
  try {
    f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};
const kp = mldsa87.keygen();
const other = mldsa87.keygen();
const T0 = 1_800_000_000n;
const RELAY = "https://relay.example";
const CHAIN = 9800n;
const payeeHex = `0x${"ab".repeat(20)}`;
const payee = new Uint8Array(20).fill(0xab);
const nonce = rnd(16);
const fetchExtra = payInboxFetchExtra(25, false);
const hashes = [rnd(32), rnd(32), rnd(32)];

const base = (over: Record<string, unknown> = {}) => ({
  op: "fetch" as const,
  chainId: CHAIN,
  payee,
  ts: T0,
  nonce,
  extra: fetchExtra,
  now: T0,
  accountPublicKey: kp.publicKey,
  relay: RELAY,
  signature: signPayInboxRequest(kp.secretKey, "fetch", CHAIN, payee, T0, nonce, fetchExtra, RELAY),
  ...over,
});
const reason = (i: Parameters<typeof verifyPayInboxRequest>[0]) => {
  const v = verifyPayInboxRequest(i);
  return v.ok ? "ok" : v.reason;
};

describe("the paid-access mailbox request: the bytes that are signed", () => {
  it("are registered under two names and laid out as the spec says", () => {
    expect(domain("PAY_INBOX")).toBe("liro/v2/pay-inbox");
    expect(domain("TAG_PAY_INBOX")).toBe("LIRO-PAYINBOX/1");
    const m = payInboxMessage("fetch", CHAIN, payee, T0, nonce, fetchExtra, RELAY);
    // str(domain) = u32 length + bytes, str(tag) likewise, then u8 op, u64 chain, 20 payee, u64 ts, 16 nonce, bytes(extra)
    const d = new TextEncoder().encode("liro/v2/pay-inbox");
    const t = new TextEncoder().encode("LIRO-PAYINBOX/1");
    const be32 = (n: number) =>
      new Uint8Array([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
    const be64 = (n: bigint) => {
      const o = new Uint8Array(8);
      new DataView(o.buffer).setBigUint64(0, n);
      return o;
    };
    const want = Buffer.concat([
      be32(d.length),
      d,
      be32(t.length),
      t,
      Buffer.from([1]),
      be64(CHAIN),
      payee,
      be32(RELAY.length),
      new TextEncoder().encode(RELAY),
      be64(T0),
      nonce,
      be32(2),
      fetchExtra,
    ]);
    expect(toHex(m)).toBe(want.toString("hex"));
  });

  it("accept the payee as 0x hex or as 20 bytes, and give the same bytes", () => {
    expect(toHex(payInboxMessage("fetch", CHAIN, payeeHex, T0, nonce, fetchExtra, RELAY))).toBe(
      toHex(payInboxMessage("fetch", CHAIN, payee, T0, nonce, fetchExtra, RELAY)),
    );
  });

  it("refuse malformed fields", () => {
    for (const p of ["0xAB".padEnd(42, "A"), "0x12", `0x${"zz".repeat(20)}`, "ab".repeat(20)])
      expect(code(() => payInboxMessage("fetch", CHAIN, p, T0, nonce, fetchExtra, RELAY))).toBe(
        "MALFORMED",
      );
    expect(
      code(() => payInboxMessage("fetch", CHAIN, new Uint8Array(19), T0, nonce, fetchExtra, RELAY)),
    ).toBe("MALFORMED");
    expect(code(() => payInboxMessage("fetch", CHAIN, payee, T0, rnd(15), fetchExtra, RELAY))).toBe(
      "MALFORMED",
    );
    expect(code(() => payInboxMessage("fetch", -1n, payee, T0, nonce, fetchExtra, RELAY))).toBe(
      "MALFORMED",
    );
    expect(
      code(() => payInboxMessage("fetch", CHAIN, payee, 1n << 64n, nonce, fetchExtra, RELAY)),
    ).toBe("MALFORMED");
    expect(
      code(() => payInboxMessage("delete" as never, CHAIN, payee, T0, nonce, fetchExtra, RELAY)),
    ).toBe("MALFORMED");
    // an ack's extra is a 32-byte hash, a fetch's is 2 bytes: swapping them is refused, not signed
    expect(code(() => payInboxMessage("ack", CHAIN, payee, T0, nonce, fetchExtra, RELAY))).toBe(
      "MALFORMED",
    );
    expect(code(() => payInboxMessage("fetch", CHAIN, payee, T0, nonce, rnd(32), RELAY))).toBe(
      "MALFORMED",
    );
  });

  it("differ for every field, so a signature cannot be moved to another request", () => {
    const m0 = toHex(payInboxMessage("fetch", CHAIN, payee, T0, nonce, fetchExtra, RELAY));
    const variants = [
      payInboxMessage("fetch", CHAIN + 1n, payee, T0, nonce, fetchExtra, RELAY),
      payInboxMessage("fetch", CHAIN, new Uint8Array(20).fill(0xac), T0, nonce, fetchExtra, RELAY),
      payInboxMessage("fetch", CHAIN, payee, T0 + 1n, nonce, fetchExtra, RELAY),
      payInboxMessage("fetch", CHAIN, payee, T0, rnd(16), fetchExtra, RELAY),
      payInboxMessage("fetch", CHAIN, payee, T0, nonce, payInboxFetchExtra(25, true), RELAY),
      payInboxMessage("fetch", CHAIN, payee, T0, nonce, payInboxFetchExtra(26, false), RELAY),
      payInboxMessage("ack", CHAIN, payee, T0, nonce, payInboxAckExtra(hashes), RELAY),
    ].map(toHex);
    expect(new Set([m0, ...variants]).size).toBe(variants.length + 1);
  });
});

describe("the extra of a fetch and of an ack", () => {
  it("fetch: the page size is 1 to 50", () => {
    expect([...payInboxFetchExtra(1, true)]).toEqual([1, 1]);
    expect([...payInboxFetchExtra(50, false)]).toEqual([50, 0]);
    for (const n of [0, 51, -1, 1.5, Number.NaN])
      expect(code(() => payInboxFetchExtra(n, false))).toBe("MALFORMED");
  });

  it("ack: the hash does not depend on the order the items are listed in", () => {
    const a = payInboxAckExtra(hashes);
    const b = payInboxAckExtra([
      hashes[2] as Uint8Array,
      hashes[0] as Uint8Array,
      hashes[1] as Uint8Array,
    ]);
    expect(toHex(a)).toBe(toHex(b));
    expect(a.length).toBe(32);
  });

  it("ack: names 1 to 50 distinct 32-byte items", () => {
    expect(code(() => payInboxAckExtra([]))).toBe("MALFORMED");
    expect(code(() => payInboxAckExtra(Array.from({ length: 51 }, () => rnd(32))))).toBe(
      "MALFORMED",
    );
    expect(code(() => payInboxAckExtra([rnd(31)]))).toBe("MALFORMED");
    const h = rnd(32);
    expect(code(() => payInboxAckExtra([h, h]))).toBe("MALFORMED");
    expect(() => payInboxAckExtra(Array.from({ length: 50 }, () => rnd(32)))).not.toThrow();
  });

  it("ack: a different set of items gives a different hash", () => {
    expect(toHex(payInboxAckExtra([hashes[0] as Uint8Array]))).not.toBe(
      toHex(payInboxAckExtra([hashes[1] as Uint8Array])),
    );
    expect(toHex(payInboxAckExtra([hashes[0] as Uint8Array]))).not.toBe(
      toHex(payInboxAckExtra(hashes)),
    );
  });

  it("the item hash is SHA-256 of the sealed bytes", () => {
    const sealed = rnd(300);
    expect(toHex(payInboxItemHash(sealed))).toBe(createHash("sha256").update(sealed).digest("hex"));
  });
});

describe("verifying a mailbox request", () => {
  it("accepts a fetch and an ack signed by the payee's key", () => {
    expect(reason(base())).toBe("ok");
    const extra = payInboxAckExtra(hashes);
    const sig = signPayInboxRequest(kp.secretKey, "ack", CHAIN, payee, T0, nonce, extra, RELAY);
    expect(reason(base({ op: "ack", extra, signature: sig }))).toBe("ok");
  });

  it("refuses every change of what was signed", () => {
    expect(reason(base({ chainId: CHAIN + 1n }))).toBe("signature_invalid");
    expect(reason(base({ payee: new Uint8Array(20).fill(1) }))).toBe("signature_invalid");
    expect(reason(base({ nonce: rnd(16) }))).toBe("signature_invalid");
    expect(reason(base({ extra: payInboxFetchExtra(25, true) }))).toBe("signature_invalid");
    // a fetch signature is not an ack, even with an extra of the right shape for an ack
    expect(reason(base({ op: "ack", extra: payInboxAckExtra(hashes) }))).toBe("signature_invalid");
  });

  it("refuses another account's key and a flipped bit", () => {
    expect(reason(base({ accountPublicKey: other.publicKey }))).toBe("signature_invalid");
    const s = (base().signature as Uint8Array).slice();
    s[100] = (s[100] as number) ^ 1;
    expect(reason(base({ signature: s }))).toBe("signature_invalid");
  });

  it("refuses a time more than 5 minutes away, either way, and accepts exactly 5 minutes", () => {
    const at = (ts: bigint) =>
      signPayInboxRequest(kp.secretKey, "fetch", CHAIN, payee, ts, nonce, fetchExtra, RELAY);
    expect(reason(base({ ts: T0 + MAX_PAY_INBOX_SKEW_SECONDS, signature: at(T0 + 300n) }))).toBe(
      "ok",
    );
    expect(reason(base({ ts: T0 - 300n, signature: at(T0 - 300n) }))).toBe("ok");
    expect(reason(base({ ts: T0 + 301n, signature: at(T0 + 301n) }))).toBe("stale");
    expect(reason(base({ ts: T0 - 301n, signature: at(T0 - 301n) }))).toBe("stale");
  });

  it("refuses wrong lengths without throwing", () => {
    expect(reason(base({ signature: new Uint8Array(10) }))).toBe("malformed");
    expect(reason(base({ accountPublicKey: new Uint8Array(10) }))).toBe("malformed");
    expect(reason(base({ nonce: new Uint8Array(3) }))).toBe("malformed");
    expect(reason(base({ payee: "0x12" }))).toBe("malformed");
  });

  it("a signature of another domain does not verify here (a directory consent key signature is not a mailbox request)", () => {
    const wrong = mldsa87.sign(
      kp.secretKey,
      new TextEncoder().encode("liro/v2/directory-email").slice(0, 8),
      { hedged: true },
    );
    expect(reason(base({ signature: wrong }))).toBe("signature_invalid");
  });
});

describe("the relay a request is meant for", () => {
  it("is part of what is signed", () => {
    expect(reason(base({ relay: "https://other.example" }))).toBe("signature_invalid");
    expect(reason(base({ relay: "http://relay.example" }))).toBe("signature_invalid");
    expect(reason(base({ relay: "https://relay.example:8443" }))).toBe("signature_invalid");
  });

  it("is an origin and nothing else", () => {
    for (const ok of [
      "https://relay.example",
      "http://127.0.0.1:8788",
      "http://[::1]:8788",
      "http://localhost",
    ])
      expect(() => payInboxMessage("fetch", CHAIN, payee, T0, nonce, fetchExtra, ok)).not.toThrow();
    for (const bad of [
      "",
      "relay.example",
      "https://relay.example/",
      "https://relay.example/v1",
      "https://Relay.example",
      "https://user@relay.example",
      "ftp://relay.example",
      `https://${"a".repeat(200)}.example`,
    ])
      expect(code(() => payInboxMessage("fetch", CHAIN, payee, T0, nonce, fetchExtra, bad))).toBe(
        "MALFORMED",
      );
  });
});
