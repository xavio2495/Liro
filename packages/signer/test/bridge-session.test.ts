import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  aadRequest,
  aadResponse,
  b64u,
  openField,
  requestMac,
  responseMac,
  sealField,
} from "../src/bridge/crypto.js";
import { AUTH_FAILURES_PER_MINUTE, MAX_SESSIONS, SessionTable } from "../src/bridge/session.js";
import { SignerError } from "../src/config.js";

const ORIGIN = "https://app.example";
const key = () => new Uint8Array(randomBytes(32));
const body = (s: string) => new TextEncoder().encode(s);
const code = (f: () => unknown): string | undefined => {
  try {
    f();
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

function table() {
  let t = 5_000_000;
  const clock = { now: () => t, advance: (ms: number) => (t += ms) };
  const sessions = new SessionTable(clock.now);
  const k = key();
  const s = sessions.add("sid", k, ORIGIN, t + 12 * 3_600_000);
  const call = (
    seq: bigint,
    o: Partial<{ method: string; path: string; body: Uint8Array; origin: string }> = {},
  ) => {
    const facts = { method: "POST", path: "/v2/identity", body: body("{}"), origin: ORIGIN, ...o };
    const mac = requestMac(k, { ...facts, seq });
    return { facts, seq, mac };
  };
  const auth = (c: ReturnType<typeof call>, mac = c.mac, sid = "sid") =>
    sessions.authenticate(sid, c.seq.toString(), mac, c.facts);
  return { sessions, s, k, clock, call, auth };
}

describe("per-message authentication (adversarial 17)", () => {
  it("accepts a correct request and moves the sequence forward", () => {
    const t = table();
    const r = t.auth(t.call(1n));
    expect(r.seq).toBe(1n);
    expect(r.session.lastSeq).toBe(1n);
    t.auth(t.call(7n)); // gaps are fine, only increase matters
  });

  it("refuses a replayed request, a lower sequence number and a missing or malformed one", () => {
    const t = table();
    const c = t.call(5n);
    t.auth(c);
    expect(code(() => t.auth(c))).toBe("BAD_TOKEN");
    expect(code(() => t.auth(t.call(4n)))).toBe("BAD_TOKEN");
    for (const seq of [undefined, "0", "-1", "1.5", "01", "abc", "9".repeat(17)]) {
      t.clock.advance(61_000); // each case is judged alone, not by the failure limit
      const c2 = t.call(6n);
      expect(
        code(() => t.sessions.authenticate("sid", seq, c2.mac, c2.facts)),
        String(seq),
      ).toBe("BAD_TOKEN");
    }
  });

  it("a MAC made for another path, method, body, sequence or origin does not verify", () => {
    const t = table();
    const good = t.call(1n);
    const others = [
      t.call(1n, { path: "/v2/seal/wrap-and-sign" }),
      t.call(1n, { method: "GET" }),
      t.call(1n, { body: body('{"x":1}') }),
      t.call(2n),
    ];
    for (const o of others) {
      t.clock.advance(61_000);
      expect(code(() => t.auth(good, o.mac))).toBe("BAD_TOKEN");
    }
    t.clock.advance(61_000);
    expect(code(() => t.sessions.authenticate("sid", "1", good.mac.slice(0, 31), good.facts))).toBe(
      "BAD_TOKEN",
    );
    expect(code(() => t.sessions.authenticate("sid", "1", undefined, good.facts))).toBe(
      "BAD_TOKEN",
    );
  });

  it("a session used from a second origin is revoked, even with a valid MAC for that origin", () => {
    const t = table();
    const other = "https://evil.example";
    const c = t.call(1n, { origin: other });
    expect(code(() => t.auth(c))).toBe("TOKEN_ORIGIN");
    expect(t.sessions.size).toBe(0);
    expect(Array.from(t.k).every((b) => b === 0)).toBe(true); // the key was wiped
    expect(code(() => t.auth(t.call(2n)))).toBe("BAD_TOKEN"); // and the real page must pair again
  });

  it("five failed MACs in a minute rate limit the session, and the limit lifts a minute later", () => {
    const t = table();
    for (let i = 0; i < AUTH_FAILURES_PER_MINUTE; i++) {
      expect(code(() => t.auth(t.call(1n), new Uint8Array(32)))).toBe("BAD_TOKEN");
    }
    expect(code(() => t.auth(t.call(1n)))).toBe("RATE_LIMITED"); // even a correct request waits
    t.clock.advance(60_001);
    expect(t.auth(t.call(1n)).seq).toBe(1n);
  });

  it("an unknown session id fails without counting against any real session", () => {
    const t = table();
    for (let i = 0; i < 50; i++)
      expect(code(() => t.auth(t.call(1n), t.call(1n).mac, "nope"))).toBe("BAD_TOKEN");
    expect(t.auth(t.call(1n)).seq).toBe(1n);
  });

  it("sessions expire, at most four live, and lock/exit wipes every key", () => {
    const t = table();
    t.clock.advance(12 * 3_600_000 + 1);
    expect(t.sessions.size).toBe(0);
    const t2 = table();
    for (let i = 1; i < MAX_SESSIONS; i++)
      t2.sessions.add(`s${i}`, key(), ORIGIN, Date.now() + 1e9);
    expect(code(() => t2.sessions.add("s9", key(), ORIGIN, Date.now() + 1e9))).toBe(
      "TOO_MANY_SESSIONS",
    );
    const keys = t2.sessions.list().map((s) => s.key);
    t2.sessions.endAll();
    expect(keys.every((k) => k.every((b) => b === 0))).toBe(true);
  });

  it("a response MAC is bound to its request: another request's Rmac, or a changed status or body, does not match", () => {
    const k = key();
    const reqA = requestMac(k, {
      method: "POST",
      path: "/v2/identity",
      seq: 1n,
      body: body("{}"),
      origin: ORIGIN,
    });
    const reqB = requestMac(k, {
      method: "POST",
      path: "/v2/identity",
      seq: 2n,
      body: body("{}"),
      origin: ORIGIN,
    });
    const res = body('{"ok":true}');
    const rmac = responseMac(k, reqA, 200, res);
    expect(Buffer.from(rmac).equals(Buffer.from(responseMac(k, reqA, 200, res)))).toBe(true);
    for (const other of [
      responseMac(k, reqB, 200, res),
      responseMac(k, reqA, 500, res),
      responseMac(k, reqA, 200, body('{"ok":false}')),
    ]) {
      expect(Buffer.from(other).equals(Buffer.from(rmac))).toBe(false);
    }
  });
});

describe("sealed secret fields (adversarial 19)", () => {
  const CANARY = new TextEncoder().encode("CANARY-DEK-0123456789abcdef-0123456789abcdef");
  const reqMac = new Uint8Array(32).fill(7);

  it("round-trips in both directions, and the canary is nowhere in the clear", () => {
    const k = key();
    const sealedReq = sealField(
      k,
      "c2s",
      3n,
      aadRequest("/v2/seal/wrap-and-sign", 3n, "sid"),
      CANARY,
    );
    const wireReq = JSON.stringify({ room: "ab", sealed: sealedReq });
    expect(wireReq).not.toContain("CANARY");
    expect(Buffer.from(sealedReq, "base64url").includes(Buffer.from("CANARY"))).toBe(false);
    expect(
      openField(k, "c2s", 3n, aadRequest("/v2/seal/wrap-and-sign", 3n, "sid"), sealedReq),
    ).toEqual(CANARY);
    const sealedRes = sealField(k, "s2c", 3n, aadResponse("/v2/open/unwrap", 3n, reqMac), CANARY);
    expect(openField(k, "s2c", 3n, aadResponse("/v2/open/unwrap", 3n, reqMac), sealedRes)).toEqual(
      CANARY,
    );
  });

  it("does not open under another direction, sequence, path, session or request MAC, or with a flipped bit", () => {
    const k = key();
    const aad = aadRequest("/v2/a", 3n, "sid");
    const sealed = sealField(k, "c2s", 3n, aad, CANARY);
    const tries = [
      () => openField(k, "s2c", 3n, aad, sealed),
      () => openField(k, "c2s", 4n, aad, sealed),
      () => openField(k, "c2s", 3n, aadRequest("/v2/b", 3n, "sid"), sealed),
      () => openField(k, "c2s", 3n, aadRequest("/v2/a", 3n, "other"), sealed),
      () => openField(key(), "c2s", 3n, aad, sealed),
    ];
    for (const t of tries) expect(code(t)).toBe("BAD_REQUEST");
    const raw = Buffer.from(sealed, "base64url");
    raw[0] = (raw[0] as number) ^ 1;
    expect(code(() => openField(k, "c2s", 3n, aad, b64u(raw)))).toBe("BAD_REQUEST");
    expect(code(() => openField(k, "c2s", 3n, aad, "AAAA"))).toBe("BAD_REQUEST");
    expect(code(() => openField(k, "c2s", 3n, aad, 12))).toBe("BAD_REQUEST");
    // a response field is bound to ITS request: another request MAC does not open it
    const res = sealField(k, "s2c", 3n, aadResponse("/v2/a", 3n, reqMac), CANARY);
    expect(
      code(() => openField(k, "s2c", 3n, aadResponse("/v2/a", 3n, new Uint8Array(32)), res)),
    ).toBe("BAD_REQUEST");
  });

  it("the same plaintext never produces the same sealed field for a different message", () => {
    const k = key();
    const a = sealField(k, "c2s", 1n, aadRequest("/v2/a", 1n, "sid"), CANARY);
    const b = sealField(k, "c2s", 2n, aadRequest("/v2/a", 2n, "sid"), CANARY);
    expect(a).not.toBe(b);
  });
});
