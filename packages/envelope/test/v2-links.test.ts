import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { fromHex, toHex } from "../src/v2/crypto.js";
import { isV2Error } from "../src/v2/errors.js";
import {
  ARGON2_BOUNDS,
  deriveLinkSecret,
  LINK_MODE,
  linkFetchToken,
  unwrapLink,
  validateArgon2Params,
  wrapLink,
} from "../src/v2/links.js";
import { leafHash } from "../src/v2/members.js";

interface C {
  id: string;
  inputs: Record<string, any>;
  expected?: Record<string, any>;
}
const cases = (
  JSON.parse(readFileSync(join(import.meta.dirname, "vectors", "v2", "links.json"), "utf8")) as {
    cases: C[];
  }
).cases;
const hx = fromHex;
const code = async (f: () => unknown) => {
  try {
    await f();
    return "no error";
  } catch (e) {
    return isV2Error(e) ? e.code : String(e);
  }
};

describe("links.json (the independent vectors)", () => {
  for (const c of cases.filter((x) => x.id.startsWith("mode-"))) {
    it(c.id, async () => {
      const i = c.inputs;
      const e = c.expected as Record<string, any>;
      const s = deriveLinkSecret({
        mode: i.mode,
        ...(i.linkKey ? { linkKey: hx(i.linkKey) } : {}),
        ...(i.password ? { password: hx(i.password) } : {}),
        ...(i.mode !== 1
          ? { params: { mKiB: i.mKiB, t: i.t, p: i.p, salt: hx(i.salt) }, testing: true }
          : {}),
      });
      expect(toHex(s)).toBe(e.s);
      const w = await wrapLink(s, hx(i.docCtx), hx(i.linkId), hx(i.dek));
      expect(toHex(w.wrap)).toBe(e.wrap);
      expect(toHex(w.fetchToken)).toBe(e.fetchToken);
      expect(toHex(w.commit)).toBe(e.commit);
      expect(toHex(leafHash(2, w.commit, BigInt(i.expiresAt)))).toBe(e.leaf);
      expect(toHex(linkFetchToken(s, hx(i.linkId)))).toBe(e.fetchToken);
      expect(toHex(await unwrapLink(s, hx(i.docCtx), hx(i.linkId), w.wrap))).toBe(i.dek);
    });
  }
});

describe("link behaviour", () => {
  const docCtx = new Uint8Array(32).fill(1);
  const linkId = new Uint8Array(16).fill(2);
  const dek = new Uint8Array(32).fill(3);
  const salt = new Uint8Array(16).fill(4);
  const params = { mKiB: 64, t: 2, p: 1, salt };

  it("a wrong link key, a wrong password and a wrong context are all BAD_PASSWORD", async () => {
    const s = deriveLinkSecret({ mode: LINK_MODE.key, linkKey: new Uint8Array(32).fill(9) });
    const w = await wrapLink(s, docCtx, linkId, dek);
    expect(await code(() => unwrapLink(new Uint8Array(32).fill(8), docCtx, linkId, w.wrap))).toBe(
      "BAD_PASSWORD",
    );
    expect(await code(() => unwrapLink(s, new Uint8Array(32).fill(7), linkId, w.wrap))).toBe(
      "BAD_PASSWORD",
    );
    expect(await code(() => unwrapLink(s, docCtx, new Uint8Array(16).fill(6), w.wrap))).toBe(
      "BAD_PASSWORD",
    );
    const pw = deriveLinkSecret({
      mode: LINK_MODE.password,
      password: new TextEncoder().encode("right"),
      params,
      testing: true,
    });
    const wrong = deriveLinkSecret({
      mode: LINK_MODE.password,
      password: new TextEncoder().encode("wrong"),
      params,
      testing: true,
    });
    const pwWrap = await wrapLink(pw, docCtx, linkId, dek);
    expect(await code(() => unwrapLink(wrong, docCtx, linkId, pwWrap.wrap))).toBe("BAD_PASSWORD");
  });

  it("a different context gives a different KEK and nonce, so a re-sealed document never reuses a (key, nonce) pair", async () => {
    const s = new Uint8Array(32).fill(5);
    const a = await wrapLink(s, docCtx, linkId, dek);
    const b = await wrapLink(s, new Uint8Array(32).fill(2), linkId, dek);
    expect(toHex(a.wrap)).not.toBe(toHex(b.wrap));
    const c = cases.find((x) => x.id === "other-context-other-kek-and-nonce")?.expected as Record<
      string,
      any
    >;
    expect(c.kekDiffers && c.nonceDiffers).toBe(true);
  });

  it("Argon2 parameters outside the bounds are refused before any hash is computed", () => {
    const bad = [
      { ...params, mKiB: 1024 * 1024 }, // 1 GiB
      { ...params, mKiB: 1024 }, // 1 MiB
      { ...params, t: 1 },
      { ...params, t: 11 },
      { ...params, p: 2 },
      { ...params, salt: new Uint8Array(8) },
      { ...params, mKiB: 64.5 },
    ];
    for (const p of bad) {
      expect(() => validateArgon2Params(p), JSON.stringify({ ...p, salt: p.salt.length })).toThrow(
        /Argon2|salt|integers|parallelism/,
      );
    }
    const ok = { mKiB: 64 * 1024, t: 3, p: 1, salt };
    expect(() => validateArgon2Params(ok)).not.toThrow();
    expect(() => validateArgon2Params(ok, { deviceMaxKiB: 32 * 1024 })).toThrow(
      /more memory than this device/,
    );
  });

  it("the test profile is accepted only when a test asks for it", () => {
    expect(() =>
      deriveLinkSecret({ mode: LINK_MODE.password, password: new Uint8Array(3), params }),
    ).toThrow(/outside 19 to 256 MiB/);
  });

  it("input errors: missing key, missing password", () => {
    expect(() => deriveLinkSecret({ mode: LINK_MODE.key })).toThrow(/32-byte link key/);
    expect(() => deriveLinkSecret({ mode: LINK_MODE.password })).toThrow(/needs a password/);
    expect(() =>
      deriveLinkSecret({
        mode: LINK_MODE.keyPassword,
        password: new Uint8Array(1),
        params,
        testing: true,
      }),
    ).toThrow(/key\+password/);
  });
});
