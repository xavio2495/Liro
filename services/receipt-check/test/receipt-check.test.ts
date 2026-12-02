import { v2 } from "@liro/envelope";
import { describe, expect, it } from "vitest";
import { keyFor, type PeriodView, periodsFor, restAccountKey } from "../src/index.js";

const fakeFetch = (status: number, body: unknown): typeof fetch =>
  (async () =>
    new Response(typeof body === "string" ? body : JSON.stringify(body), {
      status,
    })) as typeof fetch;
const ACCOUNT = "qor1zqmxf2m4tfs7yayjn9le3wlwl4qrz2mq3yqdry";
const key = Buffer.alloc(2592, 7);
const found = (pk: string) => ({ found: true, account: { public_key: pk } });

describe("the registered key over REST", () => {
  it("reads the base64 ML-DSA-87 key of a registered account", async () => {
    const k = await restAccountKey(
      "https://rest.example",
      fakeFetch(200, found(key.toString("base64"))),
    )(ACCOUNT);
    expect(k && Buffer.from(k).equals(key)).toBe(true);
  });
  it("is null for an account with no key, a wrong-size key and something that is not an address", async () => {
    expect(
      await restAccountKey("https://r.example", fakeFetch(200, { found: false }))(ACCOUNT),
    ).toBeNull();
    expect(
      await restAccountKey("https://r.example", fakeFetch(200, found("AAAA")))(ACCOUNT),
    ).toBeNull();
    let asked = 0;
    const f = (async () => {
      asked++;
      return new Response("{}");
    }) as unknown as typeof fetch;
    expect(await restAccountKey("https://r.example", f)("../../etc?x=1")).toBeNull();
    expect(asked).toBe(0);
  });
  it("cannot be asked when the node errors or answers nonsense", async () => {
    for (const f of [fakeFetch(503, ""), fakeFetch(200, "<html>"), fakeFetch(200, { code: 12 })])
      await expect(restAccountKey("https://r.example", f)(ACCOUNT)).rejects.toThrow();
  });
});

describe("periods and keys", () => {
  it("without certificates only the registered key exists", async () => {
    const p = await periodsFor({ accountKey: async () => key }, ACCOUNT, []);
    expect(p).toHaveLength(1);
    expect(p?.[0]?.retiredBy).toBeNull();
    expect(await periodsFor({ accountKey: async () => null }, ACCOUNT, [])).toBeNull();
  });
  it("the registered key always signs, a replaced key needs a confirmed rotation and a time before it", () => {
    const current = Buffer.alloc(2592, 1);
    const old = Buffer.alloc(2592, 2);
    const cert = { reason: v2.ROTATION_REASON.normal } as v2.RotationCert;
    const mk = (rotatedAt: bigint | null): PeriodView[] => [
      { key: old, retiredBy: cert, rotatedAt },
      { key: current, retiredBy: null, rotatedAt: null },
    ];
    const is = (k: Uint8Array) => (want: Uint8Array) => Buffer.from(k).equals(Buffer.from(want));
    expect(keyFor(mk(null), is(current), 10n, 1n)).toEqual({ key: current });
    expect(keyFor(mk(100n), is(old), 50n, 40n)).toEqual({ key: old });
    expect(keyFor(mk(100n), is(old), 150n, 40n)).toEqual({ reason: "key_retired" });
    expect(keyFor(mk(100n), is(old), 50n, 120n)).toEqual({ reason: "key_retired" });
    expect(keyFor(mk(null), is(old), 50n, 40n)).toEqual({ reason: "rotation_unconfirmed" });
    expect(keyFor(mk(100n), () => false, 50n, 40n)).toEqual({ reason: "card_signature" });
  });
});
