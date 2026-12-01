import { describe, expect, it } from "vitest";
import { restKeyReader } from "../src/rest.js";
import { persona } from "./fixtures.js";

const alice = persona(1);
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status });

function fetchOf(
  routes: { account: () => Response; kem: () => Response },
  node: () => Response = () => json({ default_node_info: { network: "qorechain-diana" } }),
): typeof fetch {
  return (async (url: string | URL | Request) => {
    const u = String(url);
    if (u.includes("/cosmos/base/tendermint/v1beta1/node_info")) return node();
    if (u.includes("/pqc/v1/account/")) return routes.account();
    if (u.includes("/pqc/v1/kem/")) return routes.kem();
    return new Response("?", { status: 404 });
  }) as typeof fetch;
}
const registered = fetchOf({
  account: () => json({ found: true, account: { public_key: b64(alice.pq.publicKey) } }),
  kem: () => json({ found: true, key: { public_key: b64(alice.seal.mlkemPublicKey) } }),
});

describe("restKeyReader", () => {
  it("reads both keys from the registry's JSON", async () => {
    const k = await restKeyReader("https://rest.invalid/", registered).get(alice.address);
    expect(k.mldsa).toEqual(alice.pq.publicKey);
    expect(k.kem).toEqual(alice.seal.mlkemPublicKey);
  });

  it("found:false means nothing registered (an empty answer), not an error", async () => {
    const f = fetchOf({
      account: () => json({ found: false }),
      kem: () => json({ found: false, key: null }),
    });
    expect(await restKeyReader("https://rest.invalid", f).get(alice.address)).toEqual({});
  });

  it("an HTTP error or a malformed answer THROWS, never reads as not registered", async () => {
    const bad = (account: () => Response, kem: () => Response) =>
      restKeyReader("https://rest.invalid", fetchOf({ account, kem })).get(alice.address);
    await expect(
      bad(
        () => json({ error: "x" }, 503),
        () => json({ found: false }),
      ),
    ).rejects.toThrow(/503/);
    await expect(
      bad(
        () => json({ found: false }),
        () => new Response("<html>", { status: 502 }),
      ),
    ).rejects.toThrow(/502/);
    await expect(
      bad(
        () => json({ unexpected: true }),
        () => json({ found: false }),
      ),
    ).rejects.toThrow(/found/);
    await expect(
      bad(
        () => json({ found: true, account: { public_key: "AAAA" } }),
        () => json({ found: false }),
      ),
    ).rejects.toThrow(/expected 2592 bytes/);
    await expect(
      bad(
        () => json({ found: true, account: { public_key: "!!!" } }),
        () => json({ found: false }),
      ),
    ).rejects.toThrow(/base64/);
  });

  it("only canonical qor1 addresses reach a URL", async () => {
    const r = restKeyReader("https://rest.invalid", registered);
    for (const a of ["QOR1ABC", "qor1../../x", "", alice.address.toUpperCase()])
      await expect(r.get(a)).rejects.toThrow(/canonical/);
  });

  it("refuses a gateway that is not diana, before believing any key it serves", async () => {
    const routes = {
      account: () => json({ found: true, account: { public_key: b64(alice.pq.publicKey) } }),
      kem: () => json({ found: true, key: { public_key: b64(alice.seal.mlkemPublicKey) } }),
    };
    const wrong = fetchOf(routes, () =>
      json({ default_node_info: { network: "qorechain-vladi" } }),
    );
    await expect(restKeyReader("https://rest.invalid", wrong).get(alice.address)).rejects.toThrow(
      /not qorechain-diana/,
    );
    const noInfo = fetchOf(routes, () => json({}));
    await expect(restKeyReader("https://rest.invalid", noInfo).get(alice.address)).rejects.toThrow(
      /not qorechain-diana/,
    );
  });

  it("a failed network check is retried, not cached", async () => {
    let calls = 0;
    const f = fetchOf(
      {
        account: () => json({ found: false }),
        kem: () => json({ found: false }),
      },
      () =>
        ++calls === 1
          ? new Response("down", { status: 503 })
          : json({ default_node_info: { network: "qorechain-diana" } }),
    );
    const r = restKeyReader("https://rest.invalid", f);
    await expect(r.get(alice.address)).rejects.toThrow(/503/);
    expect(await r.get(alice.address)).toEqual({});
    expect(calls).toBe(2);
  });
});
