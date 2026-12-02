import { mkdtempSync, rmSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, describe, expect, it } from "vitest";
import { b64u } from "../src/bridge/crypto.js";
import { pageBeginLink, pageFinishLink, parsePairFragment } from "../src/bridge/page-client.js";
import { runServe } from "../src/bridge/serve.js";
import { Terminal } from "../src/bridge/terminal.js";
import type { Network } from "../src/config.js";
import { encryptKeystore } from "../src/keystore/crypto.js";
import { encodeKeystoreData } from "../src/keystore/data.js";
import { writeKeystoreFile } from "../src/keystore/file.js";
import { newKeystoreData } from "../src/keystore/handle.js";

// The whole one-click path through the real server: `p` in the terminal prints a link, the page opens it, pairs over HTTP with
// the link's secret, and the person answers ONE prompt.
const PASS = "a long enough passphrase";
const ORIGIN = "https://app.example";
const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const root = mkdtempSync(join(tmpdir(), "liro-serve-link-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const NET = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  rest: "",
  rpc: "",
  evmRpc: "",
  profile: "diana",
} as unknown as Network;

function post(port: number, path: string, origin: string, body: unknown) {
  return new Promise<{ status: number; json: Record<string, unknown> }>((resolve, reject) => {
    const data = JSON.stringify(body);
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path,
        method: "POST",
        headers: {
          host: `127.0.0.1:${port}`,
          origin,
          "x-liro-bridge": "2",
          "content-type": "application/json",
          "content-length": Buffer.byteLength(data),
        },
        setHost: false,
      },
      (res) => {
        let text = "";
        res.on("data", (c) => (text += c));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, json: JSON.parse(text || "{}") }),
        );
      },
    );
    r.on("error", reject);
    r.end(data);
  });
}

async function start() {
  const dir = mkdtempSync(join(root, "k-"));
  const path = join(dir, "keystore.json");
  const data = await newKeystoreData({
    mnemonic: generateMnemonic(256),
    network: "diana",
    sendNetworks: [],
  });
  writeKeystoreFile(
    path,
    encryptKeystore(encodeKeystoreData(data), PASS, data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    }),
  );
  const input = new PassThrough();
  const output = new PassThrough();
  let text = "";
  output.on("data", (d) => (text += d.toString()));
  const t = new Terminal({ input, output }, 2_000, 0);
  const s = await runServe(
    {
      net: NET,
      origins: [ORIGIN, "https://second.example"],
      port: 0,
      keystorePath: path,
      allowWeakKdf: true,
    },
    { terminal: t, passphrase: async () => PASS },
  );
  return { s, t, type: (x: string) => input.write(`${x}\n`), out: () => text };
}

describe("one-click pairing through the real server", () => {
  it("p prints a link for the origin; opening it pairs with ONE prompt, and the link works once", async () => {
    const x = await start();
    x.type("p");
    await sleep(40);
    const link = /(https:\/\/app\.example\/#liro-pair=\S+)/.exec(x.out())?.[1] as string;
    expect(link).toContain(`&port=${x.s.bridge.port}`);
    const { secret, port } = parsePairFragment(link.slice(link.indexOf("#")));
    expect(port).toBe(x.s.bridge.port);

    const begin = pageBeginLink();
    const st = await post(x.s.bridge.port, "/v2/pair/start", ORIGIN, begin.body);
    expect(st.status).toBe(200);
    const r = st.json.result as { pairingId: string; Nb: string; pk: string; bridgeId: string };
    const fin = pageFinishLink(ORIGIN, begin, r, secret);
    const pending = post(x.s.bridge.port, "/v2/pair/finish", ORIGIN, fin.body);
    await sleep(60);
    expect(x.out()).toContain(`(the page shows ${fin.confirmation} too): accept? [y/N]`);
    expect(x.out()).not.toContain("show a code?"); // the only question is the accept
    x.type("y");
    const done = await pending;
    expect(done.status).toBe(200);
    const o = done.json.result as Record<string, string>;
    const verified = fin.verify({
      sessionId: o.sessionId as string,
      expiresAt: o.expiresAt as string,
      network: o.network as string,
      address: o.address as string,
      bridgeId: o.bridgeId as string,
      proofB: o.proofB as string,
    });
    expect(verified.reply.address).toBe(o.address);

    // the same link again: nothing is waiting any more
    await sleep(10_100);
    const again = await post(x.s.bridge.port, "/v2/pair/start", ORIGIN, begin.body);
    expect(again.status).not.toBe(200);
    x.type("q");
    await x.s.done;
  }, 30_000);

  it("p 2 makes a link for the second origin, p 9 says there is no such origin, and a bad mode is refused", async () => {
    const x = await start();
    x.type("p 2");
    await sleep(40);
    expect(x.out()).toContain("https://second.example/#liro-pair=");
    x.type("p 9");
    await sleep(40);
    expect(x.out()).toContain("no link: there is no origin number 9");
    const bad = await post(x.s.bridge.port, "/v2/pair/start", ORIGIN, {
      Np: b64u(new Uint8Array(32)),
      mode: "other",
    });
    expect(bad.status).toBe(400);
    x.type("q");
    await x.s.done;
  });
});
