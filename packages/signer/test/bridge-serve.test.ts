import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, describe, expect, it } from "vitest";
import { assertNoInspector, runServe } from "../src/bridge/serve.js";
import { Terminal } from "../src/bridge/terminal.js";
import type { Network } from "../src/config.js";
import { encryptKeystore } from "../src/keystore/crypto.js";
import { encodeKeystoreData } from "../src/keystore/data.js";
import { writeKeystoreFile } from "../src/keystore/file.js";
import { newKeystoreData } from "../src/keystore/handle.js";

const PASS = "a long enough passphrase";
const ORIGIN = "https://app.example";
const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const root = mkdtempSync(join(tmpdir(), "liro-serve-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function term(timeoutMs = 60) {
  const input = new PassThrough();
  const output = new PassThrough();
  let text = "";
  output.on("data", (d) => (text += d.toString()));
  const t = new Terminal({ input, output }, timeoutMs, 0);
  return { t, type: (s: string) => input.write(`${s}\n`), out: () => text };
}

async function keystore(name: string, network = "diana") {
  const dir = join(root, name);
  mkdirSync(dir);
  const path = join(dir, "keystore.json");
  const data = await newKeystoreData({
    mnemonic: generateMnemonic(256),
    network,
    sendNetworks: [],
  });
  writeKeystoreFile(
    path,
    encryptKeystore(encodeKeystoreData(data), PASS, data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    }),
  );
  return { path, address: data.address };
}
const NET = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  rest: "",
  rpc: "",
  evmRpc: "",
  profile: "diana",
} as unknown as Network;

function get(port: number): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path: "/v2/status",
        headers: { host: `127.0.0.1:${port}`, origin: ORIGIN, "x-liro-bridge": "2" },
        setHost: false,
      },
      (res) => {
        let text = "";
        res.on("data", (c) => (text += c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, text }));
      },
    );
    r.on("error", reject);
    r.end();
  });
}

describe("the terminal: confirmations are asked here and the timeout is a no", () => {
  it("only an explicit y or yes confirms; anything else, and silence, is a refusal", async () => {
    const x = term(80);
    for (const [answer, expected] of [
      ["y", true],
      ["YES", true],
      ["  y ", true],
      ["", false],
      ["n", false],
      ["yeah", false],
      ["sure", false],
    ] as const) {
      const p = x.t.confirmShowCode(ORIGIN);
      await sleep(15); // typed-ahead input never answers a prompt that was not shown yet
      x.type(answer);
      expect(await p, answer).toBe(expected);
    }
    expect(await x.t.confirmAccept(ORIGIN)).toBe(false); // nobody answered: refused
    expect(x.out()).toContain("no answer: refused");
    x.t.close();
  });

  it("a line typed BEFORE a prompt appears does not answer it", async () => {
    const x = term(120);
    x.type("y"); // no prompt open: this is a (meaningless) command
    await sleep(15);
    expect(await x.t.confirmAccept(ORIGIN)).toBe(false); // nobody answered it after it was shown: refused
    x.t.close();
  });

  it("prompts queue one at a time, in order, and each answer belongs to its own prompt", async () => {
    const x = term(500);
    const a = x.t.confirmShowCode("https://a.example");
    const b = x.t.confirmAccept("https://b.example");
    await sleep(20);
    expect(x.out()).toContain("https://a.example");
    expect(x.out()).not.toContain("https://b.example"); // the second is not asked until the first is answered
    x.type("n");
    expect(await a).toBe(false);
    await sleep(20);
    expect(x.out()).toContain("https://b.example");
    x.type("y");
    expect(await b).toBe(true);
    x.t.close();
  });

  it("control characters in a claimed origin cannot reach the terminal", async () => {
    const x = term(30);
    await x.t.confirmShowCode("https://evil.example\u001b[2J\u0007");
    expect(x.out()).not.toContain("\u001b");
    expect(x.out()).not.toContain("\u0007");
    x.t.close();
  });

  it("the code is shown with its origin and the bridge id", () => {
    const x = term();
    x.t.showCode({ code: "one two three", origin: ORIGIN, bridgeId: "abcd1234" });
    expect(x.out()).toMatch(/one two three/);
    expect(x.out()).toMatch(/abcd1234/);
    x.t.close();
  });
});

describe("serve: starts after the passphrase, locks on idle, on command and on exit", () => {
  it("a wrong passphrase starts nothing; a keystore for another network is refused", async () => {
    const k = await keystore("wrong");
    const x = term();
    await expect(
      runServe(
        { net: NET, origins: [ORIGIN], port: 0, keystorePath: k.path, allowWeakKdf: true },
        { terminal: x.t, passphrase: async () => "nope" },
      ),
    ).rejects.toMatchObject({ code: "KEYSTORE_DECRYPT_FAILED" });
    const other = await keystore("othernet", "vladi");
    await expect(
      runServe(
        { net: NET, origins: [ORIGIN], port: 0, keystorePath: other.path, allowWeakKdf: true },
        { terminal: x.t, passphrase: async () => PASS },
      ),
    ).rejects.toMatchObject({ code: "NETWORK_MISMATCH" });
    x.t.close();
  });

  it("serves status, prints the account and the commands, and the q command stops it and frees the port", async () => {
    const k = await keystore("run");
    const x = term();
    const s = await runServe(
      { net: NET, origins: [ORIGIN], port: 0, keystorePath: k.path, allowWeakKdf: true },
      { terminal: x.t, passphrase: async () => PASS },
    );
    const port = s.bridge.port;
    expect(JSON.parse((await get(port)).text).result.locked).toBe(false);
    expect(x.out()).toContain(k.address);
    expect(x.out()).toContain("commands:");
    x.type("s");
    await sleep(30);
    expect(x.out()).toContain("no open sessions");
    x.type("q");
    await s.done;
    await expect(get(port)).rejects.toBeDefined();
  });

  it("the l command wipes the keys and answers status as locked; u unlocks again with the passphrase", async () => {
    const k = await keystore("lock");
    const x = term();
    let reads = 0;
    const s = await runServe(
      { net: NET, origins: [ORIGIN], port: 0, keystorePath: k.path, allowWeakKdf: true },
      { terminal: x.t, passphrase: async () => (++reads, PASS) },
    );
    x.type("l");
    await sleep(40);
    expect(s.isLocked()).toBe(true);
    expect(JSON.parse((await get(s.bridge.port)).text).result.locked).toBe(true);
    x.type("u");
    await sleep(400);
    expect(s.isLocked()).toBe(false);
    expect(reads).toBe(2);
    await s.stop();
  });

  it("idle time locks it, with a note saying how to unlock", async () => {
    const k = await keystore("idle");
    const x = term();
    let t = 1_000_000;
    const s = await runServe(
      {
        net: NET,
        origins: [ORIGIN],
        port: 0,
        keystorePath: k.path,
        allowWeakKdf: true,
        idleLockMs: 60_000,
      },
      { terminal: x.t, passphrase: async () => PASS, now: () => t, idleCheckMs: 20 },
    );
    await sleep(60);
    expect(s.isLocked()).toBe(false);
    t += 61_000;
    await sleep(80);
    expect(s.isLocked()).toBe(true);
    expect(x.out()).toContain("idle: locked");
    await s.stop();
  });

  it("stop wipes the key it held and is safe to call twice", async () => {
    const k = await keystore("stop");
    const x = term();
    const s = await runServe(
      { net: NET, origins: [ORIGIN], port: 0, keystorePath: k.path, allowWeakKdf: true },
      { terminal: x.t, passphrase: async () => PASS },
    );
    await s.stop();
    await s.stop();
    expect(s.isLocked()).toBe(true);
  });

  it("a taken port refuses to start, keeps no key in memory and leaves the keystore free", async () => {
    const k = await keystore("taken");
    const other = await keystore("taken2");
    const a = term();
    const first = await runServe(
      { net: NET, origins: [ORIGIN], port: 0, keystorePath: k.path, allowWeakKdf: true },
      { terminal: a.t, passphrase: async () => PASS },
    );
    const b = term();
    await expect(
      runServe(
        {
          net: NET,
          origins: [ORIGIN],
          port: first.bridge.port,
          keystorePath: other.path,
          allowWeakKdf: true,
        },
        { terminal: b.t, passphrase: async () => PASS },
      ),
    ).rejects.toMatchObject({ code: "PORT_TAKEN" });
    expect(existsSync(`${other.path}.bridge`)).toBe(false); // the failed start did not keep the keystore
    b.t.close();
    await first.stop();
  });

  it("one bridge per keystore: a second one on the same keystore is refused, and stopping frees it", async () => {
    const k = await keystore("same");
    const a = term();
    const first = await runServe(
      { net: NET, origins: [ORIGIN], port: 0, keystorePath: k.path, allowWeakKdf: true },
      { terminal: a.t, passphrase: async () => PASS },
    );
    expect(existsSync(`${k.path}.bridge`)).toBe(true);
    const b = term();
    await expect(
      runServe(
        { net: NET, origins: [ORIGIN], port: 0, keystorePath: k.path, allowWeakKdf: true },
        { terminal: b.t, passphrase: async () => PASS },
      ),
    ).rejects.toMatchObject({ code: "KEYSTORE_IN_USE" });
    await first.stop();
    expect(existsSync(`${k.path}.bridge`)).toBe(false);
    b.t.close();
  });
});

describe("serve refuses to run under a debugger (SPEC-BRIDGE 7)", () => {
  it("--inspect in NODE_OPTIONS or on the command line, or an open inspector, is refused", () => {
    for (const env of [
      "--inspect",
      "--inspect=9229",
      "--inspect-brk",
      "--inspect-port=9230",
      "--max-old-space-size=2048 --inspect",
      "--debug",
    ]) {
      expect(() => assertNoInspector({ NODE_OPTIONS: env }, []), env).toThrow(
        /debugger or inspector/,
      );
    }
    expect(() => assertNoInspector({}, ["--inspect-wait"])).toThrow(/debugger/);
    expect(() => assertNoInspector({}, [], () => true)).toThrow(/debugger/);
    expect(() =>
      assertNoInspector({ NODE_OPTIONS: "--max-old-space-size=2048" }, ["--no-warnings"]),
    ).not.toThrow();
    expect(() => assertNoInspector({}, [])).not.toThrow();
  });
});
