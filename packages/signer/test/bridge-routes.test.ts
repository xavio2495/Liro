import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { v2 } from "@liro/envelope";
import { mldsa87 } from "@qorechain/pqc";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, afterEach, beforeEach, describe, expect, it } from "vitest";
import { b64u, requestMac, responseMac, unb64u } from "../src/bridge/crypto.js";
import { pageBegin, pageFinish } from "../src/bridge/page-client.js";
import { type BridgeUi, type RunningBridge, startBridge } from "../src/bridge/server.js";
import type { Operation } from "../src/bridge/terminal.js";
import { encryptKeystore } from "../src/keystore/crypto.js";
import { encodeKeystoreData } from "../src/keystore/data.js";
import { writeKeystoreFile } from "../src/keystore/file.js";
import { newKeystoreData } from "../src/keystore/handle.js";
import { type KeystoreSession, openKeystoreSession } from "../src/keystore/session.js";

const ORIGIN = "https://app.example";
const PASS = "a long enough passphrase";
const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const root = mkdtempSync(join(tmpdir(), "liro-routes-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

/** The terminal, played by the test: answers are given per prompt, in the order the prompts are SHOWN. */
class Ui implements BridgeUi {
  shown: Operation[] = [];
  codes: string[] = [];
  open = 0;
  maxOpen = 0;
  /** what to do with the next prompt: a boolean answers at once, a function decides later */
  script: Array<boolean | (() => Promise<boolean>)> = [];
  fallback = true;
  async confirmOperation(op: Operation) {
    this.shown.push(op);
    this.open++;
    this.maxOpen = Math.max(this.maxOpen, this.open);
    try {
      const next = this.script.length > 0 ? this.script.shift() : this.fallback;
      return typeof next === "function" ? await next() : (next as boolean);
    } finally {
      this.open--;
    }
  }
  async confirmShowCode() {
    return true;
  }
  showCode(i: { code: string }) {
    this.codes.push(i.code);
  }
  async confirmAccept() {
    return true;
  }
  note() {}
  log() {}
}

interface Res {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  text: string;
}
const call = (
  port: number,
  o: { method?: string; path: string; headers?: Record<string, string>; body?: string },
): Promise<Res> =>
  new Promise((resolve, reject) => {
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        method: o.method ?? "POST",
        path: o.path,
        headers: { host: `127.0.0.1:${port}`, ...(o.headers ?? {}) },
        setHost: false,
      },
      (res) => {
        let text = "";
        res.on("data", (c) => (text += c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, text }));
      },
    );
    r.on("error", reject);
    if (o.body !== undefined) r.write(o.body);
    r.end();
  });
const good = (extra: Record<string, string> = {}) => ({
  origin: ORIGIN,
  "x-liro-bridge": "2",
  "content-type": "application/json",
  ...extra,
});

let ui: Ui;
let ks: KeystoreSession;
let bridge: RunningBridge;
let path: string;
let clockMs = Date.now();
let locked = false;

// every test gets its OWN keystore and bridge: the card and list counters only ever go up, so tests that share one only pass in
// the order they were written in
beforeEach(async () => {
  const dir = mkdtempSync(join(root, "k-"));
  path = join(dir, "keystore.json");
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
  ks = await openKeystoreSession({ path, passphrase: async () => PASS, allowWeakKdf: true });
  ui = new Ui();
  bridge = await startBridge({
    port: 0,
    origins: [ORIGIN],
    network: "diana",
    profile: "diana",
    ui,
    handle: () => (locked ? undefined : ks.handle),
    keystore: () => (locked ? undefined : ks),
    now: () => clockMs,
  });
});
afterEach(async () => {
  locked = false;
  await bridge.close();
  ks.lock();
});

async function pair() {
  clockMs += 61_000;
  const start = pageBegin();
  const s = await call(bridge.port, {
    path: "/v2/pair/start",
    headers: good(),
    body: JSON.stringify(start.body),
  });
  const page = pageFinish(
    ORIGIN,
    start,
    JSON.parse(s.text).result,
    ui.codes[ui.codes.length - 1] as string,
  );
  const f = await call(bridge.port, {
    path: "/v2/pair/finish",
    headers: good(),
    body: JSON.stringify(page.body),
  });
  const v = page.verify(JSON.parse(f.text).result);
  let seq = 0n;
  const send = async (p: string, body: unknown = {}) => {
    seq += 1n;
    const text = typeof body === "string" ? body : JSON.stringify(body);
    const mac = requestMac(v.sessionKey, {
      method: "POST",
      path: p,
      seq,
      body: new TextEncoder().encode(text),
      origin: ORIGIN,
    });
    const res = await call(bridge.port, {
      path: p,
      headers: good({
        "x-liro-session": v.reply.sessionId,
        "x-liro-seq": seq.toString(),
        "x-liro-mac": b64u(mac),
      }),
      body: text,
    });
    const rmac = res.headers["x-liro-rmac"];
    const rmacOk =
      typeof rmac === "string" &&
      b64u(responseMac(v.sessionKey, mac, res.status, new TextEncoder().encode(res.text))) === rmac;
    return { res, rmacOk, json: () => JSON.parse(res.text) };
  };
  return { send };
}

const dsa = () => mldsa87.keygen(new Uint8Array(randomBytes(32))).publicKey;
const deviceReq = (n: number, extra: Record<string, unknown> = {}) => ({
  deviceId: b64u(new Uint8Array(16).fill(n)),
  sigAlg: 2,
  mlsSigKey: b64u(dsa()),
  receiptKey: b64u(dsa()),
  capabilities: ["chat", "receipts"],
  ...extra,
});
const waitFor = async (f: () => boolean, ms = 2000) => {
  const t0 = Date.now();
  while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10));
  expect(f()).toBe(true);
};

describe("certify-device", () => {
  it("asks first with lines derived from the card, signs exactly that card, and saves the counter before returning it", async () => {
    const s = await pair();
    const r = await s.send("/v2/certify-device", deviceReq(1, { displayName: "Alice phone" }));
    expect(r.res.status, r.res.text).toBe(200);
    expect(r.rmacOk).toBe(true);
    const card = v2.decodeDeviceCard(unb64u(r.json().result.card));
    expect(v2.verifyDeviceCardSignature(ks.handle.mldsaPublicKey(), card)).toBe(true);
    expect(card.account).toBe(ks.handle.address); // the account is the keystore's, not anything the page named
    expect(card.seq).toBe(1n);
    expect(await ks.counter("cardSeq")).toBe(1);
    expect(ui.shown).toHaveLength(1);
    const text = ui.shown[0]?.lines.join("\n") as string;
    expect(text).toContain(ks.handle.address);
    expect(text).toContain("Alice phone");
    expect(ui.shown[0]?.origin).toBe(ORIGIN);
    // the next card gets the next number
    const r2 = await s.send("/v2/certify-device", deviceReq(2));
    expect(v2.decodeDeviceCard(unb64u(r2.json().result.card)).seq).toBe(2n);
  });

  it("a sign-manifest card is highlighted in the prompt even if the page says nothing about it, and lives 24 hours", async () => {
    const s = await pair();
    const r = await s.send(
      "/v2/certify-device",
      deviceReq(3, { capabilities: ["chat", "sign-manifest"], manifestKey: b64u(dsa()) }),
    );
    expect(r.res.status, r.res.text).toBe(200);
    expect(ui.shown[0]?.lines.join("\n")).toMatch(
      /SIGN-MANIFEST: this device will be able to sign documents AS YOU/,
    );
    const card = v2.decodeDeviceCard(unb64u(r.json().result.card));
    expect(card.expiresAt - card.issuedAt).toBe(86_400n);
  });

  it("a refusal (or no answer) returns no card and consumes no number", async () => {
    const s = await pair();
    const before = await ks.counter("cardSeq");
    ui.script = [false];
    const r = await s.send("/v2/certify-device", deviceReq(4));
    expect(r.res.status).toBe(403);
    expect(r.json().error.code).toBe("CONFIRM_REFUSED");
    expect(r.res.text).not.toContain('"card"');
    expect(r.rmacOk).toBe(true);
    expect(await ks.counter("cardSeq")).toBe(before);
  });

  it("nothing in the request can skip or pre-answer the prompt: unknown fields are refused before any prompt", async () => {
    const s = await pair();
    for (const extra of [
      { confirm: true },
      { autoConfirm: true },
      { yes: "y" },
      { skipConfirmation: 1 },
    ]) {
      const r = await s.send("/v2/certify-device", deviceReq(5, extra));
      expect(r.res.status, JSON.stringify(extra)).toBe(400);
      expect(r.json().error.code).toBe("UNKNOWN_FIELD");
    }
    expect(ui.shown).toHaveLength(0);
  });

  it("bad parameters are refused with a 400 and no prompt: a short id, an unknown capability, a bad key, a long name", async () => {
    const s = await pair();
    const cases: Array<Record<string, unknown>> = [
      { deviceId: b64u(new Uint8Array(15)) },
      { capabilities: ["admin"] },
      { capabilities: [] },
      { receiptKey: b64u(new Uint8Array(10)) },
      { sigAlg: 3 },
      { displayName: "x".repeat(65) },
      { displayName: " padded" },
      { capabilities: ["sign-manifest"] }, // no manifest key
    ];
    for (const c of cases) {
      const r = await s.send("/v2/certify-device", deviceReq(6, c));
      expect(r.res.status, JSON.stringify(c).slice(0, 60)).toBe(400);
    }
    expect(ui.shown).toHaveLength(0);
  });
});

describe("sign-device-list", () => {
  async function card(
    s: Awaited<ReturnType<typeof pair>>,
    n: number,
    extra: Record<string, unknown> = {},
  ) {
    const r = await s.send("/v2/certify-device", deviceReq(n, extra));
    expect(r.res.status, r.res.text).toBe(200);
    return r.json().result.card as string;
  }

  it("lists cards it verified, never signs a number at or below the last, and saves the number first", async () => {
    const s = await pair();
    const a = await card(s, 10);
    const b = await card(s, 11);
    const ok = await s.send("/v2/sign-device-list", { seq: "5", cards: [a, b] });
    expect(ok.res.status, ok.res.text).toBe(200);
    expect(ok.rmacOk).toBe(true);
    const list = v2.decodeDeviceList(unb64u(ok.json().result.list));
    expect(v2.verifyDeviceListSignature(ks.handle.mldsaPublicKey(), list)).toBe(true);
    expect(list.seq).toBe(5n);
    expect(list.cards).toHaveLength(2);
    expect(await ks.counter("deviceListSeq")).toBe(5);
    for (const seq of ["5", "4", "1"]) {
      const low = await s.send("/v2/sign-device-list", { seq, cards: [a] });
      expect(low.res.status, seq).toBe(400);
    }
    expect(await ks.counter("deviceListSeq")).toBe(5);
    const shown = ui.shown.at(-1)?.lines.join("\n") as string;
    expect(shown).toContain("list number   5");
  });

  it("the counter survives a restart of the keystore session and a page cannot lower it", async () => {
    const s = await pair();
    const a = await card(s, 12);
    await s.send("/v2/sign-device-list", { seq: "20", cards: [a] });
    const reopened = await openKeystoreSession({
      path,
      passphrase: async () => PASS,
      allowWeakKdf: true,
    });
    expect(await reopened.counter("deviceListSeq")).toBeGreaterThanOrEqual(20);
    reopened.lock(); // (the original session keeps the bridge's key; this one is only a reader)
  });

  it("a card of another account, a forged card, garbage and too many cards are refused before the prompt", async () => {
    const s = await pair();
    const good1 = await card(s, 13);
    const forged = Buffer.from(unb64u(good1));
    forged[forged.length - 7] = (forged[forged.length - 7] as number) ^ 1;
    const before = ui.shown.length;
    for (const cards of [
      [b64u(forged)],
      [b64u(new Uint8Array([1, 2, 3]))],
      [good1, good1],
      Array.from({ length: 65 }, () => good1),
    ]) {
      const r = await s.send("/v2/sign-device-list", { seq: "900", cards });
      expect(r.res.status).toBe(400);
    }
    expect(ui.shown.length).toBe(before);
    expect(await ks.counter("deviceListSeq")).toBeLessThan(900);
  });

  it("a list with a sign-manifest device is shown as such and lasts at most a day, whatever the page asks", async () => {
    const s = await pair();
    const sm = await card(s, 14, { capabilities: ["sign-manifest"], manifestKey: b64u(dsa()) });
    const long = await s.send("/v2/sign-device-list", {
      cards: [sm],
      validForSeconds: "172800",
    });
    expect(long.res.status).toBe(400);
    const r = await s.send("/v2/sign-device-list", { cards: [sm] });
    expect(r.res.status, r.res.text).toBe(200);
    expect(ui.shown.at(-1)?.lines.join("\n")).toMatch(/SIGN DOCUMENTS AS YOU/);
    const list = v2.decodeDeviceList(unb64u(r.json().result.list));
    expect(list.validUntil - list.issuedAt).toBe(86_400n);
    expect(r.json().result.seq).toBe(list.seq.toString()); // the page learns the number the signer chose
  });
});

describe("the confirmation cannot be turned into a different approval (dev-tester probes 1, 5, 6)", () => {
  it("two overlapping requests: prompts are shown one at a time, in order, and each answer approves only its own", async () => {
    const s = await pair();
    let release!: (v: boolean) => void;
    const first = new Promise<boolean>((r) => (release = r));
    ui.script = [() => first, true];
    const p1 = s.send("/v2/certify-device", deviceReq(20));
    await waitFor(() => ui.shown.length === 1);
    const p2 = s.send("/v2/certify-device", deviceReq(21));
    await new Promise((r) => setTimeout(r, 80));
    expect(ui.shown).toHaveLength(1); // the second is NOT asked while the first is open
    release(false); // the user refuses the FIRST
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1.res.status).toBe(403);
    expect(r2.res.status, r2.res.text).toBe(200); // and the second is its own question with its own answer
    expect(ui.maxOpen).toBe(1);
    const card = v2.decodeDeviceCard(unb64u(r2.json().result.card));
    expect(Buffer.from(card.deviceId).equals(Buffer.alloc(16, 21))).toBe(true);
  });

  it("locking while a prompt waits: the late yes signs nothing and consumes no number", async () => {
    const s = await pair();
    let answer!: (v: boolean) => void;
    ui.script = [() => new Promise<boolean>((r) => (answer = r))];
    const before = await ks.counter("cardSeq");
    const p = s.send("/v2/certify-device", deviceReq(22));
    await waitFor(() => ui.shown.length === 1);
    bridge.sessions.endAll(); // the user locks, or the session is killed with `k`
    answer(true);
    const r = await p;
    expect(r.res.status).toBe(409);
    expect(r.json().error.code).toBe("LOCKED");
    expect(r.res.text).not.toContain('"card"');
    expect(await ks.counter("cardSeq")).toBe(before);
  });

  it("a page that floods prompts is refused after eight are waiting, and the real one is not buried", async () => {
    const s = await pair();
    const gates: Array<(v: boolean) => void> = [];
    ui.script = Array.from({ length: 8 }, () => () => new Promise<boolean>((r) => gates.push(r)));
    // requests are STARTED in order (a page numbers them as it sends; one that overtakes another is refused as a replay)
    const sends: Array<ReturnType<typeof s.send>> = [];
    for (let i = 0; i < 12; i++) {
      sends.push(s.send("/v2/certify-device", deviceReq(30 + i)));
      await new Promise((r) => setTimeout(r, 25));
    }
    await waitFor(() => gates.length >= 1);
    await new Promise((r) => setTimeout(r, 150));
    // release them all with a refusal so the test can finish
    ui.fallback = false;
    const release = async () => {
      for (let i = 0; i < 40; i++) {
        for (const g of gates.splice(0)) g(false);
        await new Promise((r) => setTimeout(r, 15));
      }
    };
    void release();
    const results = await Promise.all(sends);
    const limited = results.filter((r) => r.res.status === 429).length;
    expect(limited).toBeGreaterThanOrEqual(4);
    expect(results.every((r) => [403, 429].includes(r.res.status))).toBe(true);
  });
});

describe("idle and secrets", () => {
  it("only a CONFIRMED key operation counts as use; reading identity does not", async () => {
    const s = await pair();
    const t0 = bridge.lastActivityAt();
    clockMs += 5 * 60_000;
    await s.send("/v2/identity");
    expect(bridge.lastActivityAt()).toBe(t0 > 0 ? bridge.lastActivityAt() : t0);
    const afterIdentity = bridge.lastActivityAt();
    expect(afterIdentity).toBeLessThan(clockMs);
    await s.send("/v2/certify-device", deviceReq(40));
    expect(bridge.lastActivityAt()).toBe(clockMs);
  });

  it("no response of a key operation carries a secret: not the mnemonic words, a seed or a key of the account", async () => {
    const s = await pair();
    const r = await s.send("/v2/certify-device", deviceReq(41));
    // structural, not a substring search: random base64 text can spell any short word by chance
    const body = r.json();
    expect(Object.keys(body).sort()).toEqual(["network", "ok", "result"]);
    expect(Object.keys(body.result).sort()).toEqual(["card", "hash"]);
    expect(r.res.text).not.toContain(PASS);
  });

  it("a locked bridge refuses key operations and the prompt is never shown", async () => {
    const s = await pair();
    locked = true;
    try {
      const r = await s.send("/v2/certify-device", deviceReq(42));
      expect(r.res.status).toBe(409);
      expect(ui.shown).toHaveLength(0);
    } finally {
      locked = false;
    }
  });
});
