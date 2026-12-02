import { randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import { connect } from "node:net";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { b64u, requestMac, responseMac, unb64u } from "../src/bridge/crypto.js";
import { pageBegin, pageFinish } from "../src/bridge/page-client.js";
import {
  type BridgeUi,
  parseObject,
  type RunningBridge,
  startBridge,
} from "../src/bridge/server.js";
import { SignerError } from "../src/config.js";
import { handleFromData, type KeyHandle, newKeystoreData } from "../src/keystore/handle.js";

const ORIGIN = "https://app.example";
const ORIGIN2 = "https://second.example";

class Ui implements BridgeUi {
  lines: string[] = [];
  shown: string[] = [];
  answerShow = true;
  answerAccept = true;
  async confirmShowCode() {
    return this.answerShow;
  }
  showCode(i: { code: string }) {
    this.shown.push(i.code);
  }
  async confirmAccept() {
    return this.answerAccept;
  }
  note() {}
  log(l: string) {
    this.lines.push(l);
  }
}

interface Res {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  text: string;
}
function call(
  port: number,
  o: {
    method?: string;
    path?: string;
    headers?: Record<string, string>;
    body?: string | Buffer;
    host?: string | null;
  },
): Promise<Res> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = { ...(o.headers ?? {}) };
    if (o.host !== null) headers.host = o.host ?? `127.0.0.1:${port}`;
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        method: o.method ?? "GET",
        path: o.path ?? "/v2/status",
        headers,
        setHost: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c as Buffer));
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            text: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      },
    );
    r.on("error", reject);
    if (o.body !== undefined) r.write(o.body);
    r.end();
  });
}
const good = (extra: Record<string, string> = {}): Record<string, string> => ({
  origin: ORIGIN,
  "x-liro-bridge": "2",
  "content-type": "application/json",
  ...extra,
});

let ui: Ui;
let bridge: RunningBridge;
let handle: KeyHandle | undefined;
let locked = false;
// the bridge reads its clock from here: pairing is rate limited, and the tests must not wait ten real seconds each time
let clockMs = Date.now();

beforeAll(async () => {
  const data = await newKeystoreData({
    mnemonic: generateMnemonic(256),
    network: "diana",
    sendNetworks: [],
  });
  handle = await handleFromData(data);
  ui = new Ui();
  bridge = await startBridge({
    port: 0,
    origins: [ORIGIN, ORIGIN2],
    network: "diana",
    profile: "diana",
    ui,
    handle: () => (locked ? undefined : handle),
    bodyTimeoutMs: 600,
    now: () => clockMs,
  });
});
// every test starts a fresh minute on the bridge's clock: its 20-requests-a-second window and the pairing limits are counted on
// that clock, so without this the tests that share a clock value share a budget, and a shuffled run answers some with 429
beforeEach(() => {
  clockMs += 61_000;
  locked = false;
  ui.answerShow = true;
});
afterAll(async () => {
  await bridge.close();
  handle?.lock();
});

/** Pair over real HTTP as the given origin and return what the page holds. */
async function pairOver(origin = ORIGIN) {
  clockMs += 61_000;
  const start = pageBegin();
  const s = await call(bridge.port, {
    method: "POST",
    path: "/v2/pair/start",
    headers: good({ origin }),
    body: JSON.stringify(start.body),
  });
  expect(s.status, s.text).toBe(200);
  const sr = JSON.parse(s.text).result;
  const page = pageFinish(origin, start, sr, ui.shown[ui.shown.length - 1] as string);
  const f = await call(bridge.port, {
    method: "POST",
    path: "/v2/pair/finish",
    headers: good({ origin }),
    body: JSON.stringify(page.body),
  });
  expect(f.status, f.text).toBe(200);
  const v = page.verify(JSON.parse(f.text).result);
  let seq = 0n;
  return {
    sessionId: v.reply.sessionId,
    key: v.sessionKey,
    /** a request signed the way a page signs it, and the check of the answer's Rmac */
    async signed(path: string, body = "{}", o: { seq?: bigint; origin?: string } = {}) {
      seq += 1n;
      const useSeq = o.seq ?? seq;
      const org = o.origin ?? origin;
      const bytes = new TextEncoder().encode(body);
      const mac = requestMac(v.sessionKey, {
        method: "POST",
        path,
        seq: useSeq,
        body: bytes,
        origin: org,
      });
      const res = await call(bridge.port, {
        method: "POST",
        path,
        headers: good({
          origin: org,
          "x-liro-session": v.reply.sessionId,
          "x-liro-seq": useSeq.toString(),
          "x-liro-mac": b64u(mac),
        }),
        body,
      });
      const rmacHeader = res.headers["x-liro-rmac"];
      const rmacOk =
        typeof rmacHeader === "string" &&
        b64u(responseMac(v.sessionKey, mac, res.status, new TextEncoder().encode(res.text))) ===
          rmacHeader;
      return { res, rmacOk, mac };
    },
  };
}

describe("T2: the Host header (adversarial 1, 21)", () => {
  it("only the literal loopback host and the bound port are served; everything else is a bare 421", async () => {
    const p = bridge.port;
    for (const host of [
      `localhost:${p}`,
      "evil.example",
      `127.0.0.1.evil.example:${p}`,
      `[::1]:${p}`,
      `127.0.0.1:${p}.`,
      "127.0.0.1",
      `127.0.0.1:${p + 1}`,
      `127.0.0.1:${p}@evil.example`,
      `EVIL:${p}`,
    ]) {
      const r = await call(p, { host, headers: good() });
      expect(r.status, host).toBe(421);
      expect(r.text, host).toBe("");
      expect(r.headers["access-control-allow-origin"], host).toBeUndefined();
    }
    const ok = await call(p, { headers: good() });
    expect(ok.status).toBe(200);
  });
});

describe("T4: the Origin (adversarial 2, 21)", () => {
  it("anything that is not an exact allowed origin is refused and never echoed", async () => {
    const bad = [
      undefined,
      "null",
      "https://evil.example",
      "https://app.example.evil.com",
      "https://sub.app.example",
      "http://app.example",
      "https://app.example:8443",
      "https://app.example.",
      "https://APP.example",
      "https://localhost.evil.com",
      "https://app.example/",
      "https://[::1]",
      // (a leading space is not tested: an HTTP parser strips it before the bridge sees the header)
    ];
    for (const origin of bad) {
      const headers = good();
      if (origin === undefined) delete headers.origin;
      else headers.origin = origin;
      const r = await call(bridge.port, { headers });
      expect(r.status, String(origin)).toBe(403);
      expect(r.headers["access-control-allow-origin"], String(origin)).toBeUndefined();
    }
  });

  it("an allowed origin is echoed exactly, with Vary and no wildcard, and the preflight answers Local Network Access", async () => {
    const r = await call(bridge.port, { headers: good() });
    expect(r.headers["access-control-allow-origin"]).toBe(ORIGIN);
    expect(r.headers.vary).toBe("Origin");
    expect(r.headers["cache-control"]).toBe("no-store");
    expect(r.headers["access-control-expose-headers"]).toBe("X-Liro-Rmac");
    const pre = await call(bridge.port, {
      method: "OPTIONS",
      headers: { origin: ORIGIN, "access-control-request-method": "POST" },
    });
    expect(pre.status).toBe(204);
    expect(pre.headers["access-control-allow-private-network"]).toBe("true");
    expect(pre.headers["access-control-allow-origin"]).toBe(ORIGIN);
    expect(String(pre.headers["access-control-allow-headers"])).toMatch(/X-Liro-Mac/);
    const evil = await call(bridge.port, {
      method: "OPTIONS",
      headers: { origin: "https://evil.example" },
    });
    expect(evil.status).toBe(403);
    expect(evil.headers["access-control-allow-origin"]).toBeUndefined();
  });
});

describe("T3, T6, T8: required headers, size, strictness (adversarial 3, 5, 13)", () => {
  it("a request without X-Liro-Bridge, or a POST that is not JSON, or a form post, is refused", async () => {
    const noHdr = good();
    delete noHdr["x-liro-bridge"];
    expect((await call(bridge.port, { headers: noHdr })).status).toBe(400);
    expect((await call(bridge.port, { headers: good({ "x-liro-bridge": "1" }) })).status).toBe(400);
    for (const ct of [
      "text/plain",
      "application/x-www-form-urlencoded",
      "multipart/form-data; boundary=x",
      "application/json5",
    ]) {
      const r = await call(bridge.port, {
        method: "POST",
        path: "/v2/pair/start",
        headers: good({ "content-type": ct }),
        body: "Np=1",
      });
      expect(r.status, ct).toBe(400);
    }
    expect((await call(bridge.port, { method: "PUT", headers: good() })).status).toBe(405);
    expect((await call(bridge.port, { path: "/v2/status?x=1", headers: good() })).status).toBe(400);
  });

  it("an oversized body, too many headers and a huge header block are refused", async () => {
    const big = await call(bridge.port, {
      method: "POST",
      path: "/v2/identity",
      headers: good(),
      body: Buffer.alloc(8 * 1024 * 1024 + 1, 0x20),
    });
    expect(big.status).toBe(413);
    const many: Record<string, string> = good();
    for (let i = 0; i < 150; i++) many[`x-a${i}`] = "1";
    expect([431, 400]).toContain((await call(bridge.port, { headers: many })).status);
    const huge = await call(bridge.port, { headers: good({ "x-pad": "a".repeat(20_000) }) }).catch(
      () => ({ status: 431 }),
    );
    expect(huge.status).toBe(431);
  });

  it("a slow body is cut off by the read timeout instead of holding the connection", async () => {
    const started = Date.now();
    const status = await new Promise<number>((resolve) => {
      const s = connect(bridge.port, "127.0.0.1", () => {
        s.write(
          `POST /v2/identity HTTP/1.1\r\nHost: 127.0.0.1:${bridge.port}\r\nOrigin: ${ORIGIN}\r\nX-Liro-Bridge: 2\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{`,
        );
      });
      let got = "";
      s.on("data", (d) => (got += d.toString()));
      s.on("close", () => resolve(Number(/HTTP\/1.1 (\d+)/.exec(got)?.[1] ?? 0)));
      s.on("error", () => resolve(0));
    });
    expect(Date.now() - started).toBeLessThan(5000);
    expect([0, 408]).toContain(status);
  });

  it("the JSON parser: unknown fields, non-objects and invalid UTF-8 are errors, over 20,000 mutations", () => {
    const code = (b: Uint8Array): string => {
      try {
        parseObject(b, ["a", "b"]);
        return "ok";
      } catch (e) {
        return e instanceof SignerError ? e.code : `other:${String(e)}`;
      }
    };
    const enc = (s: string) => new TextEncoder().encode(s);
    expect(code(enc('{"a":1,"b":2}'))).toBe("ok");
    expect(code(enc("{}"))).toBe("ok");
    expect(code(enc(""))).toBe("ok");
    expect(code(enc('{"c":1}'))).toBe("UNKNOWN_FIELD");
    expect(code(enc('{"__proto__":1}'))).toBe("UNKNOWN_FIELD");
    for (const bad of ["[]", "null", "1", '"x"', "{", '{"a":}'])
      expect(code(enc(bad)), bad).toBe("BAD_REQUEST");
    expect(code(new Uint8Array([0x7b, 0xff, 0x7d]))).toBe("BAD_REQUEST");
    const seed = enc('{"a":"x","b":[1,2,{"c":null}]}');
    let notAnError = 0;
    for (let i = 0; i < 20_000; i++) {
      const m = Uint8Array.from(seed);
      const n = 1 + ((randomBytes(1)[0] as number) % 4);
      for (let k = 0; k < n; k++)
        m[randomBytes(2).readUInt16BE() % m.length] = randomBytes(1)[0] as number;
      const c = code(m);
      if (c.startsWith("other:")) notAnError++;
    }
    expect(notAnError).toBe(0); // every mutation is accepted or refused with a SignerError, never an unhandled exception
  });
});

describe("the whole path: status, pairing, sessions (adversarial 4, 8, 14, 17)", () => {
  it("status needs no session and gives no account information", async () => {
    const r = await call(bridge.port, { headers: good() });
    const j = JSON.parse(r.text);
    expect(j.ok).toBe(true);
    expect(j.result).toMatchObject({
      version: "2.0",
      network: "diana",
      profile: "diana",
      locked: false,
    });
    expect(r.text).not.toContain("qor1");
  });

  it("pairs over HTTP, then identity works with a valid response MAC, and the terminal log has no bodies or keys", async () => {
    const s = await pairOver();
    const id = await s.signed("/v2/identity");
    expect(id.res.status).toBe(200);
    expect(id.rmacOk).toBe(true);
    const j = JSON.parse(id.res.text);
    expect(j.result.address).toBe(handle?.address);
    expect(JSON.stringify(ui.lines)).not.toContain("proofP");
    expect(JSON.stringify(ui.lines)).not.toContain(b64u(s.key));
    // errors after authentication are also MAC'd, and an unknown field is refused
    const bad = await s.signed("/v2/identity", '{"x":1}');
    expect(bad.res.status).toBe(400);
    expect(JSON.parse(bad.res.text).error.code).toBe("UNKNOWN_FIELD");
    const unknown = await s.signed("/v2/nope");
    expect(unknown.res.status).toBe(404);
    expect(unknown.rmacOk).toBe(true);
  });

  it("no token, a wrong token, a replay and a lower sequence number are refused; a session used from a second origin is revoked", async () => {
    const s = await pairOver();
    expect(
      (
        await call(bridge.port, {
          method: "POST",
          path: "/v2/identity",
          headers: good(),
          body: "{}",
        })
      ).status,
    ).toBe(401);
    const a = await s.signed("/v2/identity", "{}", { seq: 10n });
    expect(a.res.status).toBe(200);
    const replay = await call(bridge.port, {
      method: "POST",
      path: "/v2/identity",
      headers: good({
        "x-liro-session": s.sessionId,
        "x-liro-seq": "10",
        "x-liro-mac": b64u(a.mac),
      }),
      body: "{}",
    });
    expect(replay.status).toBe(401);
    expect((await s.signed("/v2/identity", "{}", { seq: 9n })).res.status).toBe(401);
    const wrongKey = await call(bridge.port, {
      method: "POST",
      path: "/v2/identity",
      headers: good({
        "x-liro-session": s.sessionId,
        "x-liro-seq": "11",
        "x-liro-mac": b64u(new Uint8Array(32)),
      }),
      body: "{}",
    });
    expect(wrongKey.status).toBe(401);
    // the same session from another ALLOWED origin ends it
    const second = await s.signed("/v2/identity", "{}", { seq: 12n, origin: ORIGIN2 });
    expect(second.res.status).toBe(401);
    expect(JSON.parse(second.res.text).error.code).toBe("TOKEN_ORIGIN");
    expect((await s.signed("/v2/identity", "{}", { seq: 13n })).res.status).toBe(401);
  });

  it("session/end revokes the session, with a response MAC computed before the key is wiped", async () => {
    const s = await pairOver();
    const end = await s.signed("/v2/session/end");
    expect(end.res.status).toBe(200);
    expect(end.rmacOk).toBe(true);
    expect((await s.signed("/v2/identity")).res.status).toBe(401);
  });

  it("a locked bridge answers status as locked and refuses to pair", async () => {
    locked = true;
    try {
      const st = JSON.parse((await call(bridge.port, { headers: good() })).text);
      expect(st.result.locked).toBe(true);
      const start = pageBegin();
      const r = await call(bridge.port, {
        method: "POST",
        path: "/v2/pair/start",
        headers: good(),
        body: JSON.stringify(start.body),
      });
      expect(r.status).toBe(409);
      expect(JSON.parse(r.text).error.code).toBe("LOCKED");
    } finally {
      locked = false;
    }
  });

  it("a pairing the user refuses in the terminal gives the page a refusal and no code", async () => {
    ui.answerShow = false;
    clockMs += 61_000;
    const before = ui.shown.length;
    try {
      const r = await call(bridge.port, {
        method: "POST",
        path: "/v2/pair/start",
        headers: good(),
        body: JSON.stringify(pageBegin().body),
      });
      expect(r.status).toBe(403);
      expect(ui.shown.length).toBe(before);
    } finally {
      ui.answerShow = true;
    }
  });

  it("the secrets of the account never appear in any response of this suite's session (canary check on identity)", async () => {
    const s = await pairOver();
    const r = (await s.signed("/v2/identity")).res.text;
    for (const word of ["mnemonic", "seed", "secret", "privateKey"])
      expect(r.toLowerCase()).not.toContain(word);
  });
});

describe("T9 and the port (adversarial 18)", () => {
  it("a global ceiling of 20 requests a second answers the excess with 429", async () => {
    const results = await Promise.all(
      Array.from({ length: 40 }, () => call(bridge.port, { headers: good() })),
    );
    expect(results.some((r) => r.status === 429)).toBe(true);
    await new Promise((r) => setTimeout(r, 1100));
  });

  it("a second bridge on a taken port refuses to start and does not pick another", async () => {
    await expect(
      startBridge({
        port: bridge.port,
        origins: [ORIGIN],
        network: "diana",
        profile: "diana",
        ui: new Ui(),
        handle: () => handle,
      }),
    ).rejects.toMatchObject({ code: "PORT_TAKEN" });
  });

  it("origins must be exact https origins (http loopback only with --dev); no wildcards, paths or trailing slashes", async () => {
    const start = (origins: string[], dev = false) =>
      startBridge({
        port: 0,
        origins,
        dev,
        network: "diana",
        profile: "diana",
        ui: new Ui(),
        handle: () => handle,
      });
    for (const bad of [
      [],
      ["*"],
      ["https://*.example"],
      ["https://app.example/"],
      ["https://app.example/x"],
      ["http://app.example"],
      ["app.example"],
      ["http://localhost:3000"],
      ["ftp://x.example"],
    ]) {
      await expect(start(bad), JSON.stringify(bad)).rejects.toMatchObject({
        code: "INVALID_ARGUMENT",
      });
    }
    const dev = await start(["http://localhost:3000", "http://127.0.0.1:5173"], true);
    await dev.close();
  });
});
