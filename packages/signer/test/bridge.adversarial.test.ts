import { randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import { connect } from "node:net";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import {
  aadRequest,
  aadResponse,
  b64u,
  kmac,
  openField,
  requestMac,
  sealField,
} from "../src/bridge/crypto.js";
import { pageBegin, pageFinish } from "../src/bridge/page-client.js";
import { Pairings } from "../src/bridge/pairing.js";
import { type BridgeUi, type RunningBridge, startBridge } from "../src/bridge/server.js";
import { handleFromData, type KeyHandle, newKeystoreData } from "../src/keystore/handle.js";

const ORIGIN = "https://app.example";
const ORIGIN2 = "https://second.example";

class Ui implements BridgeUi {
  lines: string[] = [];
  shown: string[] = [];
  async confirmShowCode() {
    return true;
  }
  showCode(i: { code: string }) {
    this.shown.push(i.code);
  }
  async confirmAccept() {
    return true;
  }
  note() {}
  log(l: string) {
    this.lines.push(l);
  }
}
const good = (extra: Record<string, string> = {}): Record<string, string> => ({
  origin: ORIGIN,
  "x-liro-bridge": "2",
  "content-type": "application/json",
  ...extra,
});
function call(
  port: number,
  o: { method?: string; path?: string; headers?: Record<string, string>; body?: string },
): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const r = httpRequest(
      {
        host: "127.0.0.1",
        port,
        method: o.method ?? "GET",
        path: o.path ?? "/v2/status",
        headers: { host: `127.0.0.1:${port}`, ...(o.headers ?? {}) },
        setHost: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c as Buffer));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") }),
        );
      },
    );
    r.on("error", reject);
    if (o.body !== undefined) r.write(o.body);
    r.end();
  });
}
/** raw bytes on a socket, for what the HTTP client library refuses to send */
function raw(port: number, bytes: Buffer, waitMs = 300): Promise<string> {
  return new Promise((resolve) => {
    const s = connect(port, "127.0.0.1");
    const out: Buffer[] = [];
    s.on("data", (c) => out.push(c));
    s.on("error", () => resolve(Buffer.concat(out).toString("latin1")));
    s.on("close", () => resolve(Buffer.concat(out).toString("latin1")));
    s.write(bytes);
    setTimeout(() => {
      s.destroy();
      resolve(Buffer.concat(out).toString("latin1"));
    }, waitMs);
  });
}

let ui: Ui;
let bridge: RunningBridge;
let handle: KeyHandle | undefined;
let clockMs = Date.now();
beforeAll(async () => {
  handle = await handleFromData(
    await newKeystoreData({ mnemonic: generateMnemonic(256), network: "diana", sendNetworks: [] }),
  );
  ui = new Ui();
  bridge = await startBridge({
    port: 0,
    origins: [ORIGIN, ORIGIN2],
    network: "diana",
    profile: "diana",
    ui,
    handle: () => handle,
    bodyTimeoutMs: 600,
    now: () => clockMs,
  });
});
// the bridge keeps at most four live sessions: each test starts from none, as a real user would after ending theirs
afterEach(() => bridge.sessions.endAll());

afterAll(async () => {
  await bridge.close();
  handle?.lock();
});

async function pair(origin = ORIGIN) {
  clockMs += 61_000;
  const start = pageBegin();
  const s = await call(bridge.port, {
    method: "POST",
    path: "/v2/pair/start",
    headers: good({ origin }),
    body: JSON.stringify(start.body),
  });
  const page = pageFinish(
    origin,
    start,
    JSON.parse(s.text).result,
    ui.shown[ui.shown.length - 1] as string,
  );
  const f = await call(bridge.port, {
    method: "POST",
    path: "/v2/pair/finish",
    headers: good({ origin }),
    body: JSON.stringify(page.body),
  });
  const v = page.verify(JSON.parse(f.text).result);
  let seq = 0n;
  const send = (path: string, seqOverride?: bigint, org = origin, macKey = v.sessionKey) => {
    const useSeq = seqOverride ?? ++seq;
    const mac = requestMac(macKey, {
      method: "POST",
      path,
      seq: useSeq,
      body: new TextEncoder().encode("{}"),
      origin: org,
    });
    const headers = good({
      origin: org,
      "x-liro-session": v.reply.sessionId,
      "x-liro-seq": useSeq.toString(),
      "x-liro-mac": b64u(mac),
    });
    return { headers, go: () => call(bridge.port, { method: "POST", path, headers, body: "{}" }) };
  };
  return { sessionId: v.reply.sessionId, key: v.sessionKey, send };
}

describe("the terminal log is a terminal: nothing a stranger sends reaches it as a control character", () => {
  it("raw high bytes, C1 controls and percent-escapes in the request path are escaped or refused", async () => {
    const before = ui.lines.length;
    const paths = [
      Buffer.from("/v2/\u009b2J\u009b31mX", "latin1"),
      Buffer.from("/v2/\xe2\x80\xaeevil", "latin1"), // U+202E right-to-left override as UTF-8 bytes
      Buffer.from("/v2/%1b[2Jx", "latin1"),
      Buffer.from("/v2/\x7f\x9d", "latin1"),
    ];
    for (const p of paths) {
      const req = Buffer.concat([
        Buffer.from("POST ", "latin1"),
        p,
        Buffer.from(
          ` HTTP/1.1\r\nHost: 127.0.0.1:${bridge.port}\r\nOrigin: ${ORIGIN}\r\nX-Liro-Bridge: 2\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}`,
          "latin1",
        ),
      ]);
      await raw(bridge.port, req);
    }
    const logged = ui.lines.slice(before).join("\n");
    const bad = [...logged].filter((ch) => {
      const c = ch.codePointAt(0) as number;
      return (
        (c < 0x20 && c !== 0x0a) ||
        (c >= 0x7f && c <= 0x9f) ||
        (c >= 0x202a && c <= 0x202e) ||
        (c >= 0x2066 && c <= 0x2069)
      );
    });
    expect(bad.map((c) => c.codePointAt(0)?.toString(16))).toEqual([]);
  });
});

describe("transport: framing games on one connection", () => {
  it("Content-Length together with Transfer-Encoding is refused and the second request is never served", async () => {
    const smuggled = `GET /v2/status HTTP/1.1\r\nHost: 127.0.0.1:${bridge.port}\r\nOrigin: ${ORIGIN}\r\nX-Liro-Bridge: 2\r\n\r\n`;
    const body = `0\r\n\r\n${smuggled}`;
    const req = Buffer.from(
      `POST /v2/pair/start HTTP/1.1\r\nHost: 127.0.0.1:${bridge.port}\r\nOrigin: ${ORIGIN}\r\nX-Liro-Bridge: 2\r\nContent-Type: application/json\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n${body}`,
      "latin1",
    );
    const out = await raw(bridge.port, req);
    expect(out).toMatch(/^HTTP\/1\.1 400/);
    expect(out.match(/HTTP\/1\.1 \d+/g)?.length ?? 0).toBeLessThanOrEqual(1);
  });

  it("two requests on one keep-alive connection from different origins are judged separately", async () => {
    const mk = (origin: string) =>
      `GET /v2/status HTTP/1.1\r\nHost: 127.0.0.1:${bridge.port}\r\nOrigin: ${origin}\r\nX-Liro-Bridge: 2\r\n\r\n`;
    const out = await raw(
      bridge.port,
      Buffer.from(`${mk(ORIGIN)}${mk("https://evil.example")}${mk(ORIGIN2)}`, "latin1"),
      400,
    );
    const codes = [...out.matchAll(/HTTP\/1\.1 (\d+)/g)].map((m) => m[1]);
    expect(codes).toEqual(["200", "403", "200"]);
    expect(out).not.toContain("evil.example");
  });
});

describe("sessions: what an outsider who knows only the session id can do", () => {
  // The session id is not a secret (it is in a header of every request); the MAC is the credential. So a request that has
  // no valid MAC must not be able to change the session's state.
  it("a request with the session id, another allowed origin and no valid MAC does not end the session", async () => {
    const s = await pair(ORIGIN);
    const evil = await call(bridge.port, {
      method: "POST",
      path: "/v2/identity",
      headers: good({
        origin: ORIGIN2,
        "x-liro-session": s.sessionId,
        "x-liro-seq": "1",
        "x-liro-mac": b64u(randomBytes(32)),
      }),
      body: "{}",
    });
    expect(evil.status).toBe(401);
    expect((await s.send("/v2/identity").go()).status).toBe(200);
  });

  it("replaying a captured request does not lock the real page out", async () => {
    const s = await pair(ORIGIN);
    const first = s.send("/v2/identity");
    expect((await first.go()).status).toBe(200);
    for (let i = 0; i < 6; i++) expect((await first.go()).status).toBe(401); // the replays are refused
    expect((await s.send("/v2/identity").go()).status).toBe(200); // and the page still works
  });

  it("five forged MACs lock only that session, and unknown session ids count against nothing", async () => {
    const a = await pair(ORIGIN);
    const b = await pair(ORIGIN2);
    for (let i = 0; i < 20; i++) {
      const r = await call(bridge.port, {
        method: "POST",
        path: "/v2/identity",
        headers: good({
          "x-liro-session": b64u(randomBytes(16)),
          "x-liro-seq": "1",
          "x-liro-mac": b64u(randomBytes(32)),
        }),
        body: "{}",
      });
      expect(r.status).toBe(401);
      clockMs += 120; // the global ceiling is 20 requests a second; this test is about the session limiter
    }
    clockMs += 1000;
    for (let i = 0; i < 6; i++) {
      const forged = a.send("/v2/identity", 1000n + BigInt(i), ORIGIN, randomBytes(32));
      await forged.go();
    }
    clockMs += 1000;
    expect((await a.send("/v2/identity").go()).status).toBe(429); // a is locked for a minute
    expect((await b.send("/v2/identity").go()).status).toBe(200); // b is untouched
    clockMs += 61_000;
    expect((await a.send("/v2/identity").go()).status).toBe(200);
  });

  it("a request is bound to its method, path, body, origin and sequence number", async () => {
    const s = await pair(ORIGIN);
    const base = s.send("/v2/identity");
    const swapped = (over: Record<string, string>) => ({ ...base.headers, ...over });
    const mac = base.headers["x-liro-mac"] as string;
    const tries: Array<[string, () => Promise<{ status: number }>]> = [
      [
        "other path",
        () =>
          call(bridge.port, {
            method: "POST",
            path: "/v2/session/end",
            headers: base.headers,
            body: "{}",
          }),
      ],
      [
        "other body",
        () =>
          call(bridge.port, {
            method: "POST",
            path: "/v2/identity",
            headers: base.headers,
            body: '{"x":1}',
          }),
      ],
      [
        "other seq",
        () =>
          call(bridge.port, {
            method: "POST",
            path: "/v2/identity",
            headers: swapped({ "x-liro-seq": "99" }),
            body: "{}",
          }),
      ],
      [
        "other method",
        () =>
          call(bridge.port, {
            method: "GET",
            path: "/v2/identity",
            headers: swapped({ "content-type": "application/json" }),
            body: "{}",
          }),
      ],
      [
        "mac with a bit flipped",
        () =>
          call(bridge.port, {
            method: "POST",
            path: "/v2/identity",
            headers: swapped({
              "x-liro-mac": `${mac.slice(0, -2)}${mac.endsWith("A") ? "B" : "A"}A`.slice(
                0,
                mac.length,
              ),
            }),
            body: "{}",
          }),
      ],
    ];
    for (const [label, f] of tries) expect([400, 401], label).toContain((await f()).status);
    clockMs += 61_000; // the refusals above count toward the limiter; let the minute pass
    expect((await s.send("/v2/identity").go()).status).toBe(200);
  });
});

describe("pairing: the prompt a stranger can start", () => {
  it("a start whose prompt is never answered does not block pairing for ever", async () => {
    let now = 1_000_000;
    const never = new Promise<boolean>(() => {});
    let ask = 0;
    const ui2 = {
      confirmShowCode: () => (ask++ === 0 ? never : Promise.resolve(true)),
      showCode() {},
      confirmAccept: async () => true,
      note() {},
    };
    const p = new Pairings({
      bridgeId: "x",
      network: "diana",
      address: () => "qor1x",
      ui: ui2,
      now: () => now,
    });
    void p.start(ORIGIN, new Uint8Array(32).fill(1)).catch(() => {});
    now += 30 * 60_000; // half an hour later the real page asks
    const r = await Promise.race([
      p.start(ORIGIN, new Uint8Array(32).fill(2)).then(
        () => "ok",
        (e: { code: string }) => e.code,
      ),
      new Promise((res) => setTimeout(() => res("hung"), 200)),
    ]);
    expect(r).toBe("ok");
  });
});

describe("sealed fields", () => {
  const key = randomBytes(32);
  const pt = (s: string) => new TextEncoder().encode(s);

  it("a field opens only with the same direction, sequence number, path and session; and the two directions use different keys", () => {
    const aad = aadRequest("/v2/x", 7n, "sess");
    const sealed = sealField(key, "c2s", 7n, aad, pt("secret"));
    expect(new TextDecoder().decode(openField(key, "c2s", 7n, aad, sealed))).toBe("secret");
    const attempts: Array<() => unknown> = [
      () => openField(key, "s2c", 7n, aad, sealed),
      () => openField(key, "c2s", 8n, aad, sealed),
      () => openField(key, "c2s", 7n, aadRequest("/v2/y", 7n, "sess"), sealed),
      () => openField(key, "c2s", 7n, aadRequest("/v2/x", 7n, "other"), sealed),
      () => openField(randomBytes(32), "c2s", 7n, aad, sealed),
    ];
    for (const f of attempts) expect(f).toThrow();
    const back = aadResponse("/v2/x", 7n, randomBytes(32));
    expect(sealField(key, "s2c", 7n, back, pt("secret"))).not.toBe(
      sealField(key, "c2s", 7n, back, pt("secret")),
    );
  });

  it("every named KMAC use is separated from the others on the same key and message", () => {
    const names = ["req", "resp", "enc", "pair-key", "proof-page", "proof-bridge", "session"];
    const outs = names.map((n) => b64u(kmac(key, pt("same message"), n)));
    expect(new Set(outs).size).toBe(names.length);
  });

  it("two fields sealed under one direction and sequence number never share a keystream", () => {
    const aad = aadResponse("/v2/x", 9n, randomBytes(32));
    const a = Buffer.from(sealField(key, "s2c", 9n, aad, pt("AAAAAAAAAAAAAAAA")), "base64url");
    const b = Buffer.from(sealField(key, "s2c", 9n, aad, pt("BBBBBBBBBBBBBBBB")), "base64url");
    const xorCt = a.subarray(0, 16).map((x, i) => x ^ (b[i] as number));
    const xorPt = pt("AAAAAAAAAAAAAAAA").map((x, i) => x ^ (pt("BBBBBBBBBBBBBBBB")[i] as number));
    expect(Buffer.from(xorCt).equals(Buffer.from(xorPt))).toBe(false);
  });
});

describe("pairing: the reply is authenticated as a whole (G1 B-2)", () => {
  it("changing any field of the reply makes the page refuse the bridge, and the real reply verifies", async () => {
    clockMs += 61_000;
    const start = pageBegin();
    const s = await call(bridge.port, {
      method: "POST",
      path: "/v2/pair/start",
      headers: good(),
      body: JSON.stringify(start.body),
    });
    const page = pageFinish(
      ORIGIN,
      start,
      JSON.parse(s.text).result,
      ui.shown[ui.shown.length - 1] as string,
    );
    const f = await call(bridge.port, {
      method: "POST",
      path: "/v2/pair/finish",
      headers: good(),
      body: JSON.stringify(page.body),
    });
    const reply = JSON.parse(f.text).result as Record<string, string>;
    const tampered: Array<[string, Record<string, string>]> = [
      ["address", { ...reply, address: `${reply.address?.slice(0, -1)}q` }],
      ["network", { ...reply, network: "vladi" }],
      ["sessionId", { ...reply, sessionId: b64u(randomBytes(16)) }],
      ["expiresAt", { ...reply, expiresAt: String(BigInt(reply.expiresAt ?? "0") + 1n) }],
      ["bridgeId", { ...reply, bridgeId: "AAAAAA" }],
    ];
    for (const [label, r] of tampered)
      expect(() => page.verify(r as never), label).toThrow(/not your bridge/i);
    expect(() => page.verify(reply as never)).not.toThrow();
    await call(bridge.port, { path: "/v2/status", headers: good() }); // keep the harness's session table tidy
  });
});
