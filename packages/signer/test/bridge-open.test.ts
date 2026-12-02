import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { v2 } from "@liro/envelope";
import { mldsa87 } from "@qorechain/pqc";
import { recipientOf } from "@qorechain/qoreseal";
import { generateMnemonic, hexToBech32 } from "@qorechain/sdk";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  aadResponse,
  b64u,
  openField,
  requestMac,
  responseMac,
  sealField,
  unb64u,
} from "../src/bridge/crypto.js";
import { pageBegin, pageFinish } from "../src/bridge/page-client.js";
import { type ChainContext, type RouteCtx } from "../src/bridge/routes.js";
import { openUnwrap } from "../src/bridge/routes-open.js";
import { type BridgeUi, type RunningBridge, startBridge } from "../src/bridge/server.js";
import type { Operation } from "../src/bridge/terminal.js";
import { SignerError } from "../src/config.js";
import { encryptKeystore } from "../src/keystore/crypto.js";
import { encodeKeystoreData } from "../src/keystore/data.js";
import { writeKeystoreFile } from "../src/keystore/file.js";
import { newKeystoreData } from "../src/keystore/handle.js";
import { type KeystoreSession, openKeystoreSession } from "../src/keystore/session.js";

const PASS = "a long enough passphrase";
const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const PIN = `0x${"6d".repeat(32)}`;
const ORIGIN = "https://app.example";
const root = mkdtempSync(join(tmpdir(), "liro-open-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const rnd = (n: number) => new Uint8Array(randomBytes(n));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

async function keystore(name: string): Promise<KeystoreSession> {
  const dir = join(root, name);
  mkdirSync(dir);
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
  return openKeystoreSession({ path, passphrase: async () => PASS, allowWeakKdf: true });
}

const uploader = { a20: rnd(20), kp: mldsa87.keygen() };
const T0 = 1_800_000_000n;
const room = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  contract: rnd(20),
  roomId: rnd(32),
  appId: "liro",
  purpose: "dataroom/doc",
};

/** A real document sealed to `member`, and a chain that agrees about it. */
async function world(member: KeystoreSession) {
  const memberKeys = member.handle.sealKeysToTry()[0] as ReturnType<
    typeof member.handle.sealKeysToTry
  >[number];
  const d = await v2.sealDocumentV2({
    ctx: room,
    signer: {
      ref: { kind: 1, account: hexToBech32(hex(uploader.a20)) },
      secretKey: uploader.kp.secretKey,
    },
    privacy: 1,
    recipients: [
      {
        address: member.handle.address,
        recipient: recipientOf(memberKeys),
        cardHash: rnd(32),
        cardBytes: rnd(80),
        expiresAt: 0n,
      },
    ],
    bodyUris: [],
    fileIndex: true,
    thumbnails: [{ index: 0, thumb: { format: 1, width: 10, height: 10, bytes: rnd(100) } }],
    bundle: {
      title: "t",
      message: "m",
      files: [
        {
          name: "a.txt",
          mime: "text/plain",
          mtime: 1n,
          data: new TextEncoder().encode("hello bridge"),
        },
      ],
    },
  });
  const reader = {
    wrongHash: false,
    room: async () => ({ flags: 0 }),
    getDocument: async () => ({
      manifestHash: reader.wrongHash ? rnd(32) : d.manifestHash,
      epoch: 0n,
      formatVersion: 2,
      status: 1,
      anchoredAt: T0,
      anchoredBlock: 450n,
      registeredAt: T0,
      registeredBlock: 450n,
    }),
    uploaderInterval: async (_r: Uint8Array, a: Uint8Array) =>
      hex(a) === hex(uploader.a20)
        ? { grantedAt: 1n, revokedAt: 0n, compromisedSince: 0n, regranted: false }
        : null,
  };
  const chain: ChainContext = {
    reader: reader as never,
    keys: { resolve: async () => uploader.kp.publicKey, account20: () => uploader.a20 },
    contract: { address: room.contract, codeHash: PIN, pinnedCodeHashes: [PIN] },
    expected: {
      chainId: room.chainId,
      evmChainId: room.evmChainId,
      appId: room.appId,
      purpose: room.purpose,
    },
  };
  return { d, chain, reader };
}

const SESSION_KEY = rnd(32);
const REQ_MAC = rnd(32);
function routeCtx(
  ks: KeystoreSession,
  chain: ChainContext | undefined,
  answer: boolean | (() => void) = true,
) {
  const asked: Operation[] = [];
  const ctx: RouteCtx = {
    path: "/v2/open/unwrap",
    origin: ORIGIN,
    now: () => new Date(Number(T0) * 1000),
    ks,
    id: ks.handle.identity(),
    ui: {} as BridgeUi,
    chain: async () => {
      if (!chain) throw new SignerError("NOT_CONFIGURED", "no chain");
      return chain;
    },
    sealResult: (pt) => seal(pt),
    confirm: async (op) => {
      asked.push({ ...op, origin: ORIGIN });
      if (typeof answer === "function") answer();
      if (!answer) throw new SignerError("CONFIRM_REFUSED", "refused");
    },
  };
  return { ctx, asked };
}

const seal = (pt: Uint8Array) =>
  sealField(SESSION_KEY, "s2c", 1n, aadResponse("/v2/open/unwrap", 1n, REQ_MAC), pt);
const open = (s: string) =>
  JSON.parse(
    new TextDecoder().decode(
      openField(SESSION_KEY, "s2c", 1n, aadResponse("/v2/open/unwrap", 1n, REQ_MAC), s),
    ),
  );
const code = async (p: Promise<unknown>): Promise<string | undefined> => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

let me: KeystoreSession;
let stranger: KeystoreSession;
beforeAll(async () => {
  me = await keystore("me");
  stranger = await keystore("stranger");
});
afterAll(() => {
  me.lock();
  stranger.lock();
});

describe("open/unwrap", () => {
  it("verifies, asks with facts from the verified manifest, and returns only derived keys, sealed", async () => {
    const w = await world(me);
    const { ctx, asked } = routeCtx(me, w.chain);
    const out = (await openUnwrap.run(ctx, {
      docId: hex(w.d.docId),
      envelope: b64u(w.d.envelopeBytes),
    })) as {
      sealed: string;
      bodyCtx: string;
      bodyCommit: string;
      memberLeaf: string;
      verified: { epoch: string; passed: number };
    };
    expect(asked).toHaveLength(1);
    const text = (asked[0]?.lines ?? []).join("\n");
    expect(text).toContain(me.handle.address);
    expect(text).toContain(hex(room.roomId));
    expect(text).toContain(hex(w.d.docId));
    expect(text).toContain(hexToBech32(hex(uploader.a20)));
    expect(text).toContain("this gives the page the key to decrypt this one document");
    // the sealed keys are exactly what the envelope derives for a page, and nothing else
    const keys = open(out.sealed) as {
      body: { encKey: string; noncePrefix: string };
      fileIndex?: unknown;
      thumbs: Record<string, unknown>;
      [k: string]: unknown;
    };
    expect(Object.keys(keys).sort()).toEqual(expect.arrayContaining(["body", "thumbs"]));
    expect(
      Object.keys(keys).every((k) =>
        ["body", "fileIndex", "thumbs", "roster", "memberFetchToken"].includes(k),
      ),
    ).toBe(true);
    const direct = await v2.unwrapForPage({
      envelopeBytes: w.d.envelopeBytes,
      docId: w.d.docId,
      reader: w.chain.reader,
      keys: w.chain.keys,
      contract: w.chain.contract,
      expected: w.chain.expected,
      address: me.handle.address,
      generations: me.handle.sealKeysToTry(),
    });
    expect(keys.body.encKey).toBe(b64u(direct.keys.body.encKey));
    expect(keys.body.noncePrefix).toBe(b64u(direct.keys.body.noncePrefix));
    expect(out.bodyCommit).toBe(b64u(direct.bodyCommit));
    expect(out.memberLeaf).toMatch(/^[0-9a-f]{64}$/);
    expect(out.memberLeaf).toBe(hex(direct.memberLeaf));
    expect((keys as { memberFetchToken: string }).memberFetchToken).toBe(
      b64u(direct.keys.memberFetchToken),
    );
    expect(out.verified.passed).toBeGreaterThan(0);
    // the secret is not in the clear part of the answer
    const clear = JSON.stringify({ ...out, sealed: "…" });
    expect(clear).not.toContain(keys.body.encKey);
  });

  it("the prompt leads with the short document id, and a change between the prompt and the yes is caught", async () => {
    const w = await world(me);
    const first = routeCtx(me, w.chain);
    await openUnwrap.run(first.ctx, { docId: hex(w.d.docId), envelope: b64u(w.d.envelopeBytes) });
    const doc = (first.asked[0]?.lines ?? []).find((l) => l.startsWith("document")) as string;
    expect(doc).toContain(hex(w.d.docId).slice(0, 8)); // a person can compare these eight characters with the page's
    expect(doc.indexOf(hex(w.d.docId).slice(0, 8))).toBeLessThan(doc.indexOf(hex(w.d.docId)));
    // while the person is deciding, the chain stops agreeing about this document
    const w2 = await world(me);
    const { ctx } = routeCtx(me, w2.chain, () => {
      w2.reader.wrongHash = true;
    });
    const err = await openUnwrap
      .run(ctx, { docId: hex(w2.d.docId), envelope: b64u(w2.d.envelopeBytes) })
      .catch((e: SignerError) => e);
    expect((err as SignerError).code).toBe("VERIFY_FAILED"); // the second verification, after the yes, refuses
  });

  it("a refusal returns nothing", async () => {
    const w = await world(me);
    const { ctx } = routeCtx(me, w.chain, false);
    const r = openUnwrap.run(ctx, { docId: hex(w.d.docId), envelope: b64u(w.d.envelopeBytes) });
    expect(await code(r)).toBe("CONFIRM_REFUSED");
  });

  it("an account that is not a recipient is told so before any prompt", async () => {
    const w = await world(me);
    const { ctx, asked } = routeCtx(stranger, w.chain);
    expect(
      await code(openUnwrap.run(ctx, { docId: hex(w.d.docId), envelope: b64u(w.d.envelopeBytes) })),
    ).toBe("NOT_A_RECIPIENT");
    expect(asked).toHaveLength(0);
  });

  it("a document the chain does not agree about fails verification before any prompt, naming the checks", async () => {
    const w = await world(me);
    w.reader.wrongHash = true;
    const { ctx, asked } = routeCtx(me, w.chain);
    const err = await openUnwrap
      .run(ctx, { docId: hex(w.d.docId), envelope: b64u(w.d.envelopeBytes) })
      .catch((e: SignerError) => e);
    expect(err).toBeInstanceOf(SignerError);
    expect((err as SignerError).code).toBe("VERIFY_FAILED");
    expect((err as SignerError).message).toMatch(/did not verify/);
    expect(asked).toHaveLength(0);
  });

  it("a page that names another document id cannot get this one opened under that name", async () => {
    const w = await world(me);
    const { ctx, asked } = routeCtx(me, w.chain);
    expect(
      await code(openUnwrap.run(ctx, { docId: hex(rnd(32)), envelope: b64u(w.d.envelopeBytes) })),
    ).toBe("VERIFY_FAILED");
    expect(asked).toHaveLength(0);
  });

  it("bad parameters and an unconfigured chain are refused cleanly", async () => {
    const w = await world(me);
    const { ctx } = routeCtx(me, w.chain);
    for (const b of [
      { docId: "zz", envelope: "AA" },
      { docId: hex(w.d.docId) },
      { docId: hex(w.d.docId), envelope: 5 },
      { docId: hex(w.d.docId), envelope: "!!" },
    ]) {
      expect(await code(openUnwrap.run(ctx, b as never))).toBe("BAD_PARAMS");
    }
    expect(
      await code(
        openUnwrap.run(routeCtx(me, undefined).ctx, {
          docId: hex(w.d.docId),
          envelope: b64u(w.d.envelopeBytes),
        }),
      ),
    ).toBe("NOT_CONFIGURED");
    expect(
      await code(
        openUnwrap.run(ctx, { docId: hex(w.d.docId), envelope: b64u(new Uint8Array([1, 2, 3])) }),
      ),
    ).toBe("VERIFY_FAILED");
  });
});

describe("open/unwrap over the bridge", () => {
  const call = (
    port: number,
    o: { path: string; headers?: Record<string, string>; body: string },
  ): Promise<{
    status: number;
    headers: Record<string, string | string[] | undefined>;
    text: string;
  }> =>
    new Promise((resolve, reject) => {
      const r = httpRequest(
        {
          host: "127.0.0.1",
          port,
          method: "POST",
          path: o.path,
          headers: {
            host: `127.0.0.1:${port}`,
            origin: ORIGIN,
            "x-liro-bridge": "2",
            "content-type": "application/json",
            ...(o.headers ?? {}),
          },
          setHost: false,
        },
        (res) => {
          let text = "";
          res.on("data", (c) => (text += c));
          res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, text }));
        },
      );
      r.on("error", reject);
      r.end(o.body);
    });

  it("the whole path: pair, ask, answer MAC'd, the key sealed for this request and nowhere in the clear", async () => {
    const w = await world(me);
    const shown: Operation[] = [];
    let codeShown = "";
    const ui: BridgeUi = {
      confirmOperation: async (op) => (shown.push(op), true),
      confirmShowCode: async () => true,
      showCode: (i) => void (codeShown = i.code),
      confirmAccept: async () => true,
      note() {},
      log() {},
    };
    let t = Date.now();
    const bridge: RunningBridge = await startBridge({
      port: 0,
      origins: [ORIGIN],
      network: "diana",
      profile: "diana",
      ui,
      handle: () => me.handle,
      keystore: () => me,
      chain: async () => w.chain,
      now: () => t,
    });
    try {
      const start = pageBegin();
      const s = await call(bridge.port, {
        path: "/v2/pair/start",
        body: JSON.stringify(start.body),
      });
      const page = pageFinish(ORIGIN, start, JSON.parse(s.text).result, codeShown);
      const f = await call(bridge.port, {
        path: "/v2/pair/finish",
        body: JSON.stringify(page.body),
      });
      const v = page.verify(JSON.parse(f.text).result);
      const path = "/v2/open/unwrap";
      const body = JSON.stringify({ docId: hex(w.d.docId), envelope: b64u(w.d.envelopeBytes) });
      const mac = requestMac(v.sessionKey, {
        method: "POST",
        path,
        seq: 1n,
        body: new TextEncoder().encode(body),
        origin: ORIGIN,
      });
      const res = await call(bridge.port, {
        path,
        headers: {
          "x-liro-session": v.reply.sessionId,
          "x-liro-seq": "1",
          "x-liro-mac": b64u(mac),
        },
        body,
      });
      expect(res.status, res.text).toBe(200);
      expect(
        b64u(responseMac(v.sessionKey, mac, res.status, new TextEncoder().encode(res.text))),
      ).toBe(res.headers["x-liro-rmac"]);
      const result = JSON.parse(res.text).result;
      // only the page that holds the session key, and only for THIS request, can open the keys
      const keys = JSON.parse(
        new TextDecoder().decode(
          openField(v.sessionKey, "s2c", 1n, aadResponse(path, 1n, mac), result.sealed),
        ),
      );
      expect(unb64u(keys.body.encKey, 32).length).toBe(32);
      expect(res.text).not.toContain(keys.body.encKey);
      expect(() =>
        openField(v.sessionKey, "s2c", 2n, aadResponse(path, 2n, mac), result.sealed),
      ).toThrow();
      expect(shown).toHaveLength(1);
    } finally {
      t += 0;
      await bridge.close();
    }
  });
});
