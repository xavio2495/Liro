import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { liroRoomsAbi } from "@liro/abi";
import { generateMnemonic } from "@qorechain/sdk";
import { decodeFunctionData } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { ChainContext, RouteCtx } from "../src/bridge/routes.js";
import { type AnchorDeps, createAnchorRoute } from "../src/bridge/routes-anchor.js";
import { SealStore, SignedStore } from "../src/bridge/seal-store.js";
import type { BridgeUi } from "../src/bridge/server.js";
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
const root = mkdtempSync(join(tmpdir(), "liro-anchor-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const rnd = (n: number) => new Uint8Array(randomBytes(n));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const code = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

async function keystore(name: string, sendNetworks: string[]): Promise<KeystoreSession> {
  const dir = join(root, name);
  mkdirSync(dir);
  const path = join(dir, "keystore.json");
  const data = await newKeystoreData({
    mnemonic: generateMnemonic(256),
    network: "diana",
    sendNetworks,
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

const NET = {
  chainId: "qorechain-diana",
  evmChainId: 9800,
  rest: "",
  rpc: "",
  evmRpc: "",
  profile: "diana",
} as never;
const CONTRACT = rnd(20);
const room = rnd(32);
let may: KeystoreSession;
let mayNot: KeystoreSession;
beforeAll(async () => {
  may = await keystore("may", ["diana"]);
  mayNot = await keystore("maynot", []);
});
afterAll(() => {
  may.lock();
  mayNot.lock();
});

interface ChainState {
  doc: { manifestHash: Uint8Array; epoch: bigint } | null;
  uploader: boolean;
}
function setup(
  ks: KeystoreSession,
  over: Partial<{
    plan: object;
    window: boolean;
    live: boolean;
    send: () => unknown;
    /** what the chain holds after the send: the signed manifest (default), another one, or nothing yet */
    record: "match" | "other" | "none";
  }> = {},
) {
  const chainState: ChainState = { doc: null, uploader: true };
  const chain: ChainContext = {
    reader: {
      room: async () => ({ flags: 0 }),
      getDocument: async () =>
        chainState.doc
          ? {
              ...chainState.doc,
              formatVersion: 2,
              status: 1,
              anchoredAt: 1n,
              anchoredBlock: 1n,
              registeredAt: 1n,
              registeredBlock: 1n,
            }
          : null,
      uploaderInterval: async () =>
        chainState.uploader
          ? { grantedAt: 1n, revokedAt: 0n, compromisedSince: 0n, regranted: false }
          : null,
    } as never,
    keys: { resolve: async () => null, account20: () => new Uint8Array(20) },
    contract: { address: CONTRACT, codeHash: PIN, pinnedCodeHashes: [PIN] },
    expected: {
      chainId: "qorechain-diana",
      evmChainId: 9800,
      appId: "liro",
      purpose: "dataroom/doc",
    },
  };
  const order: string[] = [];
  const sentCalldata: string[] = [];
  const callPlan = (windowOk: boolean) => ({
    contract: `0x${hex(CONTRACT)}`,
    expectedFeeUqor: 11n,
    windowCostUqor: 99n,
    wouldRevert: undefined,
    window: {
      ok: windowOk,
      problems: windowOk ? [] : ["window has no txs left"],
      live: over.live ?? false,
    },
    ...(over.plan ?? {}),
  });
  let windowOk = over.window ?? true;
  const deps: AnchorDeps = {
    planCall: (async () => (order.push("plan"), callPlan(windowOk))) as never,
    planWindow: (async () => ({
      need: { maxTxs: 1, maxValueUqor: 120n, allowedTargets: [] },
      blocks: 17_280,
      openFeeUqor: 21n,
      plan: { simulation: { status: "ok" } },
    })) as never,
    openWindow: (async () => {
      order.push("open-window");
      windowOk = true;
      return { txHash: "WINDOWTX" };
    }) as never,
    sendCall: (async (req: { data: string }) => {
      order.push("send");
      sentCalldata.push(req.data);
      const result = over.send ? over.send() : { txHash: "0xabc", block: "77" };
      const mode = over.record ?? "match";
      if (mode === "match") chainState.doc = { manifestHash, epoch: 0n };
      if (mode === "other") chainState.doc = { manifestHash: rnd(32), epoch: 0n };
      return result as never;
    }) as never,
  };
  const asked: Operation[] = [];
  const signed = new SignedStore();
  const manifestHash = rnd(32);
  const docId = rnd(32);
  const record = (o: Partial<{ epoch: bigint; sessionId: string }> = {}) =>
    signed.record({
      sessionId: o.sessionId ?? "s1",
      room,
      docId,
      epoch: o.epoch ?? 0n,
      manifestHash,
      prevManifestHash: new Uint8Array(32),
      memberRoot: rnd(32),
    });
  const mk = (answer: "yes" | "no" | (() => void) = "yes"): RouteCtx => ({
    path: "/v2/anchor",
    origin: "https://app.example",
    now: () => new Date(1_800_000_000_000),
    ks,
    id: ks.handle.identity(),
    ui: {} as BridgeUi,
    sessionId: "s1",
    sessionAlive: () => true,
    seals: new SealStore(),
    signed,
    net: () => NET,
    chain: async () => chain,
    sealResult: () => "",
    confirm: async (op) => {
      asked.push({ ...op, origin: "https://app.example" });
      order.push("confirm");
      if (typeof answer === "function") answer();
      if (answer === "no") throw new SignerError("CONFIRM_REFUSED", "refused");
    },
  });
  return {
    deps,
    chain,
    chainState,
    order,
    sentCalldata,
    asked,
    signed,
    manifestHash,
    docId,
    record,
    mk,
    route: createAnchorRoute(deps),
  };
}

// ---- adversarial probes of the anchor route -------------------------------------------------------------------------------

describe("anchor: what the page can and cannot get published", () => {
  it("a second anchor of the same signed manifest is refused once the chain holds it", async () => {
    const s = setup(may);
    s.record();
    await s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) });
    expect(await code(s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) }))).toBe(
      "WRONG_EPOCH",
    );
    expect(s.order.filter((x) => x === "send")).toHaveLength(1);
  });

  it("a hash that is not 32 bytes, an unknown field and a fresh hash plan nothing and ask nothing", async () => {
    const s = setup(may);
    s.record();
    for (const body of [
      { manifestHash: b64(rnd(31)) },
      { manifestHash: b64(rnd(33)) },
      { manifestHash: b64(rnd(32)) },
      {},
    ])
      expect(
        await code(s.route.run(s.mk(), body)),
        JSON.stringify(body).slice(0, 40),
      ).toBeDefined();
    expect(s.order).toEqual([]);
    expect(s.asked).toHaveLength(0);
  });

  it("a locked or ended session leaves nothing to anchor", async () => {
    const s = setup(may);
    s.record();
    s.signed.wipeSession("s1");
    expect(await code(s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) }))).toBe(
      "NOT_SIGNED_HERE",
    );
    s.record();
    s.signed.wipeAll();
    expect(await code(s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) }))).toBe(
      "NOT_SIGNED_HERE",
    );
  });
});

describe("the signed record", () => {
  const rec = (sessionId: string, n: number) => ({
    sessionId,
    room,
    docId: rnd(32),
    epoch: 0n,
    manifestHash: Uint8Array.from([n >> 8, n & 255, ...rnd(30)]),
    prevManifestHash: new Uint8Array(32),
    memberRoot: rnd(32),
  });

  it("keeps 64 a session (the oldest goes first), not touching another session's, and forgets after a day", () => {
    let t = 1_000_000;
    const store = new SignedStore(() => t);
    const mine: Uint8Array[] = [];
    for (let i = 0; i < 65; i++) {
      const r = rec("a", i);
      mine.push(r.manifestHash);
      t += 1;
      store.record(r);
    }
    const other = rec("b", 999);
    store.record(other);
    expect(store.get("a", mine[0] as Uint8Array)).toBeUndefined(); // evicted
    expect(store.get("a", mine[64] as Uint8Array)).toBeDefined();
    expect(store.get("b", other.manifestHash)).toBeDefined();
    expect(store.get("a", other.manifestHash)).toBeUndefined(); // another session's manifest
    t += 24 * 3_600_000 + 1;
    expect(store.get("a", mine[64] as Uint8Array)).toBeUndefined();
  });
});

describe("a window that was opened for a send that then failed", () => {
  it("the error names the window transaction that was already sent", async () => {
    const s = setup(may, {
      window: false,
      live: true,
      send: () => {
        throw new SignerError("TX_FAILED", "node down");
      },
    });
    s.record();
    let message = "";
    try {
      await s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) });
    } catch (e) {
      message = e instanceof Error ? e.message : String(e);
    }
    expect(s.order).toContain("open-window");
    expect(message).toContain("WINDOWTX");
  });
});

describe("what the error after a window says about the anchor", () => {
  const failWith = async (err: () => never) => {
    const s = setup(may, { window: false, live: true, send: err });
    s.record();
    let message = "";
    try {
      await s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) });
    } catch (e) {
      message = e instanceof Error ? e.message : String(e);
    }
    return message;
  };

  // ANC-2: a transaction that was mined and reverted was SENT and its fee spent. The wrapped message ends "the anchor was not
  // sent" for every SignerError, so the person is told two things that cannot both be true.
  it.fails("a mined and reverted anchor is not described as not sent", async () => {
    const message = await failWith(() => {
      throw new SignerError("TX_REVERTED", "the transaction reverted in block 12");
    });
    expect(message).toContain("WINDOWTX");
    expect(message).not.toContain("the anchor was not sent");
  });

  // ANC-3: only a SignerError is wrapped. Any other error after the window was opened (a library throwing, a timeout) goes
  // out as it is, with nothing about the window that was opened and paid for.
  it.fails("an error that is not a SignerError still names the window transaction", async () => {
    const message = await failWith(() => {
      throw new Error("socket hang up");
    });
    expect(message).toContain("WINDOWTX");
  });
});

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");
