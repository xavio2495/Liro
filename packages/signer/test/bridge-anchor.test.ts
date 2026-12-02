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
    sleep: async () => {},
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

describe("anchor", () => {
  it("publishes only a manifest it signed, builds the call from its own record, and reads the chain back", async () => {
    const s = setup(may);
    s.record();
    const out = (await s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) })) as {
      txHash: string;
      block: string;
      anchoredMatches: boolean;
    };
    expect(out).toMatchObject({ txHash: "0xabc", block: "77", anchoredMatches: true });
    // planned and simulated first, then asked, then sent once
    expect(s.order).toEqual(["plan", "confirm", "send"]);
    const text = s.asked[0]?.lines.join("\n") as string;
    expect(text).toContain(may.handle.address);
    expect(text).toContain(hex(room));
    expect(text).toContain(hex(s.docId).slice(0, 8));
    expect(text).toContain(hex(CONTRACT));
    expect(text).toContain("at most 99 uqor");
    expect(text).toContain("window is large enough");
    // the calldata is exactly what was signed: the page contributed nothing but the hash
    const call = decodeFunctionData({
      abi: liroRoomsAbi,
      data: s.sentCalldata[0] as `0x${string}`,
    });
    expect(call.functionName).toBe("anchor");
    const op = (call.args as unknown[])[0] as {
      roomId: string;
      docId: string;
      epoch: bigint;
      manifestHash: string;
      formatVersion: number;
    };
    expect(op.roomId).toBe(`0x${hex(room)}`);
    expect(op.docId).toBe(`0x${hex(s.docId)}`);
    expect(op.manifestHash).toBe(`0x${hex(s.manifestHash)}`);
    expect(op.epoch).toBe(0n);
    expect(op.formatVersion).toBe(2);
  });

  it("refuses a manifest it did not sign, or one another session signed, before planning or asking", async () => {
    const s = setup(may);
    s.record({ sessionId: "other" });
    expect(await code(s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) }))).toBe(
      "NOT_SIGNED_HERE",
    );
    expect(await code(s.route.run(s.mk(), { manifestHash: b64(rnd(32)) }))).toBe("NOT_SIGNED_HERE");
    expect(s.order).toEqual([]);
    expect(await code(s.route.run(s.mk(), { manifestHash: "AA" }))).toBe("BAD_PARAMS");
  });

  it("a keystore that may not send is refused before any prompt", async () => {
    const s = setup(mayNot);
    s.record();
    expect(await code(s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) }))).toBe(
      "SEND_NOT_ALLOWED",
    );
    expect(s.asked).toHaveLength(0);
  });

  it("a refusal sends nothing; a call the contract would refuse never reaches the prompt", async () => {
    const s = setup(may);
    s.record();
    expect(await code(s.route.run(s.mk("no"), { manifestHash: b64(s.manifestHash) }))).toBe(
      "CONFIRM_REFUSED",
    );
    expect(s.order).not.toContain("send");
    const r = setup(may, { plan: { wouldRevert: "StaleEpoch" } });
    r.record();
    expect(await code(r.route.run(r.mk(), { manifestHash: b64(r.manifestHash) }))).toBe(
      "WOULD_REVERT",
    );
    expect(r.asked).toHaveLength(0);
  });

  it("the chain is judged again after the yes: a role revoked meanwhile stops the send", async () => {
    const s = setup(may);
    s.record();
    const ctx = s.mk(() => {
      s.chainState.uploader = false;
    });
    expect(await code(s.route.run(ctx, { manifestHash: b64(s.manifestHash) }))).toBe(
      "NOT_AN_UPLOADER",
    );
    expect(s.order).not.toContain("send");
  });

  it("an anchored first version, or a later version that does not continue the chain's, is refused", async () => {
    const s = setup(may);
    s.record();
    s.chainState.doc = { manifestHash: rnd(32), epoch: 0n };
    expect(await code(s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) }))).toBe(
      "WRONG_EPOCH",
    );
    const l = setup(may);
    l.record({ epoch: 3n });
    l.chainState.doc = { manifestHash: new Uint8Array(32), epoch: 0n }; // the chain is at 0, this claims to be 3
    expect(await code(l.route.run(l.mk(), { manifestHash: b64(l.manifestHash) }))).toBe(
      "WRONG_EPOCH",
    );
  });

  it("a window that is too small is opened first, and the prompt says so (and that a live one is replaced)", async () => {
    const s = setup(may, { window: false, live: true });
    s.record();
    const out = (await s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) })) as {
      windowTxHash?: string;
    };
    expect(out.windowTxHash).toBe("WINDOWTX");
    expect(s.asked[0]?.lines.join("\n")).toMatch(/REPLACED/);
    expect(s.order.indexOf("open-window")).toBeGreaterThan(s.order.indexOf("confirm"));
    expect(s.order.indexOf("send")).toBeGreaterThan(s.order.indexOf("open-window"));
    const fresh = setup(may, { window: false, live: false });
    fresh.record();
    await fresh.route.run(fresh.mk(), { manifestHash: b64(fresh.manifestHash) });
    expect(fresh.asked[0]?.lines.join("\n")).toMatch(/will be opened/);
    expect(fresh.asked[0]?.lines.join("\n")).not.toMatch(/REPLACED/);
  });

  it("the read-back says when the chain holds a different version, or has not caught up", async () => {
    const wrong = setup(may, { record: "other" });
    wrong.record();
    const a = (await wrong.route.run(wrong.mk(), { manifestHash: b64(wrong.manifestHash) })) as {
      anchoredMatches: unknown;
      note?: string;
    };
    expect(a.anchoredMatches).toBe(false);
    expect(a.note).toMatch(/different version/);
    const late = setup(may, { record: "none" });
    late.record();
    const b = (await late.route.run(late.mk(), { manifestHash: b64(late.manifestHash) })) as {
      anchoredMatches: unknown;
    };
    expect(b.anchoredMatches).toBe("pending");
  });

  it("a send that fails is reported and nothing is read back as success", async () => {
    const s = setup(may, {
      send: () => {
        throw new SignerError("TX_FAILED", "node down");
      },
    });
    s.record();
    expect(await code(s.route.run(s.mk(), { manifestHash: b64(s.manifestHash) }))).toBe(
      "TX_FAILED",
    );
  });
});

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");

describe("anchor: several documents at once, and retrying", () => {
  const second = (s: ReturnType<typeof setup>, room2 = room) => {
    const manifestHash = rnd(32);
    const docId = rnd(32);
    s.signed.record({
      sessionId: "s1",
      room: room2,
      docId,
      epoch: 0n,
      manifestHash,
      prevManifestHash: new Uint8Array(32),
      memberRoot: rnd(32),
    });
    return { manifestHash, docId };
  };

  it("several manifests of one room are one anchorBatch, shown one by one, and read back one by one", async () => {
    const s = setup(may);
    s.record();
    const b = second(s);
    const out = (await s.route.run(s.mk(), {
      manifestHashes: [b64(s.manifestHash), b64(b.manifestHash)],
    })) as { anchoredMatches: unknown; perDocument: unknown[]; txHash: string };
    expect(s.sentCalldata).toHaveLength(1); // one transaction
    const call = decodeFunctionData({
      abi: liroRoomsAbi,
      data: s.sentCalldata[0] as `0x${string}`,
    });
    expect(call.functionName).toBe("anchorBatch");
    expect(((call.args as unknown[][])[0] as unknown[]).length).toBe(2);
    const text = s.asked[0]?.lines.join("\n") as string;
    expect(text).toContain(hex(s.docId).slice(0, 8));
    expect(text).toContain(hex(b.docId).slice(0, 8));
    expect(text).toMatch(/all or none|if any document is refused none is recorded/);
    expect(out.perDocument).toHaveLength(2);
    // the fake chain records only the first manifest: the answer must not claim the batch landed
    expect(out.anchoredMatches).not.toBe(true);
  });

  it("refuses a batch that mixes rooms, repeats a manifest or a document, is empty, too long, or gives both fields", async () => {
    const s = setup(may);
    s.record();
    const other = second(s, rnd(32));
    const c = (x: object) => code(s.route.run(s.mk(), x as never));
    expect(await c({ manifestHashes: [b64(s.manifestHash), b64(other.manifestHash)] })).toBe(
      "BAD_PARAMS",
    );
    expect(await c({ manifestHashes: [b64(s.manifestHash), b64(s.manifestHash)] })).toBe(
      "BAD_PARAMS",
    );
    expect(await c({ manifestHashes: [] })).toBe("BAD_PARAMS");
    expect(await c({ manifestHashes: Array.from({ length: 65 }, () => b64(rnd(32))) })).toBe(
      "BAD_PARAMS",
    );
    expect(
      await c({ manifestHash: b64(s.manifestHash), manifestHashes: [b64(s.manifestHash)] }),
    ).toBe("BAD_PARAMS");
    expect(await c({})).toBe("BAD_PARAMS");
    expect(s.asked).toHaveLength(0);
  });

  it("a node that cannot be reached is retried, and a document recorded by an earlier attempt is not sent again", async () => {
    let n = 0;
    const flaky = setup(may, {
      send: () => {
        if (++n < 3) throw new SignerError("NETWORK_UNAVAILABLE", "node down");
        return { txHash: "0xabc", block: "5" };
      },
    });
    flaky.record();
    const out = (await flaky.route.run(flaky.mk(), { manifestHash: b64(flaky.manifestHash) })) as {
      attempts: number;
    };
    expect(out.attempts).toBe(3);

    // the first attempt actually landed (the node only failed to answer): the chain already holds it
    const landed: ReturnType<typeof setup> = setup(may, {
      record: "none",
      send: () => {
        // the transaction was mined, but the node never answered
        landed.chainState.doc = { manifestHash: landed.manifestHash, epoch: 0n };
        throw new SignerError("NETWORK_UNAVAILABLE", "timed out waiting for the receipt");
      },
    });
    landed.record();
    const done = (await landed.route.run(landed.mk(), {
      manifestHash: b64(landed.manifestHash),
    })) as { attempts: number; note?: string; anchoredMatches: unknown };
    expect(landed.sentCalldata).toHaveLength(1); // not resent
    expect(done.note).toMatch(/nothing was resent/);
    expect(done.anchoredMatches).toBe(true);

    // other failures are not retried, and a persistent outage gives up after three attempts
    const hard = setup(may, {
      send: () => {
        throw new SignerError("TX_FAILED", "rejected");
      },
    });
    hard.record();
    expect(await code(hard.route.run(hard.mk(), { manifestHash: b64(hard.manifestHash) }))).toBe(
      "TX_FAILED",
    );
    expect(hard.sentCalldata).toHaveLength(1);
    const down = setup(may, {
      record: "none",
      send: () => {
        throw new SignerError("NETWORK_UNAVAILABLE", "down");
      },
    });
    down.record();
    expect(await code(down.route.run(down.mk(), { manifestHash: b64(down.manifestHash) }))).toBe(
      "NETWORK_UNAVAILABLE",
    );
    expect(down.sentCalldata).toHaveLength(3);
  });
});
