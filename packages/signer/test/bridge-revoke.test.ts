import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { liroRoomsAbi } from "@liro/abi";
import { generateMnemonic } from "@qorechain/sdk";
import { decodeFunctionData } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { ChainContext, RouteCtx } from "../src/bridge/routes.js";
import { createRevokeRoute } from "../src/bridge/routes-revoke.js";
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
const root = mkdtempSync(join(tmpdir(), "liro-revoke-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const h = (b: string) => b.repeat(32);
const code = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

let ks: KeystoreSession;
beforeAll(async () => {
  const dir = join(root, "k");
  mkdirSync(dir);
  const path = join(dir, "keystore.json");
  const data = await newKeystoreData({
    mnemonic: generateMnemonic(256),
    network: "diana",
    sendNetworks: ["diana"],
  });
  writeKeystoreFile(
    path,
    encryptKeystore(encodeKeystoreData(data), PASS, data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    }),
  );
  ks = await openKeystoreSession({ path, passphrase: async () => PASS, allowWeakKdf: true });
});
afterAll(() => ks.lock());

function setup(o: { revoked?: boolean; wouldRevert?: string; roomExists?: boolean } = {}) {
  const order: string[] = [];
  const sent: string[] = [];
  const asked: Operation[] = [];
  let revoked = false;
  const chain: ChainContext = {
    reader: { room: async () => (o.roomExists === false ? null : { flags: 0 }) } as never,
    keys: { resolve: async () => null, account20: () => new Uint8Array(20) },
    contract: { address: new Uint8Array(20).fill(7), codeHash: PIN, pinnedCodeHashes: [PIN] },
    expected: {
      chainId: "qorechain-diana",
      evmChainId: 9800,
      appId: "liro",
      purpose: "dataroom/doc",
    },
    revokedAt: async (_r, _d, leaves) => leaves.map(() => (revoked ? 5n : 0n)),
  };
  const plan = (windowOk: boolean) => ({
    expectedFeeUqor: 7000n,
    windowCostUqor: 13000n,
    wouldRevert: o.wouldRevert,
    window: { ok: windowOk, live: false, problems: [] },
  });
  const route = createRevokeRoute({
    sleep: async () => {},
    planCall: (async () => (order.push("plan"), plan(true))) as never,
    planWindow: (async () => ({})) as never,
    openWindow: (async () => ({ txHash: "W" })) as never,
    sendCall: (async (req: { data: string }) => {
      order.push("send");
      sent.push(req.data);
      revoked = o.revoked !== false;
      return { txHash: "0xdead", block: "12" };
    }) as never,
  });
  const ctx: RouteCtx = {
    path: "/v2/revoke",
    origin: "https://app.example",
    now: () => new Date(1_800_000_000_000),
    ks,
    id: ks.handle.identity(),
    ui: {} as BridgeUi,
    sessionId: "s1",
    sessionAlive: () => true,
    seals: new SealStore(),
    signed: new SignedStore(),
    net: () =>
      ({
        chainId: "qorechain-diana",
        evmChainId: 9800,
        rest: "",
        rpc: "",
        evmRpc: "",
        profile: "diana",
      }) as never,
    chain: async () => chain,
    sealResult: () => "",
    confirm: async (op) => {
      asked.push({ ...op, origin: "https://app.example" });
      order.push("confirm");
    },
  };
  return { route, ctx, order, sent, asked };
}

describe("revoke", () => {
  it("asks first with facts derived here, sends the exact call, and reads the revocation back", async () => {
    const s = setup();
    const out = (await s.route.run(s.ctx, {
      room: h("11"),
      doc: h("22"),
      leaves: [h("33"), h("44")],
    })) as { status: string; txHash: string; recorded: boolean[]; meaning: string };
    expect(s.order).toEqual(["plan", "confirm", "send"]);
    const text = s.asked[0]?.lines.join("\n") as string;
    expect(text).toContain(ks.handle.address);
    expect(text).toContain(h("11"));
    expect(text).toContain("22222222"); // the short document id
    expect(text).toContain("33333333333333"); // a leaf, in short form
    expect(text).toMatch(/refused for every version/);
    expect(text).toMatch(/already downloaded stays readable/);
    const call = decodeFunctionData({ abi: liroRoomsAbi, data: s.sent[0] as `0x${string}` });
    expect(call.functionName).toBe("revokeLeaves");
    expect(call.args).toEqual([`0x${h("11")}`, `0x${h("22")}`, [`0x${h("33")}`, `0x${h("44")}`]]);
    expect(out).toMatchObject({
      status: "removed (recorded on QoreChain)",
      txHash: "0xdead",
      recorded: [true, true],
    });
    expect(out.meaning).toMatch(/Until a new, re-keyed version is recorded/);
  });

  it("says pending when the chain does not show the revocation yet, and refuses what the contract would refuse before asking", async () => {
    const p = setup({ revoked: false });
    const out = (await p.route.run(p.ctx, { room: h("11"), doc: h("22"), leaves: [h("33")] })) as {
      status: string;
    };
    expect(out.status).toBe("pending");
    const r = setup({ wouldRevert: "NotAuthorized" });
    expect(await code(r.route.run(r.ctx, { room: h("11"), doc: h("22"), leaves: [h("33")] }))).toBe(
      "WOULD_REVERT",
    );
    expect(r.asked).toHaveLength(0);
    const none = setup({ roomExists: false });
    expect(
      await code(none.route.run(none.ctx, { room: h("11"), doc: h("22"), leaves: [h("33")] })),
    ).toBe("NOT_A_RECIPIENT");
    expect(none.asked).toHaveLength(0);
  });

  it("refuses malformed requests before anything happens", async () => {
    const s = setup();
    const c = (b: object) => code(s.route.run(s.ctx, b as never));
    expect(await c({ room: "zz", doc: h("22"), leaves: [h("33")] })).toBe("BAD_PARAMS");
    expect(await c({ room: h("11"), doc: h("22"), leaves: [] })).toBe("BAD_PARAMS");
    expect(await c({ room: h("11"), doc: h("22"), leaves: [h("33"), h("33")] })).toBe("BAD_PARAMS");
    expect(await c({ room: h("11"), doc: h("22"), leaves: ["00".repeat(32)] })).toBe("BAD_PARAMS");
    expect(await c({ room: h("11"), doc: h("22"), leaves: "x" })).toBe("BAD_PARAMS");
    expect(s.order).toEqual([]);
  });
});
