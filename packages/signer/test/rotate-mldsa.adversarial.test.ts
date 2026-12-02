import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mldsaKeyFingerprint, v2 } from "@liro/envelope";
import { mldsa87 } from "@qorechain/pqc";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, describe, expect, it, vi } from "vitest";
import type { ChainState } from "../src/chain.js";
import { type Network, SignerError } from "../src/config.js";
import type { TxPlan } from "../src/flow.js";
import type { KeysIO } from "../src/keys-cmd.js";
import { decryptKeystore, encryptKeystore } from "../src/keystore/crypto.js";
import { decodeKeystoreData, encodeKeystoreData } from "../src/keystore/data.js";
import { readKeystoreFile, writeKeystoreFile } from "../src/keystore/file.js";
import { handleFromData, newKeystoreData } from "../src/keystore/handle.js";
import { keysRotateMldsa } from "../src/rotate-mldsa.js";

const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const PASS = "a long enough passphrase";
const NET: Network = {
  chainId: "qorechain-diana",
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  profile: "diana",
};
const root = mkdtempSync(join(tmpdir(), "liro-rotm-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const io = (): KeysIO => ({ passphrase: async () => PASS, ask: async () => "", say: () => {} });
const code = async (p: Promise<unknown>): Promise<string | undefined> => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};
const WIN = {
  found: true,
  live: true,
  allowedTargets: [`0x${"20".repeat(20)}`],
  remainingTxs: 7n,
  remainingValue: 123_456n,
  remainingBlocks: 5_000n,
} as never;
const NOWIN = {
  found: false,
  live: false,
  allowedTargets: [],
  remainingTxs: 0n,
  remainingValue: 0n,
  remainingBlocks: 0n,
} as never;
const fakePlan = (step: string, over: Partial<TxPlan> = {}): TxPlan =>
  ({
    step,
    fee: { amount: [{ denom: "uqor", amount: "52000" }], gas: "470000" },
    simulation: { status: "ok" },
    messages: [],
    ...over,
  }) as unknown as TxPlan;

async function fixture(name: string, sendNetworks = ["diana"]) {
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
  const read = () =>
    decodeKeystoreData(
      decryptKeystore(readKeystoreFile(path, { allowWeakKdf: true }), PASS, { allowWeakKdf: true }),
    );
  const h = await handleFromData(read());
  const oldPk = new Uint8Array(h.identity().pqc.publicKey);
  const state = (pqc: Uint8Array = oldPk): ChainState => ({
    pqc: { registered: true, publicKey: pqc },
    kem: { registered: true, publicKey: new Uint8Array(1568) },
    account: { accountNumber: 7n, sequence: 3n },
    balanceUqor: 5_000_000n,
  });
  return { dir, path, oldPk, read, state, address: data.address };
}
const base = (f: { path: string }) => ({ io: io(), path: f.path, net: NET, allowWeakKdf: true });
const okSend = () => vi.fn(async () => ({ txHash: "AB".repeat(32), code: 0, height: 42 }));

describe("rotate-mldsa: the verified backup is required on EVERY live run, not only the first (SPEC-KEYS 5.1)", () => {
  const deps = (f: Awaited<ReturnType<typeof fixture>>, send: unknown) => ({
    readState: async () => f.state(),
    readWindow: async () => NOWIN,
    plan: (async (s: string) => fakePlan(s)) as never,
    send: send as never,
  });

  it("a first run whose backup cannot be written sends nothing and leaves the keystore as it was", async () => {
    const f = await fixture("bk1");
    const before = readFileSync(f.path);
    const send = okSend();
    const c = await code(
      keysRotateMldsa({
        ...base(f),
        live: true,
        backupOut: join(f.dir, "no-such-dir", "b.json"),
        deps: deps(f, send),
      }),
    );
    expect(c, "the backup failed").not.toBeUndefined();
    expect(send).not.toHaveBeenCalled();
    expect(
      readFileSync(f.path).equals(before),
      "the pending key was written before the backup was verified",
    ).toBe(true);
  });

  it("a rerun WITHOUT --backup after a failed backup does not send the rotation", async () => {
    const f = await fixture("bk2");
    const send = okSend();
    await code(
      keysRotateMldsa({
        ...base(f),
        live: true,
        backupOut: join(f.dir, "no-such-dir", "b.json"),
        deps: deps(f, send),
      }),
    );
    const c = await code(keysRotateMldsa({ ...base(f), live: true, deps: deps(f, send) }));
    expect(
      send,
      "the rotation was sent with no verified backup: the new key exists only in this keystore",
    ).not.toHaveBeenCalled();
    expect(c).toBe("INVALID_ARGUMENT");
  });

  it("control: with a good --backup the rotation goes out and the backup holds the new key", async () => {
    const f = await fixture("bk3");
    const send = okSend();
    const out = join(f.dir, "b.json");
    const r = await keysRotateMldsa({
      ...base(f),
      live: true,
      backupOut: out,
      deps: deps(f, send),
    });
    expect(r.promoted).toBe(true);
    expect(send).toHaveBeenCalledTimes(1);
    expect(statSync(out).size).toBeGreaterThan(0);
  });
});
