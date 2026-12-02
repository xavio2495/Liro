import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sealKeysFromSeed } from "@qorechain/qoreseal";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { ChainState } from "../src/chain.js";
import { type Network, SignerError } from "../src/config.js";
import type { TxPlan } from "../src/flow.js";
import { type KeysIO } from "../src/keys-cmd.js";
import { decryptKeystore, encryptKeystore } from "../src/keystore/crypto.js";
import { decodeKeystoreData, encodeKeystoreData } from "../src/keystore/data.js";
import { readKeystoreFile, writeKeystoreFile } from "../src/keystore/file.js";
import { handleFromData, newKeystoreData } from "../src/keystore/handle.js";
import { keysRotateKem } from "../src/rotate-kem.js";

const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const PASS = "a long enough passphrase";
const NET: Network = {
  chainId: "qorechain-diana",
  rest: "http://127.0.0.1:1",
  rpc: "http://127.0.0.1:1",
  evmRpc: "http://127.0.0.1:1",
  profile: "diana",
};
const root = mkdtempSync(join(tmpdir(), "liro-rot-"));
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

let mn: string;
beforeAll(() => {
  mn = generateMnemonic(256);
});

/** a fresh keystore in its own directory, plus the chain state that matches it */
async function fixture(name: string, sendNetworks = ["diana"]) {
  const dir = join(root, name);
  mkdirSync(dir);
  const path = join(dir, "keystore.json");
  const data = await newKeystoreData({ mnemonic: mn, network: "diana", sendNetworks });
  const h = await handleFromData(structuredClone(data) as typeof data);
  void h;
  const handle = await handleFromData(
    await newKeystoreData({ mnemonic: mn, network: "diana", sendNetworks }),
  );
  handle.lock();
  writeKeystoreFile(
    path,
    encryptKeystore(encodeKeystoreData(data), PASS, data.network, data.address, {
      kdf: WEAK,
      allowWeakKdf: true,
    }),
  );
  const h2 = await handleFromData(
    decodeKeystoreData(
      decryptKeystore(readKeystoreFile(path, { allowWeakKdf: true }), PASS, { allowWeakKdf: true }),
    ),
  );
  const id = h2.identity();
  const state = (
    kemKey: Uint8Array = id.seal.mlkemPublicKey,
    pqcKey: Uint8Array = id.pqc.publicKey,
  ): ChainState => ({
    pqc: { registered: true, publicKey: pqcKey },
    kem: { registered: true, publicKey: kemKey },
    account: { accountNumber: 7n, sequence: 3n },
    balanceUqor: 5_000_000n,
  });
  return {
    dir,
    path,
    state,
    id,
    readData: () =>
      decodeKeystoreData(
        decryptKeystore(readKeystoreFile(path, { allowWeakKdf: true }), PASS, {
          allowWeakKdf: true,
        }),
      ),
  };
}
const fakePlan = (over: Partial<TxPlan> = {}): TxPlan =>
  ({
    step: "rotate-kem",
    fee: { amount: [{ denom: "uqor", amount: "32000" }], gas: "290000" },
    simulation: { status: "ok" },
    messages: [],
    ...over,
  }) as unknown as TxPlan;
const base = (f: { path: string }) => ({ io: io(), path: f.path, net: NET, allowWeakKdf: true });

describe("rotate-kem: the verified backup is required on EVERY live run (same attack as rotate-mldsa)", () => {
  const deps = (f: Awaited<ReturnType<typeof fixture>>, send: unknown) => ({
    readState: async () => f.state(),
    plan: (async () => fakePlan()) as never,
    send: send as never,
  });
  const okSend = () => vi.fn(async () => ({ txHash: "AB12", code: 0, height: 9 }));

  it("a first run whose backup cannot be written sends nothing and leaves the keystore byte-identical", async () => {
    const f = await fixture("kbk1");
    const before = readFileSync(f.path);
    const send = okSend();
    const c = await code(
      keysRotateKem({
        ...base(f),
        live: true,
        backupOut: join(f.dir, "no-such-dir", "b.json"),
        deps: deps(f, send),
      }),
    );
    expect(c).not.toBeUndefined();
    expect(send).not.toHaveBeenCalled();
    expect(readFileSync(f.path).equals(before)).toBe(true);
  });

  it("a rerun WITHOUT --backup after a failed backup does not send", async () => {
    const f = await fixture("kbk2");
    const send = okSend();
    await code(
      keysRotateKem({
        ...base(f),
        live: true,
        backupOut: join(f.dir, "no-such-dir", "b.json"),
        deps: deps(f, send),
      }),
    );
    const c = await code(keysRotateKem({ ...base(f), live: true, deps: deps(f, send) }));
    expect(send).not.toHaveBeenCalled();
    expect(c).toBe("INVALID_ARGUMENT");
  });

  it("a rerun after a FAILED SEND that reuses no backup is refused too, and with a backup resumes the same pending key", async () => {
    const f = await fixture("kbk3");
    const out = join(f.dir, "b.json");
    const failing = vi.fn(async () => {
      throw new SignerError("TX_FAILED", "node down");
    });
    await code(keysRotateKem({ ...base(f), live: true, backupOut: out, deps: deps(f, failing) }));
    const pendingId = f.readData().sealGenerations.find((g) => g.status === "pending")?.kemKeyId;
    expect(pendingId).toBeDefined();
    const send = okSend();
    expect(await code(keysRotateKem({ ...base(f), live: true, deps: deps(f, send) }))).toBe(
      "INVALID_ARGUMENT",
    );
    expect(send).not.toHaveBeenCalled();
    const r = await keysRotateKem({
      ...base(f),
      live: true,
      backupOut: join(f.dir, "b2.json"),
      deps: deps(f, send),
    });
    expect(r.promoted).toBe(true);
    expect(send).toHaveBeenCalledTimes(1);
    expect(
      f.readData().sealGenerations.some((g) => g.kemKeyId === pendingId && g.status === "active"),
    ).toBe(true);
  });
});
