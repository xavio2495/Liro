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

describe("a dry run writes nothing", () => {
  it("shows the new key id and the fee, leaves the keystore byte for byte the same, makes no backup", async () => {
    const f = await fixture("dry");
    const before = readFileSync(f.path);
    const plan = vi.fn(async (_s: string, id: { seal: { mlkemPublicKey: Uint8Array } }) => {
      expect(
        Buffer.from(id.seal.mlkemPublicKey).equals(Buffer.from(f.id.seal.mlkemPublicKey)),
      ).toBe(false); // the NEW key is what is planned
      return fakePlan();
    });
    const r = await keysRotateKem({
      ...base(f),
      live: false,
      deps: { readState: async () => f.state(), plan: plan as never },
    });
    expect(r.dryRun).toBe(true);
    expect(r.newKemKeyId).not.toBe(r.oldKemKeyId);
    expect(r.fee?.amount[0]?.amount).toBe("32000");
    expect(readFileSync(f.path).equals(before)).toBe(true);
  });
});

describe("a live rotation", () => {
  it("records the new key as PENDING before sending, needs a verified backup, then promotes and retires the old one", async () => {
    const f = await fixture("live");
    const out = join(f.dir, "backup.json");
    let seenPending = false;
    const send = vi.fn(async () => {
      const d = f.readData();
      seenPending = d.sealGenerations.some((g) => g.status === "pending");
      expect(statSync(out).mode & 0o777).toBe(0o600); // the backup already exists when the tx goes out
      return { txHash: "AB12", code: 0, height: 9 };
    });
    const r = await keysRotateKem({
      ...base(f),
      live: true,
      backupOut: out,
      deps: {
        readState: async () => f.state(),
        plan: (async () => fakePlan()) as never,
        send: send as never,
      },
    });
    expect(seenPending).toBe(true);
    expect(r).toMatchObject({
      dryRun: false,
      promoted: true,
      txHash: "AB12",
      height: 9,
      resumed: false,
    });
    const d = f.readData();
    expect(d.sealGenerations.map((g) => [g.n, g.status]).sort()).toEqual([
      [1, "retired"],
      [2, "active"],
    ]);
    expect(d.sealGenerations.find((g) => g.n === 2)?.seed).toBeInstanceOf(Uint8Array);
    // the backup opens (it holds the pending generation) and the note says to refresh it
    expect(
      decodeKeystoreData(
        decryptKeystore(readKeystoreFile(out, { allowWeakKdf: true }), PASS, {
          allowWeakKdf: true,
        }),
      ).sealGenerations.some((g) => g.n === 2),
    ).toBe(true);
    expect(r.notes.join(" ")).toMatch(/fresh one/);
    // opening tries the NEW generation first, then the retired one
    const h = await handleFromData(d);
    expect(h.sealKeysToTry()).toHaveLength(2);
    expect(h.identity().seal.mlkemPublicKey).toEqual(
      sealKeysFromSeed(d.sealGenerations.find((g) => g.n === 2)?.seed as Uint8Array).mlkemPublicKey,
    );
  });

  it("refuses without --backup, and nothing is written or sent", async () => {
    const f = await fixture("backupfail");
    const before = readFileSync(f.path);
    const send = vi.fn();
    expect(
      await code(
        keysRotateKem({
          ...base(f),
          live: true,
          deps: {
            readState: async () => f.state(),
            plan: (async () => fakePlan()) as never,
            send: send as never,
          },
        }),
      ),
    ).toBe("INVALID_ARGUMENT");
    expect(readFileSync(f.path).equals(before)).toBe(true);
    expect(send).not.toHaveBeenCalled();
  });

  it("a keystore that may not send, or whose ML-DSA key is not the registered one, is refused BEFORE anything is written", async () => {
    const denied = await fixture("denied", []);
    const b1 = readFileSync(denied.path);
    expect(
      await code(
        keysRotateKem({
          ...base(denied),
          live: true,
          backupOut: join(denied.dir, "b.json"),
          deps: {
            readState: async () => denied.state(),
            plan: (async () => fakePlan()) as never,
            send: vi.fn() as never,
          },
        }),
      ),
    ).toBe("SEND_NOT_ALLOWED");
    expect(readFileSync(denied.path).equals(b1)).toBe(true);
    const f = await fixture("mismatch");
    const b2 = readFileSync(f.path);
    const other = new Uint8Array(2592).fill(1);
    expect(
      await code(
        keysRotateKem({
          ...base(f),
          live: true,
          backupOut: join(f.dir, "b.json"),
          deps: {
            readState: async () => f.state(undefined, other),
            plan: (async () => fakePlan()) as never,
            send: vi.fn() as never,
          },
        }),
      ),
    ).toBe("ORDER_NEEDS_PQC_KEY");
    expect(readFileSync(f.path).equals(b2)).toBe(true);
    expect(() => statSync(join(f.dir, "b.json"))).toThrow();
  });
});

describe("crash points", () => {
  it("a failed send leaves the new key PENDING and says how to resume; running again resumes and succeeds", async () => {
    const f = await fixture("crash");
    const out = join(f.dir, "backup.json");
    const fail = vi.fn(async () => {
      throw new SignerError("NETWORK_UNAVAILABLE", "node down");
    });
    expect(
      await code(
        keysRotateKem({
          ...base(f),
          live: true,
          backupOut: out,
          deps: {
            readState: async () => f.state(),
            plan: (async () => fakePlan()) as never,
            send: fail as never,
          },
        }),
      ),
    ).toBe("NETWORK_UNAVAILABLE");
    expect(
      f
        .readData()
        .sealGenerations.map((g) => g.status)
        .sort(),
    ).toEqual(["active", "pending"]);
    const ok = vi.fn(async () => ({ txHash: "CD34", code: 0, height: 11 }));
    const deps = {
      readState: async () => f.state(),
      plan: (async () => fakePlan()) as never,
      send: ok as never,
    };
    // a resume SENDS, so it needs a verified backup of the keystore as it is now: without one nothing is sent
    expect(await code(keysRotateKem({ ...base(f), live: true, deps }))).toBe("INVALID_ARGUMENT");
    expect(ok).not.toHaveBeenCalled();
    const again = join(f.dir, "backup-2.json");
    const r = await keysRotateKem({ ...base(f), live: true, backupOut: again, deps });
    expect(r.backup?.out).toBe(again);
    expect(
      decodeKeystoreData(
        decryptKeystore(readKeystoreFile(again, { allowWeakKdf: true }), PASS, {
          allowWeakKdf: true,
        }),
      ).sealGenerations.some((g) => g.status === "pending"),
    ).toBe(true);
    expect(r.resumed).toBe(true);
    expect(r.promoted).toBe(true);
    expect(
      f
        .readData()
        .sealGenerations.map((g) => g.status)
        .sort(),
    ).toEqual(["active", "retired"]);
  });

  it("a backup that cannot be written leaves the keystore exactly as it was and sends nothing", async () => {
    const f = await fixture("nobackup");
    const before = readFileSync(f.path);
    const send = vi.fn();
    const deps = {
      readState: async () => f.state(),
      plan: (async () => fakePlan()) as never,
      send: send as never,
    };
    expect(
      await code(
        keysRotateKem({
          ...base(f),
          live: true,
          backupOut: join(f.dir, "missing-folder", "b.json"),
          deps,
        }),
      ),
    ).toBe("INVALID_ARGUMENT");
    expect(readFileSync(f.path).equals(before)).toBe(true);
    expect(f.readData().sealGenerations.some((g) => g.status === "pending")).toBe(false);
    expect(send).not.toHaveBeenCalled();
  });

  it("if the transaction landed before the crash, a rerun only PROMOTES: nothing is sent twice", async () => {
    const f = await fixture("landed");
    const out = join(f.dir, "backup.json");
    await code(
      keysRotateKem({
        ...base(f),
        live: true,
        backupOut: out,
        deps: {
          readState: async () => f.state(),
          plan: (async () => fakePlan()) as never,
          send: (async () => {
            throw new SignerError("NETWORK_UNAVAILABLE", "timed out waiting");
          }) as never,
        },
      }),
    );
    const pending = f.readData().sealGenerations.find((g) => g.status === "pending");
    const newEk = sealKeysFromSeed(pending?.seed as Uint8Array).mlkemPublicKey;
    const send = vi.fn();
    const r = await keysRotateKem({
      ...base(f),
      live: true,
      deps: {
        readState: async () => f.state(newEk),
        plan: (async () => fakePlan()) as never,
        send: send as never,
      },
    });
    expect(r).toMatchObject({ resumed: true, promoted: true });
    expect(send).not.toHaveBeenCalled();
    expect(f.readData().sealGenerations.find((g) => g.n === pending?.n)?.status).toBe("active");
  });

  it("a simulation the node refused is never sent and keeps the key pending", async () => {
    const f = await fixture("refused");
    const send = vi.fn();
    const plan = (async () =>
      fakePlan({ simulation: { status: "refused", message: "unauthorized" } })) as never;
    expect(
      await code(
        keysRotateKem({
          ...base(f),
          live: true,
          backupOut: join(f.dir, "b.json"),
          deps: { readState: async () => f.state(), plan, send: send as never },
        }),
      ),
    ).toBe("TX_WOULD_FAIL");
    expect(send).not.toHaveBeenCalled();
    expect(f.readData().sealGenerations.some((g) => g.status === "pending")).toBe(true);
  });
});
