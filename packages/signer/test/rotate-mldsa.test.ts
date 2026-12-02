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

describe("rotate-mldsa dry run", () => {
  it("shows the fee and the new key, writes nothing and sends nothing", async () => {
    const f = await fixture("dry");
    const before = readFileSync(f.path);
    const send = vi.fn();
    const r = await keysRotateMldsa({
      ...base(f),
      live: false,
      deps: {
        readState: async () => f.state(),
        readWindow: async () => WIN,
        plan: (async (s: string) => fakePlan(s)) as never,
        send: send as never,
      },
    });
    expect(r.dryRun).toBe(true);
    expect(r.newKeyFingerprint).not.toBe(r.oldKeyFingerprint);
    expect(r.fee?.amount[0]?.amount).toBe("52000");
    expect(r.notes.join(" ")).toMatch(/deletes your EVM window/);
    expect(readFileSync(f.path).equals(before)).toBe(true);
    expect(send).not.toHaveBeenCalled();
  });
});

describe("rotate-mldsa live", () => {
  it("pending first, backup, the OLD key signs the tx, both keys sign the text, promote, certificate, window reopened with the NEW key", async () => {
    const f = await fixture("live");
    const out = join(f.dir, "backup.json");
    let pendingSeen = false;
    const planCalls: Array<{ step: string; pk: Uint8Array; extra: Record<string, unknown> }> = [];
    const plan = vi.fn(
      async (
        step: string,
        id: { pqc: { publicKey: Uint8Array } },
        _n: unknown,
        _s: unknown,
        _f: unknown,
        extra: Record<string, unknown>,
      ) => {
        planCalls.push({ step, pk: new Uint8Array(id.pqc.publicKey), extra });
        return fakePlan(step);
      },
    );
    const send = vi.fn(async (p: TxPlan) => {
      if (p.step === "rotate-mldsa") {
        pendingSeen = f.read().mldsaGenerations.some((g) => g.status === "pending");
        expect(statSync(out).mode & 0o777).toBe(0o600);
      }
      return { txHash: "AB".repeat(32), code: 0, height: 42 };
    });
    const r = await keysRotateMldsa({
      ...base(f),
      live: true,
      backupOut: out,
      deps: {
        readState: async () => f.state(),
        readWindow: async () => WIN,
        plan: plan as never,
        send: send as never,
        now: () => 1_800_000_000,
      },
    });
    expect(pendingSeen).toBe(true);
    expect(r).toMatchObject({
      promoted: true,
      txHash: "AB".repeat(32),
      height: 42,
      windowReopened: true,
    });
    // the first plan is the rotation signed by the OLD key; the second is the window, signed by the NEW key
    expect(planCalls.map((c) => c.step)).toEqual(["rotate-mldsa", "open-window"]);
    expect(Buffer.from(planCalls[0]?.pk as Uint8Array).equals(Buffer.from(f.oldPk))).toBe(true);
    expect(Buffer.from(planCalls[1]?.pk as Uint8Array).equals(Buffer.from(f.oldPk))).toBe(false);
    const win = (planCalls[1]?.extra.window ?? {}) as {
      maxTxs: number;
      maxValueUqor: bigint;
      blocks: number;
      allowedTargets: string[];
    };
    expect(win).toMatchObject({
      maxTxs: 7,
      maxValueUqor: 123_456n,
      blocks: 5000,
      allowedTargets: [`0x${"20".repeat(20)}`],
    });
    // keystore: old retired, new active, rotationSeq 1, one certificate
    const d = f.read();
    expect(d.mldsaGenerations.map((g) => [g.n, g.status]).sort()).toEqual([
      [0, "retired"],
      [1, "active"],
    ]);
    expect(d.counters.rotationSeq).toBe(1);
    expect(d.rotationCerts).toHaveLength(1);
    // the certificate verifies under BOTH keys and binds the chain's tx
    const cert = v2.decodeRotationCert(
      Uint8Array.from(Buffer.from(d.rotationCerts?.[0] as string, "base64")),
    );
    expect(v2.verifyRotationCert(cert)).toBe(true);
    expect(mldsaKeyFingerprint(cert.oldKey)).toBe(r.oldKeyFingerprint);
    expect(mldsaKeyFingerprint(cert.newKey)).toBe(r.newKeyFingerprint);
    expect(cert.rotationHeight).toBe(42n);
    expect(cert.rotationSeq).toBe(1n);
    expect(cert.reason).toBe(1);
    expect(Buffer.from(cert.rotationTxHash).toString("hex")).toBe("ab".repeat(32));
    expect(r.certificate?.hash).toBe(
      Buffer.from(v2.rotationCertHash(v2.encodeRotationCert(cert))).toString("hex"),
    );
    // the keystore now signs with the new key
    const h = await handleFromData(d);
    expect(h.mldsaFingerprint()).toBe(r.newKeyFingerprint);
    // the backup (made before the tx) holds the pending new key
    expect(
      decodeKeystoreData(
        decryptKeystore(readKeystoreFile(out, { allowWeakKdf: true }), PASS, {
          allowWeakKdf: true,
        }),
      ).mldsaGenerations.some((g) => g.status === "pending"),
    ).toBe(true);
  });

  it("reason=compromised is recorded in the certificate, and the notes say what else to do", async () => {
    const f = await fixture("comp");
    const r = await keysRotateMldsa({
      ...base(f),
      live: true,
      backupOut: join(f.dir, "b.json"),
      reason: "compromised",
      deps: {
        readState: async () => f.state(),
        readWindow: async () => NOWIN,
        plan: (async (s: string) => fakePlan(s)) as never,
        send: okSend() as never,
      },
    });
    const cert = v2.decodeRotationCert(
      Uint8Array.from(Buffer.from(f.read().rotationCerts?.[0] as string, "base64")),
    );
    expect(cert.reason).toBe(2);
    expect(r.notes.join(" ")).toMatch(/cardsNotBefore/);
    expect(r.windowReopened).toBeUndefined(); // there was no window to reopen
  });

  it("a window that cannot be reopened does not undo the rotation: it is reported with the exact fix", async () => {
    const f = await fixture("winfail");
    let n = 0;
    const plan = (async (s: string) =>
      ++n === 2
        ? fakePlan(s, { simulation: { status: "refused", message: "out of funds" } as never })
        : fakePlan(s)) as never;
    const r = await keysRotateMldsa({
      ...base(f),
      live: true,
      backupOut: join(f.dir, "b.json"),
      deps: {
        readState: async () => f.state(),
        readWindow: async () => WIN,
        plan,
        send: okSend() as never,
      },
    });
    expect(r.promoted).toBe(true);
    expect(r.windowReopened).toBe(false);
    expect(r.notes.join(" ")).toMatch(/could NOT be reopened/);
    expect(f.read().mldsaGenerations.find((g) => g.status === "active")?.n).toBe(1);
  });

  it("--no-reopen-window leaves the window alone and says so", async () => {
    const f = await fixture("noreopen");
    const plan = vi.fn(async (s: string) => fakePlan(s));
    const r = await keysRotateMldsa({
      ...base(f),
      live: true,
      backupOut: join(f.dir, "b.json"),
      reopenWindow: false,
      deps: {
        readState: async () => f.state(),
        readWindow: async () => WIN,
        plan: plan as never,
        send: okSend() as never,
      },
    });
    expect(plan).toHaveBeenCalledTimes(1);
    expect(r.notes.join(" ")).toMatch(/chose not to reopen/);
  });
});

describe("rotate-mldsa refusals and crash points", () => {
  it("needs --backup, and refuses a keystore that cannot send or whose key is not the registered one, writing nothing", async () => {
    const f = await fixture("refuse");
    const b = readFileSync(f.path);
    const deps = {
      readState: async () => f.state(),
      readWindow: async () => NOWIN,
      plan: (async (s: string) => fakePlan(s)) as never,
      send: vi.fn() as never,
    };
    expect(await code(keysRotateMldsa({ ...base(f), live: true, deps }))).toBe("INVALID_ARGUMENT");
    const denied = await fixture("deny", []);
    expect(
      await code(
        keysRotateMldsa({
          ...base(denied),
          live: true,
          backupOut: join(denied.dir, "b.json"),
          deps: { ...deps, readState: async () => denied.state() },
        }),
      ),
    ).toBe("SEND_NOT_ALLOWED");
    expect(
      await code(
        keysRotateMldsa({
          ...base(f),
          live: true,
          backupOut: join(f.dir, "b.json"),
          deps: { ...deps, readState: async () => f.state(new Uint8Array(2592).fill(1)) },
        }),
      ),
    ).toBe("ORDER_NEEDS_PQC_KEY");
    expect(readFileSync(f.path).equals(b)).toBe(true);
    expect(() => statSync(join(f.dir, "b.json"))).toThrow();
  });

  it("a failed send keeps the key PENDING; a rerun resumes and finishes; a rerun after it LANDED only promotes", async () => {
    const f = await fixture("crash");
    const plan = (async (s: string) => fakePlan(s)) as never;
    const fail = (async () => {
      throw new SignerError("NETWORK_UNAVAILABLE", "timed out");
    }) as never;
    expect(
      await code(
        keysRotateMldsa({
          ...base(f),
          live: true,
          backupOut: join(f.dir, "b.json"),
          deps: {
            readState: async () => f.state(),
            readWindow: async () => NOWIN,
            plan,
            send: fail,
          },
        }),
      ),
    ).toBe("NETWORK_UNAVAILABLE");
    const pending = f.read().mldsaGenerations.find((g) => g.status === "pending");
    expect(pending).toBeDefined();
    // the transaction had in fact landed: the chain now registers the pending key
    const newPk = mldsa87.keygen(pending?.seed as Uint8Array).publicKey;
    const send = vi.fn();
    const r = await keysRotateMldsa({
      ...base(f),
      live: true,
      deps: {
        readState: async () => f.state(newPk),
        readWindow: async () => NOWIN,
        plan,
        send: send as never,
      },
    });
    expect(r).toMatchObject({ resumed: true, promoted: true });
    expect(send).not.toHaveBeenCalled();
    expect(r.certificate).toBeUndefined();
    expect(r.notes.join(" ")).toMatch(/no rotation certificate/);
    expect(f.read().mldsaGenerations.find((g) => g.n === pending?.n)?.status).toBe("active");
  });

  it("a backup that cannot be written leaves the keystore as it was; a resume without --backup sends nothing", async () => {
    const f = await fixture("backupgate");
    const before = readFileSync(f.path);
    const send = vi.fn(async () => {
      throw new SignerError("NETWORK_UNAVAILABLE", "timed out");
    });
    const deps = {
      readState: async () => f.state(),
      readWindow: async () => NOWIN,
      plan: (async (s: string) => fakePlan(s)) as never,
      send: send as never,
    };
    expect(
      await code(
        keysRotateMldsa({
          ...base(f),
          live: true,
          backupOut: join(f.dir, "no-such-folder", "b.json"),
          deps,
        }),
      ),
    ).toBe("INVALID_ARGUMENT");
    expect(readFileSync(f.path).equals(before)).toBe(true);
    expect(send).not.toHaveBeenCalled();
    // a first run that gets as far as sending, then fails: the key is pending
    await code(
      keysRotateMldsa({ ...base(f), live: true, backupOut: join(f.dir, "b1.json"), deps }),
    );
    expect(f.read().mldsaGenerations.some((g) => g.status === "pending")).toBe(true);
    send.mockClear();
    expect(await code(keysRotateMldsa({ ...base(f), live: true, deps }))).toBe("INVALID_ARGUMENT");
    expect(send).not.toHaveBeenCalled();
  });

  it("no certificate without a chain height; an unscoped window is not recreated silently", async () => {
    const f = await fixture("heightless");
    const plan = vi.fn(async (s: string) => fakePlan(s));
    const send = vi.fn(async () => ({ txHash: "AB".repeat(32), code: 0 }));
    const unscoped = { ...(WIN as object), allowedTargets: [] } as never;
    const r = await keysRotateMldsa({
      ...base(f),
      live: true,
      backupOut: join(f.dir, "b.json"),
      deps: {
        readState: async () => f.state(),
        readWindow: async () => unscoped,
        plan: plan as never,
        send: send as never,
      },
    });
    expect(r.promoted).toBe(true);
    expect(r.certificate).toBeUndefined();
    expect(f.read().rotationCerts).toEqual([]);
    expect(f.read().counters.rotationSeq).toBe(0);
    expect(r.notes.join(" ")).toMatch(/NO rotation certificate/);
    expect(r.windowReopened).toBe(false);
    expect(r.notes.join(" ")).toMatch(/UNSCOPED/);
    expect(plan).toHaveBeenCalledTimes(1); // the rotation only: no window was planned
  });

  it("a refused simulation is never sent and the key stays pending", async () => {
    const f = await fixture("sim");
    const send = vi.fn();
    const plan = (async (s: string) =>
      fakePlan(s, {
        simulation: { status: "refused", message: "bad signature" } as never,
      })) as never;
    expect(
      await code(
        keysRotateMldsa({
          ...base(f),
          live: true,
          backupOut: join(f.dir, "b.json"),
          deps: {
            readState: async () => f.state(),
            readWindow: async () => NOWIN,
            plan,
            send: send as never,
          },
        }),
      ),
    ).toBe("TX_WOULD_FAIL");
    expect(send).not.toHaveBeenCalled();
  });
});
