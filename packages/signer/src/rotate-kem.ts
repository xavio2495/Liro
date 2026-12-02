import { randomBytes } from "node:crypto";
import { sealKeysFromSeed } from "@qorechain/qoreseal";
import { type ChainState, readChainState } from "./chain.js";
import { assertSendAllowed, type Network, SignerError } from "./config.js";
import {
  assertStepAllowed,
  type BroadcastResult,
  broadcast,
  buildPlan,
  type TxPlan,
} from "./flow.js";
import { safeFetch } from "./http.js";
import { type KeysOptions, writeVerifiedBackup } from "./keys-cmd.js";
import { decryptKeystore, encryptKeystore } from "./keystore/crypto.js";
import {
  decodeKeystoreData,
  encodeKeystoreData,
  type KeystoreData,
  zeroiseKeystoreData,
} from "./keystore/data.js";
import { defaultKeystorePath, readKeystoreFile, writeKeystoreFile } from "./keystore/file.js";
import { handleFromData, kemKeyId } from "./keystore/handle.js";

/**
 * `keys rotate-kem --fresh` (SPEC-KEYS §4): a new RANDOM seal generation, registered on chain by replacing the KEM key
 * (the chain keeps one KEM key per account and a replacement resets its height). A small state machine, so a crash
 * never leaves the account unable to open its documents:
 *   1. the new generation is written to the keystore as PENDING before anything touches the chain;
 *   2. a verified encrypted backup is required BEFORE the transaction (the new seed exists nowhere else);
 *   3. the transaction is simulated, then sent;
 *   4. only after the chain accepted it does the generation become ACTIVE and the old one RETIRED (still opens old docs).
 * Run it again after a crash and it RESUMES: if the chain already publishes the pending key it just promotes it.
 * A dry run (no --broadcast) writes nothing at all.
 */
export interface RotateKemDeps {
  readState?: (net: Network, address: string) => Promise<ChainState>;
  plan?: typeof buildPlan;
  send?: (
    plan: TxPlan,
    id: Parameters<typeof broadcast>[1],
    net: Network,
  ) => Promise<BroadcastResult>;
}

export interface RotateKemOptions extends KeysOptions {
  net: Network;
  live: boolean;
  /** where the verified encrypted backup goes; REQUIRED for a live rotation that creates a new generation */
  backupOut?: string;
  deps?: RotateKemDeps;
}

export interface RotateKemResult {
  dryRun: boolean;
  resumed: boolean;
  oldKemKeyId: string;
  newKemKeyId: string;
  fee?: TxPlan["fee"];
  txHash?: string;
  height?: number;
  promoted: boolean;
  backup?: { out: string; sha256: string };
  notes: string[];
}

export async function keysRotateKem(o: RotateKemOptions): Promise<RotateKemResult> {
  const path = o.path ?? defaultKeystorePath();
  const weak = o.allowWeakKdf ?? false;
  const file = readKeystoreFile(path, { allowWeakKdf: weak });
  const pass = await o.io.passphrase("Keystore passphrase: ");
  const plain = decryptKeystore(file, pass, { allowWeakKdf: weak });
  const data = decodeKeystoreData(plain);
  plain.fill(0);
  const seal = () =>
    encryptKeystore(encodeKeystoreData(data), pass, file.network, file.address, {
      kdf: { alg: "argon2id", m: file.kdf.m, t: file.kdf.t, p: file.kdf.p },
      ...(weak ? { allowWeakKdf: true } : {}),
    });
  const save = () => writeKeystoreFile(path, seal(), { overwrite: true });
  /** the backup of what is in memory NOW (the pending key included), verified, before anything depends on it */
  const backupNow = (out: string) => ({
    out,
    sha256: writeVerifiedBackup(seal(), out, pass, weak),
  });
  try {
    if (o.live) {
      assertSendAllowed();
      if (!data.sendNetworks.includes(data.network)) {
        throw new SignerError(
          "SEND_NOT_ALLOWED",
          `this keystore may not send on ${data.network}: run keys allow-send ${data.network}`,
        );
      }
    }
    const readState = o.deps?.readState ?? readChainState;
    const plan = o.deps?.plan ?? buildPlan;
    const send = o.deps?.send ?? broadcast;
    const state = await readState(o.net, data.address);
    const active = data.sealGenerations.find((g) => g.status === "active");
    if (!active)
      throw new SignerError("KEYSTORE_CORRUPT", "the keystore has no active seal generation");
    const notes: string[] = [];

    let pending = data.sealGenerations.find((g) => g.status === "pending");
    let resumed = false;
    let seed: Uint8Array;
    if (pending?.seed) {
      resumed = true;
      seed = pending.seed;
      const keys = sealKeysFromSeed(seed);
      // the transaction may have landed before the crash: then there is nothing to send, only to promote
      if (
        state.kem.registered &&
        state.kem.publicKey &&
        Buffer.from(state.kem.publicKey).equals(Buffer.from(keys.mlkemPublicKey))
      ) {
        if (!o.live) {
          return {
            dryRun: true,
            resumed,
            oldKemKeyId: active.kemKeyId,
            newKemKeyId: pending.kemKeyId,
            promoted: false,
            notes: [
              "the chain already publishes the pending key: a live run would only promote it",
            ],
          };
        }
        promote(data, pending.n);
        save();
        return {
          dryRun: false,
          resumed,
          oldKemKeyId: active.kemKeyId,
          newKemKeyId: pending.kemKeyId,
          promoted: true,
          notes: [
            "the chain already published this key (a previous run was interrupted): promoted it, nothing sent",
          ],
        };
      }
      notes.push("resuming a rotation that was started earlier: the new key was still pending");
    } else {
      seed = new Uint8Array(randomBytes(32));
    }
    const keys = sealKeysFromSeed(seed);
    const newId = kemKeyId(keys.mlkemPublicKey);

    let backup: { out: string; sha256: string } | undefined;
    if (!pending) {
      if (!o.live) {
        // a dry run shows what WOULD be sent and writes nothing: the seed is a throwaway
        const handle = await handleFromData(structuredCloneData(data), "keystore");
        const id = { ...handle.identity(), seal: keys };
        assertStepAllowed("rotate-kem", state, id);
        const p = await plan("rotate-kem", id, o.net, state, safeFetch, {});
        handle.lock();
        zeroiseKeystoreData(data);
        return {
          dryRun: true,
          resumed: false,
          oldKemKeyId: active.kemKeyId,
          newKemKeyId: newId,
          fee: p.fee,
          promoted: false,
          notes: ["nothing was written or sent: this is a dry run; add --broadcast to rotate"],
        };
      }
      if (!o.backupOut) {
        throw new SignerError(
          "INVALID_ARGUMENT",
          "a rotation needs --backup <file>: the new key exists nowhere else, so a verified encrypted backup is made BEFORE anything is sent",
        );
      }
      // refuse BEFORE writing anything if this keystore cannot sign for the account (e.g. its ML-DSA key was rotated away)
      const probe = await handleFromData(structuredCloneData(data), "keystore");
      try {
        assertStepAllowed("rotate-kem", state, { ...probe.identity(), seal: keys });
      } finally {
        probe.lock();
      }
      const n = Math.max(...data.sealGenerations.map((g) => g.n)) + 1;
      pending = {
        n,
        seed,
        kemKeyId: newId,
        status: "pending",
        createdAt: Math.floor(Date.now() / 1000),
      };
      data.sealGenerations.push(pending);
      // the backup that holds the new key is on disk and verified BEFORE the keystore changes: a backup that cannot
      // be written leaves the keystore exactly as it was
      backup = backupNow(o.backupOut);
      save(); // recorded BEFORE the chain is touched
    } else if (o.live) {
      // a resume sends too, so it needs a verified backup of the keystore as it is now, every time
      if (!o.backupOut) {
        throw new SignerError(
          "INVALID_ARGUMENT",
          "this rotation was started earlier and is still pending: run it again with --backup <file> (a new file). The new key exists only in the keystore, so a verified backup is made before anything is sent",
        );
      }
      backup = backupNow(o.backupOut);
    }

    // a COPY: locking the handle wipes what it was given, and `data` is still needed to save the promoted keystore
    const handle = await handleFromData(structuredCloneData(data), "keystore");
    const id = { ...handle.identity(), seal: keys };
    assertStepAllowed("rotate-kem", state, id);
    const p = await plan("rotate-kem", id, o.net, state, safeFetch, {});
    if (p.simulation.status === "refused") {
      handle.lock();
      throw new SignerError(
        "TX_WOULD_FAIL",
        `${p.simulation.message}. Nothing was sent; the new key stays pending.`,
      );
    }
    if (!o.live) {
      handle.lock();
      return {
        dryRun: true,
        resumed,
        oldKemKeyId: active.kemKeyId,
        newKemKeyId: newId,
        fee: p.fee,
        promoted: false,
        notes,
      };
    }
    let res: BroadcastResult;
    try {
      res = await send(p, id, o.net);
    } catch (err) {
      handle.lock();
      throw new SignerError(
        err instanceof SignerError ? err.code : "TX_FAILED",
        `${err instanceof Error ? err.message : String(err)} The new key stays PENDING: run keys rotate-kem again to resume.`,
      );
    }
    handle.lock();
    promote(data, pending.n);
    save();
    notes.push(
      "your backup holds the new key as pending and still opens everything; make a fresh one now with keys backup",
    );
    return {
      dryRun: false,
      resumed,
      oldKemKeyId: active.kemKeyId,
      newKemKeyId: newId,
      fee: p.fee,
      txHash: res.txHash,
      ...(res.height !== undefined ? { height: res.height } : {}),
      promoted: true,
      ...(backup ? { backup } : {}),
      notes,
    };
  } finally {
    zeroiseKeystoreData(data);
  }
}

function promote(data: KeystoreData, n: number): void {
  for (const g of data.sealGenerations) {
    if (g.status === "active") g.status = "retired";
    if (g.n === n) g.status = "active";
  }
}

/** A deep copy whose secret bytes can be wiped without touching the original. */
function structuredCloneData(d: KeystoreData): KeystoreData {
  return {
    ...d,
    mnemonic: new Uint8Array(d.mnemonic),
    sealGenerations: d.sealGenerations.map((g) => ({
      ...g,
      seed: g.seed ? new Uint8Array(g.seed) : null,
    })),
    mldsaGenerations: d.mldsaGenerations.map((g) => ({
      ...g,
      seed: g.seed ? new Uint8Array(g.seed) : null,
    })),
    counters: { ...d.counters },
    sendNetworks: [...d.sendNetworks],
  };
}
