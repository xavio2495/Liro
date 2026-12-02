import { randomBytes } from "node:crypto";
import { mldsaKeyFingerprint, v2 } from "@liro/envelope";
import { mldsa87 } from "@qorechain/pqc";
import { AlgorithmDilithium5, rotationSignBytes } from "@qorechain/sdk";
import { type ChainState, readChainState } from "./chain.js";
import { assertSendAllowed, type Network, SignerError } from "./config.js";
import {
  assertStepAllowed,
  type BroadcastResult,
  broadcast,
  buildPlan,
  type TxPlan,
  type WindowOpts,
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
import { handleFromData } from "./keystore/handle.js";
import { type EvmWindow, readEvmWindow } from "./window.js";

/**
 * `keys rotate-mldsa` (SPEC-KEYS §5.1): replace the account's ML-DSA key on chain with a new random one
 * (MsgRotatePQCKey: the OLD key signs the transaction and both keys sign the rotation text). Same crash-safe shape as
 * the KEM rotation (pending first, backup first, promote only after the chain accepted it, resume), plus the two things
 * that are specific to this key:
 *  - the chain DELETES the account's EVM window when the key rotates (measured: found:false afterwards), so the runbook
 *    reads the window first and, after the rotation, opens an equivalent one signed with the NEW key;
 *  - it issues a rotation certificate signed by BOTH keys (so documents signed with the old key stay verifiable), keeps
 *    it in the keystore and prints it.
 * A dry run writes and sends nothing.
 */
export interface RotateMldsaDeps {
  readState?: (net: Network, address: string) => Promise<ChainState>;
  readWindow?: (
    net: Network,
    address: string,
  ) => Promise<
    Pick<
      EvmWindow,
      "found" | "live" | "allowedTargets" | "remainingTxs" | "remainingValue" | "remainingBlocks"
    >
  >;
  plan?: typeof buildPlan;
  send?: (
    plan: TxPlan,
    id: Parameters<typeof broadcast>[1],
    net: Network,
  ) => Promise<BroadcastResult>;
  now?: () => number;
}

export interface RotateMldsaOptions extends KeysOptions {
  net: Network;
  live: boolean;
  backupOut?: string;
  /** "compromised" marks the old key as untrusted from the rotation onwards (verifiers reject its later anchors) */
  reason?: "normal" | "compromised";
  /** open an equivalent EVM window afterwards when one was live (default true) */
  reopenWindow?: boolean;
  /** recreate a window that had no target list (any target, contract creation included); default: refuse and say so */
  reopenUnscoped?: boolean;
  deps?: RotateMldsaDeps;
}

export interface RotateMldsaResult {
  dryRun: boolean;
  resumed: boolean;
  oldKeyFingerprint: string;
  newKeyFingerprint: string;
  fee?: TxPlan["fee"];
  txHash?: string;
  height?: number;
  promoted: boolean;
  certificate?: { base64: string; hash: string; reason: "normal" | "compromised" };
  windowReopened?: boolean;
  backup?: { out: string; sha256: string };
  notes: string[];
}

const hexBytes = (h: string): Uint8Array =>
  Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));

const clone = (d: KeystoreData): KeystoreData => ({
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
  rotationCerts: [...(d.rotationCerts ?? [])],
  sendNetworks: [...d.sendNetworks],
});

export async function keysRotateMldsa(o: RotateMldsaOptions): Promise<RotateMldsaResult> {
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
  const reason = o.reason ?? "normal";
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
    const readWindow = o.deps?.readWindow ?? ((net, address) => readEvmWindow(net, address));
    const plan = o.deps?.plan ?? buildPlan;
    const send = o.deps?.send ?? broadcast;
    const now = o.deps?.now ?? (() => Math.floor(Date.now() / 1000));
    const state = await readState(o.net, data.address);
    const active = data.mldsaGenerations.find((g) => g.status === "active");
    if (!active)
      throw new SignerError("KEYSTORE_CORRUPT", "the keystore has no active ML-DSA generation");
    const notes: string[] = [];

    let pending = data.mldsaGenerations.find((g) => g.status === "pending");
    let resumed = false;
    let seed: Uint8Array;
    if (pending?.seed) {
      resumed = true;
      seed = pending.seed;
      const pk = mldsa87.keygen(seed).publicKey;
      if (
        state.pqc.registered &&
        state.pqc.publicKey &&
        Buffer.from(state.pqc.publicKey).equals(Buffer.from(pk))
      ) {
        if (!o.live) {
          return {
            dryRun: true,
            resumed,
            oldKeyFingerprint: active.keyFingerprint,
            newKeyFingerprint: pending.keyFingerprint,
            promoted: false,
            notes: [
              "the chain already registers the pending key: a live run would only promote it",
            ],
          };
        }
        promote(data, pending.n);
        data.counters.rotationSeq += 1;
        save();
        return {
          dryRun: false,
          resumed,
          oldKeyFingerprint: active.keyFingerprint,
          newKeyFingerprint: pending.keyFingerprint,
          promoted: true,
          notes: [
            "the chain already registered this key (a previous run was interrupted): promoted it, nothing sent",
            "no rotation certificate was issued: the transaction hash and height of the interrupted run are unknown, so until one exists readers cannot link your old key to the new one: keep the rotation transaction hash from the chain's history. The chain deleted your EVM window when the key rotated: run open-window before sending anything else.",
          ],
        };
      }
      notes.push("resuming a rotation that was started earlier: the new key was still pending");
    } else {
      seed = new Uint8Array(randomBytes(32));
    }
    const newKp = mldsa87.keygen(seed);
    const newFp = mldsaKeyFingerprint(newKp.publicKey);

    // the window is deleted by the rotation: remember its shape to rebuild it
    const w = await readWindow(o.net, data.address);
    const hadWindow = w.found && w.live;
    if (hadWindow) {
      notes.push(
        `the chain deletes your EVM window when the key rotates: ${w.remainingTxs} transaction(s) and ${w.remainingValue} uqor of window value are lost and will be re-created in a new window afterwards`,
      );
    }

    const sign = (oldSk: Uint8Array, oldPk: Uint8Array) => {
      const text = new TextEncoder().encode(
        rotationSignBytes(o.net.chainId, AlgorithmDilithium5, data.address, oldPk, newKp.publicKey),
      );
      return {
        newPublicKey: newKp.publicKey,
        oldSignature: mldsa87.sign(oldSk, text, { hedged: true }),
        newSignature: mldsa87.sign(newKp.secretKey, text, { hedged: true }),
      };
    };

    let backup: { out: string; sha256: string } | undefined;
    if (!pending) {
      const probe = await handleFromData(clone(data), "keystore");
      try {
        const pid = probe.identity();
        assertStepAllowed("rotate-mldsa", state, pid);
        if (!o.live) {
          const p = await plan("rotate-mldsa", pid, o.net, state, safeFetch, {
            rotation: sign(pid.pqc.secretKey, pid.pqc.publicKey),
          });
          return {
            dryRun: true,
            resumed: false,
            oldKeyFingerprint: active.keyFingerprint,
            newKeyFingerprint: newFp,
            fee: p.fee,
            promoted: false,
            notes: [
              ...notes,
              "nothing was written or sent: this is a dry run; add --broadcast to rotate",
            ],
          };
        }
      } finally {
        probe.lock();
      }
      if (!o.backupOut) {
        throw new SignerError(
          "INVALID_ARGUMENT",
          "a rotation needs --backup <file>: the new key exists nowhere else, so a verified encrypted backup is made BEFORE anything is sent",
        );
      }
      const n = Math.max(...data.mldsaGenerations.map((g) => g.n)) + 1;
      pending = { n, seed, keyFingerprint: newFp, status: "pending", createdAt: now() };
      data.mldsaGenerations.push(pending);
      // the backup that holds the new key is on disk and verified BEFORE the keystore changes: a backup that cannot
      // be written leaves the keystore exactly as it was
      backup = backupNow(o.backupOut);
      save();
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

    const handle = await handleFromData(clone(data), "keystore");
    const oldId = handle.identity();
    const oldPk = new Uint8Array(oldId.pqc.publicKey);
    const oldSk = new Uint8Array(oldId.pqc.secretKey);
    assertStepAllowed("rotate-mldsa", state, oldId);
    const p = await plan("rotate-mldsa", oldId, o.net, state, safeFetch, {
      rotation: sign(oldSk, oldPk),
    });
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
        oldKeyFingerprint: active.keyFingerprint,
        newKeyFingerprint: newFp,
        fee: p.fee,
        promoted: false,
        notes,
      };
    }
    let res: BroadcastResult;
    try {
      res = await send(p, oldId, o.net);
    } catch (err) {
      handle.lock();
      throw new SignerError(
        err instanceof SignerError ? err.code : "TX_FAILED",
        `${err instanceof Error ? err.message : String(err)} The new key stays PENDING: run keys rotate-mldsa again to resume.`,
      );
    }
    handle.lock();

    promote(data, pending.n);
    // A certificate names the chain's own record of the rotation (its transaction and block height); a reader confirms
    // it against the chain. With no height the certificate could only ever be a claim, so none is issued.
    let certBytes: Uint8Array | undefined;
    if (res.height !== undefined && res.height > 0) {
      data.counters.rotationSeq += 1;
      const txHash = res.txHash.toLowerCase().replace(/^0x/, "");
      const cert = v2.signRotationCert(oldSk, newKp.secretKey, {
        account: data.address,
        oldKeyFp: hexBytes(mldsaKeyFingerprint(oldPk)),
        oldKey: oldPk,
        newKeyFp: hexBytes(newFp),
        newKey: newKp.publicKey,
        effectiveTime: BigInt(now()),
        reason:
          reason === "compromised" ? v2.ROTATION_REASON.compromised : v2.ROTATION_REASON.normal,
        rotationSeq: BigInt(data.counters.rotationSeq),
        rotationTxHash: hexBytes(txHash.padStart(64, "0")),
        rotationHeight: BigInt(res.height),
      });
      certBytes = v2.encodeRotationCert(cert);
      data.rotationCerts = [
        ...(data.rotationCerts ?? []),
        Buffer.from(certBytes).toString("base64"),
      ];
    } else {
      notes.push(
        `the chain did not report the height of the rotation, so NO rotation certificate was issued: until one exists readers cannot link your old key to the new one. Keep the transaction hash ${res.txHash} and the rotation block height from the chain's history`,
      );
    }
    save();
    oldSk.fill(0);

    let windowReopened: boolean | undefined;
    if (
      hadWindow &&
      o.reopenWindow !== false &&
      w.allowedTargets.length === 0 &&
      !o.reopenUnscoped
    ) {
      // an UNSCOPED window (any target, contract creation included) is the widest kind: never recreated silently
      windowReopened = false;
      notes.push(
        "your window was UNSCOPED (it allowed any target, contract creation included), so it was NOT reopened automatically: run open-window with the targets you actually need, or rerun with --reopen-unscoped to recreate it as it was",
      );
    } else if (hadWindow && o.reopenWindow !== false) {
      try {
        const nh = await handleFromData(clone(data), "keystore");
        const newId = nh.identity();
        const state2 = await readState(o.net, data.address);
        const opts: WindowOpts = {
          blocks: Math.max(1, Math.min(17_280, Number(w.remainingBlocks))),
          maxTxs: Math.max(1, Math.min(1_000, Number(w.remainingTxs))),
          maxValueUqor: w.remainingValue > 0n ? w.remainingValue : 1n, // a window needs at least 1
          allowedTargets: [...w.allowedTargets],
        };
        const wp = await plan("open-window", newId, o.net, state2, safeFetch, { window: opts });
        if (wp.simulation.status === "refused")
          throw new SignerError("TX_WOULD_FAIL", wp.simulation.message);
        await send(wp, newId, o.net);
        nh.lock();
        windowReopened = true;
        notes.push("an equivalent EVM window was opened with the new key");
        if (w.remainingValue <= 0n) {
          notes.push(
            "the old window had no value left; the new one allows 1 uqor, the smallest a window can carry",
          );
        }
      } catch (err) {
        windowReopened = false;
        notes.push(
          `the window could NOT be reopened (${err instanceof Error ? err.message : String(err)}): run open-window with the new key before sending anything else`,
        );
      }
    } else if (hadWindow) {
      notes.push(
        "you chose not to reopen the window: run open-window with the new key before sending anything else",
      );
    }
    if (reason === "compromised") {
      notes.push(
        "reason=compromised: every earlier anchor signed with the old key is now shown with a warning, and later ones are rejected; also raise the cards watermark (cardsNotBefore) and re-epoch the rooms where this account is an uploader",
      );
    }
    notes.push(
      "your backup holds the new key as pending and still opens everything; make a fresh one now with keys backup",
    );
    return {
      dryRun: false,
      resumed,
      oldKeyFingerprint: active.keyFingerprint,
      newKeyFingerprint: newFp,
      fee: p.fee,
      txHash: res.txHash,
      ...(res.height !== undefined ? { height: res.height } : {}),
      promoted: true,
      ...(certBytes
        ? {
            certificate: {
              base64: Buffer.from(certBytes).toString("base64"),
              hash: Buffer.from(v2.rotationCertHash(certBytes)).toString("hex"),
              reason,
            },
          }
        : {}),
      ...(windowReopened !== undefined ? { windowReopened } : {}),
      ...(backup ? { backup } : {}),
      notes,
    };
  } finally {
    zeroiseKeystoreData(data);
  }
}

function promote(data: KeystoreData, n: number): void {
  for (const g of data.mldsaGenerations) {
    if (g.status === "active") g.status = "retired";
    if (g.n === n) g.status = "active";
  }
}
