import { existsSync } from "node:fs";
import {
  assertSendAllowed,
  hasEnvMnemonic,
  profileOrRefuse,
  readMnemonic,
  readSigningMnemonic,
  SignerError,
} from "./config.js";
import type { Identity } from "./keys.js";
import { deriveIdentity } from "./keys.js";
import { defaultKeystorePath } from "./keystore/file.js";
import { handleFromData, type KeyHandle, legacyKeystoreData } from "./keystore/handle.js";
import { keystoreSource, type PassphraseReader, ttyPassphrase } from "./keystore/sources.js";
import { assertLivePersona } from "./personas.js";
import { registerSecret } from "./redact.js";

/**
 * WHERE a command gets its keys (SPEC-KEYS §2.1), in one place:
 *   1. QORE_MNEMONIC in the environment: tests and the demo (env-file personas). A live send still has to be one of the
 *      demo personas (the interim allow-list), exactly as before.
 *   2. otherwise the encrypted keystore (`keys init`): the passphrase is typed at a terminal; a live send needs the
 *      keystore to allow sending on this network (`keys allow-send`), not a persona.
 * Neither: a message that says how to get one.
 */
export interface LoadDeps {
  env?: NodeJS.ProcessEnv;
  passphrase?: PassphraseReader;
  /** tests only */
  allowWeakKdf?: boolean;
  personaDir?: string;
}

export async function loadIdentity(live: boolean, deps: LoadDeps = {}): Promise<Identity> {
  const env = deps.env ?? process.env;
  if (hasEnvMnemonic(env)) {
    if (live) assertSendAllowed(env);
    const id = await deriveIdentity(live ? readSigningMnemonic(true, env) : readMnemonic(env));
    if (live && deps.personaDir !== undefined) assertLivePersona(id.address, deps.personaDir);
    return id;
  }
  const path = env.LIRO_KEYSTORE || defaultKeystorePath(env);
  if (!existsSync(path)) {
    throw new SignerError(
      "NO_MNEMONIC",
      `no keys: there is no keystore at ${path}. Create one with keys init (or, for tests and the demo, set QORE_MNEMONIC and LIRO_ALLOW_ENV_KEYS=1).`,
    );
  }
  if (live) assertSendAllowed(env);
  const reader = deps.passphrase ?? ttyPassphrase;
  const handle = await keystoreSource({
    path,
    passphrase: async () => {
      const p = await reader("Keystore passphrase: ");
      registerSecret(p); // never printed, even inside an error message
      return p;
    },
    ...(deps.allowWeakKdf ? { allowWeakKdf: true } : {}),
  }).unlock();
  if (live) {
    const network = profileOrRefuse(env).id;
    if (!handle.canSendOn(network)) {
      handle.lock();
      throw new SignerError(
        "SEND_NOT_ALLOWED",
        `this keystore may not send on ${network}: run keys allow-send ${network}`,
      );
    }
  }
  return handle.identity();
}

/**
 * Like `loadIdentity`, but returns the key HANDLE (what the contract-call helpers take): same gates, nothing looser. A live
 * run from the environment needs a send-capable mnemonic that is a persona of this machine; a keystore must allow
 * sending on the network. A dry run may use any account (and the handle it gets cannot send).
 */
export async function loadHandle(live: boolean, deps: LoadDeps = {}): Promise<KeyHandle> {
  const env = deps.env ?? process.env;
  if (hasEnvMnemonic(env)) {
    if (live) assertSendAllowed(env);
    const mnemonic = live ? readSigningMnemonic(true, env) : readMnemonic(env);
    const network = profileOrRefuse(env).id;
    const handle = await handleFromData(
      await legacyKeystoreData({ mnemonic, network, sendNetworks: live ? [network] : [] }),
      "env",
    );
    if (live && deps.personaDir !== undefined) {
      try {
        assertLivePersona(handle.address, deps.personaDir);
      } catch (err) {
        handle.lock();
        throw err;
      }
    }
    return handle;
  }
  const path = env.LIRO_KEYSTORE || defaultKeystorePath(env);
  if (!existsSync(path)) {
    throw new SignerError(
      "NO_MNEMONIC",
      `no keys: there is no keystore at ${path}. Create one with keys init (or, for tests and the demo, set QORE_MNEMONIC).`,
    );
  }
  if (live) assertSendAllowed(env);
  const reader = deps.passphrase ?? ttyPassphrase;
  const handle = await keystoreSource({
    path,
    passphrase: async () => {
      const p = await reader("Keystore passphrase: ");
      registerSecret(p);
      return p;
    },
    ...(deps.allowWeakKdf ? { allowWeakKdf: true } : {}),
  }).unlock();
  if (live) {
    const network = profileOrRefuse(env).id;
    if (!handle.canSendOn(network)) {
      handle.lock();
      throw new SignerError(
        "SEND_NOT_ALLOWED",
        `this keystore may not send on ${network}: run keys allow-send ${network}`,
      );
    }
  }
  return handle;
}
