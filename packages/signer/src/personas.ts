import { mkdirSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { SignerError } from "./config.js";
import { readBounded } from "./files.js";

/**
 * `send` can only ever pay these three demo personas. A typo in --to cannot move funds to an
 * address that is not ours. (The owner funds them from its faucet balance; testnet QOR only.)
 */
export const SEND_ALLOWLIST: Readonly<Record<string, string>> = Object.freeze({
  alice: "qor1lgwn74jvwlqymec04gk2myzqmyl989fz84zx94",
  bob: "qor1z87d39cs9eqqh5mkrgw9y0g2a4tcudjx69f5fk",
  outsider: "qor16w5p2cngfumcra2d7yrgzc6960l5ewrz47z3jl",
  // dev-tester's own testnet persona (made with init-persona), funded for the chain-fact probes
  devtest: "qor1g4rwy79jnqh7wt5sfskt4kdqxgx52ssaf6cllw",
  // the account that deploys the V2 contracts on diana (made with init-persona, funded by the owner for that one job)
  deployer: "qor14nmulrthfhgzslrk49z2v6wyf7yny8tl5mthwu",
});

/** 20 QOR per tx. */
export const MAX_SEND_UQOR = 20_000_000n;

export interface SendOpts {
  to: string;
  amountUqor: bigint;
  persona: string;
}

export function parseSend(from: string, to: string, amount: string): SendOpts {
  const persona = Object.entries(SEND_ALLOWLIST).find(([, addr]) => addr === to)?.[0];
  if (!persona) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `--to ${to} is not on the send allowlist (${Object.keys(SEND_ALLOWLIST).join(", ")})`,
    );
  }
  if (to === from) throw new SignerError("INVALID_ARGUMENT", "cannot send to yourself");
  if (!/^[1-9]\d*$/.test(amount)) {
    throw new SignerError("INVALID_ARGUMENT", "--amount-uqor must be a positive integer");
  }
  const amountUqor = BigInt(amount);
  if (amountUqor > MAX_SEND_UQOR) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      `--amount-uqor ${amount} is above the cap of ${MAX_SEND_UQOR} uqor (20 QOR) per tx`,
    );
  }
  return { to, amountUqor, persona };
}

/**
 * INTERIM allow-list for sending (until the keys-and-custody design replaces env-file mnemonics): a live broadcast is
 * only signed by an account that is one of the four demo personas or was made by `init-persona` on this machine.
 * Any other mnemonic (a published test vector, a key someone pasted, a typo that happens to be valid) can still do
 * every dry run and every read, but nothing is sent with it. The registry holds addresses only, never a mnemonic.
 */
export const DEMO_PERSONAS: Readonly<Record<string, string>> = Object.freeze({
  owner: "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt",
  alice: "qor1lgwn74jvwlqymec04gk2myzqmyl989fz84zx94",
  bob: "qor1z87d39cs9eqqh5mkrgw9y0g2a4tcudjx69f5fk",
  outsider: "qor16w5p2cngfumcra2d7yrgzc6960l5ewrz47z3jl",
});

/**
 * The local registry is a directory with ONE FILE PER PERSONA (`.personas/<name>`, holding the address). Concurrent
 * init-persona runs write different files, so there is no shared file to race on (a single registry file lost entries
 * when twelve ran at once). Each file is written through a temporary name and a rename, so a reader never sees a
 * half-written one.
 */
export const LOCAL_PERSONAS_DIR = ".personas";
const NAME_RE = /^[a-z0-9-]{1,32}$/;
const ADDRESS_RE = /^qor1[a-z0-9]{38}$/;

function readLocal(dir: string): Record<string, string> {
  const reg = join(dir, LOCAL_PERSONAS_DIR);
  const out: Record<string, string> = {};
  let names: string[];
  try {
    names = readdirSync(reg);
  } catch {
    return out; // no registry yet: only the demo personas
  }
  for (const name of names) {
    if (!NAME_RE.test(name)) continue; // temporary files and anything else are ignored
    try {
      const address = readBounded(join(reg, name), 4096, "persona entry").toString("utf8").trim();
      if (ADDRESS_RE.test(address)) out[name] = address;
    } catch {
      // an unreadable entry allows nothing: the demo personas still work
    }
  }
  return out;
}

/** Remember a persona made by init-persona (address only, never a mnemonic). */
export function registerLocalPersona(dir: string, name: string, address: string): void {
  if (!NAME_RE.test(name) || !ADDRESS_RE.test(address)) {
    throw new SignerError("INVALID_ARGUMENT", "persona name or address is malformed");
  }
  const reg = join(dir, LOCAL_PERSONAS_DIR);
  try {
    mkdirSync(reg, { mode: 0o700 });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
  }
  const file = join(reg, name);
  const tmp = join(reg, `.${name}.${process.pid}.tmp`);
  writeFileSync(tmp, `${address}\n`, { mode: 0o600, flag: "wx" });
  renameSync(tmp, file);
}

/** The persona name for an address, or undefined. */
export function personaFor(address: string, dir: string): string | undefined {
  const all = { ...readLocal(dir), ...DEMO_PERSONAS };
  return Object.entries(all).find(([, a]) => a === address)?.[0];
}

export function assertLivePersona(address: string, dir: string): string {
  const name = personaFor(address, dir);
  if (!name) {
    throw new SignerError(
      "NOT_A_PERSONA",
      `${address} is not a persona of this machine (owner, alice, bob, outsider, or one made by init-persona): nothing is sent from it. Dry runs and reads work with any account.`,
    );
  }
  return name;
}
