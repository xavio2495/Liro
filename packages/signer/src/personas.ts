import { existsSync, renameSync, writeFileSync } from "node:fs";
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

export const LOCAL_PERSONAS_FILE = ".personas.json";

function readLocal(dir: string): Record<string, string> {
  const file = join(dir, LOCAL_PERSONAS_FILE);
  if (!existsSync(file)) return {};
  try {
    const j = JSON.parse(
      readBounded(file, 1024 * 1024, "persona registry").toString("utf8"),
    ) as unknown;
    if (j && typeof j === "object" && !Array.isArray(j)) {
      return Object.fromEntries(
        Object.entries(j).filter(([, v]) => typeof v === "string" && /^qor1[a-z0-9]{38}$/.test(v)),
      ) as Record<string, string>;
    }
  } catch {
    // an unreadable registry allows nothing extra: the demo personas still work
  }
  return {};
}

/**
 * Remember a persona made by init-persona (address only). The registry is rewritten through a temporary file and a
 * rename, so a crash never leaves it half-written, and the entry is checked after the write: if another init-persona
 * replaced the file in between (a lost update), the write is repeated with the other entry merged in.
 */
export function registerLocalPersona(dir: string, name: string, address: string): void {
  const file = join(dir, LOCAL_PERSONAS_FILE);
  for (let attempt = 0; attempt < 5; attempt++) {
    const all = { ...readLocal(dir), [name]: address };
    const tmp = `${file}.${process.pid}.${attempt}.tmp`;
    writeFileSync(tmp, `${JSON.stringify(all, null, 2)}\n`, { mode: 0o600 });
    renameSync(tmp, file);
    if (readLocal(dir)[name] === address) return;
  }
  throw new SignerError("EXISTS", `could not record the persona ${name} in ${file}`);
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
