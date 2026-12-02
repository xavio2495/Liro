import { generateMnemonic } from "@qorechain/sdk";
import { SignerError } from "./config.js";
import { type KeysIO, type KeysOptions, type KeysSummary, keysInit } from "./keys-cmd.js";

/** Where a newcomer gets testnet QOR. */
export const FAUCET_URL = "https://dashboard.qorechain.io/faucet";

/**
 * A random passphrase made of eight words of the BIP-39 list (88 bits), joined by dashes. It is drawn from the first eight
 * words of a fresh 12-word phrase, whose checksum lives in the last word, so those eight are plain random.
 */
export function generatePassphrase(): string {
  return generateMnemonic(128).split(" ").slice(0, 8).join("-");
}

export interface OnboardInitResult extends KeysSummary {
  generatedPassphrase: boolean;
}

/**
 * `liro-signer init`: a new identity in one command. It runs `keys init` (24 recovery words shown once and checked, an
 * encrypted keystore, a random seal key), optionally with a generated passphrase that is shown once next to the words, and
 * then says what to do next: fund the address, `register`, back up. The recovery kit is TEXT ON THE SCREEN, never a file:
 * words and passphrase stored together would undo the encryption.
 */
export async function onboardInit(
  o: KeysOptions & { sendNetworks?: string[]; generate?: boolean },
): Promise<OnboardInitResult> {
  const generated = o.generate ? generatePassphrase() : undefined;
  const io: KeysIO = generated ? { ...o.io, passphrase: async () => generated } : o.io;
  if (generated) {
    io.say(
      `\nYour keystore passphrase (generated, shown ONCE; it unlocks the keystore file on this computer):\n\n  ${generated}\n`,
    );
  }
  const s = await keysInit({ ...o, io });
  const network = s.network;
  io.say(
    [
      "",
      "Recovery kit (write this on paper; nothing here is saved to a file):",
      `  address    ${s.address}`,
      `  keystore   ${s.keystore}`,
      "  the 24 words above restore your identity and funds; the passphrase unlocks this keystore file;",
      "  neither restores your document keys: that is the encrypted backup file (liro-signer keys backup <file>).",
      "",
      "Next steps:",
      `  1. Fund the address with testnet QOR: ${FAUCET_URL}  (100 QOR per 24 hours)`,
      `  2. liro-signer register --broadcast      registers both keys on ${network} (checks your balance first)`,
      "  3. liro-signer keys backup <file>        a verified encrypted copy of your keys",
      "",
    ].join("\n"),
  );
  return { ...s, generatedPassphrase: generated !== undefined };
}

export interface RegisterDeps {
  /** what the chain shows for this account now */
  state(): Promise<{ onChain: boolean; balanceUqor: bigint; pqc: boolean; kem: boolean }>;
  /** run one step (a dry run or live); the real one is the signer's own transaction path */
  step(name: "register-pqc" | "register-kem", live: boolean): Promise<void>;
  say(text: string): void;
  sleep(ms: number): Promise<void>;
  /** how long to wait for a step to show on chain (default 90 s) */
  waitMs?: number;
}

export type RegisterOutcome = "done" | "already" | "dry-run";

/**
 * `liro-signer register`: both keys, in order, each only if it is not already registered. A dry run (the default) shows the
 * first missing step and sends nothing; --broadcast sends step 1, waits until the chain shows it (step 2 needs it), then
 * sends step 2. An account that does not exist yet is told where the faucet is.
 */
export async function registerBoth(live: boolean, d: RegisterDeps): Promise<RegisterOutcome> {
  let s = await d.state();
  if (s.pqc && s.kem) {
    d.say("Both keys are already registered on chain: nothing to do.");
    return "already";
  }
  if (!s.onChain || s.balanceUqor === 0n) {
    // errors keep only a URL's host (the redactor drops paths on purpose), so the full link goes on the screen first
    d.say(`Faucet: ${FAUCET_URL}`);
    throw new SignerError(
      "NOT_FUNDED",
      `this account has no QOR on chain yet. Fund it from the faucet first: ${FAUCET_URL}  then run this again.`,
    );
  }
  if (!live) {
    await d.step(s.pqc ? "register-kem" : "register-pqc", false);
    d.say("Dry run: nothing was sent. Run again with --broadcast to register both keys.");
    return "dry-run";
  }
  if (!s.pqc) {
    d.say("Step 1 of 2: registering the ML-DSA-87 signing key...");
    await d.step("register-pqc", true);
    const deadline = (d.waitMs ?? 90_000) / 2_000;
    for (let i = 0; i < deadline && !s.pqc; i++) {
      await d.sleep(2_000);
      s = await d.state();
    }
    if (!s.pqc) {
      throw new SignerError(
        "NOT_CONFIRMED",
        "the signing key was sent but the chain does not show it yet. Wait a minute and run register --broadcast again: it continues where it stopped.",
      );
    }
  }
  if (!s.kem) {
    d.say("Step 2 of 2: registering the ML-KEM-1024 seal key...");
    await d.step("register-kem", true);
  }
  d.say("Both keys are registered. Next: liro-signer keys backup <file>");
  return "done";
}
