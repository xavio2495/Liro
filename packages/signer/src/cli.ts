#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import type { RecipientCard } from "@qorechain/qoreseal";
import { generateMnemonic } from "@qorechain/sdk";
import { issueCard, verifyCardAgainstChain } from "./card.js";
import { readChainState } from "./chain.js";
import { networkFromEnv, readMnemonic, SignerError } from "./config.js";
import { assertStepAllowed, broadcast, buildPlan, dryRun, type Step } from "./flow.js";
import { deriveIdentity } from "./keys.js";

const USAGE = `liro-signer: local signer for Liro (testnet qorechain-diana only)

The mnemonic is read from the QORE_MNEMONIC environment variable only.
  node --env-file=packages/signer/.env.<persona> dist/cli.js <command>

Commands
  init-persona <name>        generate a mnemonic into packages/signer/.env.<name> (mode 600), print addresses only
  address                    print the qor1 and 0x addresses
  status                     read-only: which keys are registered on chain
  register-pqc [--dry-run]   step 1: register the ML-DSA-87 key (classical-signed, the account's first tx)
  register-kem [--dry-run]   step 2: register the ML-KEM-1024 key (hybrid-signed, needs step 1)
  card [--out <file>]        step 3: issue a signed recipient card (needs steps 1 and 2)
  verify-card <file> [--max-age-days <n>]   check a card against the chain keys and its age

--dry-run builds and signs the tx offline, prints it and broadcasts nothing.
`;

const json = (v: unknown) => console.log(JSON.stringify(v, null, 2));

function flag(args: string[], name: string): boolean {
  return args.includes(name);
}
function option(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

async function registerStep(step: Step, args: string[]) {
  const net = networkFromEnv();
  const id = await deriveIdentity(readMnemonic());
  const state = await readChainState(net, id.address);
  const dry = flag(args, "--dry-run");
  let wouldRefuse: string | undefined;
  try {
    assertStepAllowed(step, state, id);
  } catch (err) {
    // A dry-run still shows the tx, but says the real run would refuse.
    if (!dry || !(err instanceof SignerError)) throw err;
    wouldRefuse = `${err.code}: ${err.message}`;
  }
  const plan = await buildPlan(step, id, net, state);
  if (dry) {
    json({ ...(await dryRun(plan, id, net)), ...(wouldRefuse ? { wouldRefuse } : {}) });
    return;
  }
  if (!plan.accountOnChain) {
    throw new SignerError(
      "NOT_FUNDED",
      `${id.address} does not exist on chain yet. Fund it from the faucet first.`,
    );
  }
  const fee = BigInt(plan.fee.amount[0]?.amount ?? "0");
  if (state.balanceUqor < fee) {
    throw new SignerError(
      "INSUFFICIENT_FUNDS",
      `balance ${state.balanceUqor} uqor is below the fee ${fee} uqor`,
    );
  }
  const res = await broadcast(plan, id, net);
  json({ step, sender: id.address, fee: plan.fee, ...res });
}

async function main(argv: string[]) {
  const [cmd, ...args] = argv;
  switch (cmd) {
    case "init-persona": {
      const name = args[0];
      if (!name || !/^[a-z0-9-]{1,32}$/.test(name)) {
        throw new SignerError("BAD_ARGS", "init-persona <name>: lowercase letters, digits, dashes");
      }
      const file = resolve(process.cwd(), `.env.${name}`);
      if (existsSync(file)) {
        throw new SignerError("EXISTS", `${file} already exists; refusing to overwrite a mnemonic`);
      }
      const mnemonic = generateMnemonic(256);
      writeFileSync(file, `QORE_MNEMONIC="${mnemonic}"\n`, { mode: 0o600, flag: "wx" });
      const id = await deriveIdentity(mnemonic);
      json({ persona: name, envFile: file, address: id.address, evmAddress: id.evmAddress });
      return;
    }
    case "address": {
      const id = await deriveIdentity(readMnemonic());
      json({ address: id.address, evmAddress: id.evmAddress });
      return;
    }
    case "status": {
      const net = networkFromEnv();
      const id = await deriveIdentity(readMnemonic());
      const s = await readChainState(net, id.address);
      json({
        address: id.address,
        evmAddress: id.evmAddress,
        chainId: net.chainId,
        onChain: s.account !== null,
        balanceUqor: s.balanceUqor.toString(),
        mldsaRegistered: s.pqc.registered,
        mldsaMatchesMnemonic:
          s.pqc.registered && s.pqc.publicKey
            ? Buffer.from(s.pqc.publicKey).equals(Buffer.from(id.pqc.publicKey))
            : null,
        kemRegistered: s.kem.registered,
        kemMatchesMnemonic:
          s.kem.registered && s.kem.publicKey
            ? Buffer.from(s.kem.publicKey).equals(Buffer.from(id.seal.mlkemPublicKey))
            : null,
      });
      return;
    }
    case "register-pqc":
      return registerStep("register-pqc", args);
    case "register-kem":
      return registerStep("register-kem", args);
    case "card": {
      const net = networkFromEnv();
      const id = await deriveIdentity(readMnemonic());
      const state = await readChainState(net, id.address);
      const card = issueCard(id, net.chainId, state);
      const out = option(args, "--out");
      if (out) writeFileSync(resolve(out), `${JSON.stringify(card, null, 2)}\n`, { flag: "wx" });
      json(card);
      return;
    }
    case "verify-card": {
      const file = args[0];
      if (!file) throw new SignerError("BAD_ARGS", "verify-card <file>");
      const card = JSON.parse(readFileSync(resolve(file), "utf8")) as RecipientCard;
      const net = networkFromEnv();
      const days = option(args, "--max-age-days");
      const state = await readChainState(net, card.address);
      verifyCardAgainstChain({
        card,
        chainId: net.chainId,
        state,
        maxAgeMs: days ? Number(days) * 86_400_000 : undefined,
      });
      json({ ok: true, address: card.address, issuedAt: card.issuedAt });
      return;
    }
    default:
      console.log(USAGE);
      if (cmd && cmd !== "help" && cmd !== "--help") process.exitCode = 2;
  }
}

main(process.argv.slice(2)).catch((err: unknown) => {
  if (err instanceof SignerError) {
    console.error(`liro-signer: ${err.code}: ${err.message}`);
  } else {
    console.error(`liro-signer: ${err instanceof Error ? err.message : String(err)}`);
  }
  process.exitCode = 1;
});
