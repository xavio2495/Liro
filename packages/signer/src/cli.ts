#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { RecipientCard } from "@qorechain/qoreseal";
import { fetchEvmWindow, generateMnemonic } from "@qorechain/sdk";
import { type ArgSpec, type Parsed, parseArgs, parseWindow, positiveNumber } from "./args.js";
import { issueCard, MAX_CARD_AGE_MS, verifyCardAgainstChain } from "./card.js";
import { assertQorAddress, readChainState, readKeyState } from "./chain.js";
import { networkFromEnv, readMnemonic, SignerError } from "./config.js";
import { assertDeployWindow, deployContract, hasCode, planDeploy, readBytecode } from "./evm.js";
import {
  assertStepAllowed,
  broadcast,
  buildPlan,
  dryRun,
  type Step,
  type WindowOpts,
} from "./flow.js";
import { safeFetch } from "./http.js";
import { deriveIdentity } from "./keys.js";
import { assertDianaEndpoints } from "./net.js";
import { loadCards, restResolver } from "./resolver.js";
import { openFile, parseDocId, parseEpoch, parseMembers, sealFile, viemRoomChain } from "./room.js";

const PACKAGE_DIR = fileURLToPath(new URL("../", import.meta.url));

const USAGE = `liro-signer: local signer for Liro (testnet qorechain-diana only)

The mnemonic is read from the QORE_MNEMONIC environment variable only.
  node --env-file=packages/signer/.env.<persona> packages/signer/dist/cli.js <command>

Commands that send a transaction are DRY-RUN BY DEFAULT: they sign offline, print the tx and send
nothing. Add --broadcast to send it live. Unknown or misspelled flags are an error.

  init-persona <name>   generate a mnemonic into packages/signer/.env.<name> (mode 600), print addresses
  address               print the qor1 and 0x addresses
  status                read-only: which keys are registered on chain
  register-pqc          step 1: register the ML-DSA-87 key (classical-signed, the account's first tx)
  register-kem          step 2: register the ML-KEM-1024 key (hybrid-signed, needs step 1)
  open-window --blocks <n> --max-txs <n> --max-value-uqor <n> (--targets 0xA,0xB | --unscoped)
                        open an EVM window; scoped to the given contracts, or --unscoped (only to deploy)
  deploy [--broadcast] [--force]  deploy LiroDataRoom (needs a live UNSCOPED window sized for it; see the dry run)
  window-status         read-only: the account's EVM window
  card [--out <file>]   step 3: issue a signed recipient card (needs steps 1 and 2)
  verify-card <file> [--max-age-days <n>]   check a card against the chain keys and its age
  seal <file> --doc <id> --to <qor1,qor1,...> --epoch <n> [--out <dir>] [--cards <dir>] [--uri <uri>]
                        seal a file to the members and sign the envelope with your ML-DSA-87 key. Sends NO
                        transaction. Writes <out>/doc-*.envelope and .body, prints docId, manifestHash,
                        bodyHash, memberSetDigest, epoch and uri: exactly registerDocument's arguments.
                        --doc is 0x + 64 hex (bytes32) or a label [a-z0-9._-]; --cards holds each
                        member's card (default ./cards); --out defaults to ./liro-out.
  open <envelope> --doc <id> [--contract <0x>] [--body <file>] [--out <file>]
                        open a document you are a member of. Uploader, manifest hash and epoch come from
                        LiroDataRoom.getDocument (--contract or LIRO_DATAROOM_ADDRESS), never from the
                        envelope. Writes the plaintext (mode 600) and prints a summary. Sends NO transaction.
Flags on register-pqc, register-kem, open-window, deploy: [--broadcast]
--force (deploy) deploys even if LIRO_DATAROOM_ADDRESS already has code.
`;

const json = (v: unknown) => console.log(JSON.stringify(v, null, 2));
const TX_SPEC: ArgSpec = { flags: ["--broadcast"], options: [] };
const WINDOW_SPEC: ArgSpec = {
  flags: ["--broadcast", "--unscoped"],
  options: ["--blocks", "--max-txs", "--max-value-uqor", "--targets"],
};

async function txStep(step: Step, p: Parsed, window?: WindowOpts) {
  const net = networkFromEnv();
  await assertDianaEndpoints(net);
  const id = await deriveIdentity(readMnemonic());
  const state = await readChainState(net, id.address);
  const live = p.flags.has("--broadcast");
  let wouldRefuse: string | undefined;
  try {
    assertStepAllowed(step, state, id);
  } catch (err) {
    // A dry run still shows the tx, but says the live run would refuse.
    if (live || !(err instanceof SignerError)) throw err;
    wouldRefuse = `${err.code}: ${err.message}`;
  }
  const plan = await buildPlan(step, id, net, state, safeFetch, window);
  if (!live) {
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
      const p = parseArgs(args, { flags: [], options: [], positionals: 1 });
      const name = p.positionals[0] as string;
      if (!/^[a-z0-9-]{1,32}$/.test(name)) {
        throw new SignerError("INVALID_ARGUMENT", "name: lowercase letters, digits, dashes");
      }
      if (name === "example") {
        // .env.example is the one .env.* file git tracks; a mnemonic there would be committed.
        throw new SignerError("INVALID_ARGUMENT", 'the name "example" is reserved');
      }
      const file = resolve(PACKAGE_DIR, `.env.${name}`);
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
      parseArgs(args, { flags: [], options: [] });
      const id = await deriveIdentity(readMnemonic());
      json({ address: id.address, evmAddress: id.evmAddress });
      return;
    }
    case "status": {
      parseArgs(args, { flags: [], options: [] });
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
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
      return txStep("register-pqc", parseArgs(args, TX_SPEC));
    case "register-kem":
      return txStep("register-kem", parseArgs(args, TX_SPEC));
    case "open-window": {
      const p = parseArgs(args, WINDOW_SPEC);
      return txStep("open-window", p, parseWindow(p));
    }
    case "deploy": {
      const p = parseArgs(args, { flags: ["--broadcast", "--force"], options: [] });
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const id = await deriveIdentity(readMnemonic());
      const { bytecode, sha256 } = readBytecode();
      const plan = await planDeploy(net, id, bytecode);
      const check = await assertDeployWindow(net, id, plan);
      const existing = process.env.LIRO_DATAROOM_ADDRESS?.trim();
      const alreadyDeployed = existing ? await hasCode(net, existing) : false;
      const report = {
        dryRun: !p.flags.has("--broadcast"),
        alreadyDeployed,
        sender: id.address,
        evmAddress: id.evmAddress,
        bytecodeSha256: sha256,
        gasLimit: plan.gasLimit.toString(),
        gasPriceWei: plan.gasPriceWei.toString(),
        windowCostUqor: plan.windowCostUqor.toString(),
        windowOk: check.ok,
        windowProblems: check.problems,
        window: check.window,
      };
      if (!p.flags.has("--broadcast")) {
        json(report);
        return;
      }
      if (alreadyDeployed && !p.flags.has("--force")) {
        throw new SignerError(
          "ALREADY_DEPLOYED",
          `LIRO_DATAROOM_ADDRESS ${existing} already has code; a second deploy only burns gas. Pass --force to deploy anyway.`,
        );
      }
      if (!check.ok) {
        throw new SignerError("WINDOW_NOT_READY", check.problems.join("; "));
      }
      json({ ...report, ...(await deployContract(net, id, bytecode, plan)) });
      return;
    }
    case "window-status": {
      parseArgs(args, { flags: [], options: [] });
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const id = await deriveIdentity(readMnemonic());
      const w = await fetchEvmWindow({ rest: net.rest, address: id.address, fetch: safeFetch });
      json(JSON.parse(JSON.stringify(w, (_k, v) => (typeof v === "bigint" ? v.toString() : v))));
      return;
    }
    case "card": {
      const p = parseArgs(args, { flags: [], options: ["--out"] });
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const id = await deriveIdentity(readMnemonic());
      const state = await readKeyState(net, id.address);
      const card = issueCard(id, net.chainId, state);
      const out = p.options.get("--out");
      if (out) writeFileSync(resolve(out), `${JSON.stringify(card, null, 2)}\n`, { flag: "wx" });
      json(card);
      return;
    }
    case "verify-card": {
      const p = parseArgs(args, { flags: [], options: ["--max-age-days"], positionals: 1 });
      const days = p.options.get("--max-age-days");
      const maxAgeMs = days ? positiveNumber("--max-age-days", days) * 86_400_000 : undefined;
      if (maxAgeMs !== undefined && maxAgeMs > MAX_CARD_AGE_MS) {
        throw new SignerError("INVALID_ARGUMENT", "--max-age-days is capped at 365");
      }
      const card = JSON.parse(
        readFileSync(resolve(p.positionals[0] as string), "utf8"),
      ) as RecipientCard;
      assertQorAddress(card.address);
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const state = await readKeyState(net, card.address);
      verifyCardAgainstChain({ card, chainId: net.chainId, state, maxAgeMs });
      json({ ok: true, address: card.address, issuedAt: card.issuedAt });
      return;
    }
    case "seal": {
      const p = parseArgs(args, {
        flags: [],
        options: ["--doc", "--to", "--epoch", "--out", "--cards", "--uri"],
        positionals: 1,
      });
      const need = (k: string) => {
        const v = p.options.get(k);
        if (!v) throw new SignerError("INVALID_ARGUMENT", `${k} is required`);
        return v;
      };
      const docId = parseDocId(need("--doc"));
      const members = parseMembers(need("--to"));
      const epoch = parseEpoch(need("--epoch"));
      const cardsDir = resolve(p.options.get("--cards") ?? "cards");
      if (!existsSync(cardsDir)) {
        throw new SignerError(
          "CARDS_DIR_MISSING",
          `${cardsDir} does not exist. Put each member's card (liro-signer card --out <file>) there, or pass --cards <dir>.`,
        );
      }
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const id = await deriveIdentity(readMnemonic());
      const resolver = restResolver({ net, cards: loadCards(cardsDir) });
      json(
        await sealFile({
          id,
          net,
          file: resolve(p.positionals[0] as string),
          docId,
          members,
          epoch,
          outDir: resolve(p.options.get("--out") ?? "liro-out"),
          resolver,
          ...(p.options.get("--uri") ? { uri: p.options.get("--uri") as string } : {}),
        }),
      );
      return;
    }
    case "open": {
      const p = parseArgs(args, {
        flags: [],
        options: ["--doc", "--contract", "--body", "--out"],
        positionals: 1,
      });
      const doc = p.options.get("--doc");
      if (!doc) throw new SignerError("INVALID_ARGUMENT", "--doc is required");
      const contract = p.options.get("--contract") ?? process.env.LIRO_DATAROOM_ADDRESS;
      if (!contract) {
        throw new SignerError(
          "INVALID_ARGUMENT",
          "no contract: pass --contract <0x> or set LIRO_DATAROOM_ADDRESS",
        );
      }
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const id = await deriveIdentity(readMnemonic());
      json(
        await openFile({
          id,
          net,
          envelopeFile: resolve(p.positionals[0] as string),
          docId: parseDocId(doc),
          chain: viemRoomChain(net, contract),
          resolver: restResolver({ net }),
          ...(p.options.get("--body")
            ? { bodyFile: resolve(p.options.get("--body") as string) }
            : {}),
          ...(p.options.get("--out") ? { outFile: p.options.get("--out") as string } : {}),
        }),
      );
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
