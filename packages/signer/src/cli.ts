#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { LiroError, qorToEvmAddress } from "@liro/envelope";
import type { RecipientCard } from "@qorechain/qoreseal";
import { fetchEvmWindow, generateMnemonic } from "@qorechain/sdk";
import { bytesToHex } from "viem";
import { type ArgSpec, type Parsed, parseArgs, parseWindow, positiveNumber } from "./args.js";
import { issueCard, MAX_CARD_AGE_MS, verifyCardAgainstChain } from "./card.js";
import { assertQorAddress, readChainState, readKeyState } from "./chain.js";
import { networkFromEnv, readMnemonic, SignerError } from "./config.js";
import {
  assertCodeHash,
  assertDeployWindow,
  deployContract,
  hasCode,
  planDeploy,
  readBytecode,
} from "./evm.js";
import {
  assertStepAllowed,
  broadcast,
  buildPlan,
  dryRun,
  type ExtraOpts,
  type Step,
  type WindowOpts,
} from "./flow.js";
import { safeFetch } from "./http.js";
import { deriveIdentity } from "./keys.js";
import { assertDianaEndpoints } from "./net.js";
import { parseSend } from "./personas.js";
import { loadCards, restResolver } from "./resolver.js";
import { openFile, parseDocId, parseEpoch, parseMembers, sealFile, viemRoomChain } from "./room.js";
import {
  describePlan,
  grantCall,
  planCall,
  type RegisterDocFields,
  type RoomCall,
  readRoomAddress,
  recordAccessCall,
  registerDocCall,
  revokeCall,
  roomAddress,
  sendCall,
} from "./txs.js";
import { formatReport, verifyEnvelopeFile } from "./verify.js";

const PACKAGE_DIR = fileURLToPath(new URL("../", import.meta.url));

const USAGE = `liro-signer: local signer for Liro (testnet qorechain-diana only)

The mnemonic is read from the QORE_MNEMONIC environment variable only.
  node --env-file=packages/signer/.env.<persona> packages/signer/dist/cli.js <command>

Commands that send a transaction are DRY-RUN BY DEFAULT: they sign offline, print the tx and send
nothing. Add --broadcast to send it live. Unknown or misspelled flags are an error.

  init-persona <name>   generate a mnemonic into packages/signer/.env.<name> (mode 600), print addresses
  address               print the qor1 and 0x addresses
  status [--address <qor1>]   read-only: which keys are registered on chain (--address needs no mnemonic)
  register-pqc          step 1: register the ML-DSA-87 key (classical-signed, the account's first tx)
  register-kem          step 2: register the ML-KEM-1024 key (hybrid-signed, needs step 1)
  send --to <persona qor1> --amount-uqor <n>
                        bank send to alice, bob or outsider only; at most 20 QOR per tx
  open-window --blocks <n> --max-txs <n> --max-value-uqor <n> (--targets 0xA,0xB | --unscoped)
                        open an EVM window; scoped to the given contracts, or --unscoped (only to deploy)
  deploy [--broadcast] [--force]  deploy LiroDataRoom (needs a live UNSCOPED window sized for it; see the dry run)
  verify-envelope <envelope> [--doc <id>] [--body <file>] [--cards <dir>] [--contract <0x>] [--expect-codehash <0x..>] [--json]
                        KEYLESS: needs no mnemonic and decrypts nothing. Checks the signature against the uploader's
                        on-chain key, the contract's code hash and record, the member set and the epoch.
                        Exit 0 authentic, 1 a check failed, 3 partially verified (not authentic).
  check-access --doc <id> --who <qor1>   read-only: does the contract list a live grant?
  window-status         read-only: the account's EVM window
  card [--out <file>]   step 3: issue a signed recipient card (needs steps 1 and 2)
  verify-card <file> [--max-age-days <n>]   check a card against the chain keys and its age
Contract calls (LIRO_DATAROOM_ADDRESS; dry-run by default, --broadcast sends; need a live window scoped to the contract):
  register-doc (--seal <seal-output.json> | --doc <id> --manifest-hash <0x..> --body-hash <0x..>
                --member-set-digest <0x..> --epoch <n> --uri <uri>)    owner only
  grant --doc <id> --to <qor1,qor1> --expiry <unix-seconds|0>           owner only
  revoke --doc <id> --to <qor1>                                         owner only
  record-access --doc <id>                                              run as a granted recipient
  seal <file> --doc <id> --to <qor1,qor1,...> --epoch <n> [--out <dir>] [--cards <dir>] [--uri <uri>]
                        seal a file to the members and sign the envelope with your ML-DSA-87 key. Sends NO
                        transaction. Writes <out>/doc-*.envelope and .body, prints docId, manifestHash,
                        bodyHash, memberSetDigest, epoch and uri: exactly registerDocument's arguments.
                        --doc is 0x + 64 hex (bytes32) or a label [a-z0-9._-]; --cards holds each
                        member's card (default ./cards); --out defaults to ./liro-out.
  open <envelope> --doc <id> [--contract <0x>] [--body <file>] [--out <file>] [--expect-codehash <0x..>]
                        open a document you are a member of. Uploader, manifest hash and epoch come from
                        LiroDataRoom.getDocument (--contract or LIRO_DATAROOM_ADDRESS), never from the
                        envelope. Writes the plaintext (mode 600) and prints a summary. Sends NO transaction.
Flags on register-pqc, register-kem, send, open-window, deploy: [--broadcast]
--force (deploy) deploys even if LIRO_DATAROOM_ADDRESS already has code.
`;

const json = (v: unknown) => console.log(JSON.stringify(v, null, 2));
const TX_SPEC: ArgSpec = { flags: ["--broadcast"], options: [] };
const WINDOW_SPEC: ArgSpec = {
  flags: ["--broadcast", "--unscoped"],
  options: ["--blocks", "--max-txs", "--max-value-uqor", "--targets"],
};

/** One path for every LiroDataRoom call: plan (revert check, gas, window fit), then send only on --broadcast. */
async function contractTx(call: RoomCall, live: boolean, expectedUploader?: string) {
  const net = networkFromEnv();
  await assertDianaEndpoints(net);
  const id = await deriveIdentity(readMnemonic());
  if (expectedUploader && expectedUploader !== id.address) {
    // The contract records msg.sender as the uploader; the envelope names its own. They must agree.
    throw new SignerError(
      "INVALID_ARGUMENT",
      `the seal output was made by ${expectedUploader} but this account is ${id.address}; readers would reject the envelope (UPLOADER_MISMATCH)`,
    );
  }
  const plan = await planCall(net, id, roomAddress(), call);
  if (!live) {
    json({ dryRun: true, broadcast: false, ...describePlan(plan) });
    return;
  }
  json({ ...describePlan(plan), ...(await sendCall(net, id, plan)) });
}

async function txStep(step: Step, p: Parsed, extra: ExtraOpts = {}) {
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
  const plan = await buildPlan(step, id, net, state, safeFetch, extra);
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
  if (state.balanceUqor < fee + plan.valueUqor) {
    throw new SignerError(
      "INSUFFICIENT_FUNDS",
      `balance ${state.balanceUqor} uqor is below the fee ${fee} + amount ${plan.valueUqor} uqor`,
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
      const p = parseArgs(args, { flags: [], options: ["--address"] });
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const watched = p.options.get("--address");
      if (watched) {
        // Read-only, no mnemonic: what any observer can see about an account.
        assertQorAddress(watched);
        const s = await readChainState(net, watched);
        json({
          address: watched,
          evmAddress: qorToEvmAddress(watched),
          chainId: net.chainId,
          onChain: s.account !== null,
          balanceUqor: s.balanceUqor.toString(),
          mldsaRegistered: s.pqc.registered,
          kemRegistered: s.kem.registered,
        });
        return;
      }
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
    case "send": {
      const p = parseArgs(args, { flags: ["--broadcast"], options: ["--to", "--amount-uqor"] });
      const to = p.options.get("--to");
      const amount = p.options.get("--amount-uqor");
      if (!to || !amount) {
        throw new SignerError("INVALID_ARGUMENT", "--to and --amount-uqor are required");
      }
      const from = (await deriveIdentity(readMnemonic())).address;
      return txStep("send", p, { send: parseSend(from, to, amount) });
    }
    case "open-window": {
      const p = parseArgs(args, WINDOW_SPEC);
      return txStep("open-window", p, { window: parseWindow(p) });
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
    case "verify-envelope": {
      // Keyless: no mnemonic, no decryption. What anyone can check about a published envelope.
      const p = parseArgs(args, {
        flags: ["--json"],
        options: [
          "--doc",
          "--body",
          "--cards",
          "--contract",
          "--expect-codehash",
          "--max-age-days",
        ],
        positionals: 1,
      });
      const days = p.options.get("--max-age-days");
      const maxAgeMs = days ? positiveNumber("--max-age-days", days) * 86_400_000 : undefined;
      const cardsDir = p.options.get("--cards");
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const out = await verifyEnvelopeFile({
        net,
        envelopeFile: resolve(p.positionals[0] as string),
        contract: p.options.get("--contract") ?? readRoomAddress(),
        ...(p.options.get("--body")
          ? { bodyFile: resolve(p.options.get("--body") as string) }
          : {}),
        ...(cardsDir ? { cards: loadCards(resolve(cardsDir)) } : {}),
        ...(p.options.get("--expect-codehash")
          ? { expectCodeHash: p.options.get("--expect-codehash") as string }
          : {}),
        ...(p.options.get("--doc") ? { docId: parseDocId(p.options.get("--doc") as string) } : {}),
        ...(maxAgeMs !== undefined ? { maxAgeMs } : {}),
      });
      console.log(
        p.flags.has("--json")
          ? JSON.stringify({ ...out.report, verdict: out.verdict }, null, 2)
          : formatReport(out),
      );
      process.exitCode = out.exitCode;
      return;
    }
    case "register-doc": {
      const p = parseArgs(args, {
        flags: ["--broadcast"],
        options: [
          "--seal",
          "--doc",
          "--manifest-hash",
          "--body-hash",
          "--member-set-digest",
          "--epoch",
          "--uri",
        ],
      });
      const seal = p.options.get("--seal");
      const loose = [
        "--doc",
        "--manifest-hash",
        "--body-hash",
        "--member-set-digest",
        "--epoch",
        "--uri",
      ];
      if (seal && loose.some((k) => p.options.has(k))) {
        throw new SignerError(
          "INVALID_ARGUMENT",
          "give --seal <file> or the individual flags, not both",
        );
      }
      let fields: RegisterDocFields;
      let sealUploader: string | undefined;
      if (seal) {
        const j = JSON.parse(readFileSync(resolve(seal), "utf8")) as Record<string, unknown>;
        for (const k of ["docId", "manifestHash", "bodyHash", "memberSetDigest", "epoch", "uri"]) {
          if (typeof j[k] !== "string") {
            throw new SignerError("INVALID_ARGUMENT", `${seal}: missing string field "${k}"`);
          }
        }
        fields = j as unknown as RegisterDocFields;
        sealUploader = typeof j.uploader === "string" ? j.uploader : undefined;
      } else {
        const need = (k: string) => {
          const v = p.options.get(k);
          if (!v)
            throw new SignerError("INVALID_ARGUMENT", `${k} is required (or use --seal <file>)`);
          return v;
        };
        fields = {
          docId: bytesToHex(parseDocId(need("--doc"))),
          manifestHash: need("--manifest-hash"),
          bodyHash: need("--body-hash"),
          memberSetDigest: need("--member-set-digest"),
          epoch: need("--epoch"),
          uri: need("--uri"),
        };
      }
      return contractTx(registerDocCall(fields), p.flags.has("--broadcast"), sealUploader);
    }
    case "grant": {
      const p = parseArgs(args, {
        flags: ["--broadcast"],
        options: ["--doc", "--to", "--expiry"],
      });
      const need = (k: string) => {
        const v = p.options.get(k);
        if (!v)
          throw new SignerError(
            "INVALID_ARGUMENT",
            `${k} is required (--expiry 0 means no expiry)`,
          );
        return v;
      };
      const call = grantCall(
        bytesToHex(parseDocId(need("--doc"))),
        parseMembers(need("--to")),
        need("--expiry"),
      );
      return contractTx(call, p.flags.has("--broadcast"));
    }
    case "revoke": {
      const p = parseArgs(args, { flags: ["--broadcast"], options: ["--doc", "--to"] });
      const doc = p.options.get("--doc");
      const to = p.options.get("--to");
      if (!doc || !to) throw new SignerError("INVALID_ARGUMENT", "--doc and --to are required");
      return contractTx(
        revokeCall(bytesToHex(parseDocId(doc)), assertQorAddress(to)),
        p.flags.has("--broadcast"),
      );
    }
    case "record-access": {
      const p = parseArgs(args, { flags: ["--broadcast"], options: ["--doc"] });
      const doc = p.options.get("--doc");
      if (!doc) throw new SignerError("INVALID_ARGUMENT", "--doc is required");
      return contractTx(recordAccessCall(bytesToHex(parseDocId(doc))), p.flags.has("--broadcast"));
    }
    case "check-access": {
      // Read-only: does the contract currently list a live grant for this account on this document?
      const p = parseArgs(args, { flags: [], options: ["--doc", "--who"] });
      const doc = p.options.get("--doc");
      const who = p.options.get("--who");
      if (!doc || !who) throw new SignerError("INVALID_ARGUMENT", "--doc and --who are required");
      assertQorAddress(who);
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const contract = readRoomAddress();
      const pinned = await assertCodeHash(net, contract, undefined);
      const docId = parseDocId(doc);
      const hasAccess = await viemRoomChain(net, contract).hasAccess(docId, qorToEvmAddress(who));
      json({ ...pinned, docId: bytesToHex(docId), who, hasAccess });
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
        options: ["--doc", "--contract", "--body", "--out", "--expect-codehash"],
        positionals: 1,
      });
      const doc = p.options.get("--doc");
      if (!doc) throw new SignerError("INVALID_ARGUMENT", "--doc is required");
      const contract = p.options.get("--contract") ?? readRoomAddress();
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const id = await deriveIdentity(readMnemonic());
      // Trust root: the contract's runtime code must be the one we expect before any record from it is believed.
      const pinned = await assertCodeHash(net, contract, p.options.get("--expect-codehash"));
      json({
        ...pinned,
        ...(await openFile({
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
        })),
      });
      return;
    }
    default:
      console.log(USAGE);
      if (cmd && cmd !== "help" && cmd !== "--help") process.exitCode = 2;
  }
}

main(process.argv.slice(2)).catch((err: unknown) => {
  if (err instanceof LiroError) {
    // The envelope's explicit failure (UPLOADER_MISMATCH, COMMITMENT_FAILED, ...) is the product: show it.
    const details = err.details ? ` ${JSON.stringify(err.details)}` : "";
    console.error(`liro-signer: ${err.code}: ${err.message}${details}`);
  } else if (err instanceof SignerError) {
    console.error(`liro-signer: ${err.code}: ${err.message}`);
  } else {
    console.error(`liro-signer: ${err instanceof Error ? err.message : String(err)}`);
  }
  process.exitCode = 1;
});
