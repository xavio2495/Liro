import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { FILE_LIMITS, LiroError, pinnedContractInfo, qorToEvmAddress } from "@liro/envelope";
import type { RecipientCard } from "@qorechain/qoreseal";
import { generateMnemonic } from "@qorechain/sdk";
import { bytesToHex } from "viem";
import { type ArgSpec, type Parsed, parseArgs, parseWindow, positiveInt } from "./args.js";
import { DEFAULT_PORT, runServe } from "./bridge/serve.js";
import { Terminal } from "./bridge/terminal.js";
import { issueCard, parseMaxAgeDays, verifyCardAgainstChain } from "./card.js";
import { keysCard } from "./card-v2.js";
import {
  assertAllowancePays,
  assertQorAddress,
  readChainState,
  readFeeAllowance,
  readKeyState,
} from "./chain.js";
import {
  assertSendAllowed,
  networkFromEnv,
  profileOrRefuse,
  readMnemonic,
  SignerError,
} from "./config.js";
import { deployV2, parseCouncilArgs } from "./deploy-v2.js";
import {
  assertCodeHash,
  assertDeployWindow,
  deployContract,
  hasCode,
  planDeploy,
  readBytecode,
} from "./evm.js";
import { exitCodeForError } from "./exit.js";
import { READ_LIMITS, readJsonBounded } from "./files.js";
import {
  assertStepAllowed,
  broadcast,
  buildPlan,
  dryRun,
  type ExtraOpts,
  type Step,
  type WindowOpts,
} from "./flow.js";
import { parseFeeMode } from "./gas.js";
import { helpRequest, USAGE } from "./help.js";
import { safeFetch } from "./http.js";
import { loadHandle, loadIdentity } from "./identity-source.js";
import { deriveIdentity } from "./keys.js";
import {
  importSendNetworks,
  type KeysIO,
  keysAllowSend,
  keysBackup,
  keysImportEnv,
  keysInit,
  keysStatus,
} from "./keys-cmd.js";
import { type PassphraseReader, ttyPassphrase } from "./keystore/sources.js";
import { assertDianaEndpoints } from "./net.js";
import { onboardInit, registerBoth } from "./onboard.js";
import { parseSend, registerLocalPersona } from "./personas.js";
import { redact, safeJson } from "./redact.js";
import { loadCards, restResolver } from "./resolver.js";
import { revokeLeaves } from "./revoke.js";
import { openFile, parseDocId, parseEpoch, parseMembers, sealFile, viemRoomChain } from "./room.js";
import { createRoom } from "./room-create.js";
import { keysRotateKem } from "./rotate-kem.js";
import { keysRotateMldsa } from "./rotate-mldsa.js";
import {
  grantCall,
  type RegisterDocFields,
  type RoomCall,
  readRoomAddress,
  recordAccessCall,
  registerDocCall,
  resolveWriteTarget,
  revokeCall,
  runWrite,
} from "./txs.js";
import {
  assertMaxAge,
  formatReport,
  requireFile,
  resolvePin,
  verifyEnvelopeFile,
} from "./verify.js";
import { formatDocumentReport, verifyDocumentFile } from "./verify-document.js";
import { readEvmWindow } from "./window.js";

const PACKAGE_DIR = fileURLToPath(new URL("../", import.meta.url));

const json = (v: unknown) => console.log(safeJson(v));
const TX_SPEC: ArgSpec = { flags: ["--broadcast"], options: ["--fee-granter"] };
const WINDOW_SPEC: ArgSpec = {
  flags: ["--broadcast", "--unscoped"],
  options: ["--blocks", "--max-txs", "--max-value-uqor", "--targets", "--fee-granter"],
};

/** One path for every LiroDataRoom write: pin the contract's code, plan, then send only on --broadcast. */
async function contractTx(call: RoomCall, live: boolean, p: Parsed, expectedUploader?: string) {
  // Usage errors (a foreign contract without a pin, a malformed address) come first and need no network.
  const target = resolveWriteTarget({
    ...(p.options.get("--contract") ? { contract: p.options.get("--contract") as string } : {}),
    ...(p.options.get("--expect-codehash")
      ? { expectCodeHash: p.options.get("--expect-codehash") as string }
      : {}),
    ...(p.options.get("--fee-mode") ? { feeMode: p.options.get("--fee-mode") as string } : {}),
  });
  const net = networkFromEnv();
  const id = await signingIdentity(live);
  await assertDianaEndpoints(net);
  if (expectedUploader && expectedUploader !== id.address) {
    // The contract records msg.sender as the uploader; the envelope names its own. They must agree.
    throw new SignerError(
      "INVALID_ARGUMENT",
      `the seal output was made by ${expectedUploader} but this account is ${id.address}; readers would reject the envelope (UPLOADER_MISMATCH)`,
    );
  }
  json(await runWrite(net, id, target, call, live));
}

/** Set by `register`: it asks for the passphrase once and reuses it for each step of that one command. */
let memoPassphrase: PassphraseReader | undefined;

/** The identity for a command that signs. A live (--broadcast) run needs a persona; a dry run may use any account. */
async function signingIdentity(live: boolean) {
  return loadIdentity(live, {
    personaDir: PACKAGE_DIR,
    ...(memoPassphrase ? { passphrase: memoPassphrase } : {}),
  });
}

async function txStep(step: Step, p: Parsed, extraIn: ExtraOpts = {}) {
  const net = networkFromEnv();
  // --fee-granter <qor1>: the fee is paid by that account's x/feegrant allowance; the tx is still signed by the sender
  const granterOpt = p.options.get("--fee-granter");
  const extra: ExtraOpts = { ...extraIn, ...(granterOpt ? { feeGranter: granterOpt } : {}) };
  // The mnemonic is read BEFORE any network call: a missing one is a usage error (exit 2), not "the chain is down".
  const live = p.flags.has("--broadcast");
  const id = await signingIdentity(live);
  await assertDianaEndpoints(net);
  const state = await readChainState(net, id.address);
  let wouldRefuse: string | undefined;
  try {
    assertStepAllowed(step, state, id);
  } catch (err) {
    // A dry run still shows the tx, but says the live run would refuse.
    if (live || !(err instanceof SignerError)) throw err;
    wouldRefuse = `${err.code}: ${err.message}`;
  }
  let closes: unknown;
  if (step === "close-window") {
    const w = await readEvmWindow(net, id.address);
    closes = JSON.parse(JSON.stringify(w, (_k, v) => (typeof v === "bigint" ? v.toString() : v)));
    if (!w.found || !w.live) {
      const none = new SignerError(
        "NO_WINDOW",
        `${id.address} has no live EVM window: there is nothing to close`,
      );
      if (live) throw none;
      wouldRefuse = wouldRefuse ?? `${none.code}: ${none.message}`;
    }
  }
  const plan = await buildPlan(step, id, net, state, safeFetch, extra);
  // With a granter, its allowance must exist and cover THIS fee and THESE message types, or nothing is signed for send.
  if (extra.feeGranter) {
    try {
      assertAllowancePays(
        await readFeeAllowance(net, extra.feeGranter, id.address),
        BigInt(plan.fee.amount[0]?.amount ?? "0"),
        plan.messages.map((m) => m.typeUrl),
      );
    } catch (err) {
      if (live || !(err instanceof SignerError)) throw err;
      wouldRefuse = wouldRefuse ?? `${err.code}: ${err.message}`;
    }
  }
  if (plan.simulation.status === "refused") {
    // The node judged this tx and said no: never broadcast it. A dry run reports it like any other refusal.
    const why = `TX_WOULD_FAIL: ${plan.simulation.message}`;
    if (live)
      throw new SignerError("TX_WOULD_FAIL", `${plan.simulation.message}. Nothing was sent.`);
    wouldRefuse = wouldRefuse ?? why;
  }
  if (!live) {
    json({
      ...(await dryRun(plan, id, net)),
      ...(closes !== undefined ? { windowToClose: closes } : {}),
      ...(wouldRefuse ? { wouldRefuse } : {}),
    });
    return;
  }
  if (!plan.accountOnChain) {
    throw new SignerError(
      "NOT_FUNDED",
      `${id.address} does not exist on chain yet. Fund it from the faucet first.`,
    );
  }
  // the granter pays the fee: the sender's own balance only has to cover the value it moves
  const fee = extra.feeGranter ? 0n : BigInt(plan.fee.amount[0]?.amount ?? "0");
  if (state.balanceUqor < fee + plan.valueUqor) {
    throw new SignerError(
      "INSUFFICIENT_FUNDS",
      `balance ${state.balanceUqor} uqor is below the fee ${fee} + amount ${plan.valueUqor} uqor`,
    );
  }
  const res = await broadcast(plan, id, net);
  json({ step, sender: id.address, fee: plan.fee, ...res });
}

/**
 * The global `--network <id>` flag (diana or vladi): it is removed from the arguments and sets LIRO_NETWORK for this
 * process, so every command, flag parser and test sees one mechanism. Given twice, or without a value, it is a usage
 * error.
 */
export function takeNetworkFlag(argv: string[]): string[] {
  const at = argv.indexOf("--network");
  if (at < 0) return argv;
  const value = argv[at + 1];
  if (!value || value.startsWith("--") || argv.indexOf("--network", at + 1) >= 0) {
    throw new SignerError("INVALID_ARGUMENT", "--network needs exactly one value: diana or vladi");
  }
  process.env.LIRO_NETWORK = value;
  return [...argv.slice(0, at), ...argv.slice(at + 2)];
}

/** The real terminal for the keys commands: prompts and recovery words on stderr (stdout stays JSON), passphrase muted. */
function realKeysIO(): KeysIO {
  return {
    passphrase: ttyPassphrase,
    ask: (prompt) =>
      new Promise((resolveLine, reject) => {
        if (!process.stdin.isTTY) {
          reject(new SignerError("NO_TTY", "the recovery-word check needs a terminal"));
          return;
        }
        const rl = createInterface({
          input: process.stdin,
          output: process.stderr,
          terminal: true,
        });
        rl.question(prompt, (line) => {
          rl.close();
          resolveLine(line);
        });
      }),
    say: (text) => process.stderr.write(`${text}\n`),
  };
}

async function main(argv: string[]) {
  // --help / -h anywhere prints help and nothing else: before any parsing, network or key derivation,
  // so `register-pqc --help --broadcast` can never send.
  const help = helpRequest(argv);
  if (help) {
    console.log(help.text);
    if (help.exitCode !== 0) process.exitCode = help.exitCode;
    return;
  }
  const [cmd, ...args] = takeNetworkFlag(argv);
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
      const id = await deriveIdentity(mnemonic);
      // The address is registered BEFORE the env file is written: a failed registry write leaves nothing behind (the
      // command can be re-run), and an env-file write that fails afterwards leaves only an allowed address whose
      // mnemonic nobody holds, which cannot sign anything.
      registerLocalPersona(PACKAGE_DIR, name, id.address);
      writeFileSync(file, `QORE_MNEMONIC="${mnemonic}"\n`, { mode: 0o600, flag: "wx" });
      json({ persona: name, envFile: file, address: id.address, evmAddress: id.evmAddress });
      return;
    }
    case "keys": {
      const [sub, ...rest] = args;
      const spec = (options: string[] = []) => ({
        flags: [] as string[],
        options: ["--keystore", ...options],
      });
      const io = realKeysIO();
      const common = (p: Parsed) => ({
        io,
        ...(p.options.get("--keystore")
          ? { path: resolve(p.options.get("--keystore") as string) }
          : {}),
      });
      switch (sub) {
        case "init": {
          const p = parseArgs(rest, spec(["--allow-send"]));
          const profile = profileOrRefuse();
          const allow = p.options.get("--allow-send");
          // a NEW testnet identity may send on its own network by default (registering its keys is a transaction); a
          // mainnet one never does unless asked. An IMPORTED keystore is different: see import-env below.
          const sendNetworks = allow ? [allow] : profile.mainnet ? [] : [profile.id];
          return json(await keysInit({ ...common(p), network: profile.id, sendNetworks }));
        }
        case "import-env": {
          const p = parseArgs(rest, { ...spec(["--allow-send"]), positionals: 1 });
          const profile = profileOrRefuse();
          const allow = p.options.get("--allow-send");
          // least privilege: an imported keystore may sign cards and anchors but not move funds unless asked
          const sendNetworks = importSendNetworks(allow);
          return json(
            await keysImportEnv({
              ...common(p),
              network: profile.id,
              sendNetworks,
              file: resolve(p.positionals[0] as string),
            }),
          );
        }
        case "status":
          return json(await keysStatus(common(parseArgs(rest, spec()))));
        case "backup": {
          const p = parseArgs(rest, { ...spec(), positionals: 1 });
          return json(await keysBackup({ ...common(p), out: resolve(p.positionals[0] as string) }));
        }
        case "rotate-kem": {
          const p = parseArgs(rest, {
            flags: ["--fresh", "--broadcast"],
            options: ["--keystore", "--backup"],
          });
          if (!p.flags.has("--fresh")) {
            throw new SignerError(
              "INVALID_ARGUMENT",
              "rotate-kem needs --fresh (a new random key; there is no other kind)",
            );
          }
          const net = networkFromEnv();
          await assertDianaEndpoints(net);
          return json(
            await keysRotateKem({
              ...common(p),
              net,
              live: p.flags.has("--broadcast"),
              ...(p.options.get("--backup")
                ? { backupOut: resolve(p.options.get("--backup") as string) }
                : {}),
            }),
          );
        }
        case "rotate-mldsa": {
          const p = parseArgs(rest, {
            flags: ["--broadcast", "--no-reopen-window", "--reopen-unscoped"],
            options: ["--keystore", "--backup", "--reason"],
          });
          const reason = p.options.get("--reason") ?? "normal";
          if (reason !== "normal" && reason !== "compromised") {
            throw new SignerError("INVALID_ARGUMENT", "--reason must be normal or compromised");
          }
          const net = networkFromEnv();
          await assertDianaEndpoints(net);
          return json(
            await keysRotateMldsa({
              ...common(p),
              net,
              live: p.flags.has("--broadcast"),
              reason,
              reopenWindow: !p.flags.has("--no-reopen-window"),
              reopenUnscoped: p.flags.has("--reopen-unscoped"),
              ...(p.options.get("--backup")
                ? { backupOut: resolve(p.options.get("--backup") as string) }
                : {}),
            }),
          );
        }
        case "card": {
          const p = parseArgs(rest, {
            flags: ["--wait"],
            options: ["--keystore", "--ttl-days", "--display-name", "--out"],
          });
          const net = networkFromEnv();
          await assertDianaEndpoints(net);
          const ttl = p.options.get("--ttl-days");
          return json(
            await keysCard({
              ...common(p),
              net,
              wait: p.flags.has("--wait"),
              ...(ttl !== undefined ? { ttlDays: Number(ttl) } : {}),
              ...(p.options.get("--display-name") !== undefined
                ? { displayName: p.options.get("--display-name") as string }
                : {}),
              ...(p.options.get("--out") ? { out: resolve(p.options.get("--out") as string) } : {}),
            }),
          );
        }
        case "allow-send": {
          const p = parseArgs(rest, { ...spec(), positionals: 1 });
          return json(await keysAllowSend({ ...common(p), network: p.positionals[0] as string }));
        }
        default:
          throw new SignerError(
            "INVALID_ARGUMENT",
            "keys needs one of: init, import-env, status, backup, allow-send",
          );
      }
    }
    case "address": {
      parseArgs(args, { flags: [], options: [] });
      const id = await loadIdentity(false);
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
      const id = await loadIdentity(false);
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
    case "init": {
      // a newcomer's one command: a new identity, keystore at the default place (or --keystore), then the next steps
      const p = parseArgs(args, { flags: ["--generate-passphrase"], options: ["--keystore"] });
      const profile = profileOrRefuse();
      const ks = p.options.get("--keystore");
      const r = await onboardInit({
        io: realKeysIO(),
        network: profile.id,
        generate: p.flags.has("--generate-passphrase"),
        sendNetworks: profile.mainnet ? [] : [profile.id],
        ...(ks ? { path: resolve(ks) } : {}),
      });
      return json({
        address: r.address,
        evmAddress: r.evmAddress,
        keystore: r.keystore,
        network: r.network,
      });
    }
    case "register": {
      // both keys in order; --keystore only points this run at a keystore that is not at the default place
      const p = parseArgs(args, { flags: ["--broadcast"], options: ["--keystore"] });
      const ks = p.options.get("--keystore");
      if (ks) process.env.LIRO_KEYSTORE = resolve(ks);
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const live = p.flags.has("--broadcast");
      // one passphrase prompt for the whole command, not one per step
      let remembered: string | undefined;
      memoPassphrase = async (prompt) => {
        remembered ??= await ttyPassphrase(prompt);
        return remembered;
      };
      const address = (await loadIdentity(false, { passphrase: memoPassphrase })).address;
      await registerBoth(live, {
        async state() {
          const s = await readChainState(net, address);
          return {
            onChain: s.account !== null,
            balanceUqor: s.balanceUqor,
            pqc: s.pqc.registered,
            kem: s.kem.registered,
          };
        },
        step: (name, l) => txStep(name, parseArgs(l ? ["--broadcast"] : [], TX_SPEC)),
        say: (t) => process.stderr.write(`${t}\n`),
        sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
      });
      return;
    }
    case "register-pqc":
      return txStep("register-pqc", parseArgs(args, TX_SPEC));
    case "register-kem":
      return txStep("register-kem", parseArgs(args, TX_SPEC));
    case "send": {
      const p = parseArgs(args, {
        flags: ["--broadcast"],
        options: ["--to", "--amount-uqor", "--fee-granter"],
      });
      const to = p.options.get("--to");
      const amount = p.options.get("--amount-uqor");
      if (!to || !amount) {
        throw new SignerError("INVALID_ARGUMENT", "--to and --amount-uqor are required");
      }
      const from = (await loadIdentity(false)).address;
      return txStep("send", p, { send: parseSend(from, to, amount) });
    }
    case "open-window": {
      const p = parseArgs(args, WINDOW_SPEC);
      return txStep("open-window", p, { window: parseWindow(p) });
    }
    case "close-window": {
      // Dry run unless --broadcast. Closing takes effect in the same block and ends EVERY EVM transaction this
      // account can still send under the window (the dry run prints what is left); a new window costs a Cosmos tx.
      const p = parseArgs(args, TX_SPEC);
      return txStep("close-window", p);
    }
    case "deploy": {
      const p = parseArgs(args, {
        flags: ["--broadcast", "--force"],
        options: ["--fee-mode", "--contract", "--owners", "--threshold", "--delay"],
      });
      const net = networkFromEnv();
      const contract = p.options.get("--contract");
      if (contract !== undefined) {
        // the V2 contracts (LiroRooms, LiroKeyStatus, LiroCouncil): a dry run unless --broadcast
        if (
          contract !== "LiroCouncil" &&
          (p.options.has("--owners") || p.options.has("--threshold") || p.options.has("--delay"))
        ) {
          throw new SignerError(
            "INVALID_ARGUMENT",
            `--owners, --threshold and --delay belong to LiroCouncil; ${contract} takes no arguments`,
          );
        }
        const council =
          contract === "LiroCouncil"
            ? parseCouncilArgs({
                ...(p.options.get("--owners") !== undefined
                  ? { owners: p.options.get("--owners") as string }
                  : {}),
                ...(p.options.get("--threshold") !== undefined
                  ? { threshold: p.options.get("--threshold") as string }
                  : {}),
                ...(p.options.get("--delay") !== undefined
                  ? { delay: p.options.get("--delay") as string }
                  : {}),
              })
            : undefined;
        const id = await signingIdentity(p.flags.has("--broadcast"));
        await assertDianaEndpoints(net);
        json(
          await deployV2({
            net,
            id,
            name: contract,
            ...(council ? { council } : {}),
            live: p.flags.has("--broadcast"),
            force: p.flags.has("--force"),
            feeMode: parseFeeMode(p.options.get("--fee-mode")),
          }),
        );
        return;
      }
      const id = await signingIdentity(p.flags.has("--broadcast"));
      await assertDianaEndpoints(net);
      const { bytecode, sha256 } = readBytecode();
      const plan = await planDeploy(net, id, bytecode, parseFeeMode(p.options.get("--fee-mode")));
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
        feeMode: plan.fees.mode,
        gasPriceWei: plan.gasPriceWei.toString(),
        expectedFeeUqor: plan.expectedFeeUqor.toString(),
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
    case "create-room": {
      // A V2 room on the deployed LiroRooms. Dry run unless --broadcast; the sender is the account of the persona/keystore.
      const p = parseArgs(args, {
        flags: ["--broadcast"],
        options: [
          "--label",
          "--admin",
          "--delay",
          "--flags",
          "--uploaders",
          "--grantors",
          "--guardians",
          "--relayers",
        ],
      });
      const need = (k: string) => {
        const v = p.options.get(k);
        if (v === undefined) throw new SignerError("INVALID_ARGUMENT", `${k} is required`);
        return v;
      };
      const list = (k: string) =>
        (p.options.get(k) ?? "")
          .split(",")
          .map((x) => x.trim())
          .filter((x) => x !== "");
      const delay = p.options.get("--delay") ?? "0";
      const flags = p.options.get("--flags") ?? "0";
      if (!/^\d+$/.test(delay) || !/^\d+$/.test(flags)) {
        throw new SignerError("INVALID_ARGUMENT", "--delay and --flags are whole numbers");
      }
      const net = networkFromEnv();
      const live = p.flags.has("--broadcast");
      const handle = await loadHandle(live, { personaDir: PACKAGE_DIR });
      try {
        await assertDianaEndpoints(net);
        return json(
          await createRoom({
            net,
            handle,
            live,
            request: {
              label: need("--label"),
              admin: need("--admin"),
              delaySeconds: BigInt(delay),
              flags: Number(flags),
              uploaders: list("--uploaders"),
              grantors: list("--grantors"),
              guardians: list("--guardians"),
              relayers: list("--relayers"),
            },
          }),
        );
      } finally {
        handle.lock();
      }
    }
    case "revoke-leaves": {
      // Step 1 of a removal. Dry run unless --broadcast.
      const p = parseArgs(args, {
        flags: ["--broadcast"],
        options: ["--room", "--doc", "--leaves"],
      });
      const need = (k: string) => {
        const v = p.options.get(k);
        if (v === undefined) throw new SignerError("INVALID_ARGUMENT", `${k} is required`);
        return v;
      };
      const net = networkFromEnv();
      const live = p.flags.has("--broadcast");
      const handle = await loadHandle(live, { personaDir: PACKAGE_DIR });
      try {
        await assertDianaEndpoints(net);
        return json(
          await revokeLeaves({
            net,
            handle,
            live,
            request: {
              room: need("--room"),
              doc: need("--doc"),
              leaves: need("--leaves")
                .split(",")
                .map((x) => x.trim())
                .filter((x) => x !== ""),
            },
          }),
        );
      } finally {
        handle.lock();
      }
    }
    case "serve": {
      // The localhost bridge: foreground, in this terminal. Confirmations are asked here, so a terminal is required.
      const p = parseArgs(args, {
        flags: ["--dev", "--pair-link"],
        options: ["--port", "--keystore", "--idle-lock"],
        repeatable: ["--origin", "--vault-origin"],
      });
      if (!process.stdin.isTTY || !process.stderr.isTTY) {
        throw new SignerError(
          "NO_TTY",
          "the bridge asks for every confirmation in this terminal; there is none here. Run it in an interactive terminal.",
        );
      }
      const port = p.options.has("--port")
        ? positiveInt("--port", p.options.get("--port") as string, 65_535)
        : DEFAULT_PORT;
      const idle = p.options.get("--idle-lock") ?? "15m";
      const m = /^(\d{1,4})(s|m|h)$/.exec(idle);
      if (!m) throw new SignerError("INVALID_ARGUMENT", "--idle-lock is like 90s, 15m or 2h");
      const idleLockMs = Number(m[1]) * { s: 1000, m: 60_000, h: 3_600_000 }[m[2] as "s"];
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const terminal = new Terminal({ input: process.stdin, output: process.stderr });
      const serving = await runServe(
        {
          net,
          origins: p.lists.get("--origin") ?? [],
          port,
          dev: p.flags.has("--dev"),
          pairLink: p.flags.has("--pair-link"),
          vaultOrigins: p.lists.get("--vault-origin") ?? [],
          idleLockMs,
          ...(p.options.get("--keystore")
            ? { keystorePath: resolve(p.options.get("--keystore") as string) }
            : {}),
        },
        { terminal, passphrase: ttyPassphrase },
      );
      const quit = () => void serving.stop();
      process.once("SIGINT", quit);
      process.once("SIGTERM", quit);
      await serving.done;
      return;
    }
    case "verify-document": {
      // Keyless, V2: the chain facts come from the gateway, or with --light from block headers; the report says which.
      const p = parseArgs(args, {
        flags: ["--light", "--json"],
        options: [],
        repeatable: ["--witness"],
        positionals: 1,
      });
      const file = resolve(p.positionals[0] as string);
      const light = p.flags.has("--light");
      const witnesses = p.lists.get("--witness") ?? [];
      if (witnesses.length && !light) {
        throw new SignerError("INVALID_ARGUMENT", "--witness only means something with --light");
      }
      for (const w of witnesses) {
        let u: URL;
        try {
          u = new URL(w);
        } catch {
          throw new SignerError(
            "INVALID_ARGUMENT",
            "--witness is a node's RPC address (https://...)",
          );
        }
        const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
        if (
          (u.protocol !== "https:" && !(u.protocol === "http:" && local)) ||
          u.username ||
          u.password
        ) {
          throw new SignerError(
            "INVALID_ARGUMENT",
            "--witness must be an https address (or http on this machine) with no user name or password in it",
          );
        }
      }
      requireFile(file, "envelope", READ_LIMITS.envelope);
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const out = await verifyDocumentFile({
        net,
        envelopeFile: file,
        light,
        witnessRpcs: witnesses,
      });
      console.log(
        p.flags.has("--json")
          ? safeJson(
              JSON.parse(
                JSON.stringify(
                  {
                    verdict: out.verdict,
                    docId: out.docId,
                    signer: out.signer,
                    report: out.report,
                    trust: out.trust,
                    facts: out.facts,
                    header: out.header ?? null,
                  },
                  (_k, v) => (typeof v === "bigint" ? v.toString() : v),
                ),
              ),
            )
          : formatDocumentReport(out),
      );
      process.exitCode = out.exitCode;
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
      const maxAgeMs = parseMaxAgeDays(p.options.get("--max-age-days"));
      const cardsDir = p.options.get("--cards");
      const contract = p.options.get("--contract") ?? readRoomAddress();
      // Usage errors are all found before the network is touched (and exit 2, not 1).
      assertMaxAge(maxAgeMs);
      resolvePin(contract, p.options.get("--expect-codehash"));
      requireFile(resolve(p.positionals[0] as string), "envelope", READ_LIMITS.envelope);
      if (p.options.get("--body"))
        requireFile(resolve(p.options.get("--body") as string), "body", READ_LIMITS.body);
      if (p.options.get("--doc")) parseDocId(p.options.get("--doc") as string);
      const cards = cardsDir ? loadCards(resolve(cardsDir)) : undefined;
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const out = await verifyEnvelopeFile({
        net,
        envelopeFile: resolve(p.positionals[0] as string),
        contract,
        ...(p.options.get("--body")
          ? { bodyFile: resolve(p.options.get("--body") as string) }
          : {}),
        ...(cards ? { cards } : {}),
        ...(p.options.get("--expect-codehash")
          ? { expectCodeHash: p.options.get("--expect-codehash") as string }
          : {}),
        ...(p.options.get("--doc") ? { docId: parseDocId(p.options.get("--doc") as string) } : {}),
        ...(maxAgeMs !== undefined ? { maxAgeMs } : {}),
      });
      console.log(
        p.flags.has("--json")
          ? safeJson({ ...out.report, verdict: out.verdict })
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
          "--contract",
          "--expect-codehash",
          "--fee-mode",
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
        const j = readJsonBounded(resolve(seal), READ_LIMITS.json, "seal output") as Record<
          string,
          unknown
        >;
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
      return contractTx(registerDocCall(fields), p.flags.has("--broadcast"), p, sealUploader);
    }
    case "grant": {
      const p = parseArgs(args, {
        flags: ["--broadcast"],
        options: ["--doc", "--to", "--expiry", "--contract", "--expect-codehash", "--fee-mode"],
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
      return contractTx(call, p.flags.has("--broadcast"), p);
    }
    case "revoke": {
      const p = parseArgs(args, {
        flags: ["--broadcast"],
        options: ["--doc", "--to", "--contract", "--expect-codehash", "--fee-mode"],
      });
      const doc = p.options.get("--doc");
      const to = p.options.get("--to");
      if (!doc || !to) throw new SignerError("INVALID_ARGUMENT", "--doc and --to are required");
      return contractTx(
        revokeCall(bytesToHex(parseDocId(doc)), assertQorAddress(to)),
        p.flags.has("--broadcast"),
        p,
      );
    }
    case "record-access": {
      const p = parseArgs(args, {
        flags: ["--broadcast"],
        options: ["--doc", "--contract", "--expect-codehash", "--fee-mode"],
      });
      const doc = p.options.get("--doc");
      if (!doc) throw new SignerError("INVALID_ARGUMENT", "--doc is required");
      return contractTx(
        recordAccessCall(bytesToHex(parseDocId(doc))),
        p.flags.has("--broadcast"),
        p,
      );
    }
    case "check-access": {
      // Read-only: does the contract currently list a live grant for this account on this document?
      const p = parseArgs(args, {
        flags: [],
        options: ["--doc", "--who", "--contract", "--expect-codehash"],
      });
      const doc = p.options.get("--doc");
      const who = p.options.get("--who");
      if (!doc || !who) throw new SignerError("INVALID_ARGUMENT", "--doc and --who are required");
      assertQorAddress(who);
      const docId = parseDocId(doc);
      // Same trust rule as open and verify-envelope: the default contract is pinned, any other needs a pin.
      const contract = p.options.get("--contract") ?? readRoomAddress();
      resolvePin(contract, p.options.get("--expect-codehash"));
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const pinned = await assertCodeHash(net, contract, p.options.get("--expect-codehash"));
      const hasAccess = await viemRoomChain(net, contract).hasAccess(docId, qorToEvmAddress(who));
      json({ ...pinned, docId: bytesToHex(docId), who, hasAccess });
      return;
    }
    case "window-status": {
      parseArgs(args, { flags: [], options: [] });
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const id = await loadIdentity(false);
      const w = await readEvmWindow(net, id.address);
      json(JSON.parse(JSON.stringify(w, (_k, v) => (typeof v === "bigint" ? v.toString() : v))));
      return;
    }
    case "card": {
      const p = parseArgs(args, { flags: [], options: ["--out"] });
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const id = await loadIdentity(false);
      const state = await readKeyState(net, id.address);
      const card = issueCard(id, net.chainId, state);
      const out = p.options.get("--out");
      if (out) writeFileSync(resolve(out), `${JSON.stringify(card, null, 2)}\n`, { flag: "wx" });
      json(card);
      return;
    }
    case "verify-card": {
      const p = parseArgs(args, { flags: [], options: ["--max-age-days"], positionals: 1 });
      const maxAgeMs = parseMaxAgeDays(p.options.get("--max-age-days"));
      const card = readJsonBounded(
        resolve(p.positionals[0] as string),
        READ_LIMITS.card,
        "card",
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
        options: ["--doc", "--to", "--epoch", "--out", "--cards", "--uri", "--max-age-days"],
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
      const maxCardAgeMs = parseMaxAgeDays(p.options.get("--max-age-days"));
      requireFile(resolve(p.positionals[0] as string), "input", FILE_LIMITS.bodyBytes);
      const cardsDir = resolve(p.options.get("--cards") ?? "cards");
      if (!existsSync(cardsDir)) {
        throw new SignerError(
          "CARDS_DIR_MISSING",
          `${cardsDir} does not exist. Put each member's card (liro-signer card --out <file>) there, or pass --cards <dir>.`,
        );
      }
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const id = await loadIdentity(false);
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
          ...(maxCardAgeMs !== undefined ? { maxCardAgeMs } : {}),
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
      // Input files are checked (exists, is a file, within the size limit) before any network call.
      requireFile(resolve(p.positionals[0] as string), "envelope", READ_LIMITS.envelope);
      if (p.options.get("--body"))
        requireFile(resolve(p.options.get("--body") as string), "body", READ_LIMITS.body);
      const contract = p.options.get("--contract") ?? readRoomAddress();
      const net = networkFromEnv();
      await assertDianaEndpoints(net);
      const id = await loadIdentity(false);
      // Trust root: the contract's runtime code must be the one we expect before any record from it is believed.
      const pinned = await assertCodeHash(net, contract, p.options.get("--expect-codehash"));
      const ownerPin = pinnedContractInfo(contract, null).pinnedOwner;
      json({
        ...pinned,
        ...(await openFile({
          id,
          net,
          envelopeFile: resolve(p.positionals[0] as string),
          docId: parseDocId(doc),
          chain: viemRoomChain(net, contract),
          resolver: restResolver({ net }),
          // the default deployment carries the owner pin; a contract of your own has none
          ...(ownerPin ? { ownerPin } : {}),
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

/** Run the CLI with these arguments (the entry point, cli.ts, imports this lazily so `--help` never loads it). */
export const run = (argv: string[]): Promise<void> =>
  main(argv).catch((err: unknown) => {
    if (err instanceof LiroError) {
      // The envelope's explicit failure (UPLOADER_MISMATCH, COMMITMENT_FAILED, ...) is the product: show it.
      const details = err.details ? ` ${JSON.stringify(err.details)}` : "";
      console.error(redact(`liro-signer: ${err.code}: ${err.message}${details}`));
    } else if (err instanceof SignerError) {
      console.error(redact(`liro-signer: ${err.code}: ${err.message}`));
    } else {
      console.error(redact(`liro-signer: ${err instanceof Error ? err.message : String(err)}`));
    }
    process.exitCode = exitCodeForError(err);
  });
