import { createHash } from "node:crypto";
import { StargateClient } from "@cosmjs/stargate";
import { describeKemRegistryError } from "@qorechain/qoreseal";
import {
  buildRegisterPqcKeyMsg,
  closeEvmWindowMsg,
  EthNativeSigner,
  msg,
  openEvmWindowMsg,
  rotatePqcKeyMsg,
  signProofOfPossession,
} from "@qorechain/sdk";
import { assertQorAddress, type ChainState, type FetchLike } from "./chain.js";
import { type Network, SignerError } from "./config.js";
import { COSMOS_GAS_PRICE, exactHybridGas } from "./gas.js";
import { safeFetch } from "./http.js";
import type { Identity } from "./keys.js";
import type { SendOpts } from "./personas.js";
import { NETWORK_POLICY } from "./policy.js";
import { redactShort } from "./redact.js";
import { retryAsync } from "./retry.js";

export type Step =
  | "register-pqc"
  | "register-kem"
  | "rotate-kem"
  | "rotate-mldsa"
  | "open-window"
  | "close-window"
  | "send"
  | "native";

export interface ExtraOpts {
  window?: WindowOpts;
  send?: SendOpts;
  /** the new ML-DSA key and both consent signatures of a `rotate-mldsa` step */
  rotation?: { newPublicKey: Uint8Array; oldSignature: Uint8Array; newSignature: Uint8Array };
  /** the messages of a `native` step (a service's own transaction) */
  messages?: readonly { typeUrl: string; value: unknown }[];
  /** qor1 account that pays the fee through x/feegrant (the tx is still signed by the sender) */
  feeGranter?: string;
}

export interface WindowOpts {
  blocks: number;
  maxTxs: number;
  /** uqor: value plus the max fee of every admitted tx. */
  maxValueUqor: bigint;
  /** 0x contract addresses; empty = unscoped (the only kind that admits contract creation). */
  allowedTargets: string[];
}

/** Fixed gas caps, used when the account is not on chain yet and nothing can be simulated. */
const FIXED_GAS: Record<Step, bigint> = {
  "register-pqc": 600_000n,
  "register-kem": 400_000n,
  "rotate-kem": 400_000n,
  /** measured on diana: 460,144 gas */
  "rotate-mldsa": 800_000n,
  "open-window": 300_000n,
  "close-window": 300_000n,
  send: 250_000n,
  /** a service's own messages (a fee grant is about 180k): a generous cap for when nothing can be simulated */
  native: 500_000n,
};
const ML_KEM_1024_ALGORITHM_ID = 2;

export function equalBytes(a: Uint8Array | undefined, b: Uint8Array | undefined): boolean {
  if (!a || !b || a.length !== b.length) return false;
  return a.every((v, i) => v === b[i]);
}

/**
 * The only order the chain accepts, enforced before anything is signed:
 * ML-DSA key first (it is the account's first tx), then the KEM key. The chain charges the fee
 * for a duplicate registration and then refuses it, so the status read is mandatory, not optional.
 */
export function assertStepAllowed(step: Step, state: ChainState, id: Identity): void {
  if (step === "register-pqc") {
    if (state.pqc.registered) {
      throw new SignerError(
        "ORDER_ALREADY_REGISTERED",
        `${id.address} already has an ML-DSA key on chain. A second registration is refused AFTER the fee is charged, so nothing was sent.`,
      );
    }
    return;
  }
  if (step === "open-window" || step === "close-window" || step === "send" || step === "native") {
    if (!state.pqc.registered || !equalBytes(state.pqc.publicKey, id.pqc.publicKey)) {
      throw new SignerError(
        "ORDER_NEEDS_PQC_KEY",
        `${id.address} needs its own ML-DSA key on chain before it can sign a hybrid tx (open a window, send).`,
      );
    }
    return;
  }
  if (step === "rotate-mldsa") {
    // the OLD key signs the tx (id.pqc is the currently registered one); the new key is in the message
    if (!state.pqc.registered || !equalBytes(state.pqc.publicKey, id.pqc.publicKey)) {
      throw new SignerError(
        "ORDER_NEEDS_PQC_KEY",
        `${id.address} can only rotate from the ML-DSA key registered on chain.`,
      );
    }
    return;
  }
  if (step === "rotate-kem") {
    // a REPLACEMENT: the chain keeps one KEM key per account, and registering again replaces it (and resets its height)
    if (!state.pqc.registered || !equalBytes(state.pqc.publicKey, id.pqc.publicKey)) {
      throw new SignerError(
        "ORDER_NEEDS_PQC_KEY",
        `${id.address} needs its own ML-DSA key on chain before it can sign a hybrid tx.`,
      );
    }
    if (state.kem.registered && equalBytes(state.kem.publicKey, id.seal.mlkemPublicKey)) {
      throw new SignerError(
        "ORDER_ALREADY_REGISTERED",
        `${id.address} already publishes exactly this KEM key: nothing to rotate.`,
      );
    }
    return;
  }
  if (!state.pqc.registered) {
    throw new SignerError(
      "ORDER_NEEDS_PQC_KEY",
      `${id.address} has no ML-DSA key on chain yet. Run register-pqc first (pqc error 254 otherwise).`,
    );
  }
  if (!equalBytes(state.pqc.publicKey, id.pqc.publicKey)) {
    throw new SignerError(
      "PQC_KEY_MISMATCH",
      "The ML-DSA key registered for this account is not the one derived from QORE_MNEMONIC. Wrong mnemonic?",
    );
  }
  if (state.kem.registered) {
    throw new SignerError(
      "ORDER_ALREADY_REGISTERED",
      `${id.address} already has a KEM key on chain (pqc error 253, one key per account). Nothing was sent.`,
    );
  }
}

export interface TxPlan {
  step: Step;
  sender: string;
  signMode: "classical" | "hybrid";
  messages: PlanMessage[];
  gas: bigint;
  gasSource: "simulated" | "fixed-cap";
  fee: { amount: { denom: "uqor"; amount: string }[]; gas: string; granter?: string };
  accountNumber: bigint;
  sequence: bigint;
  accountOnChain: boolean;
  /** uqor moved by the tx itself (a send), on top of the fee. */
  valueUqor: bigint;
  /**
   * What the node said when asked to simulate the signed tx. A tx whose simulation was `refused` is NEVER
   * broadcast; `skipped` only happens when the account does not exist yet (nothing to simulate against).
   */
  simulation: SimulationSummary;
}

export type SimulationSummary =
  | { status: "ok" }
  | { status: "skipped"; reason: string }
  | { status: "refused"; code?: number; message: string };

/** What one simulate request came to. `unavailable` is retried; `refused` and `ok` are final. */
export type SimulationOutcome =
  | { status: "ok"; gasUsed: bigint }
  | { status: "refused"; code?: number; message: string }
  | { status: "unavailable"; reason: string };

/**
 * A simulated gas figure outside this range is not believed, whatever the node says: the gas limit sets the
 * fee (the chain charges the limit, not the use), so a hostile or broken gateway that answered "49,000,000"
 * would otherwise pick a ~7.5 QOR fee. The ceilings are 2x the fixed caps above, and the measured usage on
 * diana (register-pqc 299 k, register-kem 268 k, open-window 189 k, send 201 k) sits well inside them.
 * Worst fee at a ceiling: register-pqc 1.2 M gas x 0.11 = 132 k uqor (0.13 QOR).
 * The floor is 100 k, not the 21 k EVM intrinsic cost: every Cosmos tx here carries a hybrid (ML-DSA) signature, whose
 * verification alone is far above that, and the smallest measured usage is 189 k (open-window). A lower figure means
 * the node did not really simulate (a stub answering 21000), and a gas limit sized from it would fail on chain.
 */
const GAS_FLOOR = 100_000n;
const GAS_CEILING: Record<Step, bigint> = {
  "register-pqc": 1_200_000n,
  "register-kem": 800_000n,
  "rotate-kem": 800_000n,
  "rotate-mldsa": 1_600_000n,
  "open-window": 600_000n,
  "close-window": 600_000n,
  send: 500_000n,
  native: 1_000_000n,
};

/** The chain refuses a Cosmos tx asking for more gas than this (the SDK checks it before signing too). */
export const COSMOS_TX_GAS_CAP = 50_000_000n;

/** HTTP statuses that describe the connection (auth, proxy, timeout, early hints), not the tx. */
const HTTP_NOT_ABOUT_THE_TX = new Set([401, 403, 407, 408, 425, 429, 502, 503, 504]);
/** Node errors that arrive as gRPC "unknown" (code 2) although they are transient, not a verdict on the tx. */
const TRANSIENT_MESSAGE =
  /context deadline exceeded|mempool is full|timed? ?out|connection (refused|reset)|\beof\b|too many (concurrent )?requests|temporarily unavailable|service unavailable|try again/i;

/** gRPC status codes of a failure that says nothing about the tx: cancelled, deadline, exhausted, unimplemented, internal, unavailable, data loss. */
const GRPC_NOT_ABOUT_THE_TX = new Set([1, 4, 8, 12, 13, 14, 15]);
/**
 * Read the node's answer to POST /cosmos/tx/v1beta1/simulate (pure, so it can be tested without a node).
 * Measured on diana: a refusal is HTTP 500 with JSON {"code":2,"message":"...already registered..."}; an
 * unimplemented route is 501 {"code":12}; a malformed tx is 500 {"code":2,...}. The gRPC `code` in the body,
 * not the HTTP status, says whether the node judged the tx (refused) or failed to (unavailable).
 */
export function classifySimulation(status: number, bodyText: string): SimulationOutcome {
  if (HTTP_NOT_ABOUT_THE_TX.has(status)) {
    return { status: "unavailable", reason: `HTTP ${status}` };
  }
  let json: unknown;
  try {
    json = JSON.parse(bodyText);
  } catch {
    return { status: "unavailable", reason: `HTTP ${status} with a non-JSON body` };
  }
  const o = (json ?? {}) as { gas_info?: { gas_used?: string }; code?: unknown; message?: unknown };
  if (status >= 200 && status < 300) {
    const used = o.gas_info?.gas_used;
    if (!used || !/^\d+$/.test(used)) {
      return { status: "unavailable", reason: "the simulate answer has no gas_used" };
    }
    const gasUsed = BigInt(used);
    // A zero would size the gas limit at 2 000 (out of gas, fee lost); a value the chain would refuse to
    // accept is no estimate either. Neither is a success.
    if (gasUsed === 0n || exactHybridGas(gasUsed) > COSMOS_TX_GAS_CAP) {
      return { status: "unavailable", reason: `implausible gas_used ${used}` };
    }
    return { status: "ok", gasUsed };
  }
  const code = typeof o.code === "number" ? o.code : undefined;
  const message = typeof o.message === "string" ? o.message : "";
  if (code === undefined || !message) {
    return { status: "unavailable", reason: `HTTP ${status} without a gRPC status body` };
  }
  if (
    GRPC_NOT_ABOUT_THE_TX.has(code) ||
    HTTP_NOT_ABOUT_THE_TX.has(status) ||
    TRANSIENT_MESSAGE.test(message)
  ) {
    return {
      status: "unavailable",
      reason: `HTTP ${status}, gRPC ${code}: ${message.slice(0, 160)}`,
    };
  }
  return { status: "refused", code, message: message.slice(0, 600) };
}

/** Retries for a simulation that could not be judged: the CLI's single retry policy (policy.ts). */
const SIMULATE_ATTEMPTS = NETWORK_POLICY.attempts;
const SIMULATE_BASE_DELAY_MS = NETWORK_POLICY.baseDelayMs;

/** One message of a plan: a type URL and its value (the SDK's EncodeObject shape). */
export interface PlanMessage {
  typeUrl: string;
  value: unknown;
}

function buildMessages(step: Step, id: Identity, net: Network, extra: ExtraOpts): PlanMessage[] {
  const { window, send } = extra;
  if (step === "send") {
    if (!send) throw new SignerError("INVALID_ARGUMENT", "send needs send options");
    return [
      {
        typeUrl: "/cosmos.bank.v1beta1.MsgSend",
        value: {
          fromAddress: id.address,
          toAddress: send.to,
          amount: [{ denom: "uqor", amount: send.amountUqor.toString() }],
        },
      },
    ];
  }
  if (step === "open-window") {
    if (!window) throw new SignerError("INVALID_ARGUMENT", "open-window needs window options");
    return [
      openEvmWindowMsg({
        sender: id.address,
        blocks: window.blocks,
        maxTxs: window.maxTxs,
        maxValue: window.maxValueUqor.toString(),
        ...(window.allowedTargets.length > 0 ? { allowedTargets: window.allowedTargets } : {}),
      }),
    ];
  }
  if (step === "native") {
    if (!extra.messages || extra.messages.length === 0) {
      throw new SignerError("INVALID_ARGUMENT", "a native transaction needs at least one message");
    }
    return [...extra.messages];
  }
  if (step === "rotate-mldsa") {
    const r = extra.rotation;
    if (!r)
      throw new SignerError(
        "INVALID_ARGUMENT",
        "rotate-mldsa needs the new key and both signatures",
      );
    return [
      rotatePqcKeyMsg({
        sender: id.address,
        oldPublicKey: id.pqc.publicKey,
        newPublicKey: r.newPublicKey,
        oldSignature: r.oldSignature,
        newSignature: r.newSignature,
      }),
    ];
  }
  if (step === "close-window") return [closeEvmWindowMsg(id.address)];
  if (step === "register-pqc") {
    return [
      buildRegisterPqcKeyMsg(id.address, {
        pqcKeypair: id.pqc,
        ecdsaPubkey: id.classicalKey.publicKey,
        proofOfPossession: signProofOfPossession({
          chainId: net.chainId,
          account: id.address,
          keypair: id.pqc,
        }),
      }),
    ];
  }
  return [
    msg.pqc.registerKemKey({
      sender: id.address,
      algorithmId: ML_KEM_1024_ALGORITHM_ID,
      publicKey: id.seal.mlkemPublicKey,
    }),
  ];
}

function feeFor(gas: bigint, granter?: string): TxPlan["fee"] {
  const amount =
    (gas * COSMOS_GAS_PRICE.numerator + COSMOS_GAS_PRICE.denominator - 1n) /
    COSMOS_GAS_PRICE.denominator; // ceil
  return {
    amount: [{ denom: "uqor", amount: amount.toString() }],
    gas: gas.toString(),
    ...(granter ? { granter } : {}),
  };
}

function signerFor(id: Identity, net: Network, signMode: TxPlan["signMode"]) {
  return new EthNativeSigner(id.account, { signMode, rest: net.rest, fetch: safeFetch });
}

export async function buildPlan(
  step: Step,
  id: Identity,
  net: Network,
  state: ChainState,
  f: FetchLike = safeFetch,
  extra: ExtraOpts = {},
  sleep?: (ms: number) => Promise<void>,
): Promise<TxPlan> {
  if (extra.feeGranter !== undefined) {
    assertQorAddress(extra.feeGranter);
    if (extra.feeGranter === id.address) {
      throw new SignerError(
        "INVALID_ARGUMENT",
        "the fee granter is the sender itself: omit --fee-granter",
      );
    }
  }
  const signMode = step === "register-pqc" ? "classical" : "hybrid";
  const messages = buildMessages(step, id, net, extra);
  const base = {
    step,
    sender: id.address,
    signMode,
    messages,
    accountNumber: state.account?.accountNumber ?? 0n,
    sequence: state.account?.sequence ?? 0n,
    accountOnChain: state.account !== null,
    valueUqor: extra.send?.amountUqor ?? 0n,
  } as const;

  // Estimate gas by simulating, but only when the account exists (a simulation needs its account number).
  let gas = FIXED_GAS[step];
  let gasSource: TxPlan["gasSource"] = "fixed-cap";
  let simulation: SimulationSummary = {
    status: "skipped",
    reason: "the account does not exist on chain yet, so there is nothing to simulate against",
  };
  if (state.account) {
    const outcome = await simulateGas(
      { ...base, fee: feeFor(gas, extra.feeGranter) },
      id,
      net,
      f,
      sleep,
    );
    if (outcome.status === "ok") {
      if (outcome.gasUsed < GAS_FLOOR || outcome.gasUsed > GAS_CEILING[step]) {
        throw new SignerError(
          "SIMULATION_IMPLAUSIBLE",
          `the node simulated ${outcome.gasUsed} gas for ${step}; a plausible figure is ${GAS_FLOOR} to ${GAS_CEILING[step]}. Not using it to size a fee. Nothing was sent.`,
        );
      }
      gas = exactHybridGas(outcome.gasUsed);
      gasSource = "simulated";
      simulation = { status: "ok" };
    } else if (outcome.status === "refused") {
      // The node judged the tx and said no. Keep the cap only so a dry run has a fee to show; it is never sent.
      simulation = {
        status: "refused",
        ...(outcome.code !== undefined ? { code: outcome.code } : {}),
        message: outcome.message,
      };
    } else {
      throw new SignerError(
        "NETWORK_UNAVAILABLE",
        `could not simulate the tx (${outcome.reason}) after ${SIMULATE_ATTEMPTS} tries. Nothing was sent.`,
      );
    }
  }
  return { ...base, gas, gasSource, fee: feeFor(gas, extra.feeGranter), simulation };
}

export async function signPlan(
  plan: Pick<TxPlan, "signMode" | "messages" | "fee" | "accountNumber" | "sequence">,
  id: Identity,
  net: Network,
) {
  const signer = signerFor(id, net, plan.signMode);
  const signBytesVersion =
    net.signBytesVersion ?? (await signer.resolveSignBytesVersion(net.chainId));
  return signer.sign({
    chainId: net.chainId,
    accountNumber: plan.accountNumber,
    sequence: plan.sequence,
    messages: plan.messages,
    fee: plan.fee,
    signBytesVersion,
  });
}

async function simulateOnce(
  plan: Pick<TxPlan, "signMode" | "messages" | "fee" | "accountNumber" | "sequence">,
  id: Identity,
  net: Network,
  f: FetchLike,
): Promise<SimulationOutcome> {
  try {
    const signed = await signPlan(plan, id, net);
    const res = await f(`${net.rest}/cosmos/tx/v1beta1/simulate`, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "liro-signer" },
      body: JSON.stringify({ tx_bytes: Buffer.from(signed.txRawBytes).toString("base64") }),
    });
    return classifySimulation(res.status, await res.text());
  } catch (err) {
    return {
      status: "unavailable",
      reason: redactShort(err instanceof Error ? err.message : String(err), 160),
    };
  }
}

/** Simulate, retrying only what could not be judged. A refusal or a success is returned at once. */
export async function simulateGas(
  plan: Pick<TxPlan, "signMode" | "messages" | "fee" | "accountNumber" | "sequence">,
  id: Identity,
  net: Network,
  f: FetchLike,
  sleep?: (ms: number) => Promise<void>,
): Promise<SimulationOutcome> {
  return retryAsync(
    () => simulateOnce(plan, id, net, f),
    (o) => o.status === "unavailable",
    {
      attempts: SIMULATE_ATTEMPTS,
      baseDelayMs: SIMULATE_BASE_DELAY_MS,
      ...(sleep ? { sleep } : {}),
    },
  );
}

export interface DryRunReport {
  dryRun: true;
  broadcast: false;
  step: Step;
  chainId: string;
  sender: string;
  signMode: TxPlan["signMode"];
  messages: { typeUrl: string; sender: string; detail: string }[];
  fee: TxPlan["fee"];
  gasSource: TxPlan["gasSource"];
  simulation: SimulationSummary;
  accountNumber: string;
  sequence: string;
  accountOnChain: boolean;
  signedTxBytes: number;
  signedTxSha256: string;
}

const sha256hex = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

/** Sign the tx offline and describe it. Nothing is broadcast, and no secret is printed. */
export async function dryRun(plan: TxPlan, id: Identity, net: Network): Promise<DryRunReport> {
  const signed = await signPlan(plan, id, net);
  return {
    dryRun: true,
    broadcast: false,
    step: plan.step,
    chainId: net.chainId,
    sender: plan.sender,
    signMode: plan.signMode,
    messages: plan.messages.map((m) => {
      const v = m.value as Record<string, unknown>;
      const key = (v.publicKey ?? v.pqcPublicKey) as Uint8Array | undefined;
      return {
        typeUrl: m.typeUrl,
        sender: String(v.sender ?? v.fromAddress),
        detail: key
          ? `public key ${key.length} bytes, sha256 ${sha256hex(key).slice(0, 16)}…`
          : v.toAddress
            ? `send ${JSON.stringify(v.amount)} to ${String(v.toAddress)}`
            : "no key field",
      };
    }),
    fee: plan.fee,
    gasSource: plan.gasSource,
    simulation: plan.simulation,
    accountNumber: plan.accountNumber.toString(),
    sequence: plan.sequence.toString(),
    accountOnChain: plan.accountOnChain,
    signedTxBytes: signed.txRawBytes.length,
    signedTxSha256: sha256hex(signed.txRawBytes),
  };
}

export interface BroadcastResult {
  txHash: string;
  code: number;
  height?: number;
  gasUsed?: string;
  rawLog?: string;
}

export async function broadcast(
  plan: TxPlan,
  id: Identity,
  net: Network,
): Promise<BroadcastResult> {
  // The last line of defence, checked before any connection: the node already said this tx would fail.
  if (plan.simulation.status === "refused") {
    throw new SignerError(
      "TX_WOULD_FAIL",
      `the node refused this tx when simulating it: ${plan.simulation.message}. Nothing was sent.`,
    );
  }
  const needed = BigInt(plan.fee.amount[0]?.amount ?? "0");
  const client = await StargateClient.connect(net.rpc);
  try {
    // The RPC the tx is about to go to must itself say it is diana (the check in net.ts used /status).
    const live = await client.getChainId();
    if (live !== net.chainId) {
      throw new SignerError(
        "NETWORK_REFUSED",
        `broadcast RPC reports chain "${live}", not ${net.chainId}`,
      );
    }
    const signer = signerFor(id, net, plan.signMode);
    const res = await signer.signAndBroadcast(client, {
      chainId: net.chainId,
      accountNumber: plan.accountNumber,
      sequence: plan.sequence,
      messages: plan.messages,
      fee: plan.fee,
    });
    if (res.code !== 0) {
      const hint = describeKemRegistryError("pqc", res.code);
      throw new SignerError(
        "TX_REFUSED",
        `tx ${res.transactionHash} refused with code ${res.code}${hint ? ` (${hint})` : ""}: ${res.rawLog ?? ""} (fee up to ${needed} uqor may have been charged)`,
      );
    }
    return {
      txHash: res.transactionHash,
      code: res.code,
      height: res.height,
      gasUsed: res.gasUsed?.toString(),
      rawLog: res.rawLog,
    };
  } finally {
    client.disconnect();
  }
}

export { exactHybridGas };
