import { createHash } from "node:crypto";
import { StargateClient } from "@cosmjs/stargate";
import { describeKemRegistryError } from "@qorechain/qoreseal";
import {
  buildRegisterPqcKeyMsg,
  EthNativeSigner,
  msg,
  openEvmWindowMsg,
  signProofOfPossession,
} from "@qorechain/sdk";
import type { ChainState, FetchLike } from "./chain.js";
import { type Network, SignerError } from "./config.js";
import { safeFetch } from "./http.js";
import type { Identity } from "./keys.js";
import type { SendOpts } from "./personas.js";

export type Step = "register-pqc" | "register-kem" | "open-window" | "send";

export interface ExtraOpts {
  window?: WindowOpts;
  send?: SendOpts;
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
  "open-window": 300_000n,
  send: 250_000n,
};
/** Client-side gas price: the SDK default, above the 0.1 uqor/gas network floor. */
const GAS_PRICE_NUM = 15n; // 0.15 uqor/gas = 15/100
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
  if (step === "open-window" || step === "send") {
    if (!state.pqc.registered || !equalBytes(state.pqc.publicKey, id.pqc.publicKey)) {
      throw new SignerError(
        "ORDER_NEEDS_PQC_KEY",
        `${id.address} needs its own ML-DSA key on chain before it can sign a hybrid tx (open a window, send).`,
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
  messages: ReturnType<typeof buildMessages>;
  gas: bigint;
  gasSource: "simulated" | "fixed-cap";
  fee: { amount: { denom: "uqor"; amount: string }[]; gas: string };
  accountNumber: bigint;
  sequence: bigint;
  accountOnChain: boolean;
  /** uqor moved by the tx itself (a send), on top of the fee. */
  valueUqor: bigint;
}

function buildMessages(step: Step, id: Identity, net: Network, extra: ExtraOpts) {
  const { window, send } = extra;
  if (step === "send") {
    if (!send) throw new SignerError("BAD_ARGS", "send needs send options");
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
    if (!window) throw new SignerError("BAD_ARGS", "open-window needs window options");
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

function feeFor(gas: bigint): TxPlan["fee"] {
  const amount = (gas * GAS_PRICE_NUM + 99n) / 100n; // ceil
  return { amount: [{ denom: "uqor", amount: amount.toString() }], gas: gas.toString() };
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
): Promise<TxPlan> {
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

  // Estimate gas by simulating with the fixed cap, but only when the account exists.
  let gas = FIXED_GAS[step];
  let gasSource: TxPlan["gasSource"] = "fixed-cap";
  if (state.account) {
    const simulated = await simulateGas({ ...base, fee: feeFor(gas) }, id, net, f);
    if (simulated !== null) {
      gas = (simulated * 102n + 99n) / 100n + 2000n; // the chain's exact-hybrid-gas rule
      gasSource = "simulated";
    }
  }
  return { ...base, gas, gasSource, fee: feeFor(gas) };
}

async function signPlan(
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

/** null when the node cannot simulate (the caller keeps the fixed cap). */
async function simulateGas(
  plan: Pick<TxPlan, "signMode" | "messages" | "fee" | "accountNumber" | "sequence">,
  id: Identity,
  net: Network,
  f: FetchLike,
): Promise<bigint | null> {
  try {
    const signed = await signPlan(plan, id, net);
    const res = await f(`${net.rest}/cosmos/tx/v1beta1/simulate`, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "liro-signer" },
      body: JSON.stringify({ tx_bytes: Buffer.from(signed.txRawBytes).toString("base64") }),
    });
    if (!res.ok) return null;
    const used = ((await res.json()) as { gas_info?: { gas_used?: string } }).gas_info?.gas_used;
    return used ? BigInt(used) : null;
  } catch {
    return null;
  }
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
