import { IMMUTABLE_RANGES, liroEscrowAbi } from "@liro/abi";
import { LIRO, PROFILES, type ProfileId } from "@liro/envelope";
import { type Hex, isAddress, keccak256, parseAbi } from "viem";
import { evmPublicClient } from "../clients.js";
import { type Network, SignerError } from "../config.js";
import { chainFor, maskedKeccak } from "../evm.js";
import { classifyEvmError } from "../txs.js";

/**
 * The escrow behind paid access (SPEC-PAYMENT), as the bridge sees it: where it is, how it is recognised, and its views.
 * The address comes from the network profile only. A development override (`LIRO_ESCROW_ADDRESS` with
 * `LIRO_ESCROW_CODEHASHES`) exists for a local test chain: it needs `--dev` and refuses the two QoreChain networks (9800,
 * 9801), so an environment variable can never point a payment at another contract on a real network. The code hash is
 * checked either way: a profile holds the exact runtime hash of its deployment; the override is checked against the package
 * hash with the immutable ranges zeroed (a local deployment's constructor arguments are its own).
 */
export const ESCROW_NOT_AVAILABLE =
  "payments are not available on this network: no escrow is deployed and pinned for it";

/** QoreChain testnet and mainnet: the override is refused on these. */
const REAL_EVM_CHAINS = new Set([9800, 9801]);
const HASH = /^0x[0-9a-f]{64}$/;

export type MaskRanges = readonly (readonly [number, number])[];

export interface EscrowTarget {
  address: Hex;
  codeHashes: readonly string[];
  maskRanges: MaskRanges;
  evmChainId: number;
  /** where the address came from: the pinned profile, or the development override */
  source: "profile" | "dev-override";
}

export interface EscrowOffer {
  payee: Hex;
  open: boolean;
  deliverWindow: number;
  confirmWindow: number;
  disputeWindow: number;
  token: Hex;
  price: bigint;
  arbiter: Hex;
  termsHash: Hex;
}
export interface EscrowOrder {
  payer: Hex;
  paidAt: bigint;
  deliverBy: bigint;
  state: number;
  amount: bigint;
  deliveredAt: bigint;
  disputedAt: bigint;
  offerIx: number;
  reqCommit: Hex;
}
export interface TokenInfo {
  symbol: string;
  decimals: number;
}

/** What the routes read from the escrow and the tokens. Tests hand in a fake. */
export interface EscrowViews {
  offer(offerId: Hex): Promise<EscrowOffer>;
  order(orderId: Hex): Promise<{ order: EscrowOrder; offer: EscrowOffer }>;
  /** the id an offer made by `payee` with `salt` gets */
  offerIdOf(payee: Hex, salt: Hex): Promise<Hex>;
  orderIdOf(offerId: Hex, payer: Hex, reqCommit: Hex): Promise<Hex>;
  creditOf(token: Hex, account: Hex): Promise<bigint>;
  tokenConfig(token: Hex): Promise<{ allowed: boolean; minPrice: bigint; arbiterFloor: bigint }>;
  nativeQuantum(): Promise<bigint>;
  /** the ERC-20 facts shown to the person: how to name the amount, what they hold, what the escrow may already take */
  tokenInfo(token: Hex): Promise<TokenInfo>;
  tokenBalance(token: Hex, account: Hex): Promise<bigint>;
  allowance(token: Hex, owner: Hex, spender: Hex): Promise<bigint>;
  nativeBalance(account: Hex): Promise<bigint>;
  /** the code hash of a token contract, for the approve call (a token cannot be pinned in advance: the escrow's list vouches for it) */
  codeHashOf(address: Hex): Promise<string>;
}

export interface EscrowContext extends EscrowTarget {
  views: EscrowViews;
  /** Refuses an RPC that is not the target's chain and code that is not a pinned release. Retried after a failure. */
  verifyIdentity(): Promise<void>;
}

const MASK: MaskRanges =
  (IMMUTABLE_RANGES as Record<string, readonly (readonly number[])[]>).LiroEscrow?.map(
    (r) => [r[0] as number, r[1] as number] as const,
  ) ?? [];

/** The escrow this network's profile pins, or the development override when it is allowed; undefined when there is none. */
export function resolveEscrow(
  net: Pick<Network, "profile" | "evmChainId">,
  o: { dev?: boolean; env?: NodeJS.ProcessEnv } = {},
): EscrowTarget | undefined {
  const env = o.env ?? process.env;
  const evmChainId = net.evmChainId ?? LIRO.evmChainId;
  const addr = env.LIRO_ESCROW_ADDRESS?.trim();
  if (addr) {
    if (!o.dev || REAL_EVM_CHAINS.has(evmChainId)) {
      throw new SignerError(
        "ESCROW_OVERRIDE_REFUSED",
        `LIRO_ESCROW_ADDRESS is set, but it is honoured only with --dev on a chain that is not QoreChain's (${[...REAL_EVM_CHAINS].join(" or ")}). On a real network the escrow comes from the pinned profile. Unset it.`,
      );
    }
    if (!isAddress(addr, { strict: false })) {
      throw new SignerError("INVALID_ARGUMENT", "LIRO_ESCROW_ADDRESS is not a valid 0x address");
    }
    const hashes = (env.LIRO_ESCROW_CODEHASHES ?? "")
      .split(",")
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean);
    if (hashes.length === 0 || hashes.some((h) => !HASH.test(h))) {
      throw new SignerError(
        "INVALID_ARGUMENT",
        "LIRO_ESCROW_CODEHASHES must list the masked code hash(es) of the escrow (0x + 64 hex, comma separated): the code check is never skipped",
      );
    }
    return {
      address: addr.toLowerCase() as Hex,
      codeHashes: hashes,
      maskRanges: MASK,
      evmChainId,
      source: "dev-override",
    };
  }
  const pinned = PROFILES[(net.profile ?? "diana") as ProfileId]?.deployments.v2?.escrow;
  if (!pinned) return undefined;
  // A profile holds the EXACT runtime code hash of its deployment. The masked package hash does not cover the three values
  // the constructor fixes (who lists tokens, the delay, the native unit), so it is not enough to call a deployment reviewed.
  return {
    address: pinned.address.toLowerCase() as Hex,
    codeHashes: pinned.codeHashes.map((h) => h.toLowerCase()),
    maskRanges: [],
    evmChainId,
    source: "profile",
  };
}

const erc20 = parseAbi([
  "function symbol() view returns (string)",
  "function decimals() view returns (uint8)",
  "function balanceOf(address) view returns (uint256)",
  "function allowance(address owner, address spender) view returns (uint256)",
]);

/** A read of the chain, with its failure said as what it is: the escrow's own "unknown", or the node not answering. */
async function rpc<T>(read: () => Promise<T>): Promise<T> {
  try {
    return await read();
  } catch (err) {
    const f = classifyEvmError(err);
    if (f.kind === "revert" && f.reason === "UnknownOffer")
      throw new SignerError("UNKNOWN_OFFER", "the escrow has no such offer");
    if (f.kind === "revert" && f.reason === "UnknownOrder")
      throw new SignerError("UNKNOWN_ORDER", "the escrow has no such order");
    throw new SignerError(
      "NETWORK_UNAVAILABLE",
      `reading the chain failed: ${f.kind === "network" ? f.message : f.reason}. Nothing was sent.`,
    );
  }
}

/** A function the token may simply not have: its revert means "absent"; a node that does not answer is still a failure. */
async function optional<T>(read: () => Promise<T>): Promise<T | undefined> {
  try {
    return await read();
  } catch (err) {
    if (classifyEvmError(err).kind === "revert") return undefined;
    return rpc(() => Promise.reject(err));
  }
}

/** The live escrow over viem. Nothing here writes. */
export function liveEscrowContext(net: Network, target: EscrowTarget): EscrowContext {
  const client = evmPublicClient(net, chainFor(net));
  const address = target.address;
  const read = <F extends string>(functionName: F, args: readonly unknown[] = []) =>
    rpc(
      () =>
        client.readContract({
          address,
          abi: liroEscrowAbi,
          functionName,
          args,
        } as never) as Promise<never>,
    );
  const toOffer = (o: Record<string, unknown>): EscrowOffer => ({
    payee: o.payee as Hex,
    open: o.open as boolean,
    deliverWindow: Number(o.deliverWindow),
    confirmWindow: Number(o.confirmWindow),
    disputeWindow: Number(o.disputeWindow),
    token: o.token as Hex,
    price: o.price as bigint,
    arbiter: o.arbiter as Hex,
    termsHash: o.termsHash as Hex,
  });
  const toOrder = (o: Record<string, unknown>): EscrowOrder => ({
    payer: o.payer as Hex,
    paidAt: BigInt(o.paidAt as bigint),
    deliverBy: BigInt(o.deliverBy as bigint),
    state: Number(o.state),
    amount: o.amount as bigint,
    deliveredAt: BigInt(o.deliveredAt as bigint),
    disputedAt: BigInt(o.disputedAt as bigint),
    offerIx: Number(o.offerIx),
    reqCommit: o.reqCommit as Hex,
  });
  const views: EscrowViews = {
    offer: async (id) => toOffer((await read("offer", [id])) as Record<string, unknown>),
    order: async (id) => {
      const [od, o] = (await read("order", [id])) as unknown as [
        Record<string, unknown>,
        Record<string, unknown>,
      ];
      return { order: toOrder(od), offer: toOffer(o) };
    },
    offerIdOf: (payee, salt) => read("offerIdOf", [payee, salt]),
    orderIdOf: (offerId, payer, c) => read("orderIdOf", [offerId, payer, c]),
    creditOf: (token, account) => read("creditOf", [token, account]),
    tokenConfig: async (token) => {
      const r = (await read("tokenConfig", [token])) as unknown as readonly [
        boolean,
        bigint,
        bigint,
      ];
      return { allowed: r[0], minPrice: r[1], arbiterFloor: r[2] };
    },
    nativeQuantum: () => read("nativeQuantum"),
    // `symbol` and `decimals` are optional in ERC-20: a token without them is shown in its raw units, never guessed
    tokenInfo: async (token) => {
      const decimals = await optional(() =>
        client.readContract({ address: token, abi: erc20, functionName: "decimals" }),
      );
      const symbol = await optional(() =>
        client.readContract({ address: token, abi: erc20, functionName: "symbol" }),
      );
      return decimals === undefined
        ? { symbol: "units", decimals: 0 }
        : { symbol: symbol ?? "(no symbol)", decimals: Number(decimals) };
    },
    tokenBalance: (token, account) =>
      rpc(() =>
        client.readContract({
          address: token,
          abi: erc20,
          functionName: "balanceOf",
          args: [account],
        }),
      ),
    allowance: (token, owner, spender) =>
      rpc(() =>
        client.readContract({
          address: token,
          abi: erc20,
          functionName: "allowance",
          args: [owner, spender],
        }),
      ),
    nativeBalance: (account) => rpc(() => client.getBalance({ address: account })),
    codeHashOf: async (a) => {
      const code = await rpc(() => client.getCode({ address: a }));
      if (!code || code === "0x") throw new SignerError("NO_CONTRACT", `no contract code at ${a}`);
      return keccak256(code);
    },
  };
  let identity: Promise<void> | undefined;
  const verifyIdentity = () => {
    if (!identity) {
      const mine = (async () => {
        const id = await rpc(() => client.getChainId());
        if (id !== target.evmChainId) {
          throw new SignerError(
            "WRONG_CHAIN",
            `the RPC reports chain ${id}, not ${target.evmChainId}: nothing was sent`,
          );
        }
        const code = await rpc(() => client.getCode({ address }));
        if (!code || code === "0x") {
          throw new SignerError("NO_CONTRACT", "no contract code at the escrow address");
        }
        if (!target.codeHashes.includes(maskedKeccak(code, target.maskRanges).toLowerCase())) {
          throw new SignerError(
            "CODEHASH_MISMATCH",
            "the code at the escrow address is not a pinned release of LiroEscrow",
          );
        }
      })();
      mine.catch(() => {
        if (identity === mine) identity = undefined;
      });
      identity = mine;
    }
    return identity;
  };
  return { ...target, views, verifyIdentity };
}
