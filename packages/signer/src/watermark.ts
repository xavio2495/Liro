import { liroKeyStatusAbi, RUNTIME_CODE_HASHES } from "@liro/abi";
import { type Hex, isAddress, keccak256 } from "viem";
import { evmPublicClient } from "./clients.js";
import { type Network, SignerError } from "./config.js";
import { chainFor } from "./evm.js";
import { v2Addresses } from "./v2-addresses.js";

/**
 * The cards watermark (`LiroKeyStatus.cardsNotBefore`, SPEC-KEYS §6): a card issued before it is void for readers. The
 * contract bounds it to at most five minutes ahead of the time it was raised, so a card issued now is either already
 * above it, or the watermark is a few minutes away. A card is never issued BELOW it, and when it keeps rising the
 * message says what that is (the known denial of service of a held classical key) instead of waiting for ever.
 */
export const MAX_WATERMARK_WAIT_SECONDS = 300;

export interface WatermarkResult {
  /** false when no LiroKeyStatus address is configured: the watermark could not be read */
  checked: boolean;
  watermark?: bigint;
  waitedSeconds?: number;
}

export interface WatermarkDeps {
  /** reads cardsNotBefore of the account, or null when no LiroKeyStatus address is configured */
  read: () => Promise<bigint | null>;
  /** unix seconds now */
  nowSeconds: () => number;
  sleep: (ms: number) => Promise<void>;
}

export async function ensureAboveWatermark(
  wait: boolean,
  d: WatermarkDeps,
  /** true outside the testnet: an unread watermark is a refusal there, not a note */
  required = false,
): Promise<WatermarkResult> {
  const w = await d.read();
  if (w === null) {
    if (required) {
      throw new SignerError(
        "WATERMARK_UNREAD",
        "the cards watermark cannot be read (set LIRO_KEY_STATUS_ADDRESS to the deployed LiroKeyStatus): outside the testnet a card is not issued without it",
      );
    }
    return { checked: false };
  }
  const gap = Number(w) - d.nowSeconds();
  if (gap <= 0) return { checked: true, watermark: w };
  if (!wait) {
    throw new SignerError(
      "CARD_BELOW_WATERMARK",
      `cardsNotBefore is ${w}, about ${gap} seconds from now: a card issued before it would be void. Retry after that time, or pass --wait`,
    );
  }
  if (gap > MAX_WATERMARK_WAIT_SECONDS) {
    throw new SignerError(
      "CARD_BELOW_WATERMARK",
      `cardsNotBefore is ${gap} seconds ahead, more than the ${MAX_WATERMARK_WAIT_SECONDS} the contract allows: the clock of this machine may be wrong`,
    );
  }
  await d.sleep((gap + 1) * 1000);
  const again = await d.read();
  if (again !== null && Number(again) > d.nowSeconds()) {
    throw new SignerError(
      "CARD_WATERMARK_RAISED_AGAIN",
      `cardsNotBefore was raised again to ${again} while waiting: someone holding this account's classical key is raising it repeatedly (the known denial of service). A card cannot be issued until it stops; see the limits text`,
    );
  }
  return { checked: true, watermark: again ?? w, waitedSeconds: gap + 1 };
}

/** The real reader: LIRO_KEY_STATUS_ADDRESS (else the profile's pinned deployment) names the contract; none means "not configured", not "zero". */
export function keyStatusReader(
  net: Network,
  evmAddress: string,
  env: NodeJS.ProcessEnv = process.env,
): () => Promise<bigint | null> {
  const addr = v2Addresses(net, env).keyStatus;
  return async () => {
    if (!addr) return null;
    if (!isAddress(addr, { strict: true })) {
      throw new SignerError(
        "INVALID_ARGUMENT",
        "LIRO_KEY_STATUS_ADDRESS is not a valid 0x address",
      );
    }
    const pub = evmPublicClient(net, chainFor(net));
    // an address typed wrongly, or a contract that is not ours, must not be able to say "no watermark": the code at it
    // has to be the pinned LiroKeyStatus before its answer is believed
    const code = await pub.getCode({ address: addr as Hex });
    if (
      !code ||
      code === "0x" ||
      keccak256(code) !== RUNTIME_CODE_HASHES.LiroKeyStatus.toLowerCase()
    ) {
      throw new SignerError(
        "CODEHASH_MISMATCH",
        `the code at LIRO_KEY_STATUS_ADDRESS is not the pinned LiroKeyStatus: check the address`,
      );
    }
    const w = await pub.readContract({
      address: addr as Hex,
      abi: liroKeyStatusAbi,
      functionName: "cardsNotBefore",
      args: [evmAddress as Hex],
    });
    return BigInt(w as bigint | number);
  };
}
