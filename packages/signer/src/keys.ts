import { deriveSealKeys, type SealKeyPair } from "@qorechain/qoreseal";
import {
  deriveUnifiedAccount,
  type PqcKeypair,
  type UnifiedAccount,
  validateMnemonic,
} from "@qorechain/sdk";
import { SignerError } from "./config.js";

export interface Identity {
  /** coin-60 eth-native account: one key behind the qor1 and 0x forms. */
  account: UnifiedAccount;
  /** qor1 address (the chain's canonical form). */
  address: string;
  /** 0x form of the same 20 bytes. */
  evmAddress: string;
  /** ML-DSA-87 key (canonical, address-bound derivation). */
  pqc: PqcKeypair;
  /** ML-KEM-1024 + X25519 seal keys. */
  seal: SealKeyPair;
  /** 32-byte secp256k1 key, for the card's classical signature. */
  classicalKey: { type: "eth_secp256k1"; privateKey: Uint8Array; publicKey: Uint8Array };
}

function hexToBytes(hex: string): Uint8Array {
  const h = hex.startsWith("0x") ? hex.slice(2) : hex;
  return Uint8Array.from(h.match(/../g) ?? [], (b) => Number.parseInt(b, 16));
}

export async function deriveIdentity(mnemonic: string): Promise<Identity> {
  if (!validateMnemonic(mnemonic)) {
    // Never echo the phrase.
    throw new SignerError("BAD_MNEMONIC", "QORE_MNEMONIC is not a valid BIP-39 English mnemonic");
  }
  const account = await deriveUnifiedAccount(mnemonic);
  return {
    account,
    address: account.cosmos,
    evmAddress: account.evm,
    pqc: account.pqc,
    seal: deriveSealKeys({ mnemonic }),
    classicalKey: {
      type: "eth_secp256k1",
      privateKey: hexToBytes(account.privateKey),
      publicKey: hexToBytes(account.publicKey),
    },
  };
}
