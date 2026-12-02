// What the sponsor needs from the outside world, as small interfaces. The real adapters (the signer's planNativeTx for
// grants and revocations, the REST gateway for key state and allowances) are wired in main.ts; everything in this package
// is tested against fakes of these ports, so no test ever needs a key, a network or a chain.

export interface KeyState {
  /** The ML-DSA key is registered on chain. */
  pqc: boolean;
  /** At least one KEM key is registered on chain. */
  kem: boolean;
}

export interface AllowanceState {
  /** Unix seconds; null when it never expires. */
  expiresAt: number | null;
  /** What is left to spend, in uqor. */
  remainingUqor: number;
}

export interface ChainPort {
  keysOf(address: string): Promise<KeyState>;
  /** The allowance this sponsor granted to `address`, or null. */
  allowanceOf(address: string): Promise<AllowanceState | null>;
}

export interface GrantRequest {
  address: string;
  spendLimitUqor: number;
  /** Unix seconds. */
  expiresAt: number;
  /** Exact message type URLs the grant may pay for; empty means a plain (unrestricted) allowance. */
  allowedMsgs: string[];
}

/** Sends the sponsor's own native transactions. Every error carries a readable message; none carries a key. */
export interface TxPort {
  grant(req: GrantRequest): Promise<{ txHash: string }>;
  revoke(address: string): Promise<{ txHash: string }>;
}
