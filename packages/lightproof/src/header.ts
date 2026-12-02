/**
 * The seam where header verification plugs in. A proof from a store says "this key holds this value under app hash X";
 * it is worth something only if X came out of a block header whose commit was verified (more than two thirds of the
 * voting power signed it, under a validator set you trust). That verification is a separate component. Anything that
 * implements `HeaderSource` MUST hand back only headers it has verified.
 *
 * The app hash of the state after block N is in the header of block N + 1, so reading state at height N asks for the
 * header at N + 1.
 */
export interface TrustedHeader {
  chainId: string;
  height: number;
  appHash: Uint8Array;
  /** the merkle root of the block's transactions (their hashes), as committed in this header */
  dataHash?: Uint8Array;
  /** the merkle root of the results of the PREVIOUS block's transactions, as committed in this header */
  lastResultsHash?: Uint8Array;
  /** the block time of the header, RFC 3339 (shown next to "verified against block headers") */
  time?: string;
  /** things the verification noticed and passed anyway, e.g. a commit that carried invalid signatures */
  warnings?: readonly HeaderWarning[];
}

/** Something a header's verification noticed. A warning never turns a failure into a pass; it explains a pass. */
export interface HeaderWarning {
  height: number;
  kind: "invalid-signatures" | "unknown-validators" | "witness-unreachable";
  count: number;
}

export interface HeaderSource {
  /** The verified header at exactly this height, or a rejection when it cannot be verified. */
  headerAt(height: number): Promise<TrustedHeader>;
}

/**
 * A header source that vouches for nothing but what it was told: for tests and for fixtures captured earlier. Never
 * use it to trust data from the network.
 */
export function fixedHeaders(headers: readonly TrustedHeader[]): HeaderSource {
  return {
    async headerAt(height) {
      const h = headers.find((x) => x.height === height);
      if (!h) throw new Error(`no header for height ${height}`);
      return h;
    },
  };
}
