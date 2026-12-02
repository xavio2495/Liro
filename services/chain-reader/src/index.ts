// The services' one read-only view of the V2 contract: the interface, an in-memory stub for tests, and the viem reader
// over the generated ABI (identity pinning: chain id, code-hash set, version; same-block agreement across endpoints).
export * from "./chain.js";
export * from "./chain-viem.js";
