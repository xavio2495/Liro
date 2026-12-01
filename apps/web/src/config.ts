// Read-only explorer defaults: the live LiroDataRoom on qorechain-diana. Override at build/dev time with VITE_* variables.
const env = import.meta.env as Record<string, string | undefined>;

export const CONFIG = {
  chainId: "qorechain-diana",
  appId: "liro",
  purpose: "dataroom/doc",
  contract: env.VITE_LIRO_CONTRACT ?? "0x201182cf11d32f379ad340202b4130b1cd12dea0",
  startBlock: env.VITE_START_BLOCK ?? "11102467",
  evmRpc: env.VITE_EVM_RPC ?? "https://evm-testnet.qore.host",
  rest: env.VITE_REST ?? "https://api-testnet.qore.host",
} as const;
