import { type Cidr, ConfigError, type Env, int, list, parseCidr, read } from "@liro/service-kit";

export interface IndexerConfig {
  profile: "dev" | "production";
  host: string;
  port: number;
  metricsAddr: string;
  dataDir: string;
  trustedCidrs: Cidr[];
  chain: {
    rpcUrls: string[];
    roomsAddress: string;
    evmChainId: number;
    codeHashes: string[];
    /** The block the contract was deployed in: nothing earlier is read. */
    startBlock: number;
  };
  /** Seconds between passes. */
  pollSeconds: number;
  span: number;
  parallel: number;
  /** Requests per client per minute. */
  perClientPerMinute: number;
  /** Alerts: a webhook URL and the rooms to watch ("all" or a list of 64-hex room ids). Absent: no watcher. */
  watch: { webhookUrl: string; rooms: "all" | string[] } | null;
  /** The key-status contract, when it is to be followed too. */
  keyStatus: { address: string; codeHashes: string[] | undefined; startBlock: number } | null;
  /** Health turns red when ingestion is further behind than this many blocks. */
  maxLagBlocks: number;
}

export function parseIndexerConfig(env: Env): IndexerConfig {
  const profile = read(env, "LIRO_PROFILE") ?? "production";
  if (profile !== "dev" && profile !== "production") {
    throw new ConfigError('LIRO_PROFILE must be "dev" or "production"');
  }
  const rpcUrls = list(env, "CHAIN_RPC_URLS");
  if (rpcUrls.length === 0) throw new ConfigError("CHAIN_RPC_URLS is required");
  for (const u of rpcUrls) {
    let url: URL;
    try {
      url = new URL(u);
    } catch {
      throw new ConfigError("CHAIN_RPC_URLS has an invalid URL");
    }
    if (url.protocol !== "https:" && !(profile === "dev" && url.protocol === "http:"))
      throw new ConfigError("CHAIN_RPC_URLS must be https (http only in the dev profile)");
    if (url.username || url.password)
      throw new ConfigError("CHAIN_RPC_URLS must not carry credentials");
  }
  const roomsAddress = read(env, "ROOMS_ADDRESS");
  if (!roomsAddress || !/^0x[0-9a-fA-F]{40}$/.test(roomsAddress))
    throw new ConfigError("ROOMS_ADDRESS must be a 0x address");
  const evmChainId = int(env, "CHAIN_ID", 0, 0, 2 ** 31);
  if (evmChainId === 0) throw new ConfigError("CHAIN_ID (the EVM chain id) is required");
  const codeHashes = list(env, "ROOMS_CODE_HASHES").map((h) => {
    if (!/^0x[0-9a-fA-F]{64}$/.test(h))
      throw new ConfigError("ROOMS_CODE_HASHES must be 0x + 64 hex, comma separated");
    return h.toLowerCase();
  });
  if (codeHashes.length === 0) throw new ConfigError("ROOMS_CODE_HASHES is required");
  const startRaw = read(env, "START_BLOCK");
  if (startRaw === undefined)
    throw new ConfigError("START_BLOCK is required: the block the contract was deployed in");
  const trustedCidrs = list(env, "TRUSTED_PROXIES").map((p) => {
    const c = parseCidr(p);
    if (!c) throw new ConfigError(`TRUSTED_PROXIES has an invalid entry: ${p}`);
    return c;
  });
  let watch: IndexerConfig["watch"] = null;
  const hook = read(env, "WATCH_WEBHOOK_URL");
  if (hook) {
    let u: URL;
    try {
      u = new URL(hook);
    } catch {
      throw new ConfigError("WATCH_WEBHOOK_URL is not a URL");
    }
    if (u.protocol !== "https:") throw new ConfigError("WATCH_WEBHOOK_URL must be https");
    if (u.username || u.password)
      throw new ConfigError("WATCH_WEBHOOK_URL must not carry credentials");
    const rooms = list(env, "WATCH_ROOMS");
    for (const r of rooms) {
      if (r !== "all" && !/^[0-9a-f]{64}$/.test(r))
        throw new ConfigError("WATCH_ROOMS is a list of 64-hex room ids, or the single word all");
    }
    watch = {
      webhookUrl: hook,
      rooms: rooms.length === 0 || rooms.includes("all") ? "all" : rooms,
    };
  }
  let keyStatus: IndexerConfig["keyStatus"] = null;
  const ksAddr = read(env, "KEYSTATUS_ADDRESS");
  if (ksAddr) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(ksAddr))
      throw new ConfigError("KEYSTATUS_ADDRESS must be a 0x address");
    const hashes = list(env, "KEYSTATUS_CODE_HASHES").map((h) => {
      if (!/^0x[0-9a-fA-F]{64}$/.test(h))
        throw new ConfigError("KEYSTATUS_CODE_HASHES must be 0x + 64 hex, comma separated");
      return h.toLowerCase();
    });
    if (read(env, "KEYSTATUS_START_BLOCK") === undefined)
      throw new ConfigError("KEYSTATUS_START_BLOCK is required with KEYSTATUS_ADDRESS");
    keyStatus = {
      address: ksAddr.toLowerCase(),
      codeHashes: hashes.length > 0 ? hashes : undefined,
      startBlock: int(env, "KEYSTATUS_START_BLOCK", 0, 0, 2 ** 31),
    };
  }
  return {
    profile,
    watch,
    keyStatus,
    host: read(env, "HOST") ?? "127.0.0.1",
    port: int(env, "PORT", 8790, 1, 65535),
    metricsAddr: read(env, "METRICS_ADDR") ?? "127.0.0.1:9467",
    dataDir: read(env, "DATA_DIR") ?? "./indexer-data",
    trustedCidrs,
    chain: {
      rpcUrls,
      roomsAddress: roomsAddress.toLowerCase(),
      evmChainId,
      codeHashes,
      startBlock: int(env, "START_BLOCK", 0, 0, 2 ** 31),
    },
    pollSeconds: int(env, "POLL_SECONDS", 5, 1, 3600),
    span: int(env, "GETLOGS_SPAN", 10_000, 1, 100_000),
    parallel: int(env, "GETLOGS_PARALLEL", 3, 1, 8),
    perClientPerMinute: int(env, "PER_CLIENT_PER_MINUTE", 120, 1, 100_000),
    maxLagBlocks: int(env, "MAX_LAG_BLOCKS", 100, 1, 1_000_000),
  };
}
