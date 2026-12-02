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
  watch: {
    /** A chat/webhook URL, and/or the relay that mails the operators (signed with a shared secret). */
    webhookUrl: string | null;
    relay: { url: string; secret: string } | null;
    rooms: "all" | string[];
    /** qor1… accounts whose registered ML-DSA key is watched (needs `rest`). */
    accounts: string[];
    /** The chain's REST endpoint: for the planned upgrade and the account keys. */
    rest: string | null;
    upgradeCriticalBlocks: number;
  } | null;
  /** The key-status contract, when it is to be followed too. */
  keyStatus: { address: string; codeHashes: string[] | undefined; startBlock: number } | null;
  /** Health turns red when ingestion is further behind than this many blocks. */
  maxLagBlocks: number;
  /** Postgres (a secret): when set, everything ingested is copied there and restored from there, so the disk can be ephemeral. */
  databaseUrl: string | null;
  /** A Postgres schema for this service's tables, so it can share a database with another service. */
  databaseSchema: string | null;
  /**
   * `serve`: one process ingests continuously and serves (the default). `job`: one catch-up run, then exit (a scheduled job:
   * needs DATABASE_URL). `api`: only serves what the job stored in Postgres (scales to zero; needs DATABASE_URL, reads no chain).
   */
  mode: "serve" | "job" | "api";
  /** A job stops catching up after this many seconds (the next run continues). */
  jobSeconds: number;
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
  const relayUrl = read(env, "WATCH_RELAY_URL");
  if (hook || relayUrl) {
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
    }
    let relay: { url: string; secret: string } | null = null;
    if (relayUrl) {
      let u: URL;
      try {
        u = new URL(relayUrl);
      } catch {
        throw new ConfigError("WATCH_RELAY_URL is not a URL");
      }
      if (u.protocol !== "https:" && !(profile === "dev" && u.protocol === "http:"))
        throw new ConfigError("WATCH_RELAY_URL must be https (http only in the dev profile)");
      if (u.username || u.password)
        throw new ConfigError("WATCH_RELAY_URL must not carry credentials");
      const secret = read(env, "WATCH_RELAY_SECRET");
      if (!secret || secret.length < 32)
        throw new ConfigError(
          "WATCH_RELAY_SECRET (at least 32 characters) is required with WATCH_RELAY_URL",
        );
      relay = { url: relayUrl, secret };
    }
    const rooms = list(env, "WATCH_ROOMS");
    for (const r of rooms) {
      if (r !== "all" && !/^[0-9a-f]{64}$/.test(r))
        throw new ConfigError("WATCH_ROOMS is a list of 64-hex room ids, or the single word all");
    }
    const accounts = list(env, "WATCH_ACCOUNTS");
    for (const a of accounts)
      if (!/^qor1[02-9ac-hj-np-z]{20,80}$/.test(a))
        throw new ConfigError("WATCH_ACCOUNTS is a list of qor1… addresses");
    const rest = read(env, "QORE_REST") ?? null;
    if (rest) {
      let u: URL;
      try {
        u = new URL(rest);
      } catch {
        throw new ConfigError("QORE_REST is not a URL");
      }
      if (u.protocol !== "https:" && !(profile === "dev" && u.protocol === "http:"))
        throw new ConfigError("QORE_REST must be https (http only in the dev profile)");
      if (u.username || u.password) throw new ConfigError("QORE_REST must not carry credentials");
    }
    if (accounts.length > 0 && !rest)
      throw new ConfigError("WATCH_ACCOUNTS needs QORE_REST to read the registered keys");
    watch = {
      webhookUrl: hook ?? null,
      relay,
      rooms: rooms.length === 0 || rooms.includes("all") ? "all" : rooms,
      accounts,
      rest,
      upgradeCriticalBlocks: int(env, "UPGRADE_CRITICAL_BLOCKS", 1200, 1, 10_000_000),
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
  const databaseUrl = read(env, "DATABASE_URL") ?? null;
  if (databaseUrl !== null && !/^postgres(ql)?:\/\//.test(databaseUrl))
    throw new ConfigError("DATABASE_URL must be a postgres:// URL");
  const databaseSchema = read(env, "DATABASE_SCHEMA") ?? null;
  if (databaseSchema !== null && !/^[a-z_][a-z0-9_]{0,40}$/.test(databaseSchema))
    throw new ConfigError("DATABASE_SCHEMA is lower-case letters, digits and underscores");
  const mode = read(env, "INDEXER_MODE") ?? "serve";
  if (mode !== "serve" && mode !== "job" && mode !== "api")
    throw new ConfigError('INDEXER_MODE must be "serve", "job" or "api"');
  if (mode !== "serve" && databaseUrl === null)
    throw new ConfigError(`INDEXER_MODE=${mode} needs DATABASE_URL`);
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
    databaseUrl,
    databaseSchema,
    mode,
    jobSeconds: int(env, "JOB_SECONDS", 50, 5, 3000),
  };
}
