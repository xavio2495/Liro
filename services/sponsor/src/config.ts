import {
  type Cidr,
  ConfigError,
  type Env,
  int,
  list,
  origin,
  parseCidr,
  read,
} from "@liro/service-kit";

export const MSG_OPEN_EVM_WINDOW = "/qorechain.pqc.v1.MsgOpenEVMWindow";
/** The defaults product-head and dev-1 fixed: both registrations, the V1 URL as a hedge. */
export const DEFAULT_ALLOWED_MSGS = [
  "/qorechain.pqc.v1.MsgRegisterPQCKeyV2",
  "/qorechain.pqc.v1.MsgRegisterPQCKey",
  "/qorechain.pqc.v1.MsgRegisterKEMKey",
];
/** Measured fees at 0.11 uqor/gas: grant 22k + two registrations 67k + revoke 19k. */
export const COST_PER_ONBOARDING_UQOR = 108_000;

/** Anchoring: present only when a rooms contract is configured. */
export interface AnchorConfig {
  rpcUrls: string[];
  roomsAddress: string;
  /** The EVM chain id (9800 on diana): the contract's chain, pinned. */
  evmChainId: number;
  /** keccak256 of the runtime code of every release this sponsor may call (a set). */
  codeHashes: string[];
  maxBatch: number;
  maxQueued: number;
  maxQueueAge: number;
  maxPerDay: number;
  perClientPerDay: number;
  /** Fees the sponsor may spend per UTC day on anchoring (uqor); 0 only in development. */
  maxSpendPerDayUqor: number;
  /** Issuers (qor1…) whose vouchers are honoured; null: any room admin or uploader. */
  voucherIssuers: string[] | null;
  /** Operations all the vouchers of one issuer may pay for per UTC day. */
  voucherIssuerPerDay: number;
  /** Operations all vouchers of unnamed issuers may pay for per UTC day together. */
  voucherOpenPerDay: number;
  /** Whether vouchers of issuers nobody named are taken at all (production: only with ANCHOR_VOUCHER_OPEN=1). */
  voucherOpen: boolean;
  /** Leading zero bits of work an anonymous signer must show (0: none, development only). */
  anonPowBits: number;
  /** Access receipts (anchored with the same account and budget); null when switched off. */
  receipts: {
    intervalSeconds: number;
    maxPerDay: number;
    retentionDays: number;
    /** Requests one client may make an hour: the gateway forwards every reader's receipt from one address, so raise it with the number of active rooms. */
    requestsPerHour: number;
  } | null;
}

export interface SponsorConfig {
  profile: "dev" | "production";
  host: string;
  port: number;
  metricsAddr: string;
  allowedOrigins: string[];
  trustedCidrs: Cidr[];
  dataDir: string;
  anchor: AnchorConfig | null;
  /** The relay that mails operator alerts (budget warnings); null: the sponsor only logs them. */
  alerts: { url: string; secret: string } | null;
  onboard: {
    /** restricted: an AllowedMsgAllowance limited to `allowedMsgs`; basic: a plain allowance with the same limit. */
    allowance: "restricted" | "basic";
    allowedMsgs: string[];
    spendLimitUqor: number;
    /** Seconds the grant lives. */
    ttl: number;
    powBits: number;
    perClientPerDay: number;
    aggregateMultiplier: number;
    perAddressPerDay: number;
    maxPerDay: number;
    /** Hard stop on what onboarding may cost in a day (grant + registrations + revoke, estimated per user). */
    maxSpendPerDayUqor: number;
  };
}

export function parseSponsorConfig(env: Env): SponsorConfig {
  const profileRaw = read(env, "LIRO_PROFILE") ?? "production";
  if (profileRaw !== "dev" && profileRaw !== "production") {
    throw new ConfigError('LIRO_PROFILE must be "dev" or "production"');
  }
  const prod = profileRaw === "production";
  const allowedOrigins = list(env, "ALLOWED_ORIGINS").map((o) => origin(o, "ALLOWED_ORIGINS"));
  if (allowedOrigins.length === 0) throw new ConfigError("ALLOWED_ORIGINS is required");
  if (prod && allowedOrigins.some((o) => !o.startsWith("https://"))) {
    throw new ConfigError("ALLOWED_ORIGINS must be https in production");
  }
  const trustedCidrs = list(env, "TRUSTED_PROXIES").map((p) => {
    const c = parseCidr(p);
    if (!c) throw new ConfigError(`TRUSTED_PROXIES has an invalid entry: ${p}`);
    return c;
  });

  const allowance = read(env, "ONBOARD_ALLOWANCE") ?? "restricted";
  if (allowance !== "restricted" && allowance !== "basic") {
    throw new ConfigError('ONBOARD_ALLOWANCE must be "restricted" or "basic"');
  }
  const allowedMsgs = read(env, "ONBOARD_ALLOWED_MSGS")
    ? list(env, "ONBOARD_ALLOWED_MSGS")
    : DEFAULT_ALLOWED_MSGS;
  for (const m of allowedMsgs) {
    if (!/^\/[A-Za-z0-9_.]+$/.test(m))
      throw new ConfigError(`ONBOARD_ALLOWED_MSGS has an invalid type URL: ${m}`);
  }
  // A grant that also pays for a window needs room for it (a window open is about 21k uqor).
  const minLimit = allowedMsgs.includes(MSG_OPEN_EVM_WINDOW) ? 110_000 : 100_000;
  const spendLimitUqor = int(env, "ONBOARD_SPEND_LIMIT_UQOR", minLimit, 1, 10_000_000);
  if (allowedMsgs.includes(MSG_OPEN_EVM_WINDOW) && spendLimitUqor < 110_000) {
    throw new ConfigError(
      "ONBOARD_SPEND_LIMIT_UQOR must be at least 110,000 when MsgOpenEVMWindow is allowed",
    );
  }
  if (spendLimitUqor < 100_000) {
    throw new ConfigError(
      "ONBOARD_SPEND_LIMIT_UQOR must be at least 100,000: two registrations cost about 67,000 uqor plus margin",
    );
  }
  const maxPerDay = int(env, "ONBOARD_MAX_PER_DAY", 200, 1, 100_000);
  const maxSpend = int(env, "MAX_SPEND_PER_DAY_UQOR", 0, 0, Number.MAX_SAFE_INTEGER);
  if (prod && maxSpend === 0 && read(env, "ALLOW_UNLIMITED_SPEND") !== "true") {
    throw new ConfigError(
      "MAX_SPEND_PER_DAY_UQOR must be set in production (the hard stop on what the sponsor may spend in a day)",
    );
  }

  let anchor: AnchorConfig | null = null;
  const roomsAddress = read(env, "ROOMS_ADDRESS");
  if (roomsAddress) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(roomsAddress))
      throw new ConfigError("ROOMS_ADDRESS must be a 0x address");
    const rpcUrls = list(env, "CHAIN_RPC_URLS");
    if (rpcUrls.length === 0) throw new ConfigError("CHAIN_RPC_URLS is required to anchor");
    for (const u of rpcUrls) {
      let url: URL;
      try {
        url = new URL(u);
      } catch {
        throw new ConfigError("CHAIN_RPC_URLS has an invalid URL");
      }
      if (url.protocol !== "https:" && !(profileRaw === "dev" && url.protocol === "http:"))
        throw new ConfigError("CHAIN_RPC_URLS must be https (http only in the dev profile)");
      if (url.username || url.password)
        throw new ConfigError("CHAIN_RPC_URLS must not carry credentials");
    }
    const codeHashes = list(env, "ROOMS_CODE_HASHES").map((h) => {
      if (!/^0x[0-9a-fA-F]{64}$/.test(h))
        throw new ConfigError("ROOMS_CODE_HASHES must be 0x + 64 hex, comma separated");
      return h.toLowerCase();
    });
    if (codeHashes.length === 0)
      throw new ConfigError(
        "ROOMS_CODE_HASHES is required: the sponsor only calls pinned releases",
      );
    const spendLimit = int(env, "ANCHOR_MAX_SPEND_PER_DAY_UQOR", 0, 0, Number.MAX_SAFE_INTEGER);
    if (prod && spendLimit === 0 && read(env, "ALLOW_UNLIMITED_SPEND") !== "true") {
      throw new ConfigError(
        "ANCHOR_MAX_SPEND_PER_DAY_UQOR must be set in production (the hard stop on what anchoring may cost in a day)",
      );
    }
    const evmChainId = int(env, "CHAIN_ID", 0, 0, 2 ** 31);
    if (evmChainId === 0)
      throw new ConfigError("CHAIN_ID (the EVM chain id) is required to anchor");
    anchor = {
      rpcUrls,
      roomsAddress: roomsAddress.toLowerCase(),
      evmChainId,
      codeHashes,
      maxBatch: int(env, "ANCHOR_MAX_BATCH", 50, 1, 250),
      maxQueued: int(env, "ANCHOR_MAX_QUEUED", 2000, 1, 100_000),
      maxQueueAge: int(env, "ANCHOR_MAX_QUEUE_AGE", 6 * 3600, 60, 7 * 86_400),
      maxPerDay: int(env, "ANCHOR_MAX_PER_DAY", 5000, 1, 1_000_000),
      perClientPerDay: int(env, "ANCHOR_PER_CLIENT_PER_DAY", 200, 1, 100_000),
      maxSpendPerDayUqor: spendLimit,
      anonPowBits: int(env, "ANCHOR_ANON_POW_BITS", prod ? 16 : 0, 0, 28),
      voucherIssuers: (() => {
        const l = list(env, "ANCHOR_VOUCHER_ISSUERS");
        for (const a of l)
          if (!/^qor1[02-9ac-hj-np-z]{20,80}$/.test(a))
            throw new ConfigError("ANCHOR_VOUCHER_ISSUERS is a list of qor1… addresses");
        return l.length > 0 ? l : null;
      })(),
      voucherIssuerPerDay: int(env, "ANCHOR_VOUCHER_ISSUER_PER_DAY", 600, 1, 10_000_000),
      voucherOpenPerDay: int(env, "ANCHOR_VOUCHER_OPEN_PER_DAY", 800, 1, 10_000_000),
      // an issuer is any room admin, and rooms are cheap: without a named list, production takes vouchers only when told to
      voucherOpen: !prod || read(env, "ANCHOR_VOUCHER_OPEN") === "1",
      receipts:
        read(env, "RECEIPTS_ENABLED") === "false"
          ? null
          : {
              intervalSeconds: int(env, "RECEIPT_BATCH_INTERVAL", 3600, 60, 86_400),
              maxPerDay: int(env, "RECEIPTS_MAX_PER_DAY", 100_000, 1, 10_000_000),
              retentionDays: int(env, "RECEIPT_RETENTION_DAYS", 90, 1, 3650),
              requestsPerHour: int(env, "RECEIPTS_REQUESTS_PER_HOUR", 30, 1, 100_000),
            },
    };
  }

  let alerts: SponsorConfig["alerts"] = null;
  const alertUrl = read(env, "ALERT_RELAY_URL");
  if (alertUrl) {
    let u: URL;
    try {
      u = new URL(alertUrl);
    } catch {
      throw new ConfigError("ALERT_RELAY_URL is not a URL");
    }
    if (u.protocol !== "https:" && !(profileRaw === "dev" && u.protocol === "http:"))
      throw new ConfigError("ALERT_RELAY_URL must be https (http only in the dev profile)");
    if (u.username || u.password)
      throw new ConfigError("ALERT_RELAY_URL must not carry credentials");
    const secret = read(env, "ALERT_RELAY_SECRET");
    if (!secret || secret.length < 32)
      throw new ConfigError(
        "ALERT_RELAY_SECRET (at least 32 characters) is required with ALERT_RELAY_URL",
      );
    alerts = { url: alertUrl, secret };
  }

  return {
    profile: profileRaw,
    alerts,
    anchor,
    host: read(env, "HOST") ?? "127.0.0.1",
    port: int(env, "PORT", 8789, 1, 65535),
    metricsAddr: read(env, "METRICS_ADDR") ?? "127.0.0.1:9466",
    allowedOrigins,
    trustedCidrs,
    dataDir: read(env, "DATA_DIR") ?? "./sponsor-data",
    onboard: {
      allowance,
      allowedMsgs,
      spendLimitUqor,
      ttl: int(env, "ONBOARD_TTL", 86_400, 60, 7 * 86_400),
      powBits: int(env, "POW_BITS", prod ? 16 : 0, 0, 28),
      perClientPerDay: int(env, "ONBOARD_PER_CLIENT_PER_DAY", 5, 1, 1000),
      aggregateMultiplier: int(env, "AGGREGATE_MULTIPLIER", 8, 1, 1000),
      perAddressPerDay: int(env, "ONBOARD_PER_ADDRESS_PER_DAY", 3, 1, 100),
      maxPerDay,
      maxSpendPerDayUqor: maxSpend || maxPerDay * COST_PER_ONBOARDING_UQOR,
    },
  };
}
