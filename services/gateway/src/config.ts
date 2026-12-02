// Environment-only configuration, parsed once. A bad or contradictory value stops the process (never a silent default
// for a security setting). Every secret also has a <NAME>_FILE form for Docker secrets.
import {
  bool,
  type Cidr,
  ConfigError,
  type Env,
  int,
  list,
  origin,
  parseCidr,
  read,
} from "@liro/service-kit";
import type { AbuseConfig } from "./abuse.js";

export type StorageConfig =
  | { kind: "fs" }
  | {
      kind: "s3";
      /** One stable hostname: the browser CSP is fixed at build time, so presigned URLs must not vary by region. */
      endpoint: string;
      region: string;
      bucket: string;
      accessKeyId: string;
      secretAccessKey: string;
      pathStyle: boolean;
      /**
       * `aws` (S3, R2, MinIO) or `gcs` (Google Cloud Storage's S3 interoperability): GCS has no object tags, so the lifecycle
       * class is carried in the object's custom time instead, writes are made write-once with a generation precondition,
       * and a promotion from `drop` to `room` moves the custom time forward through the JSON API.
       */
      flavor: "aws" | "gcs";
    };

export interface Config {
  profile: "dev" | "production";
  host: string;
  port: number;
  metricsAddr: string;
  /** Public origin of this gateway: base of the fs adapter's signed URLs. */
  publicBaseUrl: string;
  allowedOrigins: string[];
  trustedProxies: string[];
  /** Parsed form of `trustedProxies`. */
  trustedCidrs: Cidr[];
  abuse: AbuseConfig;
  /** Where download/expiry events go (the relay). Without it no events are recorded. */
  relayWebhook: { url: string; secret: string } | null;
  /** The V2 contract the gateway reads (anchors, roles, revocations). Without it registrations never anchor. */
  /** `chain`: a token also needs a proof the chain agrees with (member in the current version, not revoked, room live). */
  accessPolicy: "verifier" | "chain";
  /** The operator's private takedown listener (off unless ADMIN_SECRET is set). */
  admin: { secret: string; addr: string } | null;
  /** Room-signed vouchers: who is honoured (null: any room admin or uploader, short class only) and what one issuer may hand out a day. */
  voucher: {
    issuers: string[] | null;
    issuerBytesPerDay: number;
    /** Bytes all vouchers of unnamed issuers may pay for per UTC day together. */
    openBytesPerDay: number;
    /** Take vouchers of issuers nobody named at all (production: only with VOUCHER_OPEN=1). */
    open: boolean;
  };
  /** The chain's REST endpoint: the account keys and key rotations that decide whether a receipt is believed. */
  chainRest: string | null;
  /** Where verified receipts go to be batched (the sponsor's /v1/receipts), and how often the queue is sent. */
  receiptForward: { url: string; intervalSeconds: number } | null;
  chain: {
    rpcUrls: string[];
    roomsAddress: string;
    chainId: number | null;
    codeHashes: string[];
  } | null;
  /** Stable id of this instance in the events it sends (set a different one per gateway). */
  gatewayId: string;
  /** Network label returned by the resolve endpoint. */
  networkId: string;
  dataDir: string;
  /** Postgres connection string (a secret): when set, the gateway keeps its metadata there instead of in a SQLite file. */
  databaseUrl: string | null;
  /** A Postgres schema for this service's tables, so it can share a database with another service (default: the connection's own). */
  databaseSchema: string | null;
  /** Signs proof-of-work challenges and salts the client tags. Shared by every instance, so required with DATABASE_URL (a secret). */
  abuseSecret: string | null;
  /** `timers`: this process runs the sweeper, outbox and verifier itself. `tick`: an external scheduler calls the ops service instead (a host that scales to zero). */
  background: "timers" | "tick";
  /** Log the socket peer, X-Forwarded-For and the resolved client of the first N requests (to learn a host's proxy range). */
  logPeers: number;
  storage: StorageConfig;
  limits: {
    maxBlobBytes: number;
    /** Total declared bytes of one upload (all its blobs). */
    maxUploadBytes: number;
    /** Whole-object hashes running at once (inline verification on `complete`). */
    verifyConcurrency: number;
    partSize: number;
    maxParts: number;
    /** Allowed TTL buckets per blob class (days). `drop` objects never outlive 32 days, `room` objects 367. */
    ttlDays: Record<"drop" | "room", number[]>;
    defaultTtlDays: number;
    maxVerifiersPerBlob: number;
    uploadSessionTtl: number;
    partUrlTtl: number;
    /** Single-request PUT URLs are short-lived and write-once. */
    singlePutTtl: number;
    getUrlTtl: number;
    downloadSessionTtl: number;
    /** An unanchored docId registration is dropped after this. */
    unanchoredTtl: number;
    /** Accept docId registrations although no envelope hash function is configured (tests and dev only: junk can be registered under a public hash). */
    allowUnverifiedDocs: boolean;
    /** Per-docId cap on unanchored candidates (eviction would let an attacker evict the real one). */
    maxDocCandidates: number;
    tombstoneRetention: number;
    reminderLead: number;
    verifyOnComplete: boolean;
    /** Blobs above this are verified in the background (`complete` returns 202). */
    verifySyncMaxBytes: number;
    enforcePaddedSizes: boolean;
  };
}

const MIB = 1024 * 1024;
const DAY = 86_400;

function gatewayIdOf(env: Env): string {
  const id = read(env, "GATEWAY_ID") ?? "gateway-1";
  if (!/^[A-Za-z0-9_.-]{1,64}$/.test(id)) {
    throw new ConfigError(
      "GATEWAY_ID must be 1 to 64 letters, digits, dots, dashes or underscores",
    );
  }
  return id;
}

function databaseUrl(env: Env, profile: "dev" | "production"): string | null {
  const url = read(env, "DATABASE_URL");
  if (!url) return null;
  if (!/^postgres(ql)?:\/\//.test(url))
    throw new ConfigError("DATABASE_URL must be a postgres:// URL");
  if (profile === "production" && /sslmode=disable/.test(url) && !/[?&]host=\//.test(url))
    throw new ConfigError("DATABASE_URL must not turn TLS off (a unix socket host is fine)");
  return url;
}

function abuseSecret(env: Env, needed: boolean): string | null {
  const v = read(env, "ABUSE_SECRET") ?? null;
  if (v === null) {
    if (needed)
      throw new ConfigError(
        "ABUSE_SECRET is required with DATABASE_URL (every instance must share it)",
      );
    return null;
  }
  if (v.length < 32) throw new ConfigError("ABUSE_SECRET must be at least 32 characters");
  return v;
}

function databaseSchema(env: Env): string | null {
  const v = read(env, "DATABASE_SCHEMA") ?? null;
  if (v !== null && !/^[a-z_][a-z0-9_]{0,40}$/.test(v))
    throw new ConfigError("DATABASE_SCHEMA is lower-case letters, digits and underscores");
  return v;
}

export function parseConfig(env: Env): Config {
  const profileRaw = read(env, "LIRO_PROFILE") ?? "production";
  if (profileRaw !== "dev" && profileRaw !== "production")
    throw new ConfigError('LIRO_PROFILE must be "dev" or "production"');
  const profile = profileRaw;

  const host = read(env, "HOST") ?? "127.0.0.1";
  const port = int(env, "PORT", 8787, 1, 65535);
  const publicBaseUrl = origin(
    read(env, "PUBLIC_BASE_URL") ?? `http://127.0.0.1:${port}`,
    "PUBLIC_BASE_URL",
  );
  if (
    profile === "production" &&
    !publicBaseUrl.startsWith("https://") &&
    read(env, "ALLOW_INSECURE_HTTP") !== "true"
  ) {
    throw new ConfigError("PUBLIC_BASE_URL must be https in the production profile");
  }

  const allowedOrigins = list(env, "ALLOWED_ORIGINS").map((o) => origin(o, "ALLOWED_ORIGINS"));
  if (allowedOrigins.includes("*")) throw new ConfigError("ALLOWED_ORIGINS must not contain *");
  if (profile === "production" && allowedOrigins.length === 0)
    throw new ConfigError("ALLOWED_ORIGINS is required in production");

  const storageKind = read(env, "STORAGE") ?? "fs";
  let storage: StorageConfig;
  if (storageKind === "fs") {
    // Fail closed: the dev adapter (single node, no real presign) must not reach a hosted deployment by accident.
    if (profile === "production" && read(env, "ALLOW_FS_IN_PRODUCTION") !== "true") {
      throw new ConfigError(
        "STORAGE=fs is refused in the production profile (set LIRO_PROFILE=dev, use STORAGE=s3, or set ALLOW_FS_IN_PRODUCTION=true for a single-node self-host)",
      );
    }
    storage = { kind: "fs" };
  } else if (storageKind === "s3") {
    const need = (n: string): string => {
      const v = read(env, n);
      if (!v) throw new ConfigError(`${n} is required for STORAGE=s3`);
      return v;
    };
    storage = {
      kind: "s3",
      endpoint: origin(need("S3_ENDPOINT"), "S3_ENDPOINT"),
      region: need("S3_REGION"),
      bucket: need("S3_BUCKET"),
      accessKeyId: need("S3_ACCESS_KEY_ID"),
      secretAccessKey: need("S3_SECRET_ACCESS_KEY"),
      pathStyle: bool(env, "S3_PATH_STYLE", true),
      flavor: ((): "aws" | "gcs" => {
        const f = read(env, "S3_FLAVOR") ?? "aws";
        if (f !== "aws" && f !== "gcs") throw new ConfigError('S3_FLAVOR must be "aws" or "gcs"');
        return f;
      })(),
    };
  } else {
    throw new ConfigError('STORAGE must be "fs" or "s3"');
  }

  const minPart = storage.kind === "s3" ? 5 * MIB : profile === "dev" ? 64 * 1024 : 5 * MIB;
  const partSize = int(env, "PART_SIZE", 16 * MIB, minPart, 512 * MIB);
  if (storage.kind === "s3" && partSize % MIB !== 0)
    throw new ConfigError("PART_SIZE must be a multiple of 1 MiB");
  const maxBlobBytes = int(env, "MAX_BLOB_BYTES", 5 * 1024 * MIB, 1, Number.MAX_SAFE_INTEGER);
  const maxParts = 10_000;
  if (Math.ceil(maxBlobBytes / partSize) > maxParts)
    throw new ConfigError("MAX_BLOB_BYTES needs more than 10,000 parts at this PART_SIZE");

  const trustedProxies = list(env, "TRUSTED_PROXIES");
  const trustedCidrs = trustedProxies.map((p) => {
    const c = parseCidr(p);
    if (!c) throw new ConfigError(`TRUSTED_PROXIES has an invalid entry: ${p}`);
    return c;
  });

  const rpcUrls = list(env, "CHAIN_RPC_URLS");
  const roomsAddress = read(env, "ROOMS_ADDRESS");
  if (rpcUrls.length > 0 !== Boolean(roomsAddress)) {
    throw new ConfigError("CHAIN_RPC_URLS and ROOMS_ADDRESS must be set together");
  }
  for (const u of rpcUrls) {
    let url: URL;
    try {
      url = new URL(u);
    } catch {
      throw new ConfigError("CHAIN_RPC_URLS has an invalid URL");
    }
    if (url.protocol !== "https:" && !(profile === "dev" && url.protocol === "http:")) {
      throw new ConfigError("CHAIN_RPC_URLS must be https (http only in the dev profile)");
    }
    if (url.username || url.password)
      throw new ConfigError("CHAIN_RPC_URLS must not carry credentials");
  }
  if (roomsAddress && !/^0x[0-9a-fA-F]{40}$/.test(roomsAddress)) {
    throw new ConfigError("ROOMS_ADDRESS must be a 0x address");
  }
  const chainId = int(env, "CHAIN_ID", 0, 0, 2 ** 31) || null;
  const codeHashes = list(env, "ROOMS_CODE_HASHES").map((h) => {
    if (!/^0x[0-9a-fA-F]{64}$/.test(h))
      throw new ConfigError("ROOMS_CODE_HASHES must be 0x + 64 hex, comma separated");
    return h.toLowerCase();
  });
  if (rpcUrls.length > 0 && profile === "production" && (!chainId || codeHashes.length === 0)) {
    throw new ConfigError(
      "CHAIN_ID and ROOMS_CODE_HASHES are required in production when a chain is configured: the gateway must know which network and which contract it is reading",
    );
  }
  const chain =
    rpcUrls.length > 0 && roomsAddress ? { rpcUrls, roomsAddress, chainId, codeHashes } : null;
  const policyRaw = read(env, "ACCESS_POLICY") ?? (chain ? "chain" : "verifier");
  if (policyRaw !== "verifier" && policyRaw !== "chain")
    throw new ConfigError('ACCESS_POLICY must be "verifier" or "chain"');
  const chainRestRaw = read(env, "QORE_REST") ?? null;
  if (chainRestRaw) {
    let u: URL;
    try {
      u = new URL(chainRestRaw);
    } catch {
      throw new ConfigError("QORE_REST is not a URL");
    }
    if (u.protocol !== "https:" && !(profile === "dev" && u.protocol === "http:"))
      throw new ConfigError("QORE_REST must be https (http only in the dev profile)");
    if (u.username || u.password) throw new ConfigError("QORE_REST must not carry credentials");
  }
  const voucherIssuers = list(env, "VOUCHER_ISSUERS");
  for (const a of voucherIssuers)
    if (!/^qor1[02-9ac-hj-np-z]{20,80}$/.test(a))
      throw new ConfigError("VOUCHER_ISSUERS is a list of qor1… addresses");
  const anonBytesPerDay = int(
    env,
    "ANON_BYTES_PER_DAY",
    2 * 1024 * MIB,
    1,
    Number.MAX_SAFE_INTEGER,
  );
  const voucherIssuerBytes = int(
    env,
    "VOUCHER_ISSUER_BYTES_PER_DAY",
    2 * anonBytesPerDay,
    1,
    Number.MAX_SAFE_INTEGER,
  );
  const adminSecret = read(env, "ADMIN_SECRET") ?? null;
  if (adminSecret !== null && adminSecret.length < 32)
    throw new ConfigError("ADMIN_SECRET must be at least 32 characters");
  const adminAddr = read(env, "ADMIN_ADDR") ?? "127.0.0.1:8791";
  if (adminSecret !== null && !/^[^:]+:\d{2,5}$/.test(adminAddr))
    throw new ConfigError("ADMIN_ADDR must be host:port");
  if (
    adminSecret !== null &&
    profile === "production" &&
    /^(0\.0\.0\.0|::|\[::\]):/.test(adminAddr)
  )
    throw new ConfigError("ADMIN_ADDR must not listen on every interface in production");
  const forwardRaw = read(env, "RECEIPT_FORWARD_URL");
  if (forwardRaw) {
    let u: URL;
    try {
      u = new URL(forwardRaw);
    } catch {
      throw new ConfigError("RECEIPT_FORWARD_URL is not a URL");
    }
    if (u.protocol !== "https:" && !(profile === "dev" && u.protocol === "http:"))
      throw new ConfigError("RECEIPT_FORWARD_URL must be https (http only in the dev profile)");
    if (u.username || u.password)
      throw new ConfigError("RECEIPT_FORWARD_URL must not carry credentials");
  }
  if (policyRaw === "chain" && !chain)
    throw new ConfigError("ACCESS_POLICY=chain needs the chain: CHAIN_RPC_URLS and ROOMS_ADDRESS");
  if (policyRaw === "verifier" && profile === "production" && chain)
    throw new ConfigError(
      "ACCESS_POLICY=verifier in production would serve revoked members: set ACCESS_POLICY=chain",
    );

  const webhookUrl = read(env, "RELAY_WEBHOOK_URL");
  const webhookSecret = read(env, "RELAY_WEBHOOK_SECRET");
  if (Boolean(webhookUrl) !== Boolean(webhookSecret)) {
    throw new ConfigError("RELAY_WEBHOOK_URL and RELAY_WEBHOOK_SECRET must be set together");
  }
  if (webhookSecret && webhookSecret.length < 32)
    throw new ConfigError("RELAY_WEBHOOK_SECRET must be at least 32 characters");
  if (webhookUrl) {
    const u = new URL(webhookUrl);
    if (profile === "production" && u.protocol !== "https:")
      throw new ConfigError("RELAY_WEBHOOK_URL must be https in production");
  }
  const relayWebhook =
    webhookUrl && webhookSecret ? { url: webhookUrl, secret: webhookSecret } : null;

  // Unlimited capacity lets a flood of anonymous drops fill the disk or the bucket bill: production must say how much.
  const maxTotal = int(env, "MAX_TOTAL_BYTES", 0, 0, Number.MAX_SAFE_INTEGER);
  if (
    profile === "production" &&
    maxTotal === 0 &&
    read(env, "ALLOW_UNLIMITED_CAPACITY") !== "true"
  ) {
    throw new ConfigError(
      "MAX_TOTAL_BYTES must be set in the production profile (the disk or bucket budget in bytes); ALLOW_UNLIMITED_CAPACITY=true overrides",
    );
  }

  const ttlDays = { drop: [1, 3, 7, 15, 30], room: [90, 180, 365] };
  const defaultTtlDays = int(env, "DEFAULT_TTL_DAYS", 7, 1, 30);
  if (!ttlDays.drop.includes(defaultTtlDays))
    throw new ConfigError(`DEFAULT_TTL_DAYS must be one of ${ttlDays.drop.join(",")}`);

  return {
    profile,
    host,
    port,
    metricsAddr: read(env, "METRICS_ADDR") ?? "127.0.0.1:9464",
    publicBaseUrl,
    allowedOrigins,
    trustedProxies,
    trustedCidrs,
    abuse: {
      powBits: int(env, "POW_BITS", profile === "production" ? 16 : 0, 0, 28),
      bytesPerDay: int(env, "ANON_BYTES_PER_DAY", 2 * 1024 * MIB, 1, Number.MAX_SAFE_INTEGER),
      uploadsPerHour: int(env, "ANON_UPLOADS_PER_HOUR", 30, 1, 100_000),
      openUploads: int(env, "ANON_OPEN_UPLOADS", 4, 1, 1000),
      pendingBytes: int(env, "ANON_PENDING_BYTES", 4 * 1024 * MIB, 1, Number.MAX_SAFE_INTEGER),
      aggregateMultiplier: int(env, "AGGREGATE_MULTIPLIER", 8, 1, 1000),
      globalUploadsPerMinute: int(env, "GLOBAL_UPLOADS_PER_MINUTE", 300, 1, 1_000_000),
      publicRequestsPerMinute: int(env, "PUBLIC_REQUESTS_PER_MINUTE", 120, 1, 1_000_000),
      maxTotalBytes: maxTotal,
      anonymousShare: int(env, "ANON_POOL_PERCENT", 50, 1, 100) / 100,
    },
    networkId: read(env, "NETWORK_ID") ?? "qorechain-diana",
    relayWebhook,
    gatewayId: gatewayIdOf(env),
    accessPolicy: policyRaw,
    admin: adminSecret ? { secret: adminSecret, addr: adminAddr } : null,
    voucher: {
      issuers: voucherIssuers.length > 0 ? voucherIssuers : null,
      issuerBytesPerDay: voucherIssuerBytes,
      openBytesPerDay: int(
        env,
        "VOUCHER_OPEN_BYTES_PER_DAY",
        voucherIssuerBytes + anonBytesPerDay,
        1,
        Number.MAX_SAFE_INTEGER,
      ),
      // an issuer is any room admin, and rooms are cheap: without a named list, production takes vouchers only when told to
      open: profile !== "production" || read(env, "VOUCHER_OPEN") === "1",
    },
    chainRest: chainRestRaw,
    receiptForward: forwardRaw
      ? { url: forwardRaw, intervalSeconds: int(env, "RECEIPT_FORWARD_INTERVAL", 120, 10, 3600) }
      : null,
    chain,
    dataDir: read(env, "DATA_DIR") ?? "./data",
    databaseUrl: databaseUrl(env, profile),
    databaseSchema: databaseSchema(env),
    abuseSecret: abuseSecret(env, databaseUrl(env, profile) !== null),
    logPeers: int(env, "LOG_PEERS", 0, 0, 100),
    background: ((): "timers" | "tick" => {
      const b = read(env, "BACKGROUND") ?? "timers";
      if (b !== "timers" && b !== "tick")
        throw new ConfigError('BACKGROUND must be "timers" or "tick"');
      return b;
    })(),
    storage,
    limits: {
      maxBlobBytes,
      maxUploadBytes: int(
        env,
        "MAX_UPLOAD_BYTES",
        maxBlobBytes + 1024 * MIB,
        1,
        Number.MAX_SAFE_INTEGER,
      ),
      verifyConcurrency: int(env, "VERIFY_CONCURRENCY", 2, 1, 16),
      partSize,
      maxParts,
      ttlDays,
      defaultTtlDays,
      maxVerifiersPerBlob: int(env, "MAX_VERIFIERS_PER_BLOB", 8, 1, 4096),
      uploadSessionTtl: int(env, "UPLOAD_SESSION_TTL", DAY, 60, 7 * DAY),
      partUrlTtl: 3600,
      singlePutTtl: 600,
      getUrlTtl: 300,
      downloadSessionTtl: int(env, "DOWNLOAD_SESSION_TTL", DAY, 60, 7 * DAY),
      unanchoredTtl: DAY,
      allowUnverifiedDocs: bool(env, "DOC_REGISTER_UNVERIFIED", profile === "dev"),
      maxDocCandidates: int(env, "MAX_DOC_CANDIDATES", 64, 1, 4096),
      tombstoneRetention: 30 * DAY,
      reminderLead: 2 * DAY,
      verifyOnComplete: bool(env, "VERIFY_ON_COMPLETE", true),
      verifySyncMaxBytes: int(env, "VERIFY_SYNC_MAX_BYTES", 256 * MIB, 1, Number.MAX_SAFE_INTEGER),
      enforcePaddedSizes: bool(env, "ENFORCE_PADDED_SIZES", profile === "production"),
    },
  };
}

/** Re-exported so the gateway's own modules and tests keep one import for it. */
export { ConfigError } from "@liro/service-kit";
