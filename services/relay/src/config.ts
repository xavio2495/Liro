// Relay configuration. Environment only; a bad value stops the process. The relay never holds a key, a link fragment or a
// password: what it knows is email addresses, IPs, timing and blob ids.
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

export interface RelayConfig {
  profile: "dev" | "production";
  host: string;
  port: number;
  metricsAddr: string;
  /** App origins: CORS, and the only hosts a notified link may point at. */
  appOrigins: string[];
  trustedProxies: string[];
  trustedCidrs: Cidr[];
  dataDir: string;
  /** Keys the HMACs of codes and email addresses; stable across restarts in production. */
  secret: string;
  mail: { transport: "file"; dir: string; from: string };
  /** HMAC secret shared with the gateway (it signs the events it posts here). */
  gatewayWebhookSecret: string | null;
  /** Operator alerts from the indexer and the sponsor: signed posts that are mailed to `to`. Null: the endpoint is not served. */
  alerts: { secret: string; to: string[]; perHour: number } | null;
  /** The gateway's private takedown endpoint and the operator secret that signs requests to it (used by the operator's commands only). */
  gatewayAdmin: { url: string; secret: string } | null;
  /** Gateway base URL, used to ask whether a docId is anchored. */
  gatewayUrl: string | null;
  requireAnchoredLinks: boolean;
  directory: {
    /** The chain id a published card must be for. */
    chainId: string;
    /** The chain's REST endpoint, for the registered ML-DSA key of an account; without it the directory is read-only. */
    rest: string | null;
    maxEntries: number;
    putsPerHour: number;
    getsPerHour: number;
    newEntriesPerHour: number;
    /** The PUBLIC key of the email index: emailHash = HMAC-SHA-256(salt, normalised email). Clients compute it themselves. */
    emailSalt: string;
    /** Email lookups per client (IP/64) per hour. */
    emailLookupsPerHour: number;
  };
  /**
   * The paid-access request mailbox. OFF unless PAY_INBOX=true (and served only when account keys can be read, i.e.
   * QORE_REST is set). Without a check of each order on chain anyone can fill an order's places or the whole store and keep
   * buyers' requests out, so a production (hosted) relay refuses to switch it on until that check is wired.
   */
  pay: {
    enabled: boolean;
    /** This relay's public origin: every signed fetch and ack names it. Empty when the mailbox is off. */
    relayOrigin: string;
    chainId: number;
    powBits: number;
    ttlSeconds: number;
    postsPerHour: number;
    fetchAttemptsPerHour: number;
    boxFetchesPerHour: number;
    maxTotalBytes: number;
  };
  limits: {
    maxRecipients: number;
    recipientsPerSenderPerDay: number;
    notifiesPerSenderPerHour: number;
    mailsPerRecipientPerDay: number;
    mailsPerDay: number;
    codesPerTargetPerHour: number;
    codesPerTargetPerDay: number;
    codesPerClientPerHour: number;
    aggregateMultiplier: number;
    codeTtl: number;
    codeAttempts: number;
    senderTokenTtl: number;
    downloadNoticeInterval: number;
    webhookWindow: number;
  };
}

function payInbox(env: Env, prod: boolean): boolean {
  const on = bool(env, "PAY_INBOX", false);
  if (on && prod)
    throw new ConfigError(
      "PAY_INBOX stays off in production: the mailbox needs the on-chain order check, which is not wired yet",
    );
  return on;
}

function payRelayOrigin(env: Env, prod: boolean): string {
  const v = read(env, "PAY_RELAY_ORIGIN");
  if (!payInbox(env, prod)) return "";
  if (!v)
    throw new ConfigError(
      "PAY_INBOX needs PAY_RELAY_ORIGIN: the public origin clients dial, which they sign into every fetch and ack",
    );
  if (origin(v, "PAY_RELAY_ORIGIN") !== v)
    throw new ConfigError(
      "PAY_RELAY_ORIGIN must be written as an origin: lowercase, no path or trailing slash",
    );
  return v;
}

export function parseRelayConfig(env: Env): RelayConfig {
  const profileRaw = read(env, "LIRO_PROFILE") ?? "production";
  if (profileRaw !== "dev" && profileRaw !== "production") {
    throw new ConfigError('LIRO_PROFILE must be "dev" or "production"');
  }
  const profile = profileRaw;
  const prod = profile === "production";
  const appOrigins = list(env, "ALLOWED_ORIGINS").map((o) => origin(o, "ALLOWED_ORIGINS"));
  if (appOrigins.length === 0) throw new ConfigError("ALLOWED_ORIGINS is required");
  if (prod && appOrigins.some((o) => !o.startsWith("https://"))) {
    throw new ConfigError("ALLOWED_ORIGINS must be https in production");
  }
  const trustedProxies = list(env, "TRUSTED_PROXIES");
  const trustedCidrs = trustedProxies.map((p) => {
    const c = parseCidr(p);
    if (!c) throw new ConfigError(`TRUSTED_PROXIES has an invalid entry: ${p}`);
    return c;
  });

  const secret = read(env, "RELAY_SECRET");
  if (prod && (!secret || secret.length < 32)) {
    throw new ConfigError("RELAY_SECRET (at least 32 characters) is required in production");
  }
  const webhook = read(env, "GATEWAY_WEBHOOK_SECRET") || null;
  if (webhook !== null && webhook.length < 32) {
    throw new ConfigError("GATEWAY_WEBHOOK_SECRET must be at least 32 characters");
  }
  const alertSecret = read(env, "ALERT_WEBHOOK_SECRET") || null;
  let alerts: RelayConfig["alerts"] = null;
  if (alertSecret !== null) {
    if (alertSecret.length < 32)
      throw new ConfigError("ALERT_WEBHOOK_SECRET must be at least 32 characters");
    const to = list(env, "ALERT_MAIL_TO").map((a) => a.toLowerCase());
    if (to.length === 0 || to.length > 10)
      throw new ConfigError("ALERT_MAIL_TO must name 1 to 10 operator addresses");
    for (const a of to)
      if (!/^[a-z0-9._+-]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/.test(a) || a.includes(".."))
        throw new ConfigError("ALERT_MAIL_TO has an address that is not valid");
    alerts = { secret: alertSecret, to, perHour: int(env, "ALERT_MAILS_PER_HOUR", 60, 1, 10_000) };
  }
  const adminUrl = read(env, "GATEWAY_ADMIN_URL");
  const adminSecret = read(env, "GATEWAY_ADMIN_SECRET");
  let gatewayAdmin: RelayConfig["gatewayAdmin"] = null;
  if (adminUrl || adminSecret) {
    if (!adminUrl || !adminSecret)
      throw new ConfigError("GATEWAY_ADMIN_URL and GATEWAY_ADMIN_SECRET go together");
    if (adminSecret.length < 32)
      throw new ConfigError("GATEWAY_ADMIN_SECRET must be at least 32 characters");
    let u: URL;
    try {
      u = new URL(adminUrl);
    } catch {
      throw new ConfigError("GATEWAY_ADMIN_URL is not a URL");
    }
    const local =
      u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
    if (u.protocol !== "https:" && !(u.protocol === "http:" && (local || !prod)))
      throw new ConfigError("GATEWAY_ADMIN_URL must be https (http only for localhost)");
    if (u.username || u.password)
      throw new ConfigError("GATEWAY_ADMIN_URL must not carry credentials");
    gatewayAdmin = { url: adminUrl.replace(/\/+$/, ""), secret: adminSecret };
  }
  // The index salt is public (clients compute the same hash), so it only keeps one stolen table from fitting every deployment:
  // production sets its own.
  const emailSaltEnv = read(env, "DIRECTORY_EMAIL_SALT");
  if (prod && !emailSaltEnv)
    throw new ConfigError(
      "DIRECTORY_EMAIL_SALT is required in production (any random string; it is public)",
    );
  const emailSalt =
    emailSaltEnv ?? `liro-directory-email/v1/${read(env, "NETWORK_ID") ?? "qorechain-diana"}`;
  const gatewayUrl = read(env, "GATEWAY_URL");
  if (gatewayUrl) origin(gatewayUrl, "GATEWAY_URL");
  const requireAnchoredLinks = bool(env, "REQUIRE_ANCHORED_LINKS", prod);
  if (requireAnchoredLinks && !gatewayUrl) {
    throw new ConfigError(
      "REQUIRE_ANCHORED_LINKS needs GATEWAY_URL to ask whether a document is anchored",
    );
  }

  const restRaw = read(env, "QORE_REST");
  let rest: string | null = null;
  if (restRaw) {
    let u: URL;
    try {
      u = new URL(restRaw);
    } catch {
      throw new ConfigError("QORE_REST is not a URL");
    }
    if (u.protocol !== "https:" && !(prod === false && u.protocol === "http:"))
      throw new ConfigError("QORE_REST must be https (http only in the dev profile)");
    if (u.username || u.password) throw new ConfigError("QORE_REST must not carry credentials");
    rest = restRaw.replace(/\/+$/, "");
  }

  const transport = read(env, "MAIL_TRANSPORT") ?? "file";
  if (transport !== "file") {
    throw new ConfigError(
      'MAIL_TRANSPORT must be "file" (an SMTP transport needs a provider and is not wired yet)',
    );
  }
  if (prod && read(env, "ALLOW_FILE_MAILER") !== "true") {
    throw new ConfigError(
      "MAIL_TRANSPORT=file only writes mails to disk: it is refused in production unless ALLOW_FILE_MAILER=true",
    );
  }
  const dataDir = read(env, "DATA_DIR") ?? "./relay-data";
  const from = read(env, "MAIL_FROM") ?? "Liro <no-reply@localhost>";
  if (/[\r\n]/.test(from)) throw new ConfigError("MAIL_FROM must be one line");

  return {
    profile,
    host: read(env, "HOST") ?? "127.0.0.1",
    port: int(env, "PORT", 8788, 1, 65535),
    metricsAddr: read(env, "METRICS_ADDR") ?? "127.0.0.1:9465",
    appOrigins,
    trustedProxies,
    trustedCidrs,
    dataDir,
    secret: secret ?? "dev-only-secret-dev-only-secret-0123456789",
    mail: { transport: "file", dir: read(env, "MAIL_FILE_DIR") ?? `${dataDir}/outbox`, from },
    gatewayWebhookSecret: webhook,
    alerts,
    gatewayAdmin,
    gatewayUrl: gatewayUrl ? origin(gatewayUrl, "GATEWAY_URL") : null,
    requireAnchoredLinks,
    directory: {
      chainId: read(env, "NETWORK_ID") ?? "qorechain-diana",
      rest,
      maxEntries: int(env, "DIRECTORY_MAX_ENTRIES", 20_000, 1, 10_000_000),
      putsPerHour: int(env, "DIRECTORY_PUTS_PER_HOUR", 6, 1, 1000),
      getsPerHour: int(env, "DIRECTORY_GETS_PER_HOUR", 600, 1, 100_000),
      newEntriesPerHour: int(env, "DIRECTORY_NEW_PER_HOUR", 3, 1, 1000),
      emailSalt,
      emailLookupsPerHour: int(env, "DIRECTORY_EMAIL_LOOKUPS_PER_HOUR", 10, 1, 100_000),
    },
    pay: {
      enabled: payInbox(env, prod),
      relayOrigin: payRelayOrigin(env, prod),
      chainId: int(env, "CHAIN_ID", 9800, 1, Number.MAX_SAFE_INTEGER),
      // 0 turns the proof of work off: only in the dev profile
      powBits: int(env, "PAY_POW_BITS", 16, prod ? 1 : 0, 28),
      ttlSeconds: int(env, "PAY_TTL_DAYS", 31, 1, 90) * 86_400,
      postsPerHour: int(env, "PAY_POSTS_PER_HOUR", 20, 1, 10_000),
      fetchAttemptsPerHour: int(env, "PAY_FETCH_ATTEMPTS_PER_HOUR", 120, 1, 100_000),
      boxFetchesPerHour: int(env, "PAY_BOX_FETCHES_PER_HOUR", 60, 1, 100_000),
      maxTotalBytes: int(env, "PAY_MAX_TOTAL_MB", 256, 1, 1_000_000) * 1024 * 1024,
    },
    limits: {
      maxRecipients: int(env, "MAX_RECIPIENTS", 20, 1, 100),
      recipientsPerSenderPerDay: int(env, "RECIPIENTS_PER_SENDER_PER_DAY", 20, 1, 10_000),
      notifiesPerSenderPerHour: int(env, "NOTIFIES_PER_SENDER_PER_HOUR", 5, 1, 1000),
      mailsPerRecipientPerDay: int(env, "MAILS_PER_RECIPIENT_PER_DAY", 3, 1, 100),
      mailsPerDay: int(env, "MAILS_PER_DAY", 2000, 1, 1_000_000),
      codesPerTargetPerHour: int(env, "CODES_PER_TARGET_PER_HOUR", 3, 1, 100),
      codesPerTargetPerDay: int(env, "CODES_PER_TARGET_PER_DAY", 6, 1, 1000),
      codesPerClientPerHour: int(env, "CODES_PER_CLIENT_PER_HOUR", 10, 1, 1000),
      aggregateMultiplier: int(env, "AGGREGATE_MULTIPLIER", 8, 1, 1000),
      codeTtl: 600,
      codeAttempts: 5,
      senderTokenTtl: 30 * 86_400,
      downloadNoticeInterval: int(env, "DOWNLOAD_NOTICE_INTERVAL", 600, 1, 86_400),
      webhookWindow: 300,
    },
  };
}
