import { createHmac, randomInt } from "node:crypto";
import {
  ApiError,
  type ClientId,
  type Clock,
  hashToken,
  hmacHex,
  notFound,
  randomBytesB64u,
  safeEqual,
  Windows,
} from "@liro/service-kit";
import type { RelayConfig } from "./config.js";
import {
  alertMail,
  codeMail,
  downloadMail,
  expiringMail,
  type Mailer,
  restoredMail,
  shareMail,
  withdrawnMail,
} from "./mail.js";
import type { RelayStore } from "./store.js";
import type { GatewayEvent, NotifyRequest } from "./validate.js";

const HOUR = 3600;
const DAY = 86_400;

/** Whether the gateway believes a document is anchored (a hint: the recipient's page re-checks the chain). */
export interface DocLookup {
  isAnchored(docId: string): Promise<boolean>;
}

export class HttpDocLookup implements DocLookup {
  constructor(
    private readonly base: string,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}
  async isAnchored(docId: string): Promise<boolean> {
    try {
      const res = await this.fetchImpl(`${this.base}/v1/d/${docId}`, {
        redirect: "error",
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        return false;
      }
      const text = await res.text();
      if (text.length > 1_000_000) return false;
      return (JSON.parse(text) as { anchored?: unknown }).anchored === true;
    } catch {
      return false;
    }
  }
}

/**
 * One key per real mailbox for the per-recipient limit: `bob+1@x.com` and `bob+2@x.com` are the same inbox, and so are the
 * dotted forms and the googlemail alias on Gmail. The mail is still delivered to the address as typed.
 */
export function canonicalMailbox(raw: string): string {
  const email = raw.toLowerCase();
  const at = email.lastIndexOf("@");
  let local = email.slice(0, at).split("+")[0] as string;
  let domain = email.slice(at + 1);
  if (domain === "googlemail.com") domain = "gmail.com";
  if (domain === "gmail.com") local = local.replace(/\./g, "");
  return `${local}@${domain}`;
}

/** Alerts a service raises about itself or the chain, not about a room: they have a budget of their own. */
const SERVICE_ALERTS = new Set([
  "indexer_lagging",
  "mirror_mismatch",
  "indexer_stopped",
  "rooms_suspect",
  "contract_identity",
  "upgrade_planned",
  "upgrade_imminent",
  "pqc_key_changed",
  "chain_watch_blind",
  "endpoints_disagree",
  "keystatus_stopped",
  "keystatus_suspect",
  "keystatus_unwitnessed",
  "sponsor_budget_warning",
  "sponsor_budget_stopped",
]);

export interface RelayDeps {
  store: RelayStore;
  mailer: Mailer;
  clock: Clock;
  config: RelayConfig;
  lookup?: DocLookup | undefined;
  log?: ((event: string, fields?: Record<string, string | number>) => void) | undefined;
}

export class RelayService {
  private readonly w = new Windows();
  constructor(private readonly d: RelayDeps) {}

  private mac(data: string): string {
    return createHmac("sha256", this.d.config.secret).update(data).digest("hex");
  }
  private emailHash(email: string): string {
    return this.mac(`email:${email}`);
  }
  private limit(key: string, amount: number, window: number, max: number): number {
    return this.w.wait(key, amount, window, max, this.d.clock.now());
  }
  private take(key: string, amount: number, window: number): void {
    this.w.add(key, amount, window, this.d.clock.now());
  }

  // ---- sender verification --------------------------------------------------------------------------------------

  /** Mails a 6-digit code. Limited per target address and per client independently (this endpoint writes to anyone). */
  async requestCode(email: string, client: ClientId): Promise<void> {
    const c = this.d.config.limits;
    const t = this.emailHash(email);
    // the per-mailbox limits are keyed by the mailbox, not the spelling: victim+1@ and victim+2@ reach the same person
    const box = this.emailHash(canonicalMailbox(email));
    const day = this.limit(`code:td:${box}`, 1, DAY, c.codesPerTargetPerDay);
    if (day > 0)
      throw new ApiError(
        "RATE_LIMITED",
        "too many verification requests for this address today",
        day,
      );
    for (const [key, max] of [
      [`code:t:${box}`, c.codesPerTargetPerHour],
      [`code:c:${client.key}`, c.codesPerClientPerHour],
      [`code:a:${client.aggregate}`, c.codesPerClientPerHour * c.aggregateMultiplier],
    ] as const) {
      const wait = this.limit(key, 1, HOUR, max);
      if (wait > 0) throw new ApiError("RATE_LIMITED", "too many verification requests", wait);
    }
    for (const key of [`code:t:${box}`, `code:c:${client.key}`, `code:a:${client.aggregate}`])
      this.take(key, 1, HOUR);
    this.take(`code:td:${box}`, 1, DAY);
    const now = this.d.clock.now();
    const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
    this.d.store.putCode(t, this.mac(`code:${code}:${email}`), now + c.codeTtl);
    try {
      await this.d.mailer.send(codeMail(email, code));
    } catch {
      this.d.store.deleteCode(t);
      throw new ApiError("UNAVAILABLE", "mail is unavailable");
    }
  }

  /** Checks the code mailed to an address and spends it (a code works once, with a few attempts). Throws when it is wrong. */
  consumeCode(email: string, code: string): void {
    const now = this.d.clock.now();
    const c = this.d.config.limits;
    const t = this.emailHash(email);
    const row = this.d.store.getCode(t);
    const fail = (): never => {
      throw new ApiError("BAD_REQUEST", "the code is wrong or has expired");
    };
    if (!row || row.expiresAt <= now) {
      this.d.store.deleteCode(t);
      return fail();
    }
    if (row.attempts >= c.codeAttempts) {
      this.d.store.deleteCode(t);
      return fail();
    }
    this.d.store.bumpCode(t);
    if (!safeEqual(this.mac(`code:${code}:${email}`), row.mac)) return fail();
    this.d.store.deleteCode(t); // a code works once
  }

  async confirm(email: string, code: string): Promise<{ senderToken: string; expiresAt: number }> {
    const now = this.d.clock.now();
    this.consumeCode(email, code);
    const token = randomBytesB64u(32);
    const expiresAt = now + this.d.config.limits.senderTokenTtl;
    this.d.store.putSender(hashToken(token) as string, email, now, expiresAt);
    return { senderToken: token, expiresAt };
  }

  private senderOf(token: string): { email: string; hash: string } {
    const h = hashToken(token);
    const s = h ? this.d.store.getSender(h, this.d.clock.now()) : undefined;
    if (!h || !s) throw new ApiError("UNAUTHORIZED", "sender token is invalid or expired");
    return { email: s.email, hash: h };
  }

  // ---- notify ---------------------------------------------------------------------------------------------------

  /** The link must be exactly https://<app origin>/d/<64 hex>: no query, no fragment (a fragment would be a key), no path. */
  private docIdOf(linkUrl: string): string {
    for (const o of this.d.config.appOrigins) {
      const m = new RegExp(`^${o.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}/d/([0-9a-f]{64})$`).exec(
        linkUrl,
      );
      if (m) return m[1] as string;
    }
    throw new ApiError(
      "BAD_REQUEST",
      "linkUrl must be https://<app>/d/<document id> with no query and no fragment",
    );
  }

  async notify(token: string, req: NotifyRequest): Promise<{ accepted: number }> {
    const { email: sender } = this.senderOf(token);
    const c = this.d.config.limits;
    const docId = this.docIdOf(req.linkUrl);
    // a document the operator took down is not mailed out again
    if (this.d.store.isBlocked(docId))
      throw new ApiError("BAD_REQUEST", "this link cannot be sent");
    if (this.d.config.requireAnchoredLinks) {
      if (!this.d.lookup) throw new ApiError("UNAVAILABLE", "cannot check the document right now");
      if (!(await this.d.lookup.isAnchored(docId))) {
        throw new ApiError(
          "BAD_REQUEST",
          "the document is not recorded yet; try again in a moment",
        );
      }
    }
    const checks: [string, number, number, number][] = [
      [`n:${sender}`, 1, HOUR, c.notifiesPerSenderPerHour],
      [`r:${sender}`, req.recipients.length, DAY, c.recipientsPerSenderPerDay],
      ["g:mails", req.recipients.length, DAY, c.mailsPerDay],
      ...req.recipients.map((r): [string, number, number, number] => [
        `m:${this.emailHash(canonicalMailbox(r))}`,
        1,
        DAY,
        c.mailsPerRecipientPerDay,
      ]),
    ];
    for (const [key, amount, win, max] of checks) {
      const wait = this.limit(key, amount, win, max);
      if (wait > 0) throw new ApiError("RATE_LIMITED", "sending limit reached", wait);
    }
    for (const [key, amount, win] of checks) this.take(key, amount, win);

    const abuse = `${this.d.config.appOrigins[0]}/abuse?d=${docId}`;
    let accepted = 0;
    for (const to of req.recipients) {
      try {
        await this.d.mailer.send(shareMail(to, sender, req.linkUrl, abuse));
        accepted++;
      } catch {
        this.d.log?.("mail_failed");
      }
    }
    if (accepted === 0) throw new ApiError("UNAVAILABLE", "mail is unavailable");
    return { accepted };
  }

  // ---- watches and gateway events ---------------------------------------------------------------------------------

  /** A watch carries the blob's own watch token: the relay keeps only its hash and notifies only on events that carry the same hash. */
  watch(
    token: string,
    req: { blobId: string; watchToken: string; events: ("download" | "expiring")[] },
  ): void {
    const { email, hash } = this.senderOf(token);
    const watchHash = hashToken(req.watchToken) as string;
    this.d.store.putWatch(
      req.blobId,
      hash,
      email,
      watchHash,
      req.events.includes("download"),
      req.events.includes("expiring"),
      this.d.clock.now(),
    );
  }

  /**
   * An abuse report: a document id and a kind, nothing else, from anyone. It only counts: nothing is taken down by a number (that is
   * the operator's decision), and the answer is the same for a document that exists and one that does not, so a report is no way
   * to find out which documents exist.
   */
  abuse(docId: string, kind: string, client: ClientId): void {
    const now = this.d.clock.now();
    for (const [key, max, win] of [
      [`ab:${client.key}`, 5, HOUR],
      [`abg:${client.aggregate}`, 40, HOUR],
      ["ab:all", 2000, DAY],
    ] as const) {
      const wait = this.limit(key, 1, win, max);
      if (wait > 0) throw new ApiError("RATE_LIMITED", "too many reports, try again later", wait);
    }
    for (const [key, win] of [
      [`ab:${client.key}`, HOUR],
      [`abg:${client.aggregate}`, HOUR],
      ["ab:all", DAY],
    ] as const)
      this.take(key, 1, win);
    this.d.store.reportAbuse(docId, kind, Math.floor(now / DAY));
  }

  private readonly seenAlerts = new Map<string, number>();

  /**
   * An operator alert from the indexer or the sponsor: signed with the shared secret over `<timestamp>.<body>`, valid for a
   * few minutes and once only, mailed to the configured operator addresses, at most `perHour` mails a hour.
   */
  async alert(
    rawBody: string,
    timestamp: string | null,
    signature: string | null,
    parse: (b: unknown) => Parameters<typeof alertMail>[1],
  ): Promise<{ mailed: number }> {
    const cfg = this.d.config.alerts;
    if (!cfg) throw notFound();
    const now = this.d.clock.now();
    const ts = Number(timestamp);
    if (
      !timestamp ||
      !Number.isSafeInteger(ts) ||
      Math.abs(now - ts) > this.d.config.limits.webhookWindow
    )
      throw new ApiError("UNAUTHORIZED", "stale or missing timestamp");
    if (!signature || !safeEqual(hmacHex(cfg.secret, `${timestamp}.${rawBody}`), signature))
      throw new ApiError("UNAUTHORIZED", "bad signature");
    for (const [sig, at] of this.seenAlerts)
      if (now - at > this.d.config.limits.webhookWindow * 2) this.seenAlerts.delete(sig);
    if (this.seenAlerts.has(signature))
      throw new ApiError("CONFLICT", "this alert was already received");
    let json: unknown;
    try {
      json = JSON.parse(rawBody);
    } catch {
      throw new ApiError("BAD_REQUEST", "body is not valid JSON");
    }
    const a = parse(json);
    // Two budgets: what the services report about THEMSELVES (stopped, not the pinned contract, out of budget, a key or a
    // planned upgrade) has its own, apart from the events in rooms anyone can create, so a flood of those cannot starve the
    // alerts that matter.
    const bucket = SERVICE_ALERTS.has(a.kind) ? "alerts:service" : "alerts:rooms";
    const wait = this.limit(bucket, cfg.to.length, 3600, cfg.perHour);
    if (wait > 0) throw new ApiError("RATE_LIMITED", "too many alert mails this hour", wait);
    this.take(bucket, cfg.to.length, 3600);
    this.seenAlerts.set(signature, now);
    let mailed = 0;
    for (const to of cfg.to) {
      try {
        await this.d.mailer.send(alertMail(to, a));
        mailed++;
      } catch {
        this.d.log?.("alert_mail_failed");
      }
    }
    // nothing could be mailed: say so, so the sender keeps the alert and tries again
    if (mailed === 0) throw new ApiError("UNAVAILABLE", "the alert could not be mailed", 60);
    return { mailed };
  }

  /** Checks the gateway's signature over `<timestamp>.<body>` and records each new event once. */
  ingest(
    rawBody: string,
    timestamp: string | null,
    signature: string | null,
    parse: (b: unknown) => { gatewayId: string; events: GatewayEvent[] },
  ): { accepted: number } {
    const secret = this.d.config.gatewayWebhookSecret;
    if (!secret) throw notFound();
    const now = this.d.clock.now();
    const ts = Number(timestamp);
    if (
      !timestamp ||
      !Number.isSafeInteger(ts) ||
      Math.abs(now - ts) > this.d.config.limits.webhookWindow
    ) {
      throw new ApiError("UNAUTHORIZED", "stale or missing timestamp");
    }
    if (!signature || !safeEqual(hmacHex(secret, `${timestamp}.${rawBody}`), signature)) {
      throw new ApiError("UNAUTHORIZED", "bad signature");
    }
    let json: unknown;
    try {
      json = JSON.parse(rawBody);
    } catch {
      throw new ApiError("BAD_REQUEST", "body is not valid JSON");
    }
    let accepted = 0;
    const { gatewayId, events } = parse(json);
    for (const e of events) {
      if (!this.d.store.markSeen(gatewayId, e.seq, now)) continue; // delivered before by this gateway
      if (
        e.kind !== "download" &&
        e.kind !== "expiring" &&
        e.kind !== "withdrawn" &&
        e.kind !== "restored"
      )
        continue;
      if (e.watch === null) continue; // a blob nobody can watch
      for (const w of this.d.store.watchersOf(e.blobId, e.watch)) {
        if (e.kind === "withdrawn" || e.kind === "restored") {
          // the sender is always told when the operator takes a document down or puts it back (with the kind of report only)
          this.d.store.addNotice(w.email, e.kind, e.blobId, e.at, e.detail ?? "other");
        } else if ((e.kind === "download" && w.download) || (e.kind === "expiring" && w.expiring)) {
          this.d.store.addNotice(w.email, e.kind, e.blobId, e.at);
        }
      }
      accepted++;
    }
    return { accepted };
  }

  /** Mails what is waiting: one download notice per sender per interval (with a count), every expiry reminder. */
  async flush(): Promise<{ sent: number }> {
    const now = this.d.clock.now();
    const notices = this.d.store.pendingNotices(500);
    const byEmail = new Map<string, number[]>();
    let sent = 0;
    const told = new Set<string>();
    for (const n of notices) {
      if (n.kind === "withdrawn" || n.kind === "restored") {
        // one mail per sender and kind of report, however many of the document's files were switched
        const key = `${n.email}|${n.kind}|${n.detail}`;
        try {
          if (!told.has(key)) {
            await this.d.mailer.send(
              (n.kind === "withdrawn" ? withdrawnMail : restoredMail)(n.email, n.detail ?? "other"),
            );
            told.add(key);
            sent++;
          }
          this.d.store.markSent([n.id], now);
        } catch {
          this.d.log?.("mail_failed");
        }
      } else if (n.kind === "expiring") {
        try {
          await this.d.mailer.send(expiringMail(n.email));
          this.d.store.markSent([n.id], now);
          sent++;
        } catch {
          this.d.log?.("mail_failed");
        }
      } else byEmail.set(n.email, [...(byEmail.get(n.email) ?? []), n.id]);
    }
    for (const [email, ids] of byEmail) {
      if (
        now - this.d.store.lastMail(email, "download") <
        this.d.config.limits.downloadNoticeInterval
      )
        continue;
      try {
        await this.d.mailer.send(downloadMail(email, ids.length));
        this.d.store.markSent(ids, now);
        this.d.store.setLastMail(email, "download", now);
        sent++;
      } catch {
        this.d.log?.("mail_failed");
      }
    }
    this.d.store.purge(now);
    return { sent };
  }
}
