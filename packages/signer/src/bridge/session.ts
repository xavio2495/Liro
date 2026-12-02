import { SignerError } from "../config.js";
import { equalCt, type RequestFacts, requestMac, responseMac } from "./crypto.js";

/**
 * Sessions and per-message authentication (SPEC-BRIDGE §4.2). The MAC is the credential: there is no bearer token. A
 * request is accepted only if its MAC verifies, its origin is the one bound at pairing, and its sequence number is above
 * the last one seen. At most four sessions live at once; each lasts at most 12 hours; locking or ending wipes the key.
 */
export const MAX_SESSIONS = 4;
export const AUTH_FAILURES_PER_MINUTE = 5;
/** one key operation at a time per session, at most this many waiting (a page that floods prompts is refused, not queued) */
export const MAX_QUEUED_OPS = 8;

export interface BridgeSession {
  readonly id: string;
  readonly origin: string;
  readonly expiresAt: number;
  readonly createdAt: number;
  key: Uint8Array;
  lastSeq: bigint;
  failures: number[];
  /** key operations waiting or running for this session (at most MAX_QUEUED_OPS) */
  queued: number;
  chain: Promise<unknown>;
  /** the request MAC of the request being answered, for the response MAC and sealed-field AAD */
}

export class SessionTable {
  private readonly sessions = new Map<string, BridgeSession>();

  constructor(
    private readonly now: () => number = Date.now,
    private readonly max = MAX_SESSIONS,
  ) {}

  get size(): number {
    this.sweep();
    return this.sessions.size;
  }

  canAdd(): boolean {
    this.sweep();
    return this.sessions.size < this.max;
  }

  add(id: string, key: Uint8Array, origin: string, expiresAtMs: number): BridgeSession {
    if (!this.canAdd()) {
      throw new SignerError(
        "TOO_MANY_SESSIONS",
        `${this.max} sessions are open: end one in the terminal first`,
      );
    }
    if (this.sessions.has(id)) throw new SignerError("BAD_REQUEST", "duplicate session id");
    const s: BridgeSession = {
      id,
      origin,
      key,
      createdAt: this.now(),
      expiresAt: expiresAtMs,
      lastSeq: 0n,
      failures: [],
      queued: 0,
      chain: Promise.resolve(),
    };
    this.sessions.set(id, s);
    return s;
  }

  list(): BridgeSession[] {
    this.sweep();
    return [...this.sessions.values()];
  }

  end(id: string): boolean {
    const s = this.sessions.get(id);
    if (!s) return false;
    s.key.fill(0);
    this.sessions.delete(id);
    return true;
  }

  /** Lock or exit: every key is wiped. */
  endAll(): void {
    for (const id of [...this.sessions.keys()]) this.end(id);
  }

  private sweep(): void {
    const t = this.now();
    for (const [id, s] of this.sessions) if (t >= s.expiresAt) this.end(id);
  }

  /**
   * Authenticate one request. Returns the session and the request MAC (for the response). Failures that name a real
   * session count toward 5 per minute and then the session is rate limited; a request that uses a session from another
   * origin revokes it. Unknown sessions fail without touching any counter (nothing to count against).
   */
  authenticate(
    sessionId: string | undefined,
    seqHeader: string | undefined,
    macHeader: Uint8Array | undefined,
    facts: Omit<RequestFacts, "seq">,
  ): { session: BridgeSession; seq: bigint; reqMac: Uint8Array } {
    this.sweep();
    const s = sessionId ? this.sessions.get(sessionId) : undefined;
    if (!s) throw new SignerError("BAD_TOKEN", "no such session");
    const t = this.now();
    s.failures = s.failures.filter((x) => t - x < 60_000);
    if (s.failures.length >= AUTH_FAILURES_PER_MINUTE) {
      throw new SignerError(
        "RATE_LIMITED",
        "too many failed requests on this session: wait a minute",
      );
    }
    const bad = (code: string, message: string): never => {
      s.failures.push(t);
      throw new SignerError(code, message);
    };
    if (seqHeader === undefined || !/^[1-9][0-9]{0,15}$/.test(seqHeader)) {
      return bad("BAD_TOKEN", "a request needs a sequence number");
    }
    const seq = BigInt(seqHeader);
    if (!macHeader || macHeader.length !== 32) return bad("BAD_TOKEN", "a request needs a MAC");
    // the MAC is checked FIRST, over the origin the request itself claims: the session id is not a secret (it is in every
    // header), so nothing may change the session's state before the key holder has proved itself
    const expected = requestMac(s.key, { ...facts, seq });
    if (!equalCt(expected, macHeader)) return bad("BAD_TOKEN", "the request MAC does not verify");
    if (facts.origin !== s.origin) {
      // a VALID MAC from another origin means the key itself is being used elsewhere: the session is ended
      this.end(s.id);
      throw new SignerError(
        "TOKEN_ORIGIN",
        "this session was used from another origin and has been ended",
      );
    }
    // a replay carries a valid MAC (a sniffer on loopback has such requests); it is refused but NOT counted, or replays
    // would lock the real page out
    if (seq <= s.lastSeq)
      throw new SignerError("BAD_TOKEN", "a request was replayed or out of order");
    s.lastSeq = seq;
    return { session: s, seq, reqMac: expected };
  }

  /** Run a key operation after the session\'s earlier ones; more than MAX_QUEUED_OPS waiting is refused. */
  runOp<T>(s: BridgeSession, fn: () => Promise<T>): Promise<T> {
    if (s.queued >= MAX_QUEUED_OPS) {
      throw new SignerError(
        "RATE_LIMITED",
        "too many operations are waiting for confirmation on this session",
      );
    }
    s.queued += 1;
    const next = s.chain.then(fn, fn);
    s.chain = next.catch(() => undefined);
    return next.finally(() => {
      s.queued -= 1;
    });
  }

  respondMac(s: BridgeSession, reqMac: Uint8Array, status: number, body: Uint8Array): Uint8Array {
    return responseMac(s.key, reqMac, status, body);
  }
}
