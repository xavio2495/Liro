import { randomBytes, randomInt } from "node:crypto";
import { mlkemDecapsulate, sealKeysFromSeed } from "@qorechain/qoreseal";
import { BIP39_ENGLISH } from "../bip39-words.js";
import { SignerError } from "../config.js";
import { b64u, equalCt } from "./crypto.js";
import {
  bridgeProof,
  CODE_WORDS,
  confirmDigits,
  LINK_SECRET_BYTES,
  type PairReply,
  pageProof,
  pairKey,
  pairKeyLink,
  sessionKeyOf,
} from "./transcript.js";

/**
 * The bridge's side of pairing (SPEC-BRIDGE §4.1). Nothing is generated or printed until the user says yes in the
 * terminal; one pairing is pending at a time and a second `start` cannot replace it; a wrong proof counts toward five
 * attempts and then the pairing is closed; the code is single use and the pairing expires after two minutes. The terminal
 * (`PairingUi`) is injected so tests can play the user.
 */
export interface PairingUi {
  /** "pairing request from <origin>: show a code? [y/N]" */
  confirmShowCode(origin: string): Promise<boolean>;
  /** prints the code, the origin that asked and the short bridge id */
  showCode(info: { code: string; origin: string; bridgeId: string }): void;
  /**
   * "accept this pairing from <origin>? [y/N]", asked only after a valid proof. A link pairing also gives four digits the
   * page shows too (a check that this is the pairing in front of the person, not an authenticator).
   */
  confirmAccept(origin: string, confirmation?: string): Promise<boolean>;
  note(message: string): void;
}

export interface PairingOptions {
  bridgeId: string;
  network: string;
  address: () => string;
  ui: PairingUi;
  now?: () => number;
  /** how long a terminal prompt may wait before it counts as "no" (default 120 s) */
  promptTimeoutMs?: number;
  /** session lifetime in ms (default 12 h) */
  sessionTtlMs?: number;
  /** tests only: fixed randomness for known-answer vectors */
  fixed?: {
    nb?: Uint8Array;
    kemSeed?: Uint8Array;
    code?: string;
    /** a link pairing's secret */
    secret?: Uint8Array;
    pairingId?: string;
    sessionId?: string;
  };
}

export const PAIRING_TTL_MS = 120_000;
/** the longest a terminal prompt may wait (SPEC-BRIDGE §4.3): no answer is a refusal */
export const PROMPT_MAX_MS = 120_000;
export const MAX_PAIRING_FAILURES = 5;
const START_GAP_MS = 10_000;
const START_PER_MINUTE = 3;
const WORDLIST = [...BIP39_ENGLISH];

interface Pending {
  pairingId: string;
  origin: string;
  np: Uint8Array;
  nb: Uint8Array;
  pk: Uint8Array;
  sk: Uint8Array;
  /** the eight words (words pairing); empty for a link pairing */
  code: string;
  /** the 16-byte secret of a link pairing (SPEC-BRIDGE §4.4) */
  secret: Uint8Array | undefined;
  startedAt: number;
  failures: number;
  /** a valid proof was seen and the user is being asked: nothing else may use this pairing */
  consumed: boolean;
}

export interface StartReply {
  pairingId: string;
  nb: Uint8Array;
  pk: Uint8Array;
  bridgeId: string;
}

export interface FinishResult {
  reply: PairReply;
  proofB: Uint8Array;
  sessionKey: Uint8Array;
}

const fail = (code: string, message: string): never => {
  throw new SignerError(code, message);
};

export function randomCode(): string {
  return Array.from({ length: CODE_WORDS }, () => WORDLIST[randomInt(WORDLIST.length)]).join(" ");
}

/** A link the person asked for in the terminal (`p`): waits for the page that opens it. One at a time, single use. */
interface Armed {
  secret: Uint8Array;
  origin: string;
  at: number;
}

export type PairMode = "words" | "link";

export class Pairings {
  private pending: Pending | undefined;
  private armed: Armed | undefined;
  private starting = false;
  private startingSince = 0;
  /** a start whose prompt went unanswered long enough is superseded by the next one */
  private generation = 0;
  private starts: number[] = [];
  private readonly now: () => number;

  constructor(private readonly o: PairingOptions) {
    this.now = o.now ?? Date.now;
  }

  get isPending(): boolean {
    return this.live() !== undefined || this.startingNow();
  }

  /** A "show a code?" prompt nobody answered stops holding the slot after the terminal's own timeout. */
  private startingNow(): boolean {
    return this.starting && this.now() - this.startingSince <= PROMPT_MAX_MS;
  }

  /** Ask the terminal, but never wait longer than the prompt may take: no answer is a no. */
  private async prompt(ask: () => Promise<boolean>): Promise<boolean> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        ask(),
        new Promise<boolean>((resolve) => {
          timer = setTimeout(() => resolve(false), this.o.promptTimeoutMs ?? PROMPT_MAX_MS);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  private live(): Pending | undefined {
    const p = this.pending;
    if (p && this.now() - p.startedAt > PAIRING_TTL_MS) this.close("expired");
    return this.pending;
  }

  /**
   * `p` in the terminal: make the secret for one link, for `origin` (one of the bridge's configured origins). It replaces any
   * earlier link and ends a link pairing still waiting for its proof, so a process that claims the origin and burns a link
   * only costs the person one more `p`. Returns a copy; the caller prints it and wipes it.
   */
  armLink(origin: string): { secret: Uint8Array; expiresAt: number } {
    this.armed?.secret.fill(0);
    if (this.pending?.secret) this.close("a new link was made");
    const secret = this.o.fixed?.secret ?? new Uint8Array(randomBytes(LINK_SECRET_BYTES));
    const at = this.now();
    this.armed = { secret: new Uint8Array(secret), origin, at };
    return { secret: new Uint8Array(secret), expiresAt: at + PAIRING_TTL_MS };
  }

  /** at most one terminal line per ten seconds, so a process that keeps asking cannot flood the screen */
  private lastRefusedNote = -Infinity;
  private noteRefusedLink(origin: string): void {
    const t = this.now();
    if (t - this.lastRefusedNote < START_GAP_MS) return;
    this.lastRefusedNote = t;
    this.o.ui.note(
      `a page at ${origin} asked for a pairing link that is not waiting (type p to make one)`,
    );
  }

  private liveArmed(): Armed | undefined {
    const a = this.armed;
    if (a && this.now() - a.at > PAIRING_TTL_MS) {
      a.secret.fill(0);
      this.armed = undefined;
    }
    return this.armed;
  }

  private close(why: string): void {
    const p = this.pending;
    if (!p) return;
    p.sk.fill(0);
    p.secret?.fill(0);
    this.pending = undefined;
    this.o.ui.note(`pairing closed: ${why}`);
  }

  async start(origin: string, np: Uint8Array, mode: PairMode = "words"): Promise<StartReply> {
    if (np.length !== 32) fail("BAD_REQUEST", "Np must be 32 bytes");
    if (this.live() || this.startingNow())
      fail("PAIRING_PENDING", "a pairing is already in progress");
    if (mode === "link") {
      // a start for a link that is not waiting is refused BEFORE it is counted against the start budget (LINK-2), so a
      // process that keeps asking cannot use up the budget of the person's real start; and it says so on the screen
      const a = this.liveArmed();
      if (!a || a.origin !== origin) {
        this.noteRefusedLink(origin);
        fail(
          "PAIRING_FAILED",
          "no link is waiting for this page: type p in the terminal and open the new link",
        );
      }
    }
    const t = this.now();
    this.starts = this.starts.filter((x) => t - x < 60_000);
    const last = this.starts[this.starts.length - 1];
    if ((last !== undefined && t - last < START_GAP_MS) || this.starts.length >= START_PER_MINUTE) {
      fail("RATE_LIMITED", "pairing was requested too often: wait a few seconds");
    }
    this.starts.push(t);
    this.starting = true;
    this.startingSince = t;
    const gen = ++this.generation;
    try {
      let linkSecret: Uint8Array | undefined;
      if (mode === "link") {
        // the person asked for this link in the terminal, so there is no "show a code?" question; but the link is for ONE
        // origin and one use. Starting uses it up, so a stranger that claims the origin costs one more `p`, not a pairing.
        const a = this.liveArmed();
        if (!a || a.origin !== origin) {
          fail(
            "PAIRING_FAILED",
            "no link is waiting for this page: type p in the terminal and open the new link",
          );
        }
        linkSecret = (a as Armed).secret;
        this.armed = undefined;
      } else {
        // B-4: the origin is only a claim; nothing is generated or printed without the user saying yes
        const yes = await this.prompt(() => this.o.ui.confirmShowCode(origin));
        if (gen !== this.generation) fail("PAIRING_PENDING", "a newer pairing request took over");
        if (!yes) fail("CONFIRM_REFUSED", "pairing was refused in the terminal");
      }
      const fx = this.o.fixed ?? {};
      const nb = fx.nb ?? new Uint8Array(randomBytes(32));
      const keys = sealKeysFromSeed(fx.kemSeed ?? new Uint8Array(randomBytes(32)));
      const code = linkSecret ? "" : (fx.code ?? randomCode());
      const pairingId = fx.pairingId ?? b64u(randomBytes(16));
      this.pending = {
        pairingId,
        origin,
        np: new Uint8Array(np),
        nb,
        pk: keys.mlkemPublicKey,
        sk: keys.mlkemSecretKey,
        code,
        secret: linkSecret,
        startedAt: this.now(),
        failures: 0,
        consumed: false,
      };
      if (!linkSecret) this.o.ui.showCode({ code, origin, bridgeId: this.o.bridgeId });
      return { pairingId, nb, pk: keys.mlkemPublicKey, bridgeId: this.o.bridgeId };
    } finally {
      if (gen === this.generation) this.starting = false;
    }
  }

  async finish(
    origin: string,
    req: { pairingId: string; ct: Uint8Array; proofP: Uint8Array },
  ): Promise<FinishResult> {
    const p = this.live();
    // an unknown pairing id is not an attempt on the real pairing: it neither succeeds nor burns its tries
    if (!p || p.pairingId !== req.pairingId)
      fail("PAIRING_FAILED", "no such pairing (it may have expired)");
    const pending = p as Pending;
    if (pending.consumed) fail("PAIRING_FAILED", "this pairing is already being completed");
    if (req.ct.length !== 1568 || req.proofP.length !== 32) {
      return this.wrong(pending, "malformed proof");
    }
    if (origin !== pending.origin) return this.wrong(pending, "a different origin answered");
    const ss = mlkemDecapsulate(pending.sk, req.ct); // implicit rejection: a bad ct gives an unrelated secret, no throw
    const k0 = pending.secret
      ? pairKeyLink(pending.secret, pending.np, pending.nb, pending.pk, pending.origin)
      : pairKey(pending.code, pending.np, pending.nb, pending.pk, pending.origin);
    const expected = pageProof(k0, req.ct, pending.np, pending.nb);
    if (!equalCt(expected, req.proofP)) {
      k0.fill(0);
      ss.fill(0);
      return this.wrong(pending, "wrong code");
    }
    pending.consumed = true;
    const confirmation = pending.secret
      ? confirmDigits(k0, req.ct, pending.np, pending.nb)
      : undefined;
    const sessionKey = sessionKeyOf(k0, ss, req.ct, pending.np, pending.nb);
    k0.fill(0);
    ss.fill(0);
    let accepted = false;
    try {
      accepted = await this.prompt(() => this.o.ui.confirmAccept(pending.origin, confirmation));
    } finally {
      if (this.pending === pending) {
        pending.sk.fill(0);
        pending.secret?.fill(0);
        this.pending = undefined; // single use, accepted or not
      }
    }
    if (!accepted) {
      sessionKey.fill(0);
      return fail("CONFIRM_REFUSED", "the pairing was not accepted in the terminal");
    }
    const t = this.now();
    const fx = this.o.fixed ?? {};
    const reply: PairReply = {
      sessionId: fx.sessionId ?? b64u(randomBytes(16)),
      expiresAt: BigInt(Math.floor((t + (this.o.sessionTtlMs ?? 12 * 3_600_000)) / 1000)),
      network: this.o.network,
      address: this.o.address(),
      bridgeId: this.o.bridgeId,
    };
    return {
      reply,
      proofB: bridgeProof(sessionKey, reply, req.proofP, pending.np, pending.nb),
      sessionKey,
    };
  }

  private wrong(p: Pending, why: string): never {
    p.failures += 1;
    if (p.failures >= MAX_PAIRING_FAILURES) this.close(`${MAX_PAIRING_FAILURES} wrong attempts`);
    return fail("PAIRING_FAILED", `the pairing proof did not verify (${why})`);
  }
}
