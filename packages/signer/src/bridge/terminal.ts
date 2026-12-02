import { createInterface, type Interface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { escapeControl } from "../redact.js";
import type { BridgeUi } from "./server.js";

/**
 * The bridge's terminal (SPEC-BRIDGE §4.3). Confirmations are asked HERE, never in the page, and the page cannot answer
 * them. A prompt is y/N with a timeout that means "no"; there is no auto-confirm. Prompts are asked one at a time, in
 * order; lines typed while no prompt is open are commands (`s` sessions, `k <n>` end one, `l` lock, `u` unlock, `q`
 * quit). Input and output are injected so the tests can play the user.
 */
export const PROMPT_TIMEOUT_MS = 120_000;
/** a "y" typed for a prompt that just timed out must not answer the next one: a quiet gap in which input is discarded */
export const PROMPT_GAP_MS = 1_500;

export const COMMANDS_HELP =
  "commands: s (sessions)  k <n> (end session n)  p [n] (pairing link)  l (lock)  u (unlock)  q (quit)";

export interface TerminalCommands {
  sessions(): Array<{ id: string; origin: string; createdAt: number; expiresAt: number }>;
  kill(index: number): boolean;
  lock(): void;
  unlock(): Promise<void>;
  /** `p [n]`: a one-click pairing link for the n-th configured origin (SPEC-BRIDGE §4.4) */
  pairLink(n?: number): { origin: string; link: string; seconds: number };
  quit(): void;
}

interface Waiting {
  resolve: (answer: string | undefined) => void;
  timer: ReturnType<typeof setTimeout>;
}

/** One confirmation for a key operation (SPEC-BRIDGE §4.3): every line is derived by the bridge from what it will sign. */
export interface Operation {
  title: string;
  origin: string;
  lines: string[];
  /** when set (many recipients), "y" is not enough: the user must TYPE this number */
  typeCount?: number;
}

export class Terminal implements BridgeUi {
  private rl: Interface;
  private waiting: Waiting | undefined;
  private queue: Promise<unknown> = Promise.resolve();
  private quiet = false;
  /** True while a passphrase prompt owns the input: the reader must not see (or act on) the line it is given. */
  private suspended = false;
  private lastEnd = 0;
  commands: TerminalCommands | undefined;

  constructor(
    private readonly io: { input: Readable; output: Writable },
    private readonly promptTimeoutMs = PROMPT_TIMEOUT_MS,
    /** quiet time between one prompt and the next: input typed in it answers neither */
    private readonly gapMs = PROMPT_GAP_MS,
  ) {
    this.rl = createInterface({ input: io.input, output: io.output, terminal: false });
    this.rl.on("line", (line) => this.onLine(line));
  }

  private print(line: string): void {
    this.io.output.write(`${line}\n`);
  }

  private onLine(raw: string): void {
    // pause() stops the stream but not this reader's data listener, so a second reader on the same input (the passphrase
    // prompt) and this one would BOTH get the line: the passphrase would be run as a command
    if (this.suspended) return;
    if (this.quiet) return; // typed in the gap between two prompts: it answers neither
    const line = raw.trim();
    if (this.waiting) {
      const w = this.waiting;
      this.waiting = undefined;
      clearTimeout(w.timer);
      w.resolve(line);
      return;
    }
    void this.command(line);
  }

  private async command(line: string): Promise<void> {
    const c = this.commands;
    if (!c || line === "") return;
    const [cmd, arg] = line.split(/\s+/u);
    if (cmd === "s") {
      const list = c.sessions();
      if (list.length === 0) return this.print("no open sessions");
      list.forEach((s, i) =>
        this.print(
          `${i + 1}. ${escapeControl(s.origin)}  since ${new Date(s.createdAt).toISOString()}  until ${new Date(s.expiresAt).toISOString()}`,
        ),
      );
    } else if (cmd === "k") {
      const n = Number(arg);
      this.print(Number.isInteger(n) && c.kill(n - 1) ? `session ${n} ended` : "no such session");
    } else if (cmd === "l") {
      c.lock();
      this.print("locked: every key is wiped and every session ended; u to unlock");
    } else if (cmd === "u") {
      try {
        await c.unlock();
        this.print("unlocked");
      } catch (err) {
        this.print(
          `could not unlock: ${err instanceof Error ? escapeControl(err.message) : "failed"}`,
        );
      }
    } else if (cmd === "p") {
      try {
        const n = arg === undefined ? undefined : Number(arg);
        const r = c.pairLink(n);
        this.print("");
        this.print(
          `  pairing link for ${escapeControl(r.origin)} (open it in the browser, it works once, ${r.seconds} s):`,
        );
        this.print(`    ${r.link}`);
        this.print("");
      } catch (err) {
        this.print(`no link: ${err instanceof Error ? escapeControl(err.message) : "failed"}`);
      }
    } else if (cmd === "q") {
      c.quit();
    } else {
      this.print(COMMANDS_HELP);
    }
  }

  /** One line of input with a timeout (undefined). Prompts queue: only one is open at a time. */
  private read(question: string): Promise<string | undefined> {
    const run = async (): Promise<string | undefined> => {
      // a prompt that opens right after another ended waits out a short quiet gap, discarding whatever is typed in it
      const wait = this.lastEnd + this.gapMs - Date.now();
      if (this.lastEnd > 0 && wait > 0) {
        this.quiet = true;
        await new Promise((r) => setTimeout(r, wait));
        this.quiet = false;
      }
      const answer = await new Promise<string | undefined>((resolve) => {
        this.print(question);
        const timer = setTimeout(() => {
          this.waiting = undefined;
          this.print("no answer: refused");
          resolve(undefined);
        }, this.promptTimeoutMs);
        this.waiting = { resolve, timer };
      });
      this.lastEnd = Date.now();
      return answer;
    };
    const next = this.queue.then(run, run);
    this.queue = next.catch(() => undefined);
    return next;
  }

  /** y/N; only an explicit yes counts and the timeout is a refusal. */
  async ask(question: string): Promise<boolean> {
    const a = await this.read(question);
    return a !== undefined && /^(y|yes)$/i.test(a);
  }

  /** A key operation's confirmation. Control characters are escaped; a count to type guards a big recipient list. */
  async confirmOperation(op: Operation): Promise<boolean> {
    this.print("");
    this.print(`== ${escapeControl(op.title)}  (asked by ${escapeControl(op.origin)}) ==`);
    for (const l of op.lines) this.print(`  ${escapeControl(l)}`);
    if (op.typeCount !== undefined) {
      const a = await this.read(`type ${op.typeCount} to confirm, anything else refuses:`);
      return a !== undefined && a.trim() === String(op.typeCount);
    }
    return this.ask("allow this? [y/N]");
  }

  confirmShowCode(origin: string): Promise<boolean> {
    return this.ask(`pairing request from ${escapeControl(origin)}: show a code? [y/N]`);
  }

  showCode(i: { code: string; origin: string; bridgeId: string }): void {
    this.print("");
    this.print(`  pairing code for ${escapeControl(i.origin)} (bridge ${i.bridgeId}):`);
    this.print(`    ${i.code}`);
    this.print("  type it into the page. It is valid for 2 minutes and works once.");
    this.print("");
  }

  confirmAccept(origin: string, confirmation?: string): Promise<boolean> {
    if (confirmation !== undefined) {
      return this.ask(
        `pairing from ${escapeControl(origin)}: type ${confirmation} into the page. Answer y only if you opened this link yourself from this terminal and the page asks for ${confirmation}; anything else, n. Accept? [y/N]`,
      );
    }
    return this.ask(`the code was right. Accept the pairing with ${escapeControl(origin)}? [y/N]`);
  }

  note(message: string): void {
    this.print(escapeControl(message));
  }

  log(line: string): void {
    this.print(escapeControl(line));
  }

  /** Pause reading (a passphrase prompt owns the terminal) and resume afterwards. */
  suspend(): void {
    this.suspended = true;
    this.rl.pause();
  }
  resume(): void {
    this.suspended = false;
    this.rl.resume();
  }

  close(): void {
    if (this.waiting) {
      clearTimeout(this.waiting.timer);
      this.waiting.resolve(undefined);
      this.waiting = undefined;
    }
    this.rl.close();
  }
}
