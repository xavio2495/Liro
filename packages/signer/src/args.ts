import { isAddress } from "viem";
import { SignerError } from "./config.js";
import type { WindowOpts } from "./flow.js";

export interface ArgSpec {
  flags: readonly string[];
  options: readonly string[];
  /** options that may be given more than once; their values are collected in `lists` (never in `options`) */
  repeatable?: readonly string[];
  positionals?: number;
}

export interface Parsed {
  flags: Set<string>;
  options: Map<string, string>;
  lists: Map<string, string[]>;
  positionals: string[];
}

const bad = (m: string) => new SignerError("INVALID_ARGUMENT", m);

/**
 * Strict parser: an unknown, misspelled or `--x=y` flag is an error, never ignored. A typo must
 * not silently turn a dry run into a live transaction (or the reverse).
 */
export function parseArgs(args: readonly string[], spec: ArgSpec): Parsed {
  const out: Parsed = { flags: new Set(), options: new Map(), lists: new Map(), positionals: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (!a.startsWith("-")) {
      out.positionals.push(a);
    } else if (spec.flags.includes(a)) {
      if (out.flags.has(a)) throw bad(`${a} given twice`);
      out.flags.add(a);
    } else if (spec.repeatable?.includes(a)) {
      const v = args[i + 1];
      if (v === undefined || v.startsWith("-")) throw bad(`${a} needs a value`);
      out.lists.set(a, [...(out.lists.get(a) ?? []), v]);
      i++;
    } else if (spec.options.includes(a)) {
      const v = args[i + 1];
      if (v === undefined || v.startsWith("-")) throw bad(`${a} needs a value`);
      if (out.options.has(a)) throw bad(`${a} given twice`);
      out.options.set(a, v);
      i++;
    } else {
      throw bad(`unknown flag ${a}`);
    }
  }
  if (out.positionals.length !== (spec.positionals ?? 0)) {
    throw bad(`expected ${spec.positionals ?? 0} argument(s), got ${out.positionals.length}`);
  }
  return out;
}

/** A finite number above zero (rejects NaN, Infinity, 0, negatives, "abc"). */
export function positiveNumber(name: string, v: string): number {
  const n = Number(v);
  if (!/^\d+(\.\d+)?$/.test(v) || !Number.isFinite(n) || n <= 0) {
    throw bad(`${name} must be a positive number, got "${v}"`);
  }
  return n;
}

export function positiveInt(name: string, v: string, max: number): number {
  const n = positiveNumber(name, v);
  if (!Number.isInteger(n) || n > max) throw bad(`${name} must be an integer from 1 to ${max}`);
  return n;
}

const MAX_TARGETS = 16;

/**
 * Window targets: each must be a 20-byte 0x address (mixed case must carry a valid checksum),
 * never the zero address. Returned lowercase, deduplicated, in the order given.
 */
export function normalizeTargets(list: readonly string[]): string[] {
  const seen = new Set<string>();
  for (const t of list) {
    if (!isAddress(t, { strict: true })) {
      throw bad(`--targets entry ${t} is not a valid 0x address (or its checksum is wrong)`);
    }
    const lower = t.toLowerCase();
    if (/^0x0{40}$/.test(lower)) throw bad("--targets must not contain the zero address");
    seen.add(lower);
  }
  if (seen.size === 0) throw bad("--targets is empty");
  if (seen.size > MAX_TARGETS) throw bad(`--targets takes at most ${MAX_TARGETS} addresses`);
  return [...seen];
}

export function parseWindow(p: Parsed): WindowOpts {
  const need = (k: string) => {
    const v = p.options.get(k);
    if (!v)
      throw new SignerError(
        "INVALID_ARGUMENT",
        `${k} is required (windows are never opened by default)`,
      );
    return v;
  };
  const maxValue = need("--max-value-uqor");
  if (!/^[1-9]\d*$/.test(maxValue)) {
    throw new SignerError("INVALID_ARGUMENT", "--max-value-uqor must be a positive integer");
  }
  // Scoped is the default: say which contract the window is for, or say --unscoped on purpose.
  const hasTargets = p.options.has("--targets");
  const unscoped = p.flags.has("--unscoped");
  if (hasTargets === unscoped) {
    throw new SignerError(
      "INVALID_ARGUMENT",
      "give exactly one of --targets <0xA,0xB> (scoped) or --unscoped (needed only to deploy a contract)",
    );
  }
  const targets = hasTargets
    ? normalizeTargets((p.options.get("--targets") as string).split(","))
    : [];
  return {
    blocks: positiveInt("--blocks", need("--blocks"), 17_280),
    maxTxs: positiveInt("--max-txs", need("--max-txs"), 1_000),
    maxValueUqor: BigInt(maxValue),
    allowedTargets: targets,
  };
}
