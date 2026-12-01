import { SignerError } from "./config.js";

export interface ArgSpec {
  flags: readonly string[];
  options: readonly string[];
  positionals?: number;
}

export interface Parsed {
  flags: Set<string>;
  options: Map<string, string>;
  positionals: string[];
}

const bad = (m: string) => new SignerError("INVALID_ARGUMENT", m);

/**
 * Strict parser: an unknown, misspelled or `--x=y` flag is an error, never ignored. A typo must
 * not silently turn a dry run into a live transaction (or the reverse).
 */
export function parseArgs(args: readonly string[], spec: ArgSpec): Parsed {
  const out: Parsed = { flags: new Set(), options: new Map(), positionals: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (!a.startsWith("-")) {
      out.positionals.push(a);
    } else if (spec.flags.includes(a)) {
      if (out.flags.has(a)) throw bad(`${a} given twice`);
      out.flags.add(a);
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
