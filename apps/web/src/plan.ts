/** Size limits for dropped files. Anything over a limit is refused, never read. */
export const FILE_LIMITS = {
  envelope: 8 * 1024 * 1024,
  body: 64 * 1024 * 1024,
  card: 1024 * 1024,
  maxCards: 64,
} as const;

export interface Entry {
  name: string;
  size: number;
}
export interface Plan {
  /** Index into the dropped list of the one file to read as the envelope. */
  envelope?: number;
  body?: number;
  cards: number[];
  /** Listed on screen, never read. */
  ignored: string[];
  /** Reasons the drop cannot be verified at all. */
  errors: string[];
}

/**
 * Decide, from names and sizes alone, which dropped files to read and as what. Files that will be ignored
 * (wrong type, too big) are never opened; two envelopes or two bodies is an error, not a guess.
 */
export function planFiles(entries: readonly Entry[]): Plan {
  const plan: Plan = { cards: [], ignored: [], errors: [] };
  const envelopes: number[] = [];
  const bodies: number[] = [];
  entries.forEach((e, i) => {
    const big = (limit: number, what: string) => {
      plan.errors.push(`${e.name} is ${e.size} bytes; a ${what} is limited to ${limit} bytes here`);
    };
    if (e.name.endsWith(".envelope")) {
      if (e.size > FILE_LIMITS.envelope) big(FILE_LIMITS.envelope, "envelope");
      else envelopes.push(i);
    } else if (e.name.endsWith(".body")) {
      if (e.size > FILE_LIMITS.body) big(FILE_LIMITS.body, "body");
      else bodies.push(i);
    } else if (e.name.endsWith(".json")) {
      if (e.size > FILE_LIMITS.card) plan.ignored.push(`${e.name} (too large for a card)`);
      else plan.cards.push(i);
    } else {
      plan.ignored.push(e.name);
    }
  });
  if (envelopes.length > 1)
    plan.errors.push("more than one .envelope file: verify one document at a time");
  if (bodies.length > 1)
    plan.errors.push("more than one .body file: verify one document at a time");
  if (plan.cards.length > FILE_LIMITS.maxCards) {
    plan.errors.push(`more than ${FILE_LIMITS.maxCards} card files`);
  }
  if (envelopes.length === 1) plan.envelope = envelopes[0] as number;
  if (bodies.length === 1) plan.body = bodies[0] as number;
  return plan;
}
