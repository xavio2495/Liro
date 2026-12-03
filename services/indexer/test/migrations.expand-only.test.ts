// The database rule: expand, then contract (see the gateway's test of the same name). The read API of the previous release
// keeps serving what the new job writes.
import { describe, expect, it } from "vitest";
import { MIRROR_MIGRATIONS } from "../src/mirror.js";

const CONTRACT_STEPS: Record<number, string> = {};
const FORBIDDEN =
  /\b(DROP\s+(TABLE|COLUMN|CONSTRAINT|SCHEMA)|RENAME\b|ALTER\s+COLUMN|ADD\s+CONSTRAINT|TRUNCATE)\b/i;

describe("indexer migrations only expand", () => {
  it("drop, rename and tighten nothing (unless listed as a contract step)", () => {
    for (const [i, m] of MIRROR_MIGRATIONS.entries())
      if (!CONTRACT_STEPS[i])
        expect(FORBIDDEN.exec(m)?.[0] ?? null, `migration ${i + 1}`).toBeNull();
  });
});
