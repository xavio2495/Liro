// The database rule: expand, then contract (see the gateway's test of the same name). The read API of the previous release
// keeps serving what the new job writes.
import { describe, expect, it } from "vitest";
import { offences } from "../../service-kit/test/support/expand-only.js";
import { MIRROR_MIGRATIONS } from "../src/mirror.js";

const CONTRACT_STEPS: Record<number, string> = {};

describe("indexer migrations only expand", () => {
  it("contain nothing but allowed statements (unless listed as a contract step)", () => {
    for (const [i, m] of MIRROR_MIGRATIONS.entries())
      if (!CONTRACT_STEPS[i]) expect(offences(m), `migration ${i + 1}`).toEqual([]);
  });
});
