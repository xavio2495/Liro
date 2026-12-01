import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

// Regression test: readBounded used to open the path BEFORE checking it is a regular file, and open(2) on a FIFO with
// no writer blocks for ever, so a FIFO named like an envelope, a body or a card hung the CLI (fixed in 64224da).
describe("readBounded and a FIFO", () => {
  it("is refused promptly instead of hanging", () => {
    const dir = mkdtempSync(join(tmpdir(), "liro-fifo-"));
    try {
      const fifo = join(dir, "pipe.envelope");
      expect(spawnSync("mkfifo", [fifo]).status).toBe(0);
      const r = spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `import { readBounded } from ${JSON.stringify(join(__dirname, "..", "dist", "files.js"))};
           try { readBounded(${JSON.stringify(fifo)}, 1000); console.log("READ"); } catch (e) { console.log("ERR", e.code); }`,
        ],
        { timeout: 3000, encoding: "utf8" },
      );
      expect(r.error, "the read hung until it was killed").toBeUndefined();
      expect(r.stdout).toContain("ERR");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
