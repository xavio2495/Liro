import { spawn } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

// Regression: concurrent `init-persona` runs used to lose registry entries (fixed in ffcbd63 by one file per persona). registerLocalPersona
// reads the registry, writes a temp file and renames it; the read-back afterwards only proves OUR rename happened,
// not that a writer that read BEFORE it did not rename AFTER it. A lost entry leaves an env file whose address is
// not a persona: every live send from it is refused (NOT_A_PERSONA). Needs a lock (O_EXCL lockfile) or one file per persona.
const SIGNER = join(__dirname, "..");

function initPersona(root: string, name: string): Promise<number | null> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [join(root, "dist", "cli.js"), "init-persona", name], {
      env: { PATH: process.env.PATH ?? "", HOME: root, LIRO_NO_BUNDLE: "1" },
      stdio: "ignore",
    });
    child.on("exit", (code) => resolve(code));
  });
}

describe("init-persona under concurrency (scratch copy of the build, never the real package dir)", () => {
  it("every persona that got an env file is in the registry, over several rounds", async () => {
    const lost: string[] = [];
    for (let round = 0; round < 8; round++) {
      const root = mkdtempSync(join(tmpdir(), "liro-race-"));
      try {
        cpSync(join(SIGNER, "dist"), join(root, "dist"), {
          recursive: true,
          preserveTimestamps: true,
        });
        symlinkSync(join(SIGNER, "node_modules"), join(root, "node_modules"));
        const codes = await Promise.all(
          Array.from({ length: 12 }, (_, i) => initPersona(root, `c${i}`)),
        );
        expect(codes.every((c) => c === 0)).toBe(true);
        const regDir = join(root, ".personas");
        const registry: Record<string, string> = existsSync(regDir)
          ? Object.fromEntries(
              readdirSync(regDir)
                .filter((n) => !n.endsWith(".tmp"))
                .map((n) => [n, readFileSync(join(regDir, n), "utf8").trim()]),
            )
          : {};
        for (const f of readdirSync(root).filter((n) => n.startsWith(".env.c"))) {
          const name = f.slice(".env.".length);
          if (!(name in registry)) lost.push(`${round}:${name}`);
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }
    expect(lost, "personas with an env file but no registry entry").toEqual([]);
  }, 120_000);
});
