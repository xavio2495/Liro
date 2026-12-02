import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const home = mkdtempSync(join(tmpdir(), "liro-keys-cli-"));
afterAll(() => rmSync(home, { recursive: true, force: true }));
const run = (argv: string[], env: Record<string, string> = {}) =>
  spawnSync(process.execPath, [CLI, ...argv], {
    env: { PATH: process.env.PATH ?? "", XDG_CONFIG_HOME: home, HOME: home, ...env },
    encoding: "utf8",
    timeout: 30_000,
    input: "",
  });

describe("liro-signer keys, on the built CLI (no terminal here)", () => {
  it("is documented: --help for keys and for the whole tool", () => {
    const r = run(["keys", "--help"]);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/liro-signer keys/);
    expect(r.stdout).toMatch(/init .*24 recovery words/s);
    expect(run(["--help"]).stdout).toMatch(/keys <init\|import-env\|status\|backup\|allow-send>/);
  });

  it("needs a subcommand, and rejects an unknown one or unknown flags (exit 2)", () => {
    expect(run(["keys"]).status).toBe(2);
    expect(run(["keys", "frobnicate"]).status).toBe(2);
    expect(run(["keys", "status", "--nope"]).status).toBe(2);
    expect(run(["keys", "backup"]).status).toBe(2); // the output file is required
  });

  it("status with no keystore says so (exit 2) and does not ask for a passphrase", () => {
    const r = run(["keys", "status"]);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/KEYSTORE_MISSING/);
  });

  it("init without a terminal refuses BEFORE showing any recovery word or writing anything (NO_TTY, exit 2)", () => {
    const r = run(["keys", "init"]);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/NO_TTY/);
    expect(r.stderr).not.toMatch(/recovery words/);
    expect(run(["keys", "status"]).stderr).toMatch(/KEYSTORE_MISSING/); // still nothing written
  });

  it("a passphrase is never accepted on the command line", () => {
    for (const argv of [
      ["keys", "init", "--passphrase", "x"],
      ["keys", "status", "--passphrase=x"],
    ]) {
      expect(run(argv).status, argv.join(" ")).toBe(2);
    }
  });
});
