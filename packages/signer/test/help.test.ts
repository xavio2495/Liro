import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { COMMANDS, commandHelp, helpRequest, USAGE } from "../src/help.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));

// The global setup (vitest.global-setup.ts) builds this when it is missing or older than the source, so a missing
// or stale build fails here instead of letting the CLI-level tests below skip or run old code.
it("the built CLI exists for the CLI-level tests", () => {
  expect(existsSync(CLI), `${CLI} is missing: run pnpm build`).toBe(true);
});
const BROADCASTERS = [
  "register-pqc",
  "register-kem",
  "send",
  "open-window",
  "deploy",
  "register-doc",
  "grant",
  "revoke",
  "record-access",
];

describe("--help", () => {
  it("every command has its own help block that names it", () => {
    for (const c of COMMANDS) {
      const text = commandHelp(c);
      expect(text, c).not.toBeNull();
      expect(text as string, c).toContain(`liro-signer ${c}`);
      expect((text as string).split("\n").length, c).toBeGreaterThan(2);
    }
  });

  it("a command's help does not include other commands' lines", () => {
    const text = commandHelp("open") as string;
    expect(text).toContain("open <envelope>");
    expect(text).not.toContain("open-window");
    expect(text).not.toContain("register-pqc");
    expect(commandHelp("register-pqc") as string).not.toContain("register-kem");
  });

  it("--help and -h anywhere give exit 0 for every command, with or without other flags", () => {
    for (const c of COMMANDS) {
      for (const extra of [
        ["--help"],
        ["-h"],
        ["--broadcast", "--help"],
        ["--help", "--broadcast"],
        ["--doc", "x", "-h"],
      ]) {
        const r = helpRequest([c, ...extra]);
        expect(r?.exitCode, `${c} ${extra.join(" ")}`).toBe(0);
        expect(r?.text).toContain(`liro-signer ${c}`);
      }
    }
  });

  it("broadcasting commands say they are dry-run by default", () => {
    for (const c of BROADCASTERS)
      expect(commandHelp(c) as string, c).toContain("Add --broadcast to send");
    expect(commandHelp("status") as string).not.toContain("Add --broadcast to send");
  });

  it("no command, or help first, prints the global usage and exits 0; an unknown command exits 2", () => {
    expect(helpRequest(["--help"])).toEqual({ text: USAGE, exitCode: 0 });
    expect(helpRequest(["-h"])).toEqual({ text: USAGE, exitCode: 0 });
    expect(helpRequest(["frobnicate", "--help"])).toEqual({ text: USAGE, exitCode: 2 });
  });

  it("returns null when help was not asked for", () => {
    expect(helpRequest([])).toBeNull();
    expect(helpRequest(["register-pqc", "--broadcast"])).toBeNull();
  });

  it("the built CLI prints help and sends nothing for `register-pqc --help --broadcast`", () => {
    // No mnemonic and an unreachable network: help must come before any key derivation or request.
    const env = {
      PATH: process.env.PATH ?? "",
      QORE_REST: "https://127.0.0.1:1",
      QORE_RPC: "https://127.0.0.1:1",
    };
    for (const argv of [
      ["register-pqc", "--help", "--broadcast"],
      ["send", "-h", "--broadcast", "--to", "x"],
      ["deploy", "--help"],
      ["--help"],
    ]) {
      const r = spawnSync(process.execPath, [CLI, ...argv], {
        env,
        encoding: "utf8",
        timeout: 20_000,
      });
      expect(r.status, argv.join(" ")).toBe(0);
      expect(r.stdout).toContain("liro-signer");
      expect(r.stderr).toBe("");
    }
  });
});
