import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { LiroError, LiroErrorCode } from "@liro/envelope";
import { describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { exitCodeForError } from "../src/exit.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const SRC = fileURLToPath(new URL("../src/", import.meta.url));

// The global setup (vitest.global-setup.ts) builds this when it is missing or older than the source, so a missing
// or stale build fails here instead of letting the CLI-level tests below skip or run old code.
it("the built CLI exists for the CLI-level tests", () => {
  expect(existsSync(CLI), `${CLI} is missing: run pnpm build`).toBe(true);
});
const ENVELOPE = fileURLToPath(
  new URL("../../../demo-room/doc-83321acf2317eb48-epoch1.envelope", import.meta.url),
);
const OTHER = "0x9C2F20329750c16B215bDc50455d320De2a7Ba1c";

describe("exit codes: one scheme for every command (0 ok, 1 failed, 2 usage or input error)", () => {
  it("usage and input errors are 2, whichever command raised them", () => {
    for (const code of [
      "INVALID_ARGUMENT",
      "FILE_NOT_FOUND",
      "FILE_TOO_LARGE",
      "CARD_FILE_INVALID",
      "CARDS_DIR_MISSING",
      "NO_MNEMONIC",
      "BAD_MNEMONIC",
    ]) {
      expect(exitCodeForError(new SignerError(code, "x")), code).toBe(2);
    }
    for (const code of ["ENOENT", "ENOTDIR", "EISDIR", "EACCES"]) {
      expect(exitCodeForError(Object.assign(new Error("fs"), { code })), code).toBe(2);
    }
    // the envelope's own input errors: a bad argument, or a file that is not an envelope at all
    expect(exitCodeForError(new LiroError("INVALID_ARGUMENT", "x"))).toBe(2);
    expect(exitCodeForError(new LiroError("MALFORMED_MANIFEST", "x"))).toBe(2);
    expect(exitCodeForError(new LiroError("BODY_TOO_LARGE", "x"))).toBe(2); // the file is over the size limit: nothing was read
  });

  it("everything else is 1: network trouble, refusals, verdicts on a valid input, unknown errors", () => {
    for (const code of [
      "NETWORK_UNAVAILABLE",
      "NETWORK_REFUSED",
      "INSECURE_ENDPOINT",
      "CODEHASH_MISMATCH",
      "TX_WOULD_FAIL",
      "WOULD_REVERT",
      "ORDER_NEEDS_PQC_KEY",
      "EXISTS",
    ]) {
      expect(exitCodeForError(new SignerError(code, "x")), code).toBe(1);
    }
    for (const code of [
      "BAD_SIGNATURE",
      "UPLOADER_MISMATCH",
      "KEY_MISMATCH",
      "COMMITMENT_FAILED",
      "INTERNAL_ERROR", // a bug in Liro, not a verdict on the input: a failure (1), to be reported
    ]) {
      expect(exitCodeForError(new LiroError(code as never, "x")), code).toBe(1);
    }
    expect(exitCodeForError(new Error("boom"))).toBe(1);
    expect(exitCodeForError(undefined)).toBe(1);
  });

  it("no signer error code means two things: none equals an envelope error code", () => {
    const here = new Set<string>();
    for (const f of readdirSync(SRC).filter((n) => n.endsWith(".ts"))) {
      const text = readFileSync(`${SRC}${f}`, "utf8");
      for (const m of text.matchAll(/new SignerError\(\s*"([A-Z][A-Z0-9_]*)"/g))
        here.add(m[1] as string);
      for (const m of text.matchAll(/^\s+"([A-Z][A-Z0-9_]+)",\s*$/gm)) here.add(m[1] as string);
    }
    const theirs = new Set<string>(Object.values(LiroErrorCode));
    // Shared on purpose, with ONE meaning in both packages: INVALID_ARGUMENT (your input was wrong; exit 2) and
    // CARD_TOO_OLD (a recipient card older than the allowed age). Anything else in common is a collision.
    const SAME_MEANING = new Set(["INVALID_ARGUMENT", "CARD_TOO_OLD"]);
    const clash = [...here].filter((c) => theirs.has(c) && !SAME_MEANING.has(c));
    expect(clash).toEqual([]);
    expect(here.has("BAD_ARGS")).toBe(false);
    expect(here.has("EVM_KEY_MISMATCH")).toBe(true);
  });

  // The built CLI against an unreachable network: usage errors must exit 2 BEFORE any request is made.
  const run = (...argv: string[]) =>
    spawnSync(process.execPath, [CLI, ...argv], {
      env: {
        PATH: process.env.PATH ?? "",
        QORE_REST: "https://127.0.0.1:1",
        QORE_RPC: "https://127.0.0.1:1",
      },
      encoding: "utf8",
      timeout: 30_000,
    });

  it("the built CLI exits 2 for each kind of usage or file error", () => {
    const cases: string[][] = [
      ["verify-envelope", ENVELOPE, "--dryrun"], // unknown flag
      ["verify-envelope"], // no file argument
      ["verify-envelope", "/nonexistent/file.envelope"], // missing file
      ["verify-envelope", ENVELOPE, "--body", "/nonexistent/x.body"], // missing body
      ["verify-envelope", ENVELOPE, "--cards", "/nonexistent/cards"], // missing cards dir
      ["verify-envelope", ENVELOPE, "--expect-codehash", "0x1234"], // malformed pin (default contract)
      ["verify-envelope", ENVELOPE, "--max-age-days", "abc"],
      ["verify-envelope", ENVELOPE, "--max-age-days", "400"], // out of range
      ["verify-envelope", ENVELOPE, "--contract", OTHER], // non-default contract without a pin
      ["verify-envelope", ENVELOPE, "--doc", "--broadcast"], // a flag where the doc id should be
    ];
    for (const argv of cases) {
      const r = run(...argv);
      expect(r.status, argv.join(" ")).toBe(2);
      expect(r.stderr, argv.join(" ")).toMatch(/^liro-signer: /);
    }
  });

  it("a well-formed command whose verification cannot run (network down) exits 1, not 2", () => {
    const r = run("verify-envelope", ENVELOPE);
    expect(r.status).toBe(1);
  });
});

describe("check-access takes the same contract flags as open and verify-envelope", () => {
  const run = (...argv: string[]) =>
    spawnSync(process.execPath, [CLI, ...argv], {
      env: {
        PATH: process.env.PATH ?? "",
        QORE_REST: "https://127.0.0.1:1",
        QORE_RPC: "https://127.0.0.1:1",
      },
      encoding: "utf8",
      timeout: 30_000,
    });
  const WHO = "qor1lgwn74jvwlqymec04gk2myzqmyl989fz84zx94";

  it("accepts --contract and --expect-codehash, and refuses an unpinned foreign contract before the network", () => {
    const r = run("check-access", "--doc", "take-1", "--who", WHO, "--contract", OTHER);
    expect(r.status).toBe(2); // an unpinned foreign contract is a usage error, like for every command
    expect(r.stderr).toMatch(
      /^liro-signer: INVALID_ARGUMENT: .*not the default contract.*--expect-codehash/,
    );
    expect(r.stderr).not.toMatch(/unknown flag/);
    const bad = run(
      "check-access",
      "--doc",
      "take-1",
      "--who",
      WHO,
      "--contract",
      OTHER,
      "--expect-codehash",
      "0x12",
    );
    expect(bad.stderr).toMatch(/INVALID_ARGUMENT: --expect-codehash must be/);
    // with a well-formed pin it gets as far as the (unreachable) network, so the failure is not a usage error
    const pinned = run(
      "check-access",
      "--doc",
      "take-1",
      "--who",
      WHO,
      "--contract",
      OTHER,
      "--expect-codehash",
      `0x${"11".repeat(32)}`,
    );
    expect(pinned.stderr).not.toMatch(/INVALID_ARGUMENT/);
  });

  it("MEASURED on the built CLI: a usage error exits 2 for EVERY command, not just verify-envelope", () => {
    const DOC = `0x${"d0".repeat(32)}`;
    const Q = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";
    const cases: string[][] = [
      ["frobnicate"],
      ["status", "--nope"],
      ["address", "extra"],
      ["register-pqc", "--nope"],
      ["register-kem", "--nope"],
      ["send"],
      ["open-window"],
      ["deploy", "--nope"],
      ["window-status", "--nope"],
      ["check-access"],
      ["check-access", "--doc", DOC, "--who", "QOR1UPPER"],
      ["card", "--nope"],
      ["verify-card"],
      ["verify-card", "x.json", "--max-age-days", "999"],
      ["seal"],
      ["seal", "x.txt", "--doc", "d", "--to", Q, "--epoch", "-1"],
      ["open"],
      ["open", "x.envelope"],
      ["register-doc"],
      ["register-doc", "--seal", "a", "--doc", "d"],
      ["grant", "--doc", DOC],
      ["revoke", "--doc", DOC],
      ["record-access"],
      ["grant", "--doc", "--broadcast", "--to", Q, "--expiry", "0"],
    ];
    for (const argv of cases) {
      const r = run(...argv);
      expect(r.status, argv.join(" ")).toBe(2);
      expect(r.stderr || r.stdout, argv.join(" ")).toMatch(/liro-signer|USAGE|liro-signer:/i);
    }
  });

  it("a command that is well-formed but cannot reach the chain exits 1, not 2", () => {
    const r = run("status", "--address", "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt");
    expect(r.status).toBe(1);
  });
});
