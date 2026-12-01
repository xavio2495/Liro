import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { exitCodeForError } from "../src/exit.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const ENVELOPE = fileURLToPath(
  new URL("../../../demo-room/doc-83321acf2317eb48-epoch1.envelope", import.meta.url),
);
const OTHER = "0x9C2F20329750c16B215bDc50455d320De2a7Ba1c";

describe("exit codes: verify-envelope separates a mistyped command (2) from a failed verification (1)", () => {
  it("maps usage and input-file errors to 2 for verify-envelope only", () => {
    for (const code of [
      "INVALID_ARGUMENT",
      "FILE_NOT_FOUND",
      "FILE_TOO_LARGE",
      "CARD_FILE_INVALID",
    ]) {
      expect(exitCodeForError("verify-envelope", new SignerError(code, "x")), code).toBe(2);
      expect(exitCodeForError("seal", new SignerError(code, "x")), `seal ${code}`).toBe(1);
    }
    for (const code of ["ENOENT", "ENOTDIR", "EISDIR", "EACCES"]) {
      const e = Object.assign(new Error("fs"), { code });
      expect(exitCodeForError("verify-envelope", e), code).toBe(2);
    }
  });

  it("everything else stays 1: network trouble, refusals, unknown errors", () => {
    for (const code of [
      "NETWORK_UNAVAILABLE",
      "NETWORK_REFUSED",
      "INSECURE_ENDPOINT",
      "CODEHASH_MISMATCH",
    ]) {
      expect(exitCodeForError("verify-envelope", new SignerError(code, "x")), code).toBe(1);
    }
    expect(exitCodeForError("verify-envelope", new Error("boom"))).toBe(1);
    expect(exitCodeForError(undefined, new SignerError("INVALID_ARGUMENT", "x"))).toBe(1);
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

  it.skipIf(!existsSync(CLI))("the built CLI exits 2 for each kind of usage or file error", () => {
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

  it.skipIf(!existsSync(CLI))(
    "a well-formed command whose verification cannot run (network down) exits 1, not 2",
    () => {
      const r = run("verify-envelope", ENVELOPE);
      expect(r.status).toBe(1);
    },
  );
});
