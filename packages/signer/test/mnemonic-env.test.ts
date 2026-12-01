import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { readMnemonic, SignerError, scrubbedEnv } from "../src/config.js";
import { redact } from "../src/redact.js";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const OTHER = "legal winner thank year wave sausage worth useful legal winner thank yellow";

afterEach(() => {
  delete process.env.QORE_MNEMONIC;
});

describe("SEC-10: the mnemonic is moved out of the process environment when it is read", () => {
  it("reading from process.env returns it and removes it from process.env at once", () => {
    process.env.QORE_MNEMONIC = `  ${MNEMONIC}\n`;
    expect(readMnemonic()).toBe(MNEMONIC);
    expect(process.env.QORE_MNEMONIC).toBeUndefined();
  });

  it("later reads in the same process still work (the value is held in the module)", () => {
    process.env.QORE_MNEMONIC = MNEMONIC;
    readMnemonic();
    expect(readMnemonic()).toBe(MNEMONIC);
  });

  it("a newly set variable wins over the held one", () => {
    process.env.QORE_MNEMONIC = MNEMONIC;
    readMnemonic();
    process.env.QORE_MNEMONIC = OTHER;
    expect(readMnemonic()).toBe(OTHER);
    expect(process.env.QORE_MNEMONIC).toBeUndefined();
  });

  it("a custom env object (tests, embedding) is read as given and left untouched", () => {
    const env = { QORE_MNEMONIC: MNEMONIC };
    expect(readMnemonic(env)).toBe(MNEMONIC);
    expect(env.QORE_MNEMONIC).toBe(MNEMONIC);
    expect(() => readMnemonic({})).toThrow(SignerError);
  });

  it("after the move the exact words are still redacted from any error text", () => {
    process.env.QORE_MNEMONIC = OTHER;
    readMnemonic();
    expect(process.env.QORE_MNEMONIC).toBeUndefined();
    const out = redact(`bad: ${OTHER}`, {});
    expect(out).not.toContain("winner thank");
  });

  it("scrubbedEnv: what a child process would get has no mnemonic and keeps the rest", () => {
    const env = { QORE_MNEMONIC: MNEMONIC, PATH: "/bin", QORE_REST: "https://x.example" };
    const out = scrubbedEnv(env);
    expect(out).toEqual({ PATH: "/bin", QORE_REST: "https://x.example" });
    expect(env.QORE_MNEMONIC).toBe(MNEMONIC); // the original is not modified
  });
});

describe("on the built CLI", () => {
  const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
  it("a command that reads the mnemonic prints no part of it, even when it fails", () => {
    const r = spawnSync(process.execPath, [CLI, "address"], {
      env: { PATH: process.env.PATH ?? "", QORE_MNEMONIC: "not a valid mnemonic at all" },
      encoding: "utf8",
    });
    expect(r.status).toBe(2);
    expect(r.stdout + r.stderr).not.toMatch(/valid mnemonic at all/);
  });

  it("there is no way to give it on the command line: a --mnemonic flag is an unknown flag", () => {
    const r = spawnSync(process.execPath, [CLI, "address", "--mnemonic", MNEMONIC], {
      env: { PATH: process.env.PATH ?? "" },
      encoding: "utf8",
    });
    expect(r.status).toBe(2);
    expect(r.stdout + r.stderr).not.toContain("abandon abandon");
  });
});
