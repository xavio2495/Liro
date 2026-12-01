import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { generateMnemonic } from "@qorechain/sdk";
import { describe, expect, it } from "vitest";
import { isKnownTestMnemonic, readSigningMnemonic, SignerError } from "../src/config.js";
import { exitCodeForError } from "../src/exit.js";

// SIG-S-44: the published BIP-39 test mnemonics derive live, funded accounts that belong to strangers.
const ABANDON =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

describe("known test mnemonics", () => {
  it("recognises the published vectors, in any case and spacing, at every length", () => {
    for (const m of [
      ABANDON,
      `  ${ABANDON.toUpperCase()}\n`,
      `${"abandon ".repeat(14)}address`,
      `${"abandon ".repeat(23)}art`,
      `${"zoo ".repeat(11)}wrong`,
      "legal winner thank year wave sausage worth useful legal winner thank yellow",
      "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
      "test test test test test test test test test test test junk",
    ]) {
      expect(isKnownTestMnemonic(m), m).toBe(true);
    }
  });

  it("does not flag a freshly generated mnemonic", () => {
    for (let i = 0; i < 20; i++)
      expect(isKnownTestMnemonic(generateMnemonic(i % 2 ? 128 : 256))).toBe(false);
  });

  it("a live read refuses a test vector (TEST_MNEMONIC, a usage error); a dry run accepts it", () => {
    const env = { QORE_MNEMONIC: ABANDON };
    expect(readSigningMnemonic(false, env)).toBe(ABANDON);
    let err: unknown;
    try {
      readSigningMnemonic(true, env);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(SignerError);
    expect((err as SignerError).code).toBe("TEST_MNEMONIC");
    expect(exitCodeForError(err)).toBe(2);
    expect(readSigningMnemonic(true, { QORE_MNEMONIC: generateMnemonic(128) })).toMatch(/\w+ \w+/);
  });
});

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
describe("on the built CLI, before any network call", () => {
  const run = (argv: string[]) =>
    spawnSync(process.execPath, [CLI, ...argv], {
      env: {
        PATH: process.env.PATH ?? "",
        QORE_MNEMONIC: ABANDON,
        LIRO_DATAROOM_ADDRESS: "0x201182cf11d32f379ad340202b4130b1cd12dea0", // writes never guess a contract
        QORE_REST: "https://127.0.0.1:1",
        QORE_RPC: "https://127.0.0.1:1",
        QORE_EVM_RPC: "https://127.0.0.1:1",
      },
      encoding: "utf8",
      timeout: 30_000,
    });
  const DOC = `0x${"d0".repeat(32)}`;
  it("every sending command refuses --broadcast with a test mnemonic: exit 2, TEST_MNEMONIC, nothing contacted", () => {
    for (const argv of [
      ["register-pqc", "--broadcast"],
      ["register-kem", "--broadcast"],
      ["close-window", "--broadcast"],
      [
        "open-window",
        "--blocks",
        "100",
        "--max-txs",
        "1",
        "--max-value-uqor",
        "1",
        "--unscoped",
        "--broadcast",
      ],
      ["deploy", "--broadcast"],
      [
        "grant",
        "--doc",
        DOC,
        "--to",
        "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt",
        "--expiry",
        "0",
        "--broadcast",
      ],
      ["revoke", "--doc", DOC, "--to", "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt", "--broadcast"],
      ["record-access", "--doc", DOC, "--broadcast"],
    ]) {
      const r = run(argv);
      expect(r.status, argv.join(" ")).toBe(2);
      expect(r.stderr, argv.join(" ")).toMatch(/TEST_MNEMONIC/);
    }
  });

  it("a dry run with it is still allowed (it gets as far as the unreachable network, exit 1)", () => {
    const r = run(["close-window"]);
    expect(r.stderr).not.toMatch(/TEST_MNEMONIC/);
    expect(r.status).toBe(1);
  });
});
