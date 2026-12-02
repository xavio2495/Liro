import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { loadHandle } from "../src/identity-source.js";
import { importSendNetworks, type KeysIO, keysAllowSend, keysImportEnv } from "../src/keys-cmd.js";

// An imported keystore must not send until `keys allow-send` (least privilege, product-head). dev-tester.
const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const root = mkdtempSync(join(tmpdir(), "liro-import-send-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const PASS = "a long enough passphrase";
const io = (passes: string[]): KeysIO => {
  const q = [...passes];
  return {
    passphrase: async () => q.shift() ?? "",
    ask: async () => "",
    say: () => {},
  };
};
const code = async (p: Promise<unknown>): Promise<string | undefined> => {
  try {
    await p;
  } catch (e) {
    return e instanceof SignerError ? e.code : `other:${String(e)}`;
  }
  return undefined;
};

describe("an imported keystore and live sends", () => {
  it("refuses a live send with SEND_NOT_ALLOWED until keys allow-send, then allows it on that network only", async () => {
    const dir = mkdtempSync(join(root, "k-"));
    const file = join(dir, "persona.env");
    writeFileSync(file, `QORE_MNEMONIC="${generateMnemonic()}"\n`, { mode: 0o600 });
    const path = join(dir, "keystore.json");
    const opts = { path, kdf: WEAK, allowWeakKdf: true } as const;
    await keysImportEnv({
      ...opts,
      io: io([PASS, PASS]),
      file,
      network: "diana",
      sendNetworks: importSendNetworks(undefined), // what the CLI passes when no --allow-send is given
    });
    const env = { LIRO_KEYSTORE: path, LIRO_NETWORK: "diana", HOME: dir };
    const load = () =>
      loadHandle(true, { env, passphrase: async () => PASS, allowWeakKdf: true }).then((h) => {
        h.lock();
      });
    expect(await code(load())).toBe("SEND_NOT_ALLOWED");
    await keysAllowSend({ ...opts, io: io([PASS]), network: "diana" });
    expect(await code(load())).toBeUndefined();
    // another network stays closed
    const other = { ...env, LIRO_NETWORK: "vladi" };
    expect(
      await code(
        loadHandle(true, { env: other, passphrase: async () => PASS, allowWeakKdf: true }).then(
          (h) => h.lock(),
        ),
      ),
    ).toBeDefined();
  });
});

describe("what the command line passes", () => {
  // SIG-IMP-1: the commit that made `keys import-env` least-privilege replaced the line in the `init` case (the first of two
  // identical lines in main.ts) and left the one in `import-env`: the CLI still gives an imported keystore the right to send
  // on any network that is not mainnet, unless --allow-send is used. The helper and its test are right; the command does not
  // use the helper.
  it.fails("the import-env command takes its send networks from importSendNetworks, not from the profile", () => {
    const main = readFileSync(join(__dirname, "..", "src", "main.ts"), "utf8");
    const i = main.indexOf('case "import-env"');
    const block = main.slice(i, main.indexOf("case", i + 20));
    expect(block).toContain("importSendNetworks(");
    expect(block).not.toMatch(/profile\.mainnet\s*\?\s*\[\]\s*:\s*\[profile\.id\]/);
  });

  it("the built CLI is the same: no profile-based default in the import-env branch", () => {
    const built = readFileSync(join(__dirname, "..", "dist", "main.js"), "utf8");
    const i = built.indexOf('case "import-env"');
    const block = built.slice(i, built.indexOf("case", i + 20));
    // pinned as it is today, so a rebuild that fixes it makes this fail and is noticed: flip with the marker above
    expect(/profile\.mainnet\s*\?\s*\[\]\s*:\s*\[profile\.id\]/.test(block)).toBe(true);
  });
});
