import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { LiroError } from "@liro/envelope";
import { describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { redact, redactShort } from "../src/redact.js";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const KEY = "k3y-0123456789abcdefSECRET";

describe("redact: URLs keep scheme and host, nothing that can be a credential", () => {
  it("drops path, query, fragment and user:password", () => {
    expect(redact(`fetch failed: https://rpc.example.com/v2/${KEY}`, {})).toBe(
      "fetch failed: https://rpc.example.com",
    );
    expect(redact(`GET https://api.example.com/x?apikey=${KEY}&a=1#frag failed`, {})).toBe(
      "GET https://api.example.com failed",
    );
    expect(redact(`https://user:hunter2@evm.example.com:8545/rpc`, {})).toBe(
      "https://evm.example.com:8545",
    );
    expect(redact(`HTTP request failed. URL: http://127.0.0.1:1/secret/path.`, {})).not.toMatch(
      /secret/,
    );
  });

  it("every URL in a message, in every scheme", () => {
    const out = redact(`a wss://n.example/${KEY} b https://m.example/${KEY}/y c`, {});
    expect(out).not.toContain(KEY);
    expect(out).toContain("wss://n.example");
    expect(out).toContain("https://m.example");
  });

  it("text with no URL is untouched, hashes and addresses included", () => {
    const t = `doc 0x${"d0".repeat(32)} owner qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt epoch 3`;
    expect(redact(t, {})).toBe(t);
  });
});

describe("redact: credentials and mnemonics", () => {
  it("assigned credentials lose their value, keep their name", () => {
    expect(redact(`api_key=${KEY} next`, {})).toBe("api_key=[redacted] next");
    expect(redact(`Authorization: Bearer ${KEY}`, {})).not.toContain(KEY);
    expect(redact(`token: "${KEY}"`, {})).not.toContain(KEY);
    expect(redact(`password = ${KEY}, x`, {})).not.toContain(KEY);
  });

  it("the exact mnemonic from the environment, wherever and however it appears", () => {
    const env = { QORE_MNEMONIC: `  ${MNEMONIC.toUpperCase().toLowerCase()}  ` };
    const out = redact(`bad input: ${MNEMONIC}!`, env);
    expect(out).not.toContain("abandon");
    expect(out).toContain("[mnemonic redacted]");
  });

  it("any run of 8 or more wordlist words, even a mnemonic we were never given", () => {
    const other = "zoo wrong wrap wish wise wire wing wine win wild whip wheel";
    // (the word before it must not itself be a BIP-39 word, or it joins the run: "seed", "input" and "error" all are)
    expect(redact(`[1] ${other}.`, {})).toBe("[1] [mnemonic redacted].");
    // an ordinary sentence of fewer than 12 words is untouched
    const prose = "the node refused this tx when simulating it";
    expect(redact(prose, {})).toBe(prose);
  });

  it("redactShort cuts AFTER redacting, so a half-secret is never what is left", () => {
    const s = `https://rpc.example.com/v2/${KEY} ` + "x".repeat(500);
    const out = redactShort(s, 40);
    expect(out.length).toBeLessThanOrEqual(40);
    expect(out).not.toContain("v2");
    expect(out).not.toContain("SECRET");
  });
});

describe("it is applied wherever an error becomes text", () => {
  it("SignerError redacts its own message when built", () => {
    const e = new SignerError("NETWORK_UNAVAILABLE", `down: https://rpc.example.com/v2/${KEY}`);
    expect(e.message).toBe("down: https://rpc.example.com");
    expect(e.code).toBe("NETWORK_UNAVAILABLE");
  });

  const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
  const run = (argv: string[], env: Record<string, string>) =>
    spawnSync(process.execPath, [CLI, ...argv], {
      env: { PATH: process.env.PATH ?? "", ...env },
      encoding: "utf8",
      timeout: 30_000,
    });

  it("MEASURED on the built CLI: an endpoint with a key in its path never reaches stderr or stdout", () => {
    const r = run(["status", "--address", "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt"], {
      QORE_REST: `https://127.0.0.1:1/v2/${KEY}?apikey=${KEY}`,
      QORE_RPC: `https://127.0.0.1:1/v2/${KEY}`,
      QORE_EVM_RPC: `https://127.0.0.1:1/${KEY}`,
    });
    expect(r.status).not.toBe(0);
    expect(r.stderr + r.stdout).not.toContain(KEY);
  });

  it("a bad mnemonic is rejected without echoing it", () => {
    const secret = "zoo wrong wrap wish wise wire wing wine win wild whip wheel";
    const r = run(["address"], { QORE_MNEMONIC: secret });
    expect(r.status).toBe(2);
    expect(r.stderr + r.stdout).not.toContain("wrong wrap wish");
  });

  it("envelope errors with details are redacted at the printer", () => {
    // the printer is the same function for every error; a LiroError carries its text in message and details
    const e = new LiroError("INVALID_ARGUMENT", `bad https://x.example/${KEY}`);
    expect(redact(`${e.code}: ${e.message}`, {})).not.toContain(KEY);
  });
});

describe("the vendored BIP-39 wordlist", () => {
  it("is the real English list: 2048 words, and the published sha256 of its text", async () => {
    const { createHash } = await import("node:crypto");
    const { BIP39_ENGLISH } = await import("../src/bip39-words.js");
    expect(BIP39_ENGLISH.size).toBe(2048);
    const text = `${[...BIP39_ENGLISH].join("\n")}\n`;
    expect(createHash("sha256").update(text).digest("hex")).toBe(
      "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
    );
  });

  it("ordinary error prose is left alone, however many words long (no false positive from 'any 12 short words')", () => {
    const prose =
      "the contract's runtime code must hash to what the reader expects, or a look-alike contract could hand back any record";
    expect(redact(prose, {})).toBe(prose);
  });

  it("a run shorter than 8 wordlist words is not treated as a mnemonic; 8 or more is, even cut off mid-phrase (SIG-S-46)", () => {
    const seven = "abandon ability able about above absent absorb";
    expect(redact(seven, {})).toBe(seven);
    expect(redact(`${seven} abstract`, {})).toBe("[mnemonic redacted]");
    // the 11-word truncation of a real mnemonic
    expect(
      redact(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
        {},
      ),
    ).toBe("[mnemonic redacted]");
  });

  it("4-letter prefixes, which BIP-39 wallets accept, are recognised too", () => {
    expect(redact("aban abil able abou abov abse abso abst", {})).toBe("[mnemonic redacted]");
  });

  it("but prose full of short ordinary words is left alone", () => {
    const prose =
      "when this node gave back that data from over here, then what will come of all this?";
    expect(redact(prose, {})).toBe(prose);
  });
});
