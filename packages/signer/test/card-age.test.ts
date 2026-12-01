import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { KeyResolver } from "@liro/envelope";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { issueCard, parseMaxAgeDays } from "../src/card.js";
import { SignerError } from "../src/config.js";
import { deriveIdentity, type Identity } from "../src/keys.js";
import { sealFile } from "../src/room.js";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NET = {
  chainId: "qorechain-diana",
  rest: "https://rest.invalid",
  rpc: "https://rpc.invalid",
  evmRpc: "https://evm.invalid",
};
const DAY = 86_400_000;
const ISSUED = Date.UTC(2026, 11, 1, 18, 40, 0); // when the committed demo cards were issued

describe("parseMaxAgeDays: the one parser for seal, verify-card and verify-envelope", () => {
  it("days in, milliseconds out; nothing given means nothing set", () => {
    expect(parseMaxAgeDays(undefined)).toBeUndefined();
    expect(parseMaxAgeDays("30")).toBe(30 * DAY);
    expect(parseMaxAgeDays("365")).toBe(365 * DAY);
    expect(parseMaxAgeDays("0.5")).toBe(0.5 * DAY);
  });

  it("zero, negative, above 365, hex, exponent and non-numbers are all INVALID_ARGUMENT", () => {
    for (const bad of ["0", "-1", "366", "365.0001", "abc", "", "1e3", "0x10", "Infinity", " 5"]) {
      try {
        parseMaxAgeDays(bad);
        expect.unreachable(`accepted ${JSON.stringify(bad)}`);
      } catch (e) {
        expect(e, bad).toBeInstanceOf(SignerError);
        expect((e as SignerError).code, bad).toBe("INVALID_ARGUMENT");
      }
    }
  });

  it("the cap error says the same thing wherever it is raised", () => {
    expect(() => parseMaxAgeDays("400")).toThrow(/above 0 and at most 365/);
  });
});

describe("seal accepts old cards only when --max-age-days allows it (the 2026-12-31 time bomb)", () => {
  let id: Identity;
  let dir: string;
  beforeAll(async () => {
    id = await deriveIdentity(MNEMONIC);
    dir = mkdtempSync(join(tmpdir(), "liro-cardage-"));
    writeFileSync(join(dir, "doc.txt"), "hello");
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  // The owner seals to itself with a card issued on ISSUED; "now" is 40 days later.
  const resolver = (): KeyResolver => {
    const card = issueCard(
      id,
      NET.chainId,
      {
        pqc: { registered: true, publicKey: id.pqc.publicKey },
        kem: { registered: true, publicKey: id.seal.mlkemPublicKey },
      },
      new Date(ISSUED),
    );
    return {
      resolve: async (address) => ({
        address,
        mlkemPublicKey: id.seal.mlkemPublicKey,
        mldsaPublicKey: id.pqc.publicKey,
        card,
      }),
    };
  };
  const seal = (label: string, extra: { maxCardAgeMs?: number } = {}) =>
    sealFile({
      id,
      net: NET,
      file: join(dir, "doc.txt"),
      docId: new Uint8Array(32).fill(7),
      members: [id.address],
      epoch: 0n,
      outDir: join(dir, label),
      resolver: resolver(),
      now: () => ISSUED + 40 * DAY,
      ...extra,
    });

  it("by default a 40-day-old card is refused (CARD_TOO_OLD)", async () => {
    await expect(seal("default")).rejects.toMatchObject({ code: "CARD_TOO_OLD" });
  });

  it("with a 365-day allowance the same card is accepted", async () => {
    const out = await seal("allowed", { maxCardAgeMs: 365 * DAY });
    expect(out.members).toEqual([id.address]);
  });

  it("an allowance shorter than the card's age still refuses", async () => {
    await expect(seal("short", { maxCardAgeMs: 10 * DAY })).rejects.toMatchObject({
      code: "CARD_TOO_OLD",
    });
  });
});

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
describe("the built CLI", () => {
  it("has a built dist to test against", () => {
    expect(existsSync(CLI), `${CLI} is missing: run pnpm build`).toBe(true);
  });

  const run = (argv: string[]) =>
    spawnSync(process.execPath, [CLI, ...argv], {
      env: {
        PATH: process.env.PATH ?? "",
        QORE_REST: "https://127.0.0.1:1",
        QORE_RPC: "https://127.0.0.1:1",
      },
      encoding: "utf8",
      timeout: 30_000,
    });
  const OWNER = "qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt";

  it("seal --max-age-days 366 fails as a usage error before any network call", () => {
    const r = run([
      "seal",
      "/nonexistent.txt",
      "--doc",
      "d",
      "--to",
      OWNER,
      "--epoch",
      "0",
      "--max-age-days",
      "366",
    ]);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/above 0 and at most 365/);
  });

  it("verify-card --max-age-days 400 gives the same message", () => {
    const r = run(["verify-card", "/nonexistent.json", "--max-age-days", "400"]);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/above 0 and at most 365/);
  });

  it("seal lists the flag in its help", () => {
    const r = run(["seal", "--help"]);
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/--max-age-days/);
  });
});
