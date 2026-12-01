import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, describe, expect, it } from "vitest";
import { exitCodeForError } from "../src/exit.js";
import {
  assertLivePersona,
  DEMO_PERSONAS,
  LOCAL_PERSONAS_FILE,
  personaFor,
  registerLocalPersona,
} from "../src/personas.js";

// SIG-S-45 (interim, until the keys-and-custody design): a live broadcast is signed only by a demo persona or one made
// by init-persona. Reads and dry runs work with any account.
const dir = mkdtempSync(join(tmpdir(), "liro-personas-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const STRANGER = "qor1z87d39cs9eqqh5mkrgw9y0g2a4tcudjx69f5aa";

describe("the persona allow-list", () => {
  it("the four demo personas are always allowed", () => {
    for (const [name, address] of Object.entries(DEMO_PERSONAS)) {
      expect(assertLivePersona(address, dir)).toBe(name);
    }
    expect(Object.keys(DEMO_PERSONAS).sort()).toEqual(["alice", "bob", "outsider", "owner"]);
  });

  it("any other account is refused: NOT_A_PERSONA, a usage error (exit 2)", () => {
    let err: unknown;
    try {
      assertLivePersona(STRANGER, dir);
    } catch (e) {
      err = e;
    }
    expect((err as { code: string }).code).toBe("NOT_A_PERSONA");
    expect(exitCodeForError(err)).toBe(2);
  });

  it("a persona registered by init-persona is allowed afterwards, and the registry holds only an address", () => {
    expect(personaFor(STRANGER, dir)).toBeUndefined();
    registerLocalPersona(dir, "carol", STRANGER);
    expect(assertLivePersona(STRANGER, dir)).toBe("carol");
    const text = readFileSync(join(dir, LOCAL_PERSONAS_FILE), "utf8");
    expect(JSON.parse(text)).toEqual({ carol: STRANGER });
    expect(statSync(join(dir, LOCAL_PERSONAS_FILE)).mode & 0o777).toBe(0o600);
  });

  it("a local entry cannot take over a demo persona's name, and garbage in the registry allows nothing", () => {
    const d2 = mkdtempSync(join(tmpdir(), "liro-personas2-"));
    try {
      writeFileSync(
        join(d2, LOCAL_PERSONAS_FILE),
        JSON.stringify({ owner: STRANGER, x: 5, y: "not an address" }),
      );
      expect(personaFor(DEMO_PERSONAS.owner as string, d2)).toBe("owner");
      expect(personaFor("not an address", d2)).toBeUndefined();
      writeFileSync(join(d2, LOCAL_PERSONAS_FILE), "{broken");
      expect(personaFor(DEMO_PERSONAS.alice as string, d2)).toBe("alice");
      expect(personaFor(STRANGER, d2)).toBeUndefined();
    } finally {
      rmSync(d2, { recursive: true, force: true });
    }
  });
});

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
describe("on the built CLI", () => {
  const run = (argv: string[], mnemonic: string) =>
    spawnSync(process.execPath, [CLI, ...argv], {
      env: {
        PATH: process.env.PATH ?? "",
        QORE_MNEMONIC: mnemonic,
        LIRO_DATAROOM_ADDRESS: "0x201182cf11d32f379ad340202b4130b1cd12dea0",
        QORE_REST: "https://127.0.0.1:1",
        QORE_RPC: "https://127.0.0.1:1",
        QORE_EVM_RPC: "https://127.0.0.1:1",
      },
      encoding: "utf8",
      timeout: 30_000,
    });

  it("a valid mnemonic of our own that is not a persona cannot --broadcast: exit 2 before any network call", () => {
    const m = generateMnemonic(128);
    for (const argv of [
      ["close-window", "--broadcast"],
      ["register-pqc", "--broadcast"],
      ["deploy", "--broadcast"],
    ]) {
      const r = run(argv, m);
      expect(r.status, argv.join(" ")).toBe(2);
      expect(r.stderr).toMatch(/NOT_A_PERSONA/);
    }
  });

  it("but its dry run works as far as the (unreachable) network", () => {
    const r = run(["close-window"], generateMnemonic(128));
    expect(r.stderr).not.toMatch(/NOT_A_PERSONA/);
    expect(r.status).toBe(1);
  });
});
