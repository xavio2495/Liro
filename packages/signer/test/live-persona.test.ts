import { spawn, spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateMnemonic } from "@qorechain/sdk";
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import { exitCodeForError } from "../src/exit.js";
import {
  assertLivePersona,
  DEMO_PERSONAS,
  LOCAL_PERSONAS_DIR,
  personaFor,
  registerLocalPersona,
} from "../src/personas.js";

// SIG-S-45 (interim, until the keys-and-custody design): a live broadcast is signed only by a demo persona or one made
// by init-persona. Reads and dry runs work with any account.
const root = mkdtempSync(join(tmpdir(), "liro-personas-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
// every test gets its OWN directory: registering a persona in one test must not allow an account in another, in any order
let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(root, "t-"));
});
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
    const file = join(dir, LOCAL_PERSONAS_DIR, "carol");
    expect(readFileSync(file, "utf8").trim()).toBe(STRANGER);
    expect(statSync(file).mode & 0o777).toBe(0o600);
    expect(statSync(join(dir, LOCAL_PERSONAS_DIR)).mode & 0o777).toBe(0o700);
  });

  it("a local entry cannot take over a demo persona's name, and garbage in the registry allows nothing", () => {
    const d2 = mkdtempSync(join(tmpdir(), "liro-personas2-"));
    try {
      const reg = join(d2, LOCAL_PERSONAS_DIR);
      mkdirSync(reg);
      writeFileSync(join(reg, "owner"), `${STRANGER}\n`);
      writeFileSync(join(reg, "junk"), "not an address");
      writeFileSync(join(reg, "UPPER"), `${STRANGER}\n`); // not a valid persona name: ignored
      expect(personaFor(DEMO_PERSONAS.owner as string, d2)).toBe("owner");
      expect(personaFor(STRANGER, d2)).toBeUndefined();
      expect(personaFor("not an address", d2)).toBeUndefined();
      expect(personaFor(DEMO_PERSONAS.alice as string, d2)).toBe("alice");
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

describe("registerLocalPersona is safe to repeat and to race (SIG-S-48, SIG-S-49)", () => {
  const addr = (n: number) => `qor1${"q".repeat(37)}${(n % 36).toString(36)}`;

  it("keeps every entry, leaves no temporary file, and registering the same persona twice is harmless", () => {
    const d = mkdtempSync(join(tmpdir(), "liro-personas3-"));
    try {
      registerLocalPersona(d, "one", addr(1));
      registerLocalPersona(d, "two", addr(2));
      registerLocalPersona(d, "one", addr(1));
      expect(readdirSync(join(d, LOCAL_PERSONAS_DIR)).sort()).toEqual(["one", "two"]);
      expect(personaFor(addr(1), d)).toBe("one");
      expect(personaFor(addr(2), d)).toBe("two");
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });

  it("MEASURED race: 12 processes registering at once, 6 rounds, never lose an entry (one file per persona: no shared write)", async () => {
    const d = mkdtempSync(join(tmpdir(), "liro-personas4-"));
    try {
      const mod = fileURLToPath(new URL("../dist/personas.js", import.meta.url));
      const script = `import { registerLocalPersona } from ${JSON.stringify(mod)};
        const [dir, name, address] = process.argv.slice(1);
        registerLocalPersona(dir, name, address);`;
      for (let round = 0; round < 6; round++) {
        const procs = Array.from({ length: 12 }, (_, i) =>
          spawn(process.execPath, [
            "--input-type=module",
            "-e",
            script,
            d,
            `r${round}c${i}`,
            addr(round * 12 + i),
          ]),
        );
        await Promise.all(
          procs.map(
            (c) =>
              new Promise<void>((resolve, reject) => {
                c.on("error", reject);
                c.on("close", (code) =>
                  code === 0 ? resolve() : reject(new Error(`exit ${code}`)),
                );
              }),
          ),
        );
        const names = readdirSync(join(d, LOCAL_PERSONAS_DIR));
        expect(names.filter((n) => n.startsWith(`r${round}c`)).length, `round ${round}`).toBe(12);
        expect(names.some((n) => n.endsWith(".tmp"))).toBe(false);
      }
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });

  it("a registry that cannot be written throws and creates nothing (init-persona registers before it writes the env file)", () => {
    expect(() => registerLocalPersona("/proc/nonexistent-dir", "x", STRANGER)).toThrow();
    const text = readFileSync(fileURLToPath(new URL("../src/main.ts", import.meta.url)), "utf8");
    expect(text.indexOf("registerLocalPersona(PACKAGE_DIR")).toBeGreaterThan(0);
    expect(text.indexOf("registerLocalPersona(PACKAGE_DIR")).toBeLessThan(
      text.indexOf('QORE_MNEMONIC="${mnemonic}"'),
    );
  });

  it("malformed names and addresses are refused before anything is written", () => {
    const d = mkdtempSync(join(tmpdir(), "liro-personas5-"));
    try {
      for (const [n, a] of [
        ["../x", STRANGER],
        ["UP", STRANGER],
        ["ok", "nope"],
        ["", STRANGER],
      ] as const) {
        expect(() => registerLocalPersona(d, n, a), `${n} ${a}`).toThrow();
      }
      expect(readdirSync(d)).toEqual([]);
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });
});

describe("send allow-list", () => {
  it("includes devtest (dev-tester's persona) and keeps the 20 QOR cap per transaction", async () => {
    const { parseSend, SEND_ALLOWLIST, MAX_SEND_UQOR } = await import("../src/personas.js");
    expect(SEND_ALLOWLIST.devtest).toBe("qor1g4rwy79jnqh7wt5sfskt4kdqxgx52ssaf6cllw");
    const owner = DEMO_PERSONAS.owner as string;
    expect(parseSend(owner, SEND_ALLOWLIST.devtest as string, "1000000").persona).toBe("devtest");
    expect(MAX_SEND_UQOR).toBe(20_000_000n);
    expect(() => parseSend(owner, SEND_ALLOWLIST.devtest as string, "20000001")).toThrow(/cap/);
    expect(() => parseSend(owner, STRANGER, "1")).toThrow(/allowlist/);
  });
});
