import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { type KeysIO } from "../src/keys-cmd.js";
import { keystoreSource } from "../src/keystore/sources.js";
import {
  FAUCET_URL,
  generatePassphrase,
  onboardInit,
  type RegisterDeps,
  registerBoth,
} from "../src/onboard.js";

const WEAK = { alg: "argon2id", m: 1024, t: 1, p: 1 } as const;
const root = mkdtempSync(join(tmpdir(), "liro-onboard-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

describe("generatePassphrase", () => {
  it("is eight dash-joined words, long enough for the keystore, and different every time", () => {
    const a = generatePassphrase();
    expect(a.split("-")).toHaveLength(8);
    expect(a.length).toBeGreaterThanOrEqual(12);
    expect(generatePassphrase()).not.toBe(a);
  });
});

describe("liro-signer init", () => {
  const rig = (typed: string[]) => {
    const said: string[] = [];
    const q = [...typed];
    const io: KeysIO = {
      passphrase: async () => q.shift() ?? "",
      ask: async () => "", // overridden below through pickPositions + the words
      say: (t) => said.push(t),
    };
    return { io, said };
  };
  // the recovery-word check asks back words by position; the rig reads them from what was shown
  const withWords = (r: ReturnType<typeof rig>): KeysIO => ({
    ...r.io,
    ask: async (prompt) => {
      const n = Number(/word number (\d+)/.exec(prompt)?.[1]);
      const shown = r.said.join("\n");
      return new RegExp(`\\b${n}\\. ([a-z]+)`).exec(shown)?.[1] ?? "";
    },
  });

  it("with --generate-passphrase: shows the passphrase once, the keystore opens with it, the next steps name the faucet and register", async () => {
    const r = rig([]);
    const path = join(root, "gen.json");
    const out = await onboardInit({
      io: withWords(r),
      path,
      kdf: WEAK,
      allowWeakKdf: true,
      generate: true,
      sendNetworks: ["diana"],
    });
    expect(out.generatedPassphrase).toBe(true);
    expect(out.address).toMatch(/^qor1/);
    const text = r.said.join("\n");
    const pass = /generated, shown ONCE[^\n]*\n\n {2}(\S+)/.exec(text)?.[1] as string;
    expect(pass.split("-")).toHaveLength(8);
    expect(text.split(pass).length - 1).toBe(1); // printed exactly once
    expect(text).toContain(FAUCET_URL);
    expect(text).toContain("liro-signer register --broadcast");
    expect(text).toContain("nothing here is saved to a file");
    expect(statSync(path).mode & 0o777).toBe(0o600);
    const h = await keystoreSource({
      path,
      passphrase: async () => pass,
      allowWeakKdf: true,
    }).unlock();
    expect(h.address).toBe(out.address);
    h.lock();
  });

  it("without it: the person's own typed passphrase is used, and none is shown", async () => {
    const r = rig(["my own typed passphrase", "my own typed passphrase"]);
    const out = await onboardInit({
      io: withWords(r),
      path: join(root, "typed.json"),
      kdf: WEAK,
      allowWeakKdf: true,
    });
    expect(out.generatedPassphrase).toBe(false);
    expect(r.said.join("\n")).not.toContain("generated, shown ONCE");
  });

  it("refuses to overwrite an existing keystore", async () => {
    const r = rig([]);
    const path = join(root, "exists.json");
    writeFileSync(path, "{}"); // a keystore (or anything) already there: its own file, not one another test made
    await expect(
      onboardInit({ io: withWords(r), path, kdf: WEAK, allowWeakKdf: true, generate: true }),
    ).rejects.toMatchObject({ code: "EXISTS" });
  });
});

describe("liro-signer register", () => {
  const fake = (
    start: { onChain: boolean; balanceUqor: bigint; pqc: boolean; kem: boolean },
    confirmAfter = 0,
  ) => {
    let s = { ...start };
    let polls = 0;
    const log: string[] = [];
    const d: RegisterDeps = {
      state: async () => {
        polls++;
        if (log.includes("register-pqc:live") && polls > confirmAfter) s = { ...s, pqc: true };
        return s;
      },
      step: async (name, live) => {
        log.push(`${name}:${live ? "live" : "dry"}`);
        if (name === "register-kem" && live) s = { ...s, kem: true };
      },
      say: () => {},
      sleep: async () => {},
      waitMs: 10_000,
    };
    return { d, log };
  };
  const FUNDED = { onChain: true, balanceUqor: 1_000_000n, pqc: false, kem: false };

  it("an account that is not funded is told where the faucet is, and nothing is run", async () => {
    const { d, log } = fake({ ...FUNDED, onChain: false, balanceUqor: 0n });
    const err = await registerBoth(true, d).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SignerError);
    expect((err as SignerError).code).toBe("NOT_FUNDED");
    expect(String((err as SignerError).message)).toContain("dashboard.qorechain.io");
    expect(log).toEqual([]);
  });

  it("a dry run shows the first missing step and sends nothing", async () => {
    const { d, log } = fake(FUNDED);
    expect(await registerBoth(false, d)).toBe("dry-run");
    expect(log).toEqual(["register-pqc:dry"]);
  });

  it("live: step 1, waits until the chain shows it, then step 2", async () => {
    const { d, log } = fake(FUNDED, 2);
    expect(await registerBoth(true, d)).toBe("done");
    expect(log).toEqual(["register-pqc:live", "register-kem:live"]);
  });

  it("live: a first key that never shows is an error and the second is NOT sent", async () => {
    const { d, log } = fake(FUNDED, 10_000);
    d.waitMs = 6_000;
    await expect(registerBoth(true, d)).rejects.toBeInstanceOf(SignerError);
    expect(log).toEqual(["register-pqc:live"]);
  });

  it("resumes: only the second key missing runs only the second; both done runs nothing", async () => {
    const a = fake({ ...FUNDED, pqc: true });
    expect(await registerBoth(true, a.d)).toBe("done");
    expect(a.log).toEqual(["register-kem:live"]);
    const b = fake({ ...FUNDED, pqc: true, kem: true });
    expect(await registerBoth(true, b.d)).toBe("already");
    expect(b.log).toEqual([]);
  });
});
