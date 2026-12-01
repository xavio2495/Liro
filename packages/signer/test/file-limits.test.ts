import { spawnSync } from "node:child_process";
import {
  closeSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  rmSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { readBounded, readJsonBounded } from "../src/files.js";
import { loadCards } from "../src/resolver.js";

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "liro-limits-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const code = (fn: () => unknown): string | undefined => {
  try {
    fn();
  } catch (e) {
    return (e as { code?: string }).code;
  }
  return undefined;
};

describe("readBounded", () => {
  it("returns the bytes of a file at or under the limit", () => {
    const f = join(dir, "ok.bin");
    writeFileSync(f, Buffer.alloc(100, 7));
    expect(readBounded(f, 100).length).toBe(100);
    expect(readBounded(f, 1000)[0]).toBe(7);
    writeFileSync(join(dir, "empty.bin"), "");
    expect(readBounded(join(dir, "empty.bin"), 10).length).toBe(0);
  });

  it("refuses a file over the limit BEFORE reading any of it: FILE_TOO_LARGE", () => {
    const f = join(dir, "big.bin");
    writeFileSync(f, Buffer.alloc(101));
    expect(code(() => readBounded(f, 100))).toBe("FILE_TOO_LARGE");
  });

  it("a huge sparse file costs nothing: the size is read from the descriptor, not from the data", () => {
    const f = join(dir, "sparse.bin");
    const fd = openSync(f, "w");
    closeSync(fd);
    truncateSync(f, 10 * 1024 * 1024 * 1024); // 10 GiB of holes
    const t0 = Date.now();
    expect(code(() => readBounded(f, 8 * 1024 * 1024))).toBe("FILE_TOO_LARGE");
    expect(Date.now() - t0).toBeLessThan(1000);
  });

  it("refuses what is not a regular file: a directory, /dev/zero, /dev/stdin-like devices", () => {
    expect(code(() => readBounded(dir, 100))).toBeDefined();
    expect(code(() => readBounded("/dev/zero", 100))).toBe("INVALID_ARGUMENT");
    expect(code(() => readBounded("/dev/null", 100))).toBe("INVALID_ARGUMENT");
  });

  it("a missing file is the OS error (exit 2 in the CLI), not a crash of our own", () => {
    expect(code(() => readBounded(join(dir, "nope"), 10))).toBe("ENOENT");
  });

  it("readJsonBounded: too large, malformed and fine", () => {
    const f = join(dir, "a.json");
    writeFileSync(f, JSON.stringify({ a: 1 }));
    expect(readJsonBounded(f, 100)).toEqual({ a: 1 });
    expect(code(() => readJsonBounded(f, 3))).toBe("FILE_TOO_LARGE");
    writeFileSync(join(dir, "bad.json"), "{nope");
    expect(code(() => readJsonBounded(join(dir, "bad.json"), 100))).toBe("INVALID_ARGUMENT");
  });
});

describe("card directories", () => {
  it("a card file over the limit is refused, not loaded", () => {
    const d = join(dir, "cards-big");
    mkdirSync(d);
    writeFileSync(join(d, "x.json"), Buffer.alloc(1024 * 1024 + 1, 0x20));
    expect(code(() => loadCards(d))).toBe("FILE_TOO_LARGE");
  });

  it("more card files than the largest room is refused (a directory cannot be made to load for ever)", () => {
    const d = join(dir, "cards-many");
    mkdirSync(d);
    for (let i = 0; i <= 1024; i++) writeFileSync(join(d, `c${i}.json`), "{}");
    expect(code(() => loadCards(d))).toBeDefined();
  });
});

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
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

describe("on the built CLI", () => {
  it("verify-envelope refuses an oversized envelope with exit 2 before any network call", () => {
    const f = join(dir, "huge.envelope");
    const fd = openSync(f, "w");
    closeSync(fd);
    truncateSync(f, 9 * 1024 * 1024);
    const r = run(["verify-envelope", f]);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/FILE_TOO_LARGE|limit is 8388608/);
  });

  it("verify-envelope on /dev/zero is a usage error, not an endless read", () => {
    const r = run(["verify-envelope", "/dev/zero"]);
    expect(r.status).toBe(2);
  });

  it("verify-card refuses an oversized card with exit 2", () => {
    const f = join(dir, "huge.card.json");
    const fd = openSync(f, "w");
    closeSync(fd);
    truncateSync(f, 2 * 1024 * 1024);
    const r = run(["verify-card", f]);
    expect(r.status).toBe(2);
  });
});
