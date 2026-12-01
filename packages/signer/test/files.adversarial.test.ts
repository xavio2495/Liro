import { execFileSync, spawnSync } from "node:child_process";
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { SignerError } from "../src/config.js";
import { readBounded, readJsonBounded } from "../src/files.js";

// Reviewer-written probes for bounded file reads. The FIFO case (a hang) is in files-gap.test.ts.

const code = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    return e instanceof SignerError
      ? e.code
      : `other:${(e as NodeJS.ErrnoException).code ?? (e as Error).name}`;
  }
  return "OK";
};

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "liro-files-adv-"));
  writeFileSync(join(dir, "small.bin"), Buffer.alloc(100, 7));
  symlinkSync(join(dir, "small.bin"), join(dir, "link.bin"));
  symlinkSync("/dev/zero", join(dir, "zero.bin"));
  symlinkSync("/dev/null", join(dir, "null.bin"));
  mkdirSync(join(dir, "adir"));
  writeFileSync(join(dir, "big.bin"), "");
  truncateSync(join(dir, "big.bin"), 20 * 1024 * 1024); // sparse: no memory or disk needed
  writeFileSync(join(dir, "exact.bin"), Buffer.alloc(1000, 1));
  writeFileSync(join(dir, "good.json"), '{"a":1}');
  writeFileSync(join(dir, "bad.json"), "{nope");
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe("readBounded", () => {
  it("reads a regular file, and a symlink to one", () => {
    expect(readBounded(join(dir, "small.bin"), 1000).length).toBe(100);
    expect(readBounded(join(dir, "link.bin"), 1000).length).toBe(100);
  });
  it("a file exactly at the limit is read, one byte over is refused before any read", () => {
    expect(readBounded(join(dir, "exact.bin"), 1000).length).toBe(1000);
    expect(code(() => readBounded(join(dir, "exact.bin"), 999))).toBe("FILE_TOO_LARGE");
  });
  it("a 20 MiB file against an 8 MiB limit is refused at once", () => {
    const t0 = Date.now();
    expect(code(() => readBounded(join(dir, "big.bin"), 8 * 1024 * 1024))).toBe("FILE_TOO_LARGE");
    expect(Date.now() - t0).toBeLessThan(500);
  });
  it("devices and directories are not regular files (a symlink to /dev/zero cannot exhaust memory)", () => {
    for (const f of ["zero.bin", "null.bin", "adir"]) {
      expect(
        code(() => readBounded(join(dir, f), 1000)),
        f,
      ).toBe("INVALID_ARGUMENT");
    }
  });
  it("a missing file is the OS error, not a crash of another kind", () => {
    expect(code(() => readBounded(join(dir, "nope.bin"), 1000))).toBe("other:ENOENT");
  });
  it("an empty file reads as empty", () => {
    writeFileSync(join(dir, "empty.bin"), "");
    expect(readBounded(join(dir, "empty.bin"), 1000).length).toBe(0);
  });
  it("a file that is larger on the second read than on the first is not silently truncated", () => {
    // simulate growth between two reads by appending after the first: the second read sees the new size
    writeFileSync(join(dir, "grow.bin"), Buffer.alloc(10, 1));
    expect(readBounded(join(dir, "grow.bin"), 1000).length).toBe(10);
    appendFileSync(join(dir, "grow.bin"), Buffer.alloc(10, 2));
    expect(readBounded(join(dir, "grow.bin"), 1000).length).toBe(20);
  });
});

describe("readJsonBounded", () => {
  it("parses JSON, and a bad file is a typed INVALID_ARGUMENT", () => {
    expect(readJsonBounded(join(dir, "good.json"), 100)).toEqual({ a: 1 });
    expect(code(() => readJsonBounded(join(dir, "bad.json"), 100))).toBe("INVALID_ARGUMENT");
  });
});

describe("through the built CLI, an oversized or non-regular input is refused before any network call", () => {
  const cli = join(__dirname, "..", "dist", "cli.js");
  const run = (args: string[]) =>
    spawnSync(process.execPath, [cli, ...args], {
      env: { PATH: process.env.PATH ?? "", HOME: dir },
      timeout: 10_000,
      encoding: "utf8",
    });
  it("verify-envelope: a 20 MiB envelope, /dev/zero and a directory give exit 2", () => {
    for (const f of ["big.bin", "zero.bin", "adir"]) {
      const r = run(["verify-envelope", join(dir, f)]);
      expect(r.status, `${f}: ${r.stderr}`).toBe(2);
    }
  });
  it("sanity: the same command with no such file is also exit 2", () => {
    expect(run(["verify-envelope", join(dir, "nope.bin")]).status).toBe(2);
    expect(execFileSync(process.execPath, ["-e", "0"]).length).toBe(0);
  });
});
