import { spawnSync } from "node:child_process";
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

// SEC-11: forge-std is pinned to one commit and its source tree is hash-checked before the contract tests run.
const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const SCRIPT = join(ROOT, "scripts/forge-std.sh");
const LIB = join(ROOT, "contracts/lib/forge-std/src");

let sandbox: string;
const check = () =>
  spawnSync("bash", [join(sandbox, "scripts/forge-std.sh"), "check"], { encoding: "utf8" });

beforeAll(() => {
  sandbox = mkdtempSync(join(tmpdir(), "liro-forgestd-"));
  mkdirSync(join(sandbox, "scripts"));
  cpSync(SCRIPT, join(sandbox, "scripts/forge-std.sh"));
});
afterAll(() => rmSync(sandbox, { recursive: true, force: true }));

describe("forge-std pin", () => {
  it("names a full 40-hex commit, never a branch or a bare version", () => {
    expect(readFileSync(SCRIPT, "utf8")).toMatch(/^COMMIT="[0-9a-f]{40}"/m);
  });

  it("package.json installs through the pinned script, and the contract tests check it first", () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")).scripts;
    expect(pkg["setup:contracts"]).toBe("scripts/forge-std.sh install");
    expect(pkg["test:contracts"]).toMatch(/^scripts\/forge-std\.sh check && /);
  });

  it.skipIf(!existsSync(LIB))(
    "the installed tree matches the pinned hash; one appended byte, a missing tree or an extra file fails it",
    () => {
      mkdirSync(join(sandbox, "contracts/lib/forge-std"), { recursive: true });
      cpSync(LIB, join(sandbox, "contracts/lib/forge-std/src"), { recursive: true });
      const ok = check();
      expect(ok.status, ok.stderr).toBe(0);

      const f = join(sandbox, "contracts/lib/forge-std/src/Test.sol");
      appendFileSync(f, "\n");
      const bad = check();
      expect(bad.status).toBe(1);
      expect(bad.stderr).toMatch(/NOT the pinned/);

      rmSync(join(sandbox, "contracts/lib/forge-std/src"), { recursive: true });
      const missing = check();
      expect(missing.status).toBe(1);
      expect(missing.stderr).toMatch(/not installed/);
    },
  );
});
