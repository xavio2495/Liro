import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { block, clone, real } from "./headers-support.js";

const here = dirname(fileURLToPath(import.meta.url));
const script = join(here, "..", "scripts", "capture-checkpoint.mjs");
const C = real.checkpoint;

/** a node that serves one captured chain, with an optional alteration of what it says about the checkpoint block */
function node(
  alter?: (sh: ReturnType<typeof block>["signedHeader"]) => void,
): Promise<{ server: Server; url: string }> {
  const tip = C + 300; // the script pins `tip - 300`
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      const u = new URL(req.url ?? "/", "http://x");
      const send = (result: unknown) => {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ result }));
      };
      if (u.pathname === "/status")
        return send({ sync_info: { latest_block_height: String(tip) } });
      if (u.pathname === "/commit") {
        const sh = clone(block(C).signedHeader);
        alter?.(sh);
        return send({ signed_header: sh });
      }
      if (u.pathname === "/validators") {
        const h = Number(u.searchParams.get("height"));
        const b = block(h === C ? C : C);
        return send({ validators: b.validators, total: String(b.validators.length) });
      }
      res.statusCode = 404;
      res.end("{}");
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({ server, url: `http://127.0.0.1:${port}` });
    });
  });
}

function run(args: string[]): Promise<{ code: number | null; out: string; err: string }> {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [script, ...args], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let err = "";
    p.stdout.on("data", (d) => {
      out += d;
    });
    p.stderr.on("data", (d) => {
      err += d;
    });
    p.on("close", (code) => resolve({ code, out, err }));
  });
}

const dirs: string[] = [];
const tmpOut = () => {
  const d = mkdtempSync(join(tmpdir(), "liro-cp-"));
  dirs.push(d);
  return join(d, "checkpoints.json");
};
afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

describe("capture-checkpoint refuses to pin from one source", () => {
  it("without --compare or --single-source nothing is printed or written", async () => {
    const a = await node();
    const out = tmpOut();
    const r = await run(["--network", "diana", "--rpc", a.url, "--out", out]);
    a.server.close();
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    expect(r.err).toMatch(/refusing to pin from one node/);
  });

  it("--compare against a node that agrees prints the pin and records the agreement", async () => {
    const a = await node();
    const b = await node();
    const out = tmpOut();
    const r = await run(["--network", "diana", "--rpc", a.url, "--compare", b.url, "--out", out]);
    a.server.close();
    b.server.close();
    expect(r.code).toBe(0);
    const printed = JSON.parse(r.out);
    expect(printed.hash).toBe(block(C).signedHeader.commit.block_id.hash.toLowerCase());
    expect(printed.agreement).toContain("agreed with");
    expect(JSON.parse(readFileSync(out, "utf8")).diana.agreement).toContain("agreed with");
  });

  it("--compare against a node that disagrees about the block prints nothing and writes nothing", async () => {
    const a = await node();
    const b = await node((sh) => {
      sh.commit.block_id.hash = "AB".repeat(32);
    });
    const out = tmpOut();
    const r = await run(["--network", "diana", "--rpc", a.url, "--compare", b.url, "--out", out]);
    a.server.close();
    b.server.close();
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    expect(r.err).toMatch(/DISAGREE.*block hash/);
    expect(() => readFileSync(out, "utf8")).toThrow();
  });

  it("a different app hash or time at the same height also counts as a disagreement", async () => {
    const a = await node();
    const b = await node((sh) => {
      sh.header.app_hash = "CD".repeat(32);
    });
    const r = await run([
      "--network",
      "diana",
      "--rpc",
      a.url,
      "--compare",
      b.url,
      "--out",
      tmpOut(),
    ]);
    a.server.close();
    b.server.close();
    expect(r.code).toBe(1);
    expect(r.err).toMatch(/app hash/);
  });

  it("comparing a node with itself is refused", async () => {
    const a = await node();
    const r = await run([
      "--network",
      "diana",
      "--rpc",
      a.url,
      "--compare",
      a.url,
      "--out",
      tmpOut(),
    ]);
    a.server.close();
    expect(r.code).toBe(1);
    expect(r.err).toMatch(/different node/);
  });

  it("--single-source prints the pin with a loud warning", async () => {
    const a = await node();
    const r = await run([
      "--network",
      "diana",
      "--rpc",
      a.url,
      "--single-source",
      "--out",
      tmpOut(),
    ]);
    a.server.close();
    expect(r.code).toBe(0);
    expect(r.err).toMatch(/SINGLE SOURCE/);
    expect(JSON.parse(r.out).agreement).toMatch(/NOT cross-checked/);
  });
});
