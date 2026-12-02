// The operator's command line (see takedown.ts). Prints plain lines, never a secret.
import { userInfo } from "node:os";
import { join } from "node:path";
import { AuditLog } from "./audit.js";
import { parseRelayConfig } from "./config.js";
import { RelayStore } from "./store.js";
import { restore, takedown } from "./takedown.js";

const out = (s: string) => process.stdout.write(`${s}\n`);

export async function runCommand(
  argv: string[],
  env: Record<string, string | undefined>,
  io: { fetchImpl?: typeof fetch; now?: () => number; store?: RelayStore } = {},
): Promise<number> {
  const [cmd, a, b] = argv;
  let config: ReturnType<typeof parseRelayConfig>;
  try {
    config = parseRelayConfig(env);
  } catch (e) {
    out(`configuration: ${e instanceof Error ? e.message : "invalid"}`);
    return 1;
  }
  const store = io.store ?? new RelayStore(join(config.dataDir, "relay.sqlite"));
  const now = io.now ?? (() => Math.floor(Date.now() / 1000));
  const operator = (env.LIRO_OPERATOR ?? userInfo().username)
    .replace(/[^A-Za-z0-9._@-]/g, "_")
    .slice(0, 64);
  try {
    const deps = {
      config,
      store,
      now,
      operator,
      ...(io.fetchImpl ? { fetchImpl: io.fetchImpl } : {}),
    };
    if (cmd === "takedown" || cmd === "restore") {
      if (!a || !/^[0-9a-f]{64}$/.test(a)) {
        out("usage: liro-relay takedown <docId> <illegal|spam|phishing|other> | restore <docId>");
        return 2;
      }
      if (cmd === "takedown" && !b) {
        out("usage: liro-relay takedown <docId> <illegal|spam|phishing|other>");
        return 2;
      }
      const r = cmd === "takedown" ? await takedown(deps, a, b as string) : await restore(deps, a);
      out(`audit line ${r.audit}`);
      if ("error" in r.gateway) {
        out(
          `the gateway could not be asked (${r.gateway.error}): the relay side is done, run the same command again`,
        );
        return 1;
      }
      out(
        `gateway: ${r.gateway.blobs} file(s), ${r.gateway.docs} registration(s) ${cmd === "takedown" ? "taken offline" : "restored"}`,
      );
      return 0;
    }
    if (cmd === "reports") {
      for (const r of store.topReported(Math.floor(now() / 86_400) - 7, 20))
        out(`${r.n}\t${r.kind}\t${r.docId}`);
      return 0;
    }
    if (cmd === "audit-verify") {
      const v = new AuditLog(store).verify();
      out(
        v.ok
          ? `ok: ${v.entries} entries, head ${v.head}`
          : `BROKEN at entry ${v.brokenAt}: the log was changed`,
      );
      return v.ok ? 0 : 1;
    }
    if (cmd === "transparency") {
      const t = new AuditLog(store).transparency(
        a ?? new Date(now() * 1000).toISOString().slice(0, 7),
      );
      out(JSON.stringify(t));
      return 0;
    }
    return 2;
  } finally {
    if (!io.store) store.close();
  }
}
