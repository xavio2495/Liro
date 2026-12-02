#!/usr/bin/env bash
# Does every Cloud Run service and job the deploy creates get all the environment its program needs in production?
# It takes the exact `run deploy` / `run jobs` commands from a dry run of `liro-gcp.sh up`, builds each one's environment
# (secrets replaced by made-up values of the right shape), and loads the program's own configuration with NOTHING else set.
# Calls nothing in the cloud (a fake gcloud that always fails is first on PATH). Needs the workspace built (dist/).
#   deploy/gcp/test-env.sh                exit 0 = every environment loads
#   deploy/gcp/test-env.sh --print DIR    also write one env file per service into DIR (to run the real image with)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRINT=""; if [[ "${1:-}" == "--print" ]]; then PRINT="${2:?--print needs a directory}"; mkdir -p "$PRINT"; fi
for f in services/gateway/dist/config.js services/indexer/dist/config.js; do
  [[ -f "$ROOT/$f" ]] || { echo "missing $f: build first (pnpm build)" >&2; exit 2; }
done
TMP="$(mktemp -d "${TMPDIR:-/tmp}/liro-env-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/gcloud-config"
printf '#!/bin/sh\necho "test-env: the cloud must not be called" >&2\nexit 97\n' >"$TMP/bin/gcloud"
chmod +x "$TMP/bin/gcloud"

dry() { # database kind
  printf 'PROJECT=liro-fake-test1\nREGION=europe-west1\nDATABASE=%s\nINDEXER=on\nEXPORTS=off\nWEB_ORIGIN=https://app.example.test\n' "$1" >"$TMP/$1.env"
  PATH="$TMP/bin:$PATH" CLOUDSDK_CONFIG="$TMP/gcloud-config" LIRO_GCP_STATE="$TMP/state-$1" \
    timeout 120 "$ROOT/deploy/gcp/liro-gcp.sh" up --config "$TMP/$1.env" --commit HEAD --dry-run --yes --confirm liro-fake-test1 \
    >"$TMP/$1.log" 2>&1 || { echo "the dry run failed:"; tail -20 "$TMP/$1.log"; exit 1; }
}
dry cloudsql
dry external

# the web origin: one of --web-origin and --web-image is needed, only a browser-shaped https origin is taken, and the
# web service's own run.app name is used only when an image is given without an origin
printf 'PROJECT=liro-fake-test1\nREGION=europe-west1\nDATABASE=cloudsql\nINDEXER=on\nEXPORTS=off\n' >"$TMP/bare.env"
origin_run() { PATH="$TMP/bin:$PATH" CLOUDSDK_CONFIG="$TMP/gcloud-config" LIRO_GCP_STATE="$TMP/state-origin" \
  timeout 120 "$ROOT/deploy/gcp/liro-gcp.sh" up --config "$TMP/bare.env" --commit HEAD --dry-run --yes --confirm liro-fake-test1 "$@" 2>&1; }
origin_fail=0
expect() { if [[ "$2" == ok ]]; then echo "ok    $1"; else echo "FAIL  $1"; origin_fail=1; fi; }
out="$(origin_run)" && rc=0 || rc=$?
expect "neither a web origin nor a web image: up is refused before anything" "$([[ $rc != 0 ]] && grep -q 'say where the web app is served from' <<<"$out" && ! grep -q '^+ gcloud' <<<"$out" && echo ok || echo no)"
for bad in http://app.example.test https://app.example.test/ https://App.example.test https://app.example.test:443 https://app.example.test/x app.example.test 'https://a.test,https://b.test'; do
  out="$(origin_run --web-origin "$bad")" && rc=0 || rc=$?
  expect "web origin refused: $bad" "$([[ $rc != 0 ]] && grep -q 'WEB_ORIGIN must be an https origin' <<<"$out" && ! grep -q '^+ gcloud' <<<"$out" && echo ok || echo no)"
done
out="$(origin_run --web-image europe-west1-docker.pkg.dev/liro-fake-test1/liro/web@sha256:00)" && rc=0 || rc=$?
expect "a web image without an origin: the web service's run.app name" "$(grep -q 'ALLOWED_ORIGINS=https://liro-web-000000000000.europe-west1.run.app@' <<<"$out" && echo ok || echo no)"
[[ $origin_fail == 0 ]] || { echo "the web origin checks FAILED"; exit 1; }

cat >"$TMP/check.mjs" <<'JS'
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
const [root, tmp, print] = process.argv.slice(2);
const hex = (n) => "0123456789abcdef".repeat(8).slice(0, n);
const secretValue = (name, database) =>
  ({
    S3_ACCESS_KEY_ID: "GOOGTESTACCESSID",
    S3_SECRET_ACCESS_KEY: hex(40),
    ABUSE_SECRET: hex(48),
    ADMIN_SECRET: hex(48),
    DATABASE_URL:
      database === "cloudsql"
        ? `postgres://gateway:${hex(40)}@/liro_gateway?host=/cloudsql/liro-fake-test1:europe-west1:liro-pg`
        : "postgres://u:p@db.example.com:5432/liro?sslmode=require",
  })[name];
const load = (program, env) => {
  const [mod, fn] =
    program === "gateway" ? ["services/gateway/dist/config.js", "parseConfig"] : ["services/indexer/dist/config.js", "parseIndexerConfig"];
  const code = `import(${JSON.stringify(`${root}/${mod}`)}).then((m) => { m.${fn}(process.env); }).catch((e) => { console.error(e.message); process.exit(1); })`;
  // nothing is inherited: only what the deploy sets, and PORT, which Cloud Run sets itself
  const r = spawnSync(process.execPath, ["-e", code], { env: { PORT: "8080", ...env }, encoding: "utf8", timeout: 30_000 });
  return r.status === 0 ? null : (r.stderr || "failed").trim().split("\n")[0];
};
let failed = 0;
const say = (ok, what) => {
  if (!ok) failed++;
  console.log(`${ok ? "ok   " : "FAIL "} ${what}`);
};
for (const database of ["cloudsql", "external"]) {
  const found = new Map();
  for (const line of readFileSync(`${tmp}/${database}.log`, "utf8").split("\n")) {
    const m = /^\+ gcloud run (?:deploy|jobs (?:create|update)) (\S+) (.*)$/.exec(line);
    if (!m) continue;
    const [, name, rest] = m;
    const flag = (f) => new RegExp(`(?:^| )--${f}=(\\S+)`).exec(rest)?.[1];
    const env = {};
    const vars = flag("set-env-vars");
    if (vars) for (const kv of vars.replace(/^\^@\^/, "").split("@")) env[kv.slice(0, kv.indexOf("="))] = kv.slice(kv.indexOf("=") + 1);
    for (const s of (flag("set-secrets") ?? "").split(",").filter(Boolean)) {
      const k = s.slice(0, s.indexOf("="));
      const v = secretValue(k, database);
      if (v === undefined) say(false, `${name}: no made-up value for the secret ${k}: teach this test about it`);
      env[k] = v;
    }
    const args = flag("args") ?? "dist/main.js";
    found.set(name, { env, args, program: args.includes("indexer") ? "indexer" : "gateway" });
  }
  const expected = ["liro-gateway", "liro-gateway-ops", "liro-indexer", "liro-indexer-job", "liro-gateway-doctor"];
  const names = [...found.keys()];
  say(found.size === expected.length, `${database}: the dry run deploys ${found.size} services and jobs (${names.join(", ")}), expected ${expected.length}`);
  for (const [name, t] of found) {
    const error = load(t.program, t.env);
    say(error === null, `${database}: ${name} (${t.program} ${t.args}) loads its production configuration${error ? `: ${error}` : ""}`);
    if (print && database === "cloudsql")
      writeFileSync(`${print}/${name}.env`, `${Object.entries(t.env).map(([k, v]) => `${k}=${v}`).join("\n")}\n`);
    if (print && database === "cloudsql") writeFileSync(`${print}/${name}.args`, `${t.args}\n`);
  }
  // the doctor writes to the real bucket from the web origin: the bucket's CORS rule must be in place BEFORE it runs
  const log = readFileSync(`${tmp}/${database}.log`, "utf8");
  const cors = log.search(/^\+ gcloud storage buckets update gs:\/\/\S+-blobs --cors-file=/m);
  const run = log.search(/^\+ gcloud run jobs execute liro-doctor /m);
  say(cors >= 0 && run >= 0 && cors < run, `${database}: the bucket CORS rule is set before the doctor runs`);
  const origin = /^\[cors\] the bucket allows only (\S+)$/m.exec(log)?.[1];
  say(origin !== undefined && origin === found.get("liro-doctor")?.env.ALLOWED_ORIGINS?.split(",")[0], `${database}: the CORS origin is the one the doctor sends`);
  for (const name of ["liro-gateway", "liro-gateway-ops", "liro-doctor"])
    say(found.get(name)?.env.ALLOWED_ORIGINS === "https://app.example.test", `${database}: ${name} accepts the configured web origin and nothing else`);
  say(origin === "https://app.example.test", `${database}: the bucket CORS names the configured web origin`);
  // what a browser must be allowed to send to the bucket: every header of the links the gateway signs
  {
    const doctor = found.get("liro-doctor")?.env ?? {};
    const code = `const [{ parseConfig }, { S3Storage }] = await Promise.all([import(${JSON.stringify(`${root}/services/gateway/dist/config.js`)}), import(${JSON.stringify(`${root}/services/gateway/dist/storage/s3.js`)})]);
      const c = parseConfig(process.env); const s = new S3Storage({ ...c.storage, clock: { now: () => 1800000000 } });
      const k = "blobs/ab/" + "a".repeat(26);
      const links = [await s.presignPut(k, { size: 10, ttlSeconds: 60, blobClass: "drop" }), await s.presignPut(k, { size: 10, ttlSeconds: 60, blobClass: "room" }),
        await s.presignPart(k, "u", 1, { size: 10, ttlSeconds: 60 }), await s.presignGet(k, { ttlSeconds: 60 })];
      console.log(JSON.stringify(links.flatMap((l) => Object.keys(l.headers))));`;
    const r = spawnSync(process.execPath, ["--input-type=module", "-e", code], { env: { PORT: "8080", ...doctor }, encoding: "utf8", timeout: 30_000 });
    const script = readFileSync(`${root}/deploy/gcp/liro-gcp.sh`, "utf8");
    const allowed = new Set(JSON.parse(`[${/"responseHeader":\[([^\]]*)\]/.exec(script)?.[1] ?? ""}]`).map((h) => h.toLowerCase()));
    const sent = r.status === 0 ? [...new Set(JSON.parse(r.stdout).map((h) => h.toLowerCase()))].filter((h) => h !== "host") : null;
    const missing = sent === null ? [(r.stderr || "could not sign").split("\n")[0]] : [...sent, "range"].filter((h) => !allowed.has(h));
    say(missing.length === 0, `${database}: the bucket rule lets a browser send every header of the signed links${missing.length ? `: missing ${missing.join(", ")}` : ` (${sent.join(", ")})`}`);
  }
  // the front-end range the proxies step adds later must load too, and the check must notice a missing variable
  for (const [name, t] of found) {
    if (t.program !== "gateway") continue;
    if (name === "liro-gateway") say(load("gateway", { ...t.env, TRUSTED_PROXIES: "169.254.1.0/24,2600:1900::/64" }) === null, `${database}: ${name} also loads with TRUSTED_PROXIES`);
    const { MAX_TOTAL_BYTES: _gone, ...without } = t.env;
    say(/MAX_TOTAL_BYTES/.test(load("gateway", without) ?? ""), `${database}: ${name} without MAX_TOTAL_BYTES is caught`);
  }
}
console.log(failed === 0 ? "all checks passed" : `${failed} check(s) FAILED`);
process.exit(failed === 0 ? 0 : 1);
JS
node "$TMP/check.mjs" "$ROOT" "$TMP" "$PRINT"
