#!/usr/bin/env bash
# DATABASE RULE: expand, then contract. A release may ADD tables and columns (nullable or with a default). It never drops,
# renames or tightens what the release before it still uses: that is removed one release later. Why: on a re-run the new ops
# service and indexer job write to the shared database while the PREVIOUS public gateway revision is still serving, and it
# keeps serving if the new build fails its check.
#
# This test proves it for the gateway: the new code migrates a Postgres database, then the RELEASED gateway (deploy/gcp/
# released-commit, built as the deploy builds it) works against it: upload, download, its ops tick, and reading what the new
# code wrote. Needs docker; builds two images; nothing leaves this machine except image pulls.
#   deploy/gcp/test-migrations.sh                 exit 0 = the released gateway works on the new schema
# Then the same for the indexer: the NEW job fills a database (it reads the diana testnet: needs the internet) and the
# RELEASED read API serves from it.
#   deploy/gcp/test-migrations.sh --no-indexer    offline: the gateway only
#   deploy/gcp/test-migrations.sh --prove         break the schema on purpose and require the released gateway to fail
#   deploy/gcp/test-migrations.sh --released REF  another commit as the released one
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROVE=0; REL=""; INDEXER=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prove) PROVE=1; shift ;;
    --released) REL="${2:?--released needs a commit}"; shift 2 ;;
    --no-indexer) INDEXER=0; shift ;;
    *) echo "usage: test-migrations.sh [--prove] [--no-indexer] [--released REF]" >&2; exit 2 ;;
  esac
done
REL="${REL:-$(grep -v '^#' "$ROOT/deploy/gcp/released-commit" | head -1)}"
git -C "$ROOT" rev-parse --verify --quiet "$REL^{commit}" >/dev/null || { echo "no such commit here: $REL (fetch it)" >&2; exit 2; }
command -v docker >/dev/null 2>&1 || { echo "docker is needed" >&2; exit 2; }
ID="liro-mig-$$"; PORT="${LIRO_MIG_PORT:-18787}"; OPS_PORT=$((PORT + 1))
TMP="$(mktemp -d "${TMPDIR:-/tmp}/liro-mig.XXXXXX")"
cleanup() {
  docker rm -f "$ID-pg" "$ID-gw" "$ID-ops" "$ID-job" "$ID-api" >/dev/null 2>&1 || true
  docker network rm "$ID" >/dev/null 2>&1 || true
  docker volume rm "$ID-data" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT
paths() { # the build inputs, as the deploy script lists them
  sed -n '/^BUILD_PATHS=(/,/)$/p' "$ROOT/deploy/gcp/liro-gcp.sh" | sed 's/^BUILD_PATHS=(//; s/)$//'
}
build() { # commit tag
  rm -rf "$TMP/ctx"; mkdir -p "$TMP/ctx"
  # shellcheck disable=SC2046
  git -C "$ROOT" archive --format=tar "$1" -- $(paths) | tar -x -C "$TMP/ctx"
  (cd "$TMP/ctx" && docker build -q -f deploy/Dockerfile.hosted -t "$2" . >/dev/null)
}
echo "building the released gateway ($REL) and the new one (HEAD $(git -C "$ROOT" rev-parse --short HEAD))"
build "$REL" liro-mig-released
build HEAD liro-mig-new
docker network create "$ID" >/dev/null
docker volume create "$ID-data" >/dev/null
docker run -d --name "$ID-pg" --network "$ID" --memory 400m -e POSTGRES_PASSWORD=mig postgres:15 >/dev/null
for _ in $(seq 1 60); do docker exec "$ID-pg" pg_isready -q -h 127.0.0.1 -U postgres 2>/dev/null && break; sleep 1; done
env_args=(--network "$ID" --memory 450m -v "$ID-data:/data" -e LIRO_PROFILE=dev -e STORAGE=fs -e DATA_DIR=/data -e HOST=0.0.0.0
  -e "PUBLIC_BASE_URL=http://127.0.0.1:$PORT" -e ALLOWED_ORIGINS=http://app.test -e POW_BITS=0 -e BACKGROUND=tick
  -e "DATABASE_URL=postgres://postgres:mig@$ID-pg:5432/postgres" -e "ABUSE_SECRET=$(printf 'a%.0s' $(seq 1 48))")
ready() { # url container
  for _ in $(seq 1 60); do
    [[ "$(docker inspect -f '{{.State.Running}}' "$2")" == true ]] || break
    node -e "fetch('$1').then(r=>process.exit(r.status<500?0:1),()=>process.exit(1))" && return 0
    sleep 0.5
  done
  echo "FAIL  $2 did not come up:"; docker logs "$2" 2>&1 | tail -8; return 1
}
start() { # image
  docker rm -f "$ID-gw" "$ID-ops" >/dev/null 2>&1 || true
  docker run -d --name "$ID-gw" -p "127.0.0.1:$PORT:$PORT" -e "PORT=$PORT" "${env_args[@]}" "$1" >/dev/null
  ready "http://127.0.0.1:$PORT/readyz" "$ID-gw" || return 1
  docker run -d --name "$ID-ops" -p "127.0.0.1:$OPS_PORT:$OPS_PORT" -e "PORT=$OPS_PORT" "${env_args[@]}" "$1" node dist/main.js ops >/dev/null
  ready "http://127.0.0.1:$OPS_PORT/readyz" "$ID-ops"
}
cat >"$TMP/use.mjs" <<'JS'
// upload a blob, download it again, run the ops tick; also read every blob an earlier phase left
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
const [base, ops, state, phase] = process.argv.slice(2);
const sha = (b) => createHash("sha256").update(b).digest("hex");
const call = async (url, o = {}, want) => {
  const r = await fetch(url, { ...o, headers: { ...(o.body && !o.raw ? { "content-type": "application/json" } : {}), ...o.headers }, body: o.raw ?? (o.body ? JSON.stringify(o.body) : undefined), signal: AbortSignal.timeout(20_000) });
  if (!want.includes(r.status)) throw new Error(`${o.method ?? "GET"} ${new URL(url).pathname} answered ${r.status}: ${(await r.text()).slice(0, 200)}`);
  return r;
};
const download = async (x) => {
  const t = await (await call(`${base}/v1/blobs/${x.blobId}/token`, { method: "POST", body: { kind: "link", token: x.token } }, [200])).json();
  const bytes = new Uint8Array(await (await call(t.url.url, { method: t.url.method, headers: t.url.headers }, [200, 206])).arrayBuffer());
  if (sha(bytes) !== x.sha) throw new Error("the downloaded bytes differ");
};
const left = existsSync(state) ? JSON.parse(readFileSync(state, "utf8")) : [];
for (const x of left) await download(x);
const data = randomBytes(4000);
const token = randomBytes(32).toString("base64url");
const verifier = (t) => sha(Buffer.from(t, "base64url"));
const init = await (await call(`${base}/v1/uploads`, { method: "POST", body: { blobs: [{ role: "body", size: data.length, sha256: sha(data), fetchVerifiers: [{ kind: "link", id: "k", h: verifier(token) }], deleteVerifier: "a".repeat(64) }] } }, [201])).json();
const b = init.blobs[0];
const put = b.partUrls[0];
await call(put.url, { method: put.method, headers: put.headers, raw: data }, [200]);
await call(`${base}/v1/uploads/${init.uploadId}/complete`, { method: "POST", headers: { authorization: `Bearer ${init.uploadCap}` }, body: { blobs: [{ blobId: b.blobId }] } }, [200, 202]);
const mine = { blobId: b.blobId, token, sha: sha(data) };
await download(mine);
await call(`${base}/v1/blobs/${b.blobId}/meta`, {}, [200]);
const tick = await (await call(`${ops}/v1/ops/tick`, { method: "POST" }, [200])).json();
if (!tick.sweep) throw new Error(`the tick did not run: ${JSON.stringify(tick).slice(0, 200)}`);
writeFileSync(state, JSON.stringify([...left, mine]));
console.log(`ok    ${phase}: upload, download, tick${left.length ? `, and ${left.length} blob(s) written before` : ""}`);
JS
use() { node "$TMP/use.mjs" "http://127.0.0.1:$PORT" "http://127.0.0.1:$OPS_PORT" "$TMP/state.json" "$1"; }
start liro-mig-new
use "new code on a fresh database (it migrates)"
if [[ $PROVE == 1 ]]; then
  docker exec "$ID-pg" psql -q -U postgres -c "ALTER TABLE blobs RENAME COLUMN size TO size_renamed" >/dev/null
  if start liro-mig-released && use "released code on a broken schema"; then
    echo "FAIL  the released gateway passed on a schema with a renamed column: this test proves nothing"; exit 1
  fi
  echo "ok    a renamed column is caught"; exit 0
fi
start liro-mig-released
use "RELEASED code on the new schema"
start liro-mig-new
use "new code again, reading what the released code wrote"
docker rm -f "$ID-gw" "$ID-ops" >/dev/null 2>&1 || true
if [[ $INDEXER == 1 ]]; then
  docker exec "$ID-pg" psql -q -U postgres -c "CREATE DATABASE liro_indexer" >/dev/null
  chain=(-e CHAIN_RPC_URLS=https://evm-testnet.qore.host -e CHAIN_ID=9800 -e NETWORK_ID=qorechain-diana
    -e ROOMS_ADDRESS=0xad586c2d03d6e077483e208228511a9c1e0a2c7c
    -e ROOMS_CODE_HASHES=0x5ba947bfa8e26f8a53a1351a0a67d923fee248d8380c4c056b586e6ba20efdd3 -e START_BLOCK=11146424
    -e KEYSTATUS_ADDRESS=0x1cd2ff669be522e7594c3bae6a1ea89764bd2500 -e KEYSTATUS_START_BLOCK=11146406
    -e KEYSTATUS_CODE_HASHES=0x409ac3d1834d2dd15a10f205764f4bbee4ae2dfd22112b6be20ffb7e3e6f109a
    -e QORE_REST=https://api-testnet.qore.host -e LIRO_PROFILE=dev -e DATA_DIR=/tmp
    -e "DATABASE_URL=postgres://postgres:mig@$ID-pg:5432/liro_indexer")
  docker run --name "$ID-job" --network "$ID" --memory 450m "${chain[@]}" -e INDEXER_MODE=job -e JOB_SECONDS=40 \
    liro-mig-new node ../indexer/dist/main.js >"$TMP/job.log" 2>&1 || { echo "FAIL  the new indexer job:"; tail -5 "$TMP/job.log"; exit 1; }
  room="$(docker exec "$ID-pg" psql -At -U postgres -d liro_indexer -c "SELECT room FROM rooms LIMIT 1")"
  [[ -n "$room" ]] || { echo "FAIL  the new indexer job stored no room (is the testnet reachable?)"; tail -5 "$TMP/job.log"; exit 1; }
  docker run -d --name "$ID-api" --network "$ID" --memory 450m "${chain[@]}" -e INDEXER_MODE=api -e HOST=0.0.0.0 -e "PORT=$PORT" \
    -p "127.0.0.1:$PORT:$PORT" liro-mig-released node ../indexer/dist/main.js >/dev/null
  ready "http://127.0.0.1:$PORT/readyz" "$ID-api" || exit 1
  for path in "/v1/rooms/0x${room#0x}/head" "/v1/rooms/${room}/events"; do
    node -e "fetch('http://127.0.0.1:$PORT$path').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))" && got=1 && break || got=0
  done
  [[ "$got" == 1 ]] || { echo "FAIL  the released read API cannot serve what the new job stored"; docker logs "$ID-api" 2>&1 | tail -5; exit 1; }
  echo "ok    the RELEASED indexer read API serves what the new job stored"
fi
echo "all checks passed"
