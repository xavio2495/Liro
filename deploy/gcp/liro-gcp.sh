#!/usr/bin/env bash
# Liro on Google Cloud Run, in ANY project: one command up, one command down. Nothing here runs by itself.
#
# Quick start (about 15 minutes, a few dollars a month; needs gcloud, logged in, a project with billing linked):
#   deploy/gcp/liro-gcp.sh plan --project my-project            what it would create and what it costs; calls nothing
#   deploy/gcp/liro-gcp.sh up   --project my-project            builds in the cloud (no local docker), deploys, checks, publishes
#   deploy/gcp/liro-gcp.sh status --project my-project
#   deploy/gcp/liro-gcp.sh down --project my-project            removes EVERYTHING it created, after you type the project id
# Our own deployment: deploy/gcp/liro-gcp.sh up --config deploy/gcp/liro-testnet.env
# Probes on Cloud Run use /readyz: the front end reserves /healthz and answers 404 itself (/healthz is for docker and others).
# DATABASE CHANGES are expand-then-contract only: add tables and columns; never drop, rename or tighten in the release that
# stops using them. A re-run migrates the shared database while the previous public revision still serves (and keeps serving if
# the new build fails). Checked by deploy/gcp/test-migrations.sh, which runs the released gateway against the new schema.
set -euo pipefail

usage() {
  cat <<'EOF'
usage: liro-gcp.sh <plan|up|status|down|exports|gate-hash|rotate-db-password SERVICE> [options]

  gate-hash  print the hash of the source the image is built from (HEAD); exit 1 if any built file is changed or untracked
  plan     print every resource and the monthly cost; makes no call at all
  up       create what is missing (idempotent), then run the checks and publish: apis, registry, accounts, bucket, hmac,
           [sql], secrets, build, gateway, ops, [indexer], scheduler, cors, doctor, proxies, [web], publish, [exports]
  rotate-db-password SERVICE   a new password for the database user of gateway or indexer, stored as a new secret version
  exports  only the monthly export bucket, role and schedule (nothing is built or redeployed)
  status   read-only: which resources exist
  down     delete everything `up` created in the project (prints the list first; you type the project id)

options (a --config file can hold the same settings as KEY=value lines; a flag beats the file):
  --project ID            the GCP project (required; billing must be linked)                              PROJECT
  --region R              default europe-west1                                                            REGION
  --config FILE           a settings file (see deploy/gcp/liro-testnet.env)
  --database cloudsql     (default) a Cloud SQL Postgres instance: about 10 USD a month, always on
  --database external     your own Postgres (any managed or free tier): give the URL in $LIRO_DATABASE_URL or when asked;
                          nothing is created for it, and this deployment costs about 10 USD a month less            DATABASE
  --indexer on|off        the chain indexer (a job every minute and a read API). Default on                       INDEXER
  --exports on|off        a monthly SQL export of the indexer's tables to a private bucket. Default off            EXPORTS
  --web-origin URL        where the web app is served from (https://host[:port]); the gateway and the bucket accept only it.
                          Needed unless --web-image is given (then the default is that web service's run.app name)     WEB_ORIGIN
  --web-image REF         also serve the static web app from this image (by digest)                               WEB_IMAGE
  --operator EMAIL        who may call the takedown door (default: the gcloud account in use)                     OPERATOR_EMAIL
  --prefix NAME           resource name prefix, so more than one deployment fits in a project. Default liro       PREFIX
  --commit SHA            build exactly this commit (default: HEAD, fixed once when `up` starts)
  --source-hash HASH      refuse to start unless the built paths at the commit hash to this (what `gate-hash` printed)
  --dry-run               print every gcloud call instead of making it
  --yes                   do not ask to type the project id (up only; down always asks unless --confirm ID is given)
  --confirm ID            the project id again, for scripts

contracts: by default the services follow OUR deployed V2 contracts on the QoreChain diana testnet, so nothing needs deploying.
To follow your own, set CHAIN_RPC_URLS, ROOMS_ADDRESS, ROOMS_CODE_HASHES, START_BLOCK (and the KEYSTATUS_* ones) in the config file.

what is public: only the gateway, the indexer's read API and (if given) the web app, and only AFTER the doctor has passed against
the real bucket. The takedown and the scheduler tick are on a separate private service. Secrets are generated here, stored in
Secret Manager, and never printed.
EOF
}

# ---- settings -------------------------------------------------------------------------------------------------------------
PROJECT="" REGION="" DATABASE="" INDEXER="" EXPORTS="" WEB_IMAGE="" WEB_ORIGIN="" OPERATOR_EMAIL="" PREFIX="" CONFIG="" DRY_RUN=0 YES=0 CONFIRM="" PIN_COMMIT="" PIN_HASH=""
CHAIN_RPC_URLS="" CHAIN_ID="" ROOMS_ADDRESS="" ROOMS_CODE_HASHES="" START_BLOCK="" KEYSTATUS_ADDRESS="" KEYSTATUS_CODE_HASHES=""
KEYSTATUS_START_BLOCK="" QORE_REST="" NETWORK_ID="" MAX_TOTAL_GB="" TRUSTED_OVERRIDE=""
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# every path the image build reads (deploy/Dockerfile.hosted COPYs these, nothing else): the build source is cut from these at the
# commit, and a change or an untracked file in any of them stops the build. The lockfile and the workspace file are in the list.
BUILD_PATHS=(package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json .gcloudignore
  deploy/Dockerfile.hosted deploy/gcp/cloudbuild.yaml
  packages/abi packages/envelope packages/signer
  services/service-kit services/chain-reader services/receipt-check services/gateway services/gateway-client
  services/indexer services/relay services/sponsor)
# the ONE hash of what the image is built from, at a commit (default HEAD): used by the build and by `gate-hash`
source_hash() { git -C "$ROOT" ls-tree -r "${1:-HEAD}" -- "${BUILD_PATHS[@]}" | sha256sum | cut -c1-64; }
# files in the built paths that differ from the commit or are untracked (empty = clean)
built_paths_dirty() { git -C "$ROOT" status --porcelain --untracked-files=all -- "${BUILD_PATHS[@]}" 2>/dev/null || true; }

cmd="${1:-}"
# `gate-hash`: print the source hash of HEAD for the built paths and exit 0 only if none of them is changed or untracked.
# It needs no project and calls nothing in the cloud; a deploy gate compares it with the hash it cleared.
if [[ "$cmd" == "gate-hash" ]]; then
  dirty="$(built_paths_dirty)"
  if [[ -n "$dirty" ]]; then echo "changed or untracked files in the built paths:" >&2; printf '%s\n' "$dirty" | head -20 | sed 's/^/  /' >&2; exit 1; fi
  source_hash HEAD
  exit 0
fi
if [[ "$cmd" == "-h" || "$cmd" == "--help" || "$cmd" == "help" || -z "$cmd" ]]; then usage; exit 0; fi
shift
ROTATE=""
if [[ "$cmd" == "rotate-db-password" ]]; then
  ROTATE="${1:-}"
  [[ "$ROTATE" == gateway || "$ROTATE" == indexer ]] || { echo "rotate-db-password needs a service: gateway or indexer" >&2; exit 2; }
  shift
fi

declare -A FROM_FLAGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --project) PROJECT="${2:?--project needs a value}"; FROM_FLAGS[PROJECT]=1; shift 2 ;;
    --region) REGION="${2:?--region needs a value}"; FROM_FLAGS[REGION]=1; shift 2 ;;
    --config) CONFIG="${2:?--config needs a file}"; shift 2 ;;
    --database) DATABASE="${2:?--database needs a value}"; FROM_FLAGS[DATABASE]=1; shift 2 ;;
    --indexer) INDEXER="${2:?--indexer needs on or off}"; FROM_FLAGS[INDEXER]=1; shift 2 ;;
    --exports) EXPORTS="${2:?--exports needs on or off}"; FROM_FLAGS[EXPORTS]=1; shift 2 ;;
    --web-image) WEB_IMAGE="${2:?--web-image needs a reference}"; FROM_FLAGS[WEB_IMAGE]=1; shift 2 ;;
    --web-origin) WEB_ORIGIN="${2:?--web-origin needs an origin}"; FROM_FLAGS[WEB_ORIGIN]=1; shift 2 ;;
    --operator) OPERATOR_EMAIL="${2:?--operator needs an email}"; FROM_FLAGS[OPERATOR_EMAIL]=1; shift 2 ;;
    --prefix) PREFIX="${2:?--prefix needs a name}"; FROM_FLAGS[PREFIX]=1; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --yes) YES=1; shift ;;
    --confirm) CONFIRM="${2:?--confirm needs the project id}"; shift 2 ;;
    --commit) PIN_COMMIT="${2:?--commit needs a commit}"; shift 2 ;;
    --source-hash) PIN_HASH="${2:?--source-hash needs the hash that gate-hash printed}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option $1 (see --help)" >&2; exit 2 ;;
  esac
done

# a settings file: KEY=value lines, only the keys below (it is read as data, never run as a script)
ALLOWED_KEYS=" PROJECT REGION DATABASE INDEXER EXPORTS WEB_IMAGE WEB_ORIGIN OPERATOR_EMAIL PREFIX CHAIN_RPC_URLS CHAIN_ID ROOMS_ADDRESS ROOMS_CODE_HASHES START_BLOCK KEYSTATUS_ADDRESS KEYSTATUS_CODE_HASHES KEYSTATUS_START_BLOCK QORE_REST NETWORK_ID MAX_TOTAL_GB "
if [[ -n "$CONFIG" ]]; then
  [[ -f "$CONFIG" ]] || { echo "no such config file: $CONFIG" >&2; exit 2; }
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    [[ "$line" =~ ^([A-Z_]+)=(.*)$ ]] || { echo "config: not KEY=value: $line" >&2; exit 2; }
    key="${BASH_REMATCH[1]}"; val="${BASH_REMATCH[2]}"
    [[ "$ALLOWED_KEYS" == *" $key "* ]] || { echo "config: unknown key $key" >&2; exit 2; }
    [[ -n "${FROM_FLAGS[$key]:-}" ]] && continue
    printf -v "$key" '%s' "$val"
  done <"$CONFIG"
fi

# defaults: OUR deployed V2 contracts on diana, so a replicator deploys no contract
REGION="${REGION:-europe-west1}"; DATABASE="${DATABASE:-cloudsql}"; INDEXER="${INDEXER:-on}"; EXPORTS="${EXPORTS:-off}"
PREFIX="${PREFIX:-liro}"
CHAIN_RPC_URLS="${CHAIN_RPC_URLS:-https://evm-testnet.qore.host}"
CHAIN_ID="${CHAIN_ID:-9800}"
ROOMS_ADDRESS="${ROOMS_ADDRESS:-0xad586c2d03d6e077483e208228511a9c1e0a2c7c}"
ROOMS_CODE_HASHES="${ROOMS_CODE_HASHES:-0x5ba947bfa8e26f8a53a1351a0a67d923fee248d8380c4c056b586e6ba20efdd3}"
START_BLOCK="${START_BLOCK:-11146424}"
KEYSTATUS_ADDRESS="${KEYSTATUS_ADDRESS:-0x1cd2ff669be522e7594c3bae6a1ea89764bd2500}"
KEYSTATUS_CODE_HASHES="${KEYSTATUS_CODE_HASHES:-0x409ac3d1834d2dd15a10f205764f4bbee4ae2dfd22112b6be20ffb7e3e6f109a}"
KEYSTATUS_START_BLOCK="${KEYSTATUS_START_BLOCK:-11146406}"
QORE_REST="${QORE_REST:-https://api-testnet.qore.host}"
NETWORK_ID="${NETWORK_ID:-qorechain-diana}"
MAX_TOTAL_GB="${MAX_TOTAL_GB:-20}"

[[ -n "$PROJECT" ]] || { echo "--project is required (or PROJECT= in a --config file)" >&2; exit 2; }
[[ "$PROJECT" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]] || { echo "not a project id: $PROJECT" >&2; exit 2; }
[[ "$REGION" =~ ^[a-z]+-[a-z]+[0-9]+$ ]] || { echo "not a region: $REGION" >&2; exit 2; }
[[ "$PREFIX" =~ ^[a-z][a-z0-9-]{1,14}$ ]] || { echo "--prefix is 2-15 lower-case letters, digits or dashes" >&2; exit 2; }
[[ "$DATABASE" == cloudsql || "$DATABASE" == external ]] || { echo "--database is cloudsql or external" >&2; exit 2; }
[[ "$INDEXER" == on || "$INDEXER" == off ]] || { echo "--indexer is on or off" >&2; exit 2; }
[[ "$EXPORTS" == on || "$EXPORTS" == off ]] || { echo "--exports is on or off" >&2; exit 2; }
# an origin exactly as a browser sends it: https, lowercase host, no default port, no path, no trailing slash
if [[ -n "$WEB_ORIGIN" ]]; then
  [[ "$WEB_ORIGIN" =~ ^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:[1-9][0-9]{0,4})?$ && "$WEB_ORIGIN" != *:443 ]] \
    || { echo "WEB_ORIGIN must be an https origin as a browser sends it, like https://app.example.com (lowercase, no path, no trailing slash, no :443): $WEB_ORIGIN" >&2; exit 2; }
fi
[[ "$MAX_TOTAL_GB" =~ ^[0-9]{1,5}$ ]] || { echo "MAX_TOTAL_GB is a whole number" >&2; exit 2; }
if [[ "$EXPORTS" == on && "$DATABASE" == external ]]; then echo "--exports needs --database cloudsql (it uses Cloud SQL's export)" >&2; exit 2; fi
if [[ "$EXPORTS" == on && "$INDEXER" == off ]]; then echo "--exports exports the indexer's tables: it needs --indexer on" >&2; exit 2; fi

# names
SQL_INSTANCE="$PREFIX-pg"
BUCKET="$PROJECT-$PREFIX-blobs"
EXPORT_BUCKET="$PROJECT-$PREFIX-exports"
SA_GATEWAY="$PREFIX-gateway"; SA_OPS="$PREFIX-ops"; SA_INDEXER="$PREFIX-indexer"; SA_SCHEDULER="$PREFIX-scheduler"; SA_EXPORT="$PREFIX-export"
EXPORT_ROLE="${PREFIX//-/_}SqlExport"
SVC_GATEWAY="$PREFIX-gateway"; SVC_OPS="$PREFIX-gateway-ops"; SVC_INDEXER="$PREFIX-indexer"; SVC_WEB="$PREFIX-web"
JOB_INDEXER="$PREFIX-indexer-job"; JOB_DOCTOR="$PREFIX-doctor"
SCH_TICK="$PREFIX-tick"; SCH_INDEXER="$PREFIX-indexer-run"; SCH_EXPORT="$PREFIX-db-export"
REPO="$PREFIX"
STATE="${LIRO_GCP_STATE:-$ROOT/deploy/gcp/.state/$PROJECT-$PREFIX}"

# ---- helpers ---------------------------------------------------------------------------------------------------------------
# Every call to gcloud goes through g (which adds --project) or names the project itself; --dry-run prints instead of calling.
g() {
  if [[ $DRY_RUN == 1 ]]; then
    printf '+ gcloud %s --project %s\n' "$*" "$PROJECT" >&2
    # test-gcloud-args.sh takes the exact arguments from here (NUL-separated, a record separator after each command)
    if [[ -n "${LIRO_ARGV_LOG:-}" ]]; then printf '%s\0' "$@" --project "$PROJECT" $'\x1e' >>"$LIRO_ARGV_LOG"; fi
    if [[ -p /dev/stdin ]]; then cat >/dev/null; fi # drain a pipe, or its writer fails under pipefail
    # LIRO_DRY_EXISTS=1 walks the other path: everything is already there (updates instead of creates)
    if [[ " $* " == *" describe "* ]]; then [[ "${LIRO_DRY_EXISTS:-0}" == 1 ]]; return; fi
    if [[ " $* " == *" list "* ]]; then return 1; fi
    return 0
  fi
  gcloud "$@" --project "$PROJECT"
}
say() { printf '%s\n' "$*"; }
step_on() {
  case "$1" in
    sql) [[ "$DATABASE" == cloudsql ]] ;;
    indexer) [[ "$INDEXER" == on ]] ;;
    web) [[ -n "$WEB_IMAGE" ]] ;;
    exports) [[ "$EXPORTS" == on ]] ;;
    *) true ;;
  esac
}
project_number() { if [[ $DRY_RUN == 1 ]]; then echo 000000000000; else gcloud projects describe "$PROJECT" --format='value(projectNumber)'; fi; }
sa_email() { echo "$1@${PROJECT}.iam.gserviceaccount.com"; }
service_url() { echo "https://$1-$(project_number).${REGION}.run.app"; }   # the deterministic *.run.app name
rand() { openssl rand -hex "$(( ${1:-40} / 2 ))"; }   # hex is URL-safe in a database URL; no pipe, so no SIGPIPE under pipefail
# "Is it there?" has three answers: yes, no, and "cannot tell". Only a plain not-found from gcloud counts as "no". Anything
# else (a timeout, a 429, a 503, a login or permission problem) stops the run: guessing "not there" on a live project would
# create things twice, or reset a database password whose new value is then not stored.
NOT_FOUND_RE='^ERROR: \(gcloud\.[a-z.-]+\.describe\) (NOT_FOUND: |HTTPError 404: |gs://[^ ]+ not found: 404|Cannot find (service|job) \[)'
cannot_tell() { # what, gcloud's error text
  say "  stopped: could not tell whether this exists: gcloud $1" >&2
  printf '%s\n' "$2" | head -5 | sed 's/^/    /' >&2
  say "  nothing was created or changed for it. Run the same command again when gcloud answers normally." >&2
  exit 1
}
found() { # the arguments of a gcloud describe: 0 = it exists, 1 = it does not; otherwise the run stops
  if [[ $DRY_RUN == 1 ]]; then g "$@" >/dev/null; return; fi
  local err="" rc=0
  err="$(g "$@" 2>&1 >/dev/null)" || rc=$?
  [[ $rc == 0 ]] && return 0
  if grep -Eq "$NOT_FOUND_RE" <<<"$err"; then return 1; fi
  cannot_tell "$*" "$err"
}
# a gcloud list that must answer: it prints what there is (nothing = none). Use as  x="$(listed ...)" || exit 1
listed() {
  if [[ $DRY_RUN == 1 ]]; then g "$@" || true; return 0; fi
  local out="" rc=0
  out="$(g "$@")" || rc=$?
  [[ $rc == 0 ]] || cannot_tell "$*" "(see the error above)"
  printf '%s' "$out"
}
secret_exists() { found secrets describe "$1"; }
# Is a Cloud Run service open to everyone already? A re-run must not take such a service away from its users while it checks
# the new build, so an open service gets the new revision with NO traffic and keeps serving the old one until publish. Called
# once per service and remembered: later steps of the same run see the same answer. Any doubt stops the run.
declare -A PUBLIC_NOW=()
is_public() { # service
  if [[ -z "${PUBLIC_NOW[$1]:-}" ]]; then
    local answer=no
    if found run services describe "$1" --region="$REGION"; then
      local policy; policy="$(listed run services get-iam-policy "$1" --region="$REGION" --format=json)" || exit 1
      if [[ $DRY_RUN == 1 ]]; then policy="$([[ "${LIRO_DRY_EXISTS:-0}" == 1 ]] && echo '"allUsers"' || true)"; fi
      if grep -q '"allUsers"' <<<"$policy"; then answer=yes; fi
    fi
    PUBLIC_NOW[$1]=$answer
  fi
  [[ "${PUBLIC_NOW[$1]}" == yes ]]
}
# creates a secret holding $2 if it does not exist yet (never rotates one that does)
ensure_secret() {
  if secret_exists "$1"; then say "  secret $1: exists"; return 0; fi
  if [[ $DRY_RUN == 1 ]]; then
    say "  (dry run) would create secret $1"
    g secrets create "$1" --replication-policy=user-managed --locations="$REGION" --data-file=- </dev/null >/dev/null
    return 0
  fi
  printf '%s' "$2" | g secrets create "$1" --replication-policy=user-managed --locations="$REGION" --data-file=- >/dev/null
  say "  secret $1: created"
}
allow_secret() { g secrets add-iam-policy-binding "$1" --member="serviceAccount:$(sa_email "$2")" --role=roles/secretmanager.secretAccessor --condition=None >/dev/null; }
sql_conn() { echo "$PROJECT:$REGION:$SQL_INSTANCE"; }
# the one origin the gateway (ALLOWED_ORIGINS) and the bucket's CORS rule accept
web_origin() { if [[ -n "$WEB_ORIGIN" ]]; then echo "$WEB_ORIGIN"; else service_url "$SVC_WEB"; fi; }

# the value of one environment variable of a deployed service, read from the service itself (empty if unset or no service)
live_env() { # service key
  [[ $DRY_RUN == 1 ]] && return 0
  gcloud run services describe "$1" --region="$REGION" --project "$PROJECT" --format=json 2>/dev/null \
    | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    for e in d["spec"]["template"]["spec"]["containers"][0].get("env", []):
        if e.get("name") == sys.argv[1]: print(e.get("value", ""), end="")
except Exception:
    pass' "$2" || true
}
live_image() { [[ $DRY_RUN == 1 ]] && return 0; gcloud run services describe "$1" --region="$REGION" --project "$PROJECT" --format='value(spec.template.spec.containers[0].image)' 2>/dev/null || true; }

# ---- plan: offline, no gcloud ---------------------------------------------------------------------------------------------------
# Prices are LIST prices (europe-west1, tier 1, 2026-12) read from Google's pages by a research pass that could not render them:
# estimates. Check https://cloud.google.com/run/pricing and /sql/pricing before relying on them.
plan() {
  local total sqlline apis="run, artifactregistry, cloudbuild, secretmanager, storage, iam, iamcredentials, logging, cloudscheduler"
  local sas="$SA_GATEWAY (public door), $SA_OPS (admin secret + takedown), $SA_SCHEDULER (invoker only)"
  if [[ "$DATABASE" == cloudsql ]]; then
    apis="$apis, sqladmin"
    sqlline="Cloud SQL Postgres $SQL_INSTANCE: POSTGRES_15, db-f1-micro (0.6 GB, no SLA), 10 GB SSD, daily backups + point-in-time recovery, deletion protection, no authorized networks   ~9.7 (the floor)"
    total="~14-22 / month (+ egress)"
  else
    sqlline="Your Postgres (DATABASE_URL): nothing is created; one schema per service (liro_gateway, liro_indexer)   ~0 here (your provider's price; some have a free tier)"
    total="~4-12 / month (+ egress + your database)"
  fi
  [[ "$INDEXER" == on ]] && sas="$sas, $SA_INDEXER"
  [[ "$EXPORTS" == on ]] && sas="$sas, $SA_EXPORT (one permission)"
  [[ "$INDEXER" == off ]] && total="$total, the indexer's ~3 left out"
  say "LIRO ON GOOGLE CLOUD   project=$PROJECT   region=$REGION   prefix=$PREFIX"
  say "database: $DATABASE   indexer: $INDEXER   exports: $EXPORTS   web image: ${WEB_IMAGE:-no}   web origin: ${WEB_ORIGIN:-$(if [[ -n "$WEB_IMAGE" ]]; then echo "the web service's run.app name"; else echo "NOT SET (up needs it)"; fi)}"
  say "Run model: scale to zero + scheduled jobs. ONE container image does it all (gateway, ops door, indexer): one build, one digest."
  say "USD per month, list price, before the free tiers. Nothing below exists yet; \"up\" creates it."
  say ""
  say "  1. APIs                  $apis                                                  0"
  say "  2. Artifact Registry     one docker repo \"$REPO\", one image pinned by digest                                   ~0.1"
  say "  3. Service accounts      $sas                                                    0"
  say "  4. Bucket                gs://$BUCKET : private, no public access, uniform access, versioning off, lifecycle by custom time   ~0.3 per 10 GB + ~0.12 per GB downloaded"
  say "  5. HMAC key              the gateway's S3-interop credentials: only in Secret Manager, never printed              0"
  say "  6. $sqlline"
  say "  7. Secrets               hmac id + secret, database URL(s), abuse secret, admin secret                              ~0.2"
  say "  8. Cloud Build           one build of the one image, in the cloud (no local docker)                                 0 (free minutes; verify)"
  say "  9. Cloud Run service     $SVC_GATEWAY: public AFTER the checks; 1 vCPU / 512 MiB per request; min 0, max 3          ~1-3"
  say " 10. Cloud Run service     $SVC_OPS: private (IAM): the scheduler's tick and the takedown                             ~1-3"
  if [[ "$INDEXER" == on ]]; then
    say " 11. Cloud Run service     $SVC_INDEXER: the indexer's read API, public AFTER the checks; min 0, max 2                ~0-1"
    say " 12. Cloud Run job         $JOB_INDEXER: one catch-up run a minute (restore, ingest, copy, exit)                      ~2-3"
  fi
  local sch="$SCH_TICK"; [[ "$INDEXER" == on ]] && sch="$sch, $SCH_INDEXER"; [[ "$EXPORTS" == on ]] && sch="$sch, $SCH_EXPORT"
  say " 13. Cloud Scheduler       $sch (3 are free)                                                              0"
  say " 14. Doctor (one-off)      a Cloud Run job checks the real bucket (presigned PUT/GET, multipart, Range, write-once, CORS), then is removed   0"
  [[ -n "$WEB_IMAGE" ]] && say " 15. Cloud Run service     $SVC_WEB: the static web app from your image; min 0                                         ~0"
  [[ "$EXPORTS" == on ]] && say " 16. Exports              bucket gs://$EXPORT_BUCKET + a monthly Cloud SQL export, one custom role with one permission   ~0.1"
  say "                                                                                          ESTIMATE   $total"
  say ""
  say "URLS (deterministic): https://$SVC_GATEWAY-<PROJECT_NUMBER>.$REGION.run.app , https://$SVC_INDEXER-<PROJECT_NUMBER>.$REGION.run.app"
  say ""
  say "THE ORDER (up): everything is deployed PRIVATE; the doctor checks the real bucket; a few requests teach the gateway which proxy"
  say "range to trust (so per-client limits see the real caller); only then are the gateway and the indexer API made public. If the"
  say "doctor fails, nothing is public. \"down\" removes it all, including turning deletion protection off."
  say ""
  say "NOTES"
  say "  - Scale to zero: the first request after idle takes about 2-4 s. The gateway does no background work on its own: the scheduler"
  say "    calls the ops service once a minute (expiry, large-file verification, outbox). Indexer state is up to about a minute behind."
  say "  - Limits, spent proofs of work and used receipts live in Postgres, so a second instance or a restart does not reset them."
  say "  - Not built here: the relay (mail) and the gas sponsor. Takedown works through the ops service ($SVC_OPS), reached by the"
  say "    operator with \"gcloud run services proxy\"."
  if [[ "$DATABASE" == cloudsql ]]; then
    say "  - Cloud SQL is the only always-on cost. The indexer's Postgres copy is its only durable record beyond the RPC's ~100k-block window."
  else
    say "  - Your Postgres must accept connections from Cloud Run over the internet (use sslmode=require); its backups are your job."
  fi
  say "  - Prices are estimates. No budget alert is created (it needs the billing account): set one in the console."
}

# ---- status ---------------------------------------------------------------------------------------------------------------------
status() {
  prereqs
  chk() { if "$@" >/dev/null 2>&1; then say "  yes  $LABEL"; else say "  no   $LABEL"; fi; }
  say "project $PROJECT, region $REGION, prefix $PREFIX"
  LABEL="registry $REPO";             chk g artifacts repositories describe "$REPO" --location="$REGION"
  for sa in $SA_GATEWAY $SA_OPS $SA_INDEXER $SA_SCHEDULER $SA_EXPORT; do
    LABEL="service account $sa";      chk g iam service-accounts describe "$(sa_email "$sa")"
  done
  LABEL="bucket $BUCKET";             chk g storage buckets describe "gs://$BUCKET"
  LABEL="bucket $EXPORT_BUCKET";      chk g storage buckets describe "gs://$EXPORT_BUCKET"
  LABEL="cloud sql $SQL_INSTANCE";    chk g sql instances describe "$SQL_INSTANCE"
  for sec in hmac-secret db-url db-url-gateway db-url-indexer abuse-secret admin-secret; do
    LABEL="secret $PREFIX-$sec";      chk g secrets describe "$PREFIX-$sec"
  done
  for svc in $SVC_GATEWAY $SVC_OPS $SVC_INDEXER $SVC_WEB; do
    LABEL="service $svc";             chk g run services describe "$svc" --region="$REGION"
    if g run services get-iam-policy "$svc" --region="$REGION" 2>/dev/null | grep -q allUsers; then say "       ($svc is PUBLIC)"; fi
  done
  LABEL="job $JOB_INDEXER";           chk g run jobs describe "$JOB_INDEXER" --region="$REGION"
  for j in $SCH_TICK $SCH_INDEXER $SCH_EXPORT; do
    LABEL="scheduler $j";             chk g scheduler jobs describe "$j" --location="$REGION"
  done
}

# ---- up -------------------------------------------------------------------------------------------------------------------------
do_apis() {
  say "[apis]"
  local apis="run.googleapis.com artifactregistry.googleapis.com cloudbuild.googleapis.com secretmanager.googleapis.com storage.googleapis.com iam.googleapis.com iamcredentials.googleapis.com logging.googleapis.com cloudscheduler.googleapis.com"
  [[ "$DATABASE" == cloudsql ]] && apis="$apis sqladmin.googleapis.com"
  # shellcheck disable=SC2086
  g services enable $apis
}

do_registry() {
  say "[registry]"
  found artifacts repositories describe "$REPO" --location="$REGION" \
    || g artifacts repositories create "$REPO" --repository-format=docker --location="$REGION" --description="Liro image"
}

do_accounts() {
  say "[accounts]"
  local sas=("$SA_GATEWAY" "$SA_OPS" "$SA_SCHEDULER")
  step_on indexer && sas+=("$SA_INDEXER")
  step_on exports && sas+=("$SA_EXPORT")
  for sa in "${sas[@]}"; do
    found iam service-accounts describe "$(sa_email "$sa")" \
      || g iam service-accounts create "$sa" --display-name="Liro $sa"
  done
  if [[ "$DATABASE" == cloudsql ]]; then
    local clients=("$SA_GATEWAY" "$SA_OPS"); step_on indexer && clients+=("$SA_INDEXER")
    for sa in "${clients[@]}"; do
      g projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$(sa_email "$sa")" --role=roles/cloudsql.client --condition=None >/dev/null
    done
  fi
}

do_bucket() {
  say "[bucket]"
  if ! found storage buckets describe "gs://$BUCKET"; then
    g storage buckets create "gs://$BUCKET" --location="$REGION" --uniform-bucket-level-access --public-access-prevention --default-storage-class=STANDARD
  fi
  g storage buckets update "gs://$BUCKET" --no-versioning --lifecycle-file="$ROOT/deploy/gcp/lifecycle.json"
  # the gateway and the ops door may read, write, remove and update objects in THIS bucket only
  for sa in $SA_GATEWAY $SA_OPS; do
    g storage buckets add-iam-policy-binding "gs://$BUCKET" --member="serviceAccount:$(sa_email "$sa")" --role=roles/storage.objectUser >/dev/null
  done
}

do_hmac() {
  say "[hmac]"
  local a=0 b=0
  secret_exists "$PREFIX-hmac-access-id" && a=1
  secret_exists "$PREFIX-hmac-secret" && b=1
  if [[ $a == 1 && $b == 1 ]]; then say "  exists"; return 0; fi
  if [[ $a != "$b" ]]; then
    say "  only one of the two HMAC secrets exists (an earlier run stopped half way): remove both secrets and the key, then run again"
    exit 1
  fi
  if [[ $DRY_RUN == 1 ]]; then
    say "  (dry run) would create an HMAC key for $SA_GATEWAY and store it in two secrets"
    g storage hmac create "$(sa_email "$SA_GATEWAY")" --format=json >/dev/null
    return 0
  fi
  local out
  out="$(g storage hmac create "$(sa_email "$SA_GATEWAY")" --format=json)"
  ensure_secret "$PREFIX-hmac-access-id" "$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["metadata"]["accessId"], end="")')"
  ensure_secret "$PREFIX-hmac-secret" "$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["secret"], end="")')"
  say "  a new HMAC key can take up to 60 seconds to become usable"
}

# An instance that already exists gets the same protections as a new one, but a patch is only sent if one is missing. It is
# never sent with --quiet: gcloud's confirmation (shown for changes that restart the database) defaults to YES, both with
# --quiet and at end of input, so the answer "no" is fed to it and prompts are forced on. A change that asks stops the run.
sql_protect() {
  local want=$'True\tTrue\t03:00' now=""
  if [[ $DRY_RUN == 0 ]]; then
    now="$(listed sql instances describe "$SQL_INSTANCE" \
      --format='value(settings.deletionProtectionEnabled,settings.backupConfiguration.pointInTimeRecoveryEnabled,settings.backupConfiguration.startTime)')" || exit 1
  fi
  if [[ "$now" == "$want" ]]; then say "  $SQL_INSTANCE: protections already set, nothing patched"; return 0; fi
  if ! printf 'n\n' | CLOUDSDK_CORE_DISABLE_PROMPTS=0 g sql instances patch "$SQL_INSTANCE" \
    --deletion-protection --enable-point-in-time-recovery --backup-start-time=03:00; then
    say "  stopped: $SQL_INSTANCE was not patched (if gcloud asked about a restart, it was answered no). Apply the protections"
    say "  yourself at a time when a restart is acceptable, then run again."
    exit 1
  fi
}

do_sql() {
  say "[sql]"
  if ! found sql instances describe "$SQL_INSTANCE"; then
    g sql instances create "$SQL_INSTANCE" --database-version=POSTGRES_15 --edition=ENTERPRISE --tier=db-f1-micro \
      --region="$REGION" --availability-type=zonal --storage-type=SSD --storage-size=10 --storage-auto-increase \
      --backup --backup-start-time=03:00 --retained-backups-count=7 --enable-point-in-time-recovery \
      --deletion-protection --ssl-mode=ENCRYPTED_ONLY
  else
    sql_protect
  fi
  local dbs=(liro_gateway); step_on indexer && dbs+=(liro_indexer)
  for db in "${dbs[@]}"; do
    found sql databases describe "$db" --instance="$SQL_INSTANCE" || g sql databases create "$db" --instance="$SQL_INSTANCE"
  done
}

# Sets a database user's password through the Cloud SQL API, the token and the body in private temporary files, so the password is
# never on a command line (where `ps` would show it).
sql_user_set() { # user password
  local user="$1" pw="$2" hdr body method="POST" url
  if [[ $DRY_RUN == 1 ]]; then say "  (dry run) would set the password of database user $user through the Cloud SQL API"; return 0; fi
  hdr="$(mktemp)"; body="$(mktemp)"
  trap 'rm -f "${hdr:-}" "${body:-}"; trap - RETURN' RETURN
  printf 'Authorization: Bearer %s\nContent-Type: application/json\n' "$(gcloud auth print-access-token)" >"$hdr"
  printf '%s' "$pw" | python3 -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "password": sys.stdin.read()}))' "$user" >"$body"
  url="https://sqladmin.googleapis.com/v1/projects/$PROJECT/instances/$SQL_INSTANCE/users"
  local have=""
  have="$(listed sql users list --instance="$SQL_INSTANCE" --filter="name=$user" --format='value(name)')" || exit 1
  if [[ -n "$have" ]]; then method=PUT; url="$url?name=$user"; fi
  curl -fsS -X "$method" -H @"$hdr" --data-binary @"$body" "$url" >/dev/null
}

# Where does a service's database URL come from? Cloud SQL: one user and one database per service. External: the one URL you gave.
db_secret() { if [[ "$DATABASE" == external ]]; then echo "$PREFIX-db-url"; else echo "$PREFIX-db-url-$1"; fi; }
# The URL a service connects with on Cloud Run: the database's unix socket, no host in the authority.
db_url() { echo "postgres://$1:$2@/$3?host=/cloudsql/$(sql_conn)"; }   # user password database
db_env() { if [[ "$DATABASE" == external ]]; then echo "@DATABASE_SCHEMA=liro_$1"; fi; }
cloudsql_flag() { if [[ "$DATABASE" == cloudsql ]]; then echo "--add-cloudsql-instances=$(sql_conn)"; fi; }
job_cloudsql_flag() { if [[ "$DATABASE" == cloudsql ]]; then echo "--set-cloudsql-instances=$(sql_conn)"; fi; }

do_secrets() {
  say "[secrets]"
  if [[ "$DATABASE" == cloudsql ]]; then
    local pairs=("gateway:liro_gateway"); step_on indexer && pairs+=("indexer:liro_indexer")
    for pair in "${pairs[@]}"; do
      IFS=: read -r user db <<<"$pair"
      if secret_exists "$(db_secret "$user")"; then say "  $(db_secret "$user"): exists"; else
        local pw; pw="$(rand 40)"
        sql_user_set "$user" "$pw"
        ensure_secret "$(db_secret "$user")" "$(db_url "$user" "$pw" "$db")"
      fi
    done
  else
    if secret_exists "$PREFIX-db-url"; then say "  $PREFIX-db-url: exists"; else
      local url="${LIRO_DATABASE_URL:-}"
      if [[ -z "$url" && $DRY_RUN == 0 ]]; then read -r -s -p "your Postgres URL (postgres://user:password@host/db?sslmode=require): " url; echo; fi
      if [[ $DRY_RUN == 1 ]]; then url="postgres://dry-run"; fi
      [[ "$url" =~ ^postgres(ql)?:// ]] || { say "  that is not a postgres:// URL"; exit 1; }
      ensure_secret "$PREFIX-db-url" "$url"
    fi
  fi
  ensure_secret "$PREFIX-abuse-secret" "$(rand 48)"
  ensure_secret "$PREFIX-admin-secret" "$(rand 48)"
  # who may read what: the public gateway cannot read the admin secret; only ops can; the indexer reads only its own database
  for sa in $SA_GATEWAY $SA_OPS; do
    for sec in "$(db_secret gateway)" "$PREFIX-abuse-secret" "$PREFIX-hmac-access-id" "$PREFIX-hmac-secret"; do allow_secret "$sec" "$sa"; done
  done
  allow_secret "$PREFIX-admin-secret" "$SA_OPS"
  if step_on indexer; then allow_secret "$(db_secret indexer)" "$SA_INDEXER"; fi
  return 0
}

# The commit that gets built is fixed ONCE, when `up` starts (before anything is created), so a commit made while the long
# run is going cannot change what is built. If a source hash is given (the gate's), the commit must hash to it, or nothing runs.
pin_source() {
  local explicit=0; [[ -n "$PIN_COMMIT" ]] && explicit=1
  local c; c="$(git -C "$ROOT" rev-parse --verify "${PIN_COMMIT:-HEAD}^{commit}" 2>/dev/null)" || { say "refused: no such commit ${PIN_COMMIT:-HEAD}; the build needs a pinned commit"; exit 1; }
  PIN_COMMIT="$c"
  local h; h="$(source_hash "$PIN_COMMIT")"
  if [[ -n "$PIN_HASH" && "$PIN_HASH" != "$h" ]]; then
    say "refused: the source at $PIN_COMMIT hashes to $h, not to the $PIN_HASH that was cleared"; exit 1
  fi
  PIN_HASH="$h"
  # The archive is cut from the commit, never from the working tree. With an explicit --commit, other people's uncommitted work
  # cannot get into the image, so it is only noted. Without one (HEAD by default) a changed built file is refused: the person
  # running it would otherwise believe they were deploying what is on disk.
  local dirty; dirty="$(built_paths_dirty)"
  if [[ -n "$dirty" ]]; then
    if [[ $explicit == 1 ]]; then
      say "note: not included in the image (changed or untracked in the working tree, the build uses commit $PIN_COMMIT):"
      printf '%s\n' "$dirty" | head -20 | sed 's/^/    /'
    else
      say "refused: files that go into the image are changed or untracked (commit or remove them, or name a commit with --commit):"
      printf '%s\n' "$dirty" | head -20 | sed 's/^/    /' >&2
      exit 1
    fi
  fi
  say "source pinned: commit $PIN_COMMIT, source hash $PIN_HASH"
}
image_file() { echo "$STATE/image"; }
do_build() {
  say "[build] one image, built by Cloud Build (no local docker)"
  mkdir -p "$STATE"
  # What is built is exactly what the commit holds: the source is cut out of git (git archive), never taken from the working
  # tree, so an untracked or edited file cannot ride along. A changed or untracked file in a built path is refused: what is
  # reviewed on disk must be what is deployed.
  [[ -n "$PIN_COMMIT" && -n "$PIN_HASH" ]] || pin_source
  local commit="$PIN_COMMIT" srchash="$PIN_HASH"
  # the pin was checked when `up` started (changed or untracked files were refused then); the archive never reads the working tree
  [[ "$(source_hash "$commit")" == "$srchash" ]] || { say "  refused: the source at $commit no longer hashes to $srchash"; exit 1; }
  local tag; tag="git-${commit:0:12}"
  local ref="$REGION-docker.pkg.dev/$PROJECT/$REPO/liro:$tag"
  say "  commit $commit (image tag $tag)"
  say "  source hash $srchash (git ls-tree -r of the built paths)"
  local src; src="$(mktemp -d "${TMPDIR:-/tmp}/liro-build-src.XXXXXX")"
  trap 'rm -rf "${src:-}"; trap - RETURN' RETURN
  git -C "$ROOT" archive --format=tar "$commit" -- "${BUILD_PATHS[@]}" | tar -x -C "$src"
  (cd "$src" && g builds submit --region="$REGION" --config=deploy/gcp/cloudbuild.yaml --substitutions="_IMAGE=$ref" .)
  printf '%s %s\n' "$commit" "$srchash" >"$STATE/image.commit"
  local d
  if [[ $DRY_RUN == 1 ]]; then d="sha256:0000000000000000000000000000000000000000000000000000000000000000"
  else d="$(g artifacts docker images describe "$ref" --format='value(image_summary.digest)')"; fi
  say "  image digest $d"
  echo "$REGION-docker.pkg.dev/$PROJECT/$REPO/liro@$d" >"$(image_file)"
}
image() { if [[ -s "$(image_file)" ]]; then cat "$(image_file)"; else say "no image yet: run the build step" >&2; return 1; fi; }

common_env() {
  echo "LIRO_PROFILE=production@CHAIN_RPC_URLS=$CHAIN_RPC_URLS@CHAIN_ID=$CHAIN_ID@ROOMS_ADDRESS=$ROOMS_ADDRESS@ROOMS_CODE_HASHES=$ROOMS_CODE_HASHES@NETWORK_ID=$NETWORK_ID"
}
# the storage, capacity and chain settings EVERY gateway process needs (the public door, the ops door and the doctor all load
# the same configuration, and production refuses to start without the bucket budget). test-env.sh checks each of them.
storage_env() {
  echo "MAX_TOTAL_BYTES=$((MAX_TOTAL_GB * 1073741824))@STORAGE=s3@S3_FLAVOR=gcs@S3_ENDPOINT=https://storage.googleapis.com@S3_REGION=auto@S3_BUCKET=$BUCKET@S3_PATH_STYLE=true@ACCESS_POLICY=chain@QORE_REST=$QORE_REST@DATA_DIR=/tmp"
}
trusted_env() { # the proxy range being set now, or the one already on the live service (read from the service, not from a local file)
  local t="${TRUSTED_OVERRIDE:-}"
  [[ -n "$t" ]] || t="$(live_env "$SVC_GATEWAY" TRUSTED_PROXIES)"
  if [[ -n "$t" ]]; then printf '@TRUSTED_PROXIES=%s' "$t"; fi
}
gateway_secrets() { echo "S3_ACCESS_KEY_ID=$PREFIX-hmac-access-id:latest,S3_SECRET_ACCESS_KEY=$PREFIX-hmac-secret:latest,DATABASE_URL=$(db_secret gateway):latest,ABUSE_SECRET=$PREFIX-abuse-secret:latest"; }

do_gateway() {
  local exposure=(--no-allow-unauthenticated)
  if is_public "$SVC_GATEWAY"; then
    exposure=(--no-traffic) # who may call it is left as it is; the old revision serves until publish moves the traffic
    say "[gateway] already public: the new revision gets NO traffic until the doctor has passed (publish moves it)"
  else
    say "[gateway] request-based, scales to zero, deployed PRIVATE (no allUsers until the publish step)"
  fi
  local self; self="$(service_url "$SVC_GATEWAY")"
  # TRUSTED_PROXIES: Cloud Run's front end sets X-Forwarded-For; the peer addresses it connects from are not documented. LOG_PEERS=5
  # makes the gateway log the peer of its first requests; the proxies step reads them and sets the range.
  # shellcheck disable=SC2046
  g run deploy "$SVC_GATEWAY" --region="$REGION" --image="$(image)" --service-account="$(sa_email "$SA_GATEWAY")" \
    "${exposure[@]}" --ingress=all --port=8080 --cpu=1 --memory=512Mi --cpu-throttling \
    --min-instances=0 --max-instances=3 --concurrency=80 --timeout=300 \
    $(cloudsql_flag) \
    --set-env-vars="^@^$(common_env)@HOST=0.0.0.0@PUBLIC_BASE_URL=$self@ALLOWED_ORIGINS=$(web_origin)@$(storage_env)@BACKGROUND=tick@METRICS_ADDR=127.0.0.1:9464@LOG_PEERS=5$(db_env gateway)$(trusted_env)" \
    --set-secrets="$(gateway_secrets)"
}

do_ops() {
  say "[ops] the gateway's second door: tick and takedown, IAM only (no allUsers), its own service account"
  # shellcheck disable=SC2046
  g run deploy "$SVC_OPS" --region="$REGION" --image="$(image)" --service-account="$(sa_email "$SA_OPS")" \
    --no-allow-unauthenticated --ingress=all --port=8080 --cpu=1 --memory=512Mi --cpu-throttling \
    --min-instances=0 --max-instances=1 --concurrency=4 --timeout=3600 \
    --command=node --args=dist/main.js,ops \
    $(cloudsql_flag) \
    --set-env-vars="^@^$(common_env)@HOST=0.0.0.0@PUBLIC_BASE_URL=$(service_url "$SVC_GATEWAY")@ALLOWED_ORIGINS=$(web_origin)@$(storage_env)@BACKGROUND=tick$(db_env gateway)" \
    --set-secrets="$(gateway_secrets),ADMIN_SECRET=$PREFIX-admin-secret:latest"
  g run services add-iam-policy-binding "$SVC_OPS" --region="$REGION" \
    --member="serviceAccount:$(sa_email "$SA_SCHEDULER")" --role=roles/run.invoker >/dev/null
  local op="${OPERATOR_EMAIL:-}"
  if [[ -z "$op" && $DRY_RUN == 0 ]]; then op="$(gcloud config get-value account 2>/dev/null || true)"; fi
  if [[ -n "$op" && "$op" == *@* && "$op" != *.gserviceaccount.com ]]; then
    g run services add-iam-policy-binding "$SVC_OPS" --region="$REGION" --member="user:$op" --role=roles/run.invoker >/dev/null
    say "  operator $op may call it:  gcloud run services proxy $SVC_OPS --region $REGION --project $PROJECT"
  else
    say "  no operator account: only the scheduler may call it (give --operator EMAIL)"
  fi
}

do_indexer() {
  say "[indexer] the read API (scales to zero; private until publish) and the catch-up job"
  local env; env="$(common_env)@START_BLOCK=$START_BLOCK@KEYSTATUS_ADDRESS=$KEYSTATUS_ADDRESS@KEYSTATUS_CODE_HASHES=$KEYSTATUS_CODE_HASHES@KEYSTATUS_START_BLOCK=$KEYSTATUS_START_BLOCK@QORE_REST=$QORE_REST@DATA_DIR=/tmp$(db_env indexer)"
  local exposure=(--no-allow-unauthenticated)
  if is_public "$SVC_INDEXER"; then exposure=(--no-traffic); say "  the read API is already public: no traffic to the new revision until publish"; fi
  # shellcheck disable=SC2046
  g run deploy "$SVC_INDEXER" --region="$REGION" --image="$(image)" --service-account="$(sa_email "$SA_INDEXER")" \
    "${exposure[@]}" --ingress=all --port=8080 --cpu=1 --memory=512Mi --cpu-throttling \
    --min-instances=0 --max-instances=2 --concurrency=80 --timeout=60 \
    --command=node --args=../indexer/dist/main.js \
    $(cloudsql_flag) \
    --set-env-vars="^@^$env@HOST=0.0.0.0@INDEXER_MODE=api" \
    --set-secrets="DATABASE_URL=$(db_secret indexer):latest"
  local action=create
  if found run jobs describe "$JOB_INDEXER" --region="$REGION"; then action=update; fi
  # shellcheck disable=SC2046
  g run jobs "$action" "$JOB_INDEXER" --region="$REGION" --image="$(image)" --service-account="$(sa_email "$SA_INDEXER")" \
    --command=node --args=../indexer/dist/main.js \
    --cpu=1 --memory=512Mi --max-retries=0 --task-timeout=300 \
    $(job_cloudsql_flag) \
    --set-env-vars="^@^$env@HOST=127.0.0.1@INDEXER_MODE=job@JOB_SECONDS=50@METRICS_ADDR=127.0.0.1:9467" \
    --set-secrets="DATABASE_URL=$(db_secret indexer):latest"
}

upsert_scheduler() { # name schedule url [flags]
  local name="$1" sched="$2" url="$3"; shift 3
  local action=create
  local args=("$@")
  if found scheduler jobs describe "$name" --location="$REGION"; then
    action=update
    args=("${args[@]/#--headers=/--update-headers=}") # `update` takes the headers under another flag than `create`
  fi
  g scheduler jobs "$action" http "$name" --location="$REGION" --schedule="$sched" --time-zone=UTC --uri="$url" --http-method=POST "${args[@]}"
}

do_scheduler() {
  say "[scheduler] the gateway tick$(step_on indexer && echo " and the indexer run"), every minute"
  local ops; ops="$(service_url "$SVC_OPS")"
  # the scheduler's own service agent must be able to act as the accounts it signs requests with
  if [[ $DRY_RUN == 0 ]]; then gcloud beta services identity create --service=cloudscheduler.googleapis.com --project "$PROJECT" >/dev/null 2>&1 || true; fi
  local agent; agent="service-$(project_number)@gcp-sa-cloudscheduler.iam.gserviceaccount.com"
  local sas=("$SA_SCHEDULER"); step_on exports && sas+=("$SA_EXPORT")
  for sa in "${sas[@]}"; do
    g iam service-accounts add-iam-policy-binding "$(sa_email "$sa")" --member="serviceAccount:$agent" --role=roles/iam.serviceAccountTokenCreator >/dev/null \
      || say "  note: could not bind the scheduler agent on $sa (it may not exist yet): run this step again"
  done
  upsert_scheduler "$SCH_TICK" "* * * * *" "$ops/v1/ops/tick" --oidc-service-account-email="$(sa_email "$SA_SCHEDULER")" --oidc-token-audience="$ops" --attempt-deadline=1800s
  if step_on indexer; then
    g run jobs add-iam-policy-binding "$JOB_INDEXER" --region="$REGION" \
      --member="serviceAccount:$(sa_email "$SA_SCHEDULER")" --role=roles/run.invoker >/dev/null
    upsert_scheduler "$SCH_INDEXER" "* * * * *" \
      "https://run.googleapis.com/v2/projects/$PROJECT/locations/$REGION/jobs/$JOB_INDEXER:run" \
      --oauth-service-account-email="$(sa_email "$SA_SCHEDULER")" --attempt-deadline=60s
  fi
}

do_doctor() {
  say "[doctor] the gateway's doctor against the REAL bucket (a one-off Cloud Run job, same image, same service account)"
  local img; img="$(image)"
  local action=create
  if found run jobs describe "$JOB_DOCTOR" --region="$REGION"; then action=update; fi
  g run jobs "$action" "$JOB_DOCTOR" --region="$REGION" --image="$img" --service-account="$(sa_email "$SA_GATEWAY")" \
    --command=node --args=dist/main.js,doctor --max-retries=0 --task-timeout=300 --cpu=1 --memory=512Mi \
    --set-env-vars="^@^$(common_env)@PUBLIC_BASE_URL=$(service_url "$SVC_GATEWAY")@ALLOWED_ORIGINS=$(web_origin)@$(storage_env)" \
    --set-secrets="S3_ACCESS_KEY_ID=$PREFIX-hmac-access-id:latest,S3_SECRET_ACCESS_KEY=$PREFIX-hmac-secret:latest"
  mkdir -p "$STATE"
  rm -f "$STATE/doctor.ok"
  local ok=0
  g run jobs execute "$JOB_DOCTOR" --region="$REGION" --wait && ok=1
  g logging read "resource.type=\"cloud_run_job\" AND resource.labels.job_name=\"$JOB_DOCTOR\"" --limit=60 --freshness=15m \
    --format='value(textPayload)' | tac || true
  if [[ $ok == 1 ]]; then
    echo "$img" >"$STATE/doctor.ok"          # tied to this image: a new image needs a new pass before it can be published
    g run jobs delete "$JOB_DOCTOR" --region="$REGION" --quiet || true
    say "  the doctor passed"
  else
    say "  the doctor FAILED: nothing is published (read the lines above)"; exit 1
  fi
}

do_proxies() {
  if is_public "$SVC_GATEWAY" && [[ -n "$(live_env "$SVC_GATEWAY" TRUSTED_PROXIES)" ]]; then
    # the new revision has no traffic, so there is nothing to learn from it; it was deployed with the range already set
    say "[proxies] the gateway is public and its trusted range is set and carried over: nothing to learn"
    return 0
  fi
  say "[proxies] learn Cloud Run's front-end address range from a few requests, set TRUSTED_PROXIES, redeploy"
  if [[ $DRY_RUN == 1 ]]; then say "  (dry run) would make 5 requests with an identity token, read the logged peers, trust their /24 (IPv6 /64), redeploy"; return 0; fi
  local url; url="$(service_url "$SVC_GATEWAY")"
  local i
  for i in 1 2 3 4 5; do
    curl -fsS -o /dev/null -H "Authorization: Bearer $(gcloud auth print-identity-token)" "$url/v1/config" || true
  done
  sleep 10
  local peers cidrs
  peers="$(g logging read "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"$SVC_GATEWAY\" AND jsonPayload.event=\"peer\"" \
    --limit=20 --freshness=10m --format='value(jsonPayload.peer)')"
  [[ -n "$peers" ]] || { say "  no peer line in the log yet: run this step again in a minute"; exit 1; }
  cidrs="$(printf '%s\n' "$peers" | python3 -c '
import ipaddress, sys
seen = []
for line in sys.stdin:
    line = line.strip().split("%")[0]
    if not line:
        continue
    ip = ipaddress.ip_address(line)
    net = str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))
    if net not in seen:
        seen.append(net)
print(",".join(seen), end="")')"
  say "  the front end connects from: $(printf '%s' "$peers" | sort -u | tr '\n' ' ')"
  say "  trusting: $cidrs"
  TRUSTED_OVERRIDE="$cidrs" do_gateway
  for i in 1 2 3; do curl -fsS -o /dev/null -H "Authorization: Bearer $(gcloud auth print-identity-token)" "$url/v1/config" || true; done
  sleep 10
  say "  after the change, peer and resolved client of the newest requests:"
  g logging read "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"$SVC_GATEWAY\" AND jsonPayload.event=\"peer\"" \
    --limit=3 --freshness=3m --format='value(jsonPayload.peer,jsonPayload.client)' | sed 's/^/    /'
  say "  CHECK: the client must be your own address, not the peer; if it equals the peer the range is wrong and the limits count every caller as one"
}

do_web() {
  say "[web] the static web app from $WEB_IMAGE"
  g run deploy "$SVC_WEB" --region="$REGION" --image="$WEB_IMAGE" --allow-unauthenticated --port=8080 --cpu=1 --memory=256Mi \
    --min-instances=0 --max-instances=2 --concurrency=80
}

do_cors() {
  say "[cors] the bucket allows only $(web_origin)"
  local f; f="$(mktemp)"
  trap 'rm -f "${f:-}"; trap - RETURN' RETURN
  # responseHeader is also what a browser's preflight may SEND: every header the gateway signs into an upload or download
  # link has to be listed, or the browser refuses the request (the doctor sends no preflight, so it cannot tell).
  cat >"$f" <<EOF
[{"origin":["$(web_origin)"],"method":["GET","PUT","HEAD"],"responseHeader":["ETag","Content-Length","Content-Range","Accept-Ranges","Content-Type","Range","x-goog-if-generation-match","x-goog-custom-time"],"maxAgeSeconds":3600}]
EOF
  g storage buckets update "gs://$BUCKET" --cors-file="$f"
}

do_publish() {
  say "[publish] open the public services: only after the doctor passed on THIS image and the proxy range is set on the live service"
  if [[ $DRY_RUN == 1 ]]; then
    local d; for d in "$SVC_GATEWAY" $(step_on indexer && echo "$SVC_INDEXER"); do
      g run services update-traffic "$d" --region="$REGION" --to-latest
      g run services add-iam-policy-binding "$d" --region="$REGION" --member=allUsers --role=roles/run.invoker
    done
    say "  (dry run) would add allUsers as invoker of $SVC_GATEWAY$(step_on indexer && echo " and $SVC_INDEXER")"; return 0
  fi
  local live; live="$(live_image "$SVC_GATEWAY")"
  [[ -s "$STATE/doctor.ok" ]] || { say "  refused: the doctor has not passed (run the doctor step)"; exit 1; }
  [[ "$(cat "$STATE/doctor.ok")" == "$(image)" && "$live" == "$(image)" ]] || { say "  refused: the doctor passed on a different image than the one deployed (run the doctor step again)"; exit 1; }
  [[ -n "$(live_env "$SVC_GATEWAY" TRUSTED_PROXIES)" ]] || { say "  refused: the gateway has no TRUSTED_PROXIES (run the proxies step)"; exit 1; }
  local svcs=("$SVC_GATEWAY"); step_on indexer && svcs+=("$SVC_INDEXER")
  for svc in "${svcs[@]}"; do
    # ALWAYS: a service can be pinned to an older revision without being public (an earlier run deployed with no traffic, and
    # someone closed the service since); opening it must open the revision the doctor passed, never the old one
    g run services update-traffic "$svc" --region="$REGION" --to-latest >/dev/null
    g run services add-iam-policy-binding "$svc" --region="$REGION" --member=allUsers --role=roles/run.invoker >/dev/null
    say "  $svc is public: $(service_url "$svc")"
  done
}

do_exports() {
  say "[exports] a monthly copy of the indexer's tables to a private bucket"
  if ! found storage buckets describe "gs://$EXPORT_BUCKET"; then
    g storage buckets create "gs://$EXPORT_BUCKET" --location="$REGION" --uniform-bucket-level-access --public-access-prevention
  fi
  local lc; lc="$(mktemp)"
  trap 'rm -f "${lc:-}"; trap - RETURN' RETURN
  echo '{"rule":[{"action":{"type":"Delete"},"condition":{"age":365}}]}' >"$lc"
  g storage buckets update "gs://$EXPORT_BUCKET" --no-versioning --lifecycle-file="$lc" # `create` has no versioning flag
  # the database's own service account writes the export
  local sqlsa=""
  if [[ $DRY_RUN == 1 ]]; then
    g sql instances describe "$SQL_INSTANCE" --format='value(serviceAccountEmailAddress)' >/dev/null || true
    sqlsa="dry-run@liro-fake.iam.gserviceaccount.com"
  else
    sqlsa="$(g sql instances describe "$SQL_INSTANCE" --format='value(serviceAccountEmailAddress)')"
  fi
  [[ -n "$sqlsa" ]] || { say "  stopped: the database instance reports no service account to give the bucket to"; exit 1; }
  g storage buckets add-iam-policy-binding "gs://$EXPORT_BUCKET" --member="serviceAccount:$sqlsa" --role=roles/storage.objectCreator >/dev/null
  # least privilege: a role with the one permission an export needs
  found iam roles describe "$EXPORT_ROLE" \
    || g iam roles create "$EXPORT_ROLE" --title="Liro database export" --permissions=cloudsql.instances.export --stage=GA
  g projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$(sa_email "$SA_EXPORT")" --role="projects/$PROJECT/roles/$EXPORT_ROLE" --condition=None >/dev/null
  local body; body="{\"exportContext\":{\"fileType\":\"SQL\",\"uri\":\"gs://$EXPORT_BUCKET/indexer-monthly.sql.gz\",\"databases\":[\"liro_indexer\"]}}"
  upsert_scheduler "$SCH_EXPORT" "0 3 1 * *" "https://sqladmin.googleapis.com/v1/projects/$PROJECT/instances/$SQL_INSTANCE/export" \
    --oauth-service-account-email="$(sa_email "$SA_EXPORT")" --headers="Content-Type=application/json" --message-body="$body" --attempt-deadline=180s
}

# What must be true before anything is made: one clear sentence each. (No local docker is needed: the image is built by Cloud Build.)
prereqs() {
  local bad=0
  need() { if ! command -v "$1" >/dev/null 2>&1; then say "  missing: $1 is not installed ($2)"; bad=1; fi; }
  need python3 "used to read JSON; install Python 3"
  need openssl "used to generate secrets; install OpenSSL"
  need curl "used to call the Cloud SQL API and to probe the gateway; install curl"
  need gcloud "install the Google Cloud CLI: https://cloud.google.com/sdk/docs/install"
  if command -v gcloud >/dev/null 2>&1 && [[ $DRY_RUN == 0 ]]; then
    if [[ -z "$(gcloud auth list --filter=status:ACTIVE --format='value(account)' 2>/dev/null)" ]]; then
      say "  not logged in: run  gcloud auth login"; bad=1
    elif ! gcloud projects describe "$PROJECT" >/dev/null 2>&1; then
      say "  cannot see project $PROJECT: check the id, and that your gcloud account may use it"; bad=1
    elif [[ "$(gcloud billing projects describe "$PROJECT" --format='value(billingEnabled)' 2>/dev/null)" != "True" ]]; then
      say "  billing is not enabled on $PROJECT: link a billing account in the console (Billing > Link a billing account)"; bad=1
    fi
  fi
  if [[ $bad == 1 ]]; then say "fix the lines above and run again"; exit 1; fi
}

confirm() { # up|down
  if [[ -n "$CONFIRM" ]]; then [[ "$CONFIRM" == "$PROJECT" ]] || { say "--confirm does not match the project"; exit 1; }; return 0; fi
  if [[ "$1" != down && $YES == 1 ]]; then return 0; fi
  local typed; read -r -p "type the project id ($PROJECT) to continue: " typed
  [[ "$typed" == "$PROJECT" ]] || { say "not confirmed"; exit 1; }
}

up() {
  [[ -n "$WEB_ORIGIN" || -n "$WEB_IMAGE" ]] || { say "refused: say where the web app is served from: --web-origin https://host (or WEB_ORIGIN= in the config file), or give --web-image"; exit 2; }
  prereqs
  pin_source
  plan
  say ""
  say "up creates the resources above in project $PROJECT and costs money."
  confirm up
  # cors comes BEFORE the doctor: the doctor writes to the real bucket with the web origin and fails unless the bucket answers it
  local steps=(apis registry accounts bucket hmac sql secrets build gateway ops indexer scheduler cors doctor proxies web publish exports)
  local s
  for s in "${steps[@]}"; do
    if step_on "$s"; then "do_$s"; fi
  done
  say ""
  say "done. gateway: $(service_url "$SVC_GATEWAY")   indexer API: $(if step_on indexer; then service_url "$SVC_INDEXER"; else echo off; fi)"
  say "next: deploy/gcp/liro-gcp.sh status --project $PROJECT"
}

# ---- rotate -------------------------------------------------------------------------------------------------------------------
# A new password for one service's database user: set through the Cloud SQL API from private files (never on a command line),
# then stored as a new version of that service's URL secret, handed over on standard input. Needed when a password may have
# been seen, for instance in a log. Running it again is safe: it simply makes another password.
rotate_db_password() {
  local user="$ROTATE"
  [[ "$DATABASE" == cloudsql ]] || { say "with --database external the password is yours: change it at your provider, then add a version to the secret $PREFIX-db-url"; exit 2; }
  [[ "$user" != indexer || "$INDEXER" == on ]] || { say "the indexer is off in this configuration"; exit 2; }
  prereqs
  local secret db; secret="$(db_secret "$user")"; db="liro_$user"
  say "a new password for the database user $user on $SQL_INSTANCE (project $PROJECT), stored as a new version of $secret"
  confirm rotate
  if [[ $DRY_RUN == 0 ]]; then
    found sql instances describe "$SQL_INSTANCE" || { say "  there is no database instance $SQL_INSTANCE: run up first"; exit 1; }
    secret_exists "$secret" || { say "  there is no secret $secret yet: run up first (it makes the user and the secret)"; exit 1; }
    local have; have="$(listed sql users list --instance="$SQL_INSTANCE" --filter="name=$user" --format='value(name)')" || exit 1
    [[ -n "$have" ]] || { say "  there is no database user $user: run up first"; exit 1; }
  fi
  local pw; pw="$(rand 40)"
  sql_user_set "$user" "$pw"
  if ! printf '%s' "$(db_url "$user" "$pw" "$db")" | g secrets versions add "$secret" --data-file=- >/dev/null; then
    say "  stopped: the database has the NEW password but the secret still holds the old one. Run this command again."
    exit 1
  fi
  say "  done. The old password no longer works. A service reads the secret when an instance starts, so give $user a new"
  say "  revision: run  up  again (it redeploys the services and the job). Older secret versions hold only the dead password."
}

# ---- exports on their own ------------------------------------------------------------------------------------------------------
# Only the export bucket, role and schedule: nothing is built or redeployed, so running services are not touched.
exports_only() {
  step_on exports || { say "exports are off in this configuration (EXPORTS=on turns them on)"; exit 2; }
  prereqs
  say "exports creates or updates, in project $PROJECT: the bucket gs://$EXPORT_BUCKET, the role $EXPORT_ROLE and the monthly job $SCH_EXPORT"
  confirm exports
  do_exports
  say "done. nothing else was changed."
}

# ---- down -----------------------------------------------------------------------------------------------------------------------
exists() { found "$@"; }
down() {
  prereqs
  say "down will DELETE these, if they exist, in project $PROJECT ($REGION, prefix $PREFIX):"
  say "  scheduler jobs: $SCH_TICK $SCH_INDEXER $SCH_EXPORT"
  say "  Cloud Run: services $SVC_GATEWAY $SVC_OPS $SVC_INDEXER $SVC_WEB, jobs $JOB_INDEXER $JOB_DOCTOR"
  say "  Cloud SQL instance $SQL_INSTANCE (deletion protection is turned off first) with its data and backups"
  say "  buckets gs://$BUCKET and gs://$EXPORT_BUCKET WITH EVERYTHING IN THEM"
  say "  secrets $PREFIX-*, service accounts $SA_GATEWAY $SA_OPS $SA_INDEXER $SA_SCHEDULER $SA_EXPORT, HMAC keys, the role $EXPORT_ROLE"
  say "  the Artifact Registry repo $REPO with its image"
  say "It does not disable APIs and does not touch the project, your other resources or billing."
  confirm down
  local j s b sec sa k keys="" secs=""
  for j in $SCH_TICK $SCH_INDEXER $SCH_EXPORT; do if exists scheduler jobs describe "$j" --location="$REGION"; then g scheduler jobs delete "$j" --location="$REGION" --quiet; fi; done
  for s in $SVC_GATEWAY $SVC_OPS $SVC_INDEXER $SVC_WEB; do if exists run services describe "$s" --region="$REGION"; then g run services delete "$s" --region="$REGION" --quiet; fi; done
  for j in $JOB_INDEXER $JOB_DOCTOR; do if exists run jobs describe "$j" --region="$REGION"; then g run jobs delete "$j" --region="$REGION" --quiet; fi; done
  if step_on sql && exists sql instances describe "$SQL_INSTANCE"; then
    g sql instances patch "$SQL_INSTANCE" --no-deletion-protection --quiet
    g sql instances delete "$SQL_INSTANCE" --quiet
  fi
  # HMAC keys must be deactivated before they can be deleted
  if exists iam service-accounts describe "$(sa_email "$SA_GATEWAY")"; then
    keys="$(listed storage hmac list --service-account="$(sa_email "$SA_GATEWAY")" --format='value(metadata.accessId)')" || exit 1
    for k in $keys; do
      g storage hmac update "$k" --deactivate >/dev/null 2>&1 || true
      g storage hmac delete "$k" >/dev/null 2>&1 || true
    done
  fi
  for b in "$BUCKET" "$EXPORT_BUCKET"; do if exists storage buckets describe "gs://$b"; then g storage rm --recursive "gs://$b"; fi; done
  secs="$(listed secrets list --filter="name~/$PREFIX-" --format='value(name)')" || exit 1
  for sec in $secs; do g secrets delete "${sec##*/}" --quiet; done
  for sa in $SA_GATEWAY $SA_OPS $SA_INDEXER $SA_SCHEDULER $SA_EXPORT; do if exists iam service-accounts describe "$(sa_email "$sa")"; then g iam service-accounts delete "$(sa_email "$sa")" --quiet; fi; done
  if exists iam roles describe "$EXPORT_ROLE"; then g iam roles delete "$EXPORT_ROLE" --quiet; fi
  if exists artifacts repositories describe "$REPO" --location="$REGION"; then g artifacts repositories delete "$REPO" --location="$REGION" --quiet; fi
  if [[ $DRY_RUN == 0 && -d "$STATE" ]]; then rm -rf -- "${STATE:?}"; fi
  say "down is done."
}

case "$cmd" in
  plan) plan ;;
  status) status ;;
  up) up ;;
  down) down ;;
  rotate-db-password) rotate_db_password ;;
  exports) exports_only ;;
  *) usage; exit 2 ;;
esac
