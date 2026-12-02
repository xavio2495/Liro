#!/usr/bin/env bash
# Liro on Google Cloud Run (project liro-testnet-2026, europe-west1). Idempotent: every step looks first and creates only what
# is missing. Nothing here runs by itself.
#
#   deploy/gcp/liro-gcp.sh plan                 prints every resource and its monthly cost; touches NOTHING (no gcloud call at all)
#   deploy/gcp/liro-gcp.sh status               read-only: which of the resources exist
#   deploy/gcp/liro-gcp.sh apply [--only a,b]   creates what is missing; asks you to type the project name first
#
# Steps, in order: apis registry accounts bucket hmac sql secrets build gateway ops indexer scheduler doctor web cors exports
#
# Rules this script keeps: every gcloud call carries --project liro-testnet-2026 explicitly; it never runs `gcloud config set`
# (your default project is not touched); secrets are generated here, go straight into Secret Manager and are never printed;
# images are deployed by DIGEST; nothing is made public except the Cloud Run services you can see in the plan.
set -euo pipefail

PROJECT=liro-testnet-2026
REGION=europe-west1
REPO=liro
BUCKET="${PROJECT}-blobs"
SQL_INSTANCE=liro-pg
SA_GATEWAY=liro-gateway
SA_INDEXER=liro-indexer
SA_SCHEDULER=liro-scheduler
SA_EXPORT=liro-export
EXPORT_BUCKET="${PROJECT}-exports"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STEPS=(apis registry accounts bucket hmac sql secrets build gateway ops indexer scheduler doctor web cors exports)

# the chain the services pin (diana testnet); from deploy/.env.services.example
CHAIN_RPC_URLS="${CHAIN_RPC_URLS:-https://evm-testnet.qore.host}"
CHAIN_ID=9800
ROOMS_ADDRESS=0xad586c2d03d6e077483e208228511a9c1e0a2c7c
ROOMS_CODE_HASHES=0x5ba947bfa8e26f8a53a1351a0a67d923fee248d8380c4c056b586e6ba20efdd3
START_BLOCK=11146424
KEYSTATUS_ADDRESS=0x1cd2ff669be522e7594c3bae6a1ea89764bd2500
KEYSTATUS_CODE_HASHES=0x409ac3d1834d2dd15a10f205764f4bbee4ae2dfd22112b6be20ffb7e3e6f109a
KEYSTATUS_START_BLOCK=11146406
QORE_REST="${QORE_REST:-https://api-testnet.qore.host}"
NETWORK_ID=qorechain-diana

# ---- helpers ---------------------------------------------------------------------------------------------------------------
g() { gcloud "$@" --project "$PROJECT"; }                       # the only way gcloud is called
say() { printf '%s\n' "$*"; }
step_wanted() { [[ -z "${ONLY:-}" ]] || [[ ",$ONLY," == *",$1,"* ]]; }
project_number() { gcloud projects describe "$PROJECT" --format='value(projectNumber)'; }
sa_email() { echo "$1@${PROJECT}.iam.gserviceaccount.com"; }
service_url() { echo "https://$1-$(project_number).${REGION}.run.app"; }   # the deterministic *.run.app name
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "${1:-40}"; }
secret_exists() { g secrets describe "$1" >/dev/null 2>&1; }
# creates a secret holding $2 if it does not exist yet (never rotates one that does)
ensure_secret() {
  if secret_exists "$1"; then say "  secret $1: exists"; return; fi
  printf '%s' "$2" | g secrets create "$1" --replication-policy=user-managed --locations="$REGION" --data-file=- >/dev/null
  say "  secret $1: created"
}
allow_secret() { # secret, service account
  g secrets add-iam-policy-binding "$1" --member="serviceAccount:$(sa_email "$2")" --role=roles/secretmanager.secretAccessor --condition=None >/dev/null
}

# ---- plan: offline, no gcloud -------------------------------------------------------------------------------------------------
# Prices are LIST prices read from Google's pages (europe-west1, tier 1) in 2026-12 by a research pass that could not render
# the pricing pages; treat each as an estimate and check https://cloud.google.com/run/pricing, /sql/pricing before approving.
plan() {
  cat <<EOF
LIRO ON GOOGLE CLOUD   project=$PROJECT   region=$REGION (Belgium)
Run model: SCALE TO ZERO + SCHEDULED JOBS. Nothing runs when nobody uses it, except the database and the one-minute jobs.
Nothing below exists yet. "apply" creates it. Figures: USD per month, LIST price, before the free tiers where noted.

 #  RESOURCE                                  WHAT IT IS                                                              ~USD/MONTH
 1  APIs                                      run, artifactregistry, cloudbuild, sqladmin, secretmanager, storage,    0
                                              iam, iamcredentials, logging, cloudscheduler
 2  Artifact Registry "liro"                  docker repo; 2 images, pinned by digest                                 ~0.1 (0.5 GB free)
 3  Service accounts (4)                      liro-gateway, liro-indexer, liro-scheduler (invoker only), liro-export  0
 4  GCS bucket gs://$BUCKET
                                              blobs only: uniform access, public access prevention, versioning OFF,   ~0.3 per 10 GB
                                              lifecycle: delete at daysSinceCustomTime>=367 (the class is carried     ~0.12 per GB downloaded
                                              in the custom time), age>=400 catch-all, abort stale multipart at 7d
 5  GCS bucket gs://$EXPORT_BUCKET
                                              monthly database exports, not public, 1 year retention                  ~0.1
 6  HMAC key (liro-gateway)                   S3-interop credentials; only in Secret Manager, never printed           0
 7  Cloud SQL Postgres "liro-pg"              POSTGRES_15 ENTERPRISE, db-f1-micro (0.6 GB, NO SLA), zonal, 10 GB SSD  ~7.7 instance
                                              auto-increase, daily backups (7 kept) + point-in-time recovery,         ~1.7 storage
                                              deletion protection ON, public IP with NO authorized networks (reached  ~0.3 backups + logs
                                              only through Cloud Run's built-in socket); databases liro_gateway,
                                              liro_indexer; one user per service. ALWAYS ON: this is the floor.
 8  Secret Manager (7 secrets)                hmac id+secret, 2 database URLs, abuse secret, admin secret, relay      ~0.2 (6 versions free)
                                              webhook secret (unused until the relay is hosted)
 9  Cloud Build (2 images)                    gateway, indexer; base image pinned by digest                           0 (free minutes; verify)
10  Cloud Run service "liro-gateway"          PUBLIC. 1 vCPU / 512 MiB, billed per request, min 0, max 3. Background  ~1-3 (inside the free tier at
                                              work off (BACKGROUND=tick). Limits, spent proofs of work and used       low traffic)
                                              receipts live in Postgres. First request after idle: ~2-4 s cold start.
11  Cloud Run service "liro-gateway-ops"      NOT public: IAM invoker required (no allUsers). Same image, ops        ~1-3 (one ~3 s run a minute
                                              command: POST /v1/ops/tick (sweeper, verifier, outbox, anchor           is ~130k vCPU-s: near the
                                              reconcile) and the takedown (also signed with the admin secret).        free tier)
12  Cloud Run service "liro-indexer"          PUBLIC read API, public chain data only. INDEXER_MODE=api, reads        ~0-1
                                              Postgres, no chain access, min 0, max 2
13  Cloud Run JOB "liro-indexer-job"          INDEXER_MODE=job: one catch-up run (restore from Postgres, ingest      ~2-3 (~10 s a run, once a
                                              until caught up or 50 s, copy back, exit). Lock: two runs never        minute: ~430k vCPU-s, free
                                              overlap.                                                                tier covers ~half)
14  Cloud Scheduler (3 jobs)                  every minute: gateway tick (OIDC as liro-scheduler) and the indexer     0 (3 jobs free)
                                              job; monthly: database export to the exports bucket
15  Cloud Run job "liro-gateway-doctor"       the gateway's doctor against the REAL bucket: presigned PUT/GET,        0
                                              multipart, Range, write-once, CORS, custom-time class (run at apply)
16  Cloud Run service "liro-web" (optional)   only when WEB_IMAGE is given (dev-2's static image)                      ~0 (scales to 0)
17  Bucket CORS                               the web origin only, GET/PUT/HEAD, exposes ETag                          0
                                                                                                                       ---------
                                                                                                         ESTIMATE      ~15-25 / month (+ egress)
                                                                                                         of which Cloud SQL ~10 (always on)

URLS (deterministic, no custom domain):
  gateway  https://liro-gateway-<PROJECT_NUMBER>.$REGION.run.app
  indexer  https://liro-indexer-<PROJECT_NUMBER>.$REGION.run.app
  web      https://liro-web-<PROJECT_NUMBER>.$REGION.run.app      (the gateway's ALLOWED_ORIGINS, the bucket CORS and VITE_LIRO_GATEWAY follow from these)

NOTES THE APPROVER SHOULD KNOW
  - Scale to zero means a cold start (about 2-4 s) on the first request after idle, for the gateway and the indexer API.
  - The gateway does no background work on its own: the scheduler calls the ops service once a minute. Expired blobs are removed,
    large uploads verified and the outbox delivered within about a minute, not within seconds.
  - Counters (limits, spent proofs of work, used receipts) are in Postgres, so more than one instance, or a restart, does not reset
    them. Checks and counts are separate statements: two instances at the same instant can overshoot a limit by one request.
  - The ops service has no allUsers binding: the scheduler's service account and the operator you name (OPERATOR_EMAIL) may call
    it. Its ingress is "all" (an internal-only ingress would stop the operator's own laptop), so the protection is IAM.
  - The indexer is a job on a one-minute schedule: room state is up to about a minute behind the chain (the API reports the lag).
    Postgres is its only durable copy beyond the RPC's roughly 100k-block window, so: backups, point-in-time recovery, deletion
    protection and a monthly export.
  - GCS differences handled in code, settled only by the doctor against the real bucket: no object tags (the class is the custom
    time), write-once is a generation precondition (not for multipart parts), promotion drop->room moves the custom time through
    the JSON API with the service account's token.
  - Secrets are referenced as "latest": rotating one means a new Cloud Run revision.
  - Egress, requests and logs beyond the free tiers are extra. No budget alert is created here (it needs the billing account).
EOF
}

# ---- status: read-only --------------------------------------------------------------------------------------------------------
status() {
  chk() { if "$@" >/dev/null 2>&1; then say "  yes  $LABEL"; else say "  no   $LABEL"; fi; }
  say "project $PROJECT, region $REGION"
  LABEL="registry $REPO";               chk g artifacts repositories describe "$REPO" --location="$REGION"
  for sa in $SA_GATEWAY $SA_INDEXER $SA_SCHEDULER $SA_EXPORT; do
    LABEL="service account $sa";        chk g iam service-accounts describe "$(sa_email "$sa")"
  done
  LABEL="bucket $BUCKET";               chk g storage buckets describe "gs://$BUCKET"
  LABEL="bucket $EXPORT_BUCKET";        chk g storage buckets describe "gs://$EXPORT_BUCKET"
  LABEL="cloud sql $SQL_INSTANCE";      chk g sql instances describe "$SQL_INSTANCE"
  LABEL="secret liro-hmac-secret";      chk g secrets describe liro-hmac-secret
  LABEL="service liro-gateway";         chk g run services describe liro-gateway --region="$REGION"
  LABEL="service liro-gateway-ops";     chk g run services describe liro-gateway-ops --region="$REGION"
  LABEL="service liro-indexer";         chk g run services describe liro-indexer --region="$REGION"
  LABEL="job liro-indexer-job";         chk g run jobs describe liro-indexer-job --region="$REGION"
  LABEL="job liro-gateway-doctor";      chk g run jobs describe liro-gateway-doctor --region="$REGION"
  for j in liro-gateway-tick liro-indexer-run liro-db-export; do
    LABEL="scheduler $j";               chk g scheduler jobs describe "$j" --location="$REGION"
  done
}

# ---- apply ----------------------------------------------------------------------------------------------------------------------
do_apis() {
  say "[apis]"
  g services enable run.googleapis.com artifactregistry.googleapis.com cloudbuild.googleapis.com sqladmin.googleapis.com \
    secretmanager.googleapis.com storage.googleapis.com iam.googleapis.com iamcredentials.googleapis.com logging.googleapis.com cloudscheduler.googleapis.com
}

do_registry() {
  say "[registry]"
  g artifacts repositories describe "$REPO" --location="$REGION" >/dev/null 2>&1 \
    || g artifacts repositories create "$REPO" --repository-format=docker --location="$REGION" --description="Liro images"
}

do_accounts() {
  say "[accounts]"
  for sa in "$SA_GATEWAY" "$SA_INDEXER" "$SA_SCHEDULER" "$SA_EXPORT"; do
    g iam service-accounts describe "$(sa_email "$sa")" >/dev/null 2>&1 \
      || g iam service-accounts create "$sa" --display-name="Liro $sa"
  done
  # Cloud SQL client for both; the bucket and secrets are bound per service in their own steps
  for sa in "$SA_GATEWAY" "$SA_INDEXER"; do
    g projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$(sa_email "$sa")" --role=roles/cloudsql.client --condition=None >/dev/null
  done
}

do_bucket() {
  say "[bucket]"
  if ! g storage buckets describe "gs://$BUCKET" >/dev/null 2>&1; then
    g storage buckets create "gs://$BUCKET" --location="$REGION" --uniform-bucket-level-access --public-access-prevention --default-storage-class=STANDARD
  fi
  g storage buckets update "gs://$BUCKET" --no-versioning --lifecycle-file="$ROOT/deploy/gcp/lifecycle.json"
  # the gateway may read, write, delete and update objects in THIS bucket only
  g storage buckets add-iam-policy-binding "gs://$BUCKET" --member="serviceAccount:$(sa_email $SA_GATEWAY)" --role=roles/storage.objectUser >/dev/null
}

do_hmac() {
  say "[hmac]"
  if secret_exists liro-hmac-secret && secret_exists liro-hmac-access-id; then say "  exists"; return; fi
  local out
  out="$(g storage hmac create "$(sa_email $SA_GATEWAY)" --format=json)"
  ensure_secret liro-hmac-access-id "$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["metadata"]["accessId"], end="")')"
  ensure_secret liro-hmac-secret "$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["secret"], end="")')"
  allow_secret liro-hmac-access-id $SA_GATEWAY
  allow_secret liro-hmac-secret $SA_GATEWAY
  say "  a new HMAC key can take up to 60 seconds to become usable"
}

do_sql() {
  say "[sql]"
  if ! g sql instances describe "$SQL_INSTANCE" >/dev/null 2>&1; then
    g sql instances create "$SQL_INSTANCE" --database-version=POSTGRES_15 --edition=ENTERPRISE --tier=db-f1-micro \
      --region="$REGION" --availability-type=zonal --storage-type=SSD --storage-size=10 --storage-auto-increase \
      --backup --backup-start-time=03:00 --retained-backups-count=7 --enable-point-in-time-recovery \
      --deletion-protection --ssl-mode=ENCRYPTED_ONLY
  fi
  for db in liro_gateway liro_indexer; do
    g sql databases describe "$db" --instance="$SQL_INSTANCE" >/dev/null 2>&1 || g sql databases create "$db" --instance="$SQL_INSTANCE"
  done
}

sql_conn() { g sql instances describe "$SQL_INSTANCE" --format='value(connectionName)'; }

do_secrets() {
  say "[secrets]"
  local conn; conn="$(sql_conn)"
  for pair in "gateway:liro_gateway:liro-db-url-gateway:$SA_GATEWAY" "indexer:liro_indexer:liro-db-url-indexer:$SA_INDEXER"; do
    IFS=: read -r user db secret sa <<<"$pair"
    if secret_exists "$secret"; then say "  $secret: exists"; else
      local pw; pw="$(rand 40)"
      if g sql users describe "$user" --instance="$SQL_INSTANCE" >/dev/null 2>&1; then
        g sql users set-password "$user" --instance="$SQL_INSTANCE" --password="$pw" >/dev/null
      else
        g sql users create "$user" --instance="$SQL_INSTANCE" --password="$pw" >/dev/null
      fi
      ensure_secret "$secret" "postgres://${user}:${pw}@/${db}?host=/cloudsql/${conn}"
    fi
    allow_secret "$secret" "$sa"
  done
  ensure_secret liro-abuse-secret "$(rand 48)"
  allow_secret liro-abuse-secret $SA_GATEWAY
  ensure_secret liro-admin-secret "$(rand 48)"
  allow_secret liro-admin-secret $SA_GATEWAY
  ensure_secret liro-relay-webhook-secret "$(rand 48)"
  allow_secret liro-hmac-access-id $SA_GATEWAY
  allow_secret liro-hmac-secret $SA_GATEWAY
}

BASE_REF=""
resolve_base() { # the base image, pinned by digest (a metadata lookup, no pull)
  [[ -n "$BASE_REF" ]] && return
  local d
  d="$(docker buildx imagetools inspect node:24-bookworm-slim --format '{{.Manifest.Digest}}' 2>/dev/null || true)"
  [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || { say "cannot resolve the base image digest (is docker available?)"; exit 1; }
  BASE_REF="node:24-bookworm-slim@$d"
  say "  base image $BASE_REF"
}

image_ref() { echo "${REGION}-docker.pkg.dev/${PROJECT}/${REPO}/$1"; }
digest_of() { g artifacts docker images describe "$(image_ref "$1"):$2" --format='value(image_summary.digest)'; }

build_image() { # name dockerfile service
  local name="$1" file="$2" svc="$3"
  local tag; tag="git-$(git -C "$ROOT" rev-parse --short=12 HEAD)$(git -C "$ROOT" diff --quiet HEAD -- . 2>/dev/null || echo -dirty)"
  say "  building $name:$tag"
  (cd "$ROOT" && g builds submit --region="$REGION" --config=deploy/gcp/cloudbuild.yaml \
    --substitutions="_DOCKERFILE=$file,_IMAGE=$(image_ref "$name"):$tag,_BASE=$BASE_REF,_SERVICE=$svc" .)
  local d; d="$(digest_of "$name" "$tag")"
  say "  $name digest $d"
  echo "$(image_ref "$name")@$d" >"$STATE/$name.image"
}

STATE="${LIRO_GCP_STATE:-$ROOT/deploy/gcp/.state}"
do_build() {
  say "[build]"
  mkdir -p "$STATE"
  resolve_base
  build_image liro-gateway deploy/Dockerfile.gateway gateway
  build_image liro-indexer deploy/Dockerfile.service indexer
}

web_origin() { echo "${WEB_ORIGIN:-$(service_url liro-web)}"; }

common_env() {
  echo "LIRO_PROFILE=production@CHAIN_RPC_URLS=$CHAIN_RPC_URLS@CHAIN_ID=$CHAIN_ID@ROOMS_ADDRESS=$ROOMS_ADDRESS@ROOMS_CODE_HASHES=$ROOMS_CODE_HASHES@NETWORK_ID=$NETWORK_ID"
}

do_gateway() {
  say "[gateway] public, request-based, scales to zero"
  local img; img="$(cat "$STATE/liro-gateway.image")"
  local self; self="$(service_url liro-gateway)"
  # TRUSTED_PROXIES: Cloud Run's front end sets X-Forwarded-For. The peer addresses it connects from are NOT documented: after the
  # first deploy, read the real peer from the first request's log and set TRUSTED_PROXIES to exactly that range (until then the
  # per-client limits see every caller as the proxy).
  g run deploy liro-gateway --region="$REGION" --image="$img" --service-account="$(sa_email $SA_GATEWAY)" \
    --allow-unauthenticated --ingress=all --port=8080 --cpu=1 --memory=512Mi --cpu-throttling \
    --min-instances=0 --max-instances=3 --concurrency=80 --timeout=300 \
    --add-cloudsql-instances="$(sql_conn)" \
    --set-env-vars="^@^$(common_env)@HOST=0.0.0.0@PUBLIC_BASE_URL=$self@ALLOWED_ORIGINS=$(web_origin)@$(storage_env)@BACKGROUND=tick@METRICS_ADDR=127.0.0.1:9464@MAX_TOTAL_BYTES=21474836480" \
    --set-secrets="S3_ACCESS_KEY_ID=liro-hmac-access-id:latest,S3_SECRET_ACCESS_KEY=liro-hmac-secret:latest,DATABASE_URL=liro-db-url-gateway:latest,ABUSE_SECRET=liro-abuse-secret:latest"
}

# the storage and chain settings both gateway doors share
storage_env() {
  echo "STORAGE=s3@S3_FLAVOR=gcs@S3_ENDPOINT=https://storage.googleapis.com@S3_REGION=auto@S3_BUCKET=$BUCKET@S3_PATH_STYLE=true@ACCESS_POLICY=chain@QORE_REST=$QORE_REST@DATA_DIR=/tmp"
}

do_ops() {
  say "[ops] the gateway's second door: tick and takedown, IAM only (no allUsers)"
  local img; img="$(cat "$STATE/liro-gateway.image")"
  g run deploy liro-gateway-ops --region="$REGION" --image="$img" --service-account="$(sa_email $SA_GATEWAY)" \
    --no-allow-unauthenticated --ingress=all --port=8080 --cpu=1 --memory=512Mi --cpu-throttling \
    --min-instances=0 --max-instances=1 --concurrency=4 --timeout=900 \
    --command=node --args=dist/main.js,ops \
    --add-cloudsql-instances="$(sql_conn)" \
    --set-env-vars="^@^$(common_env)@HOST=0.0.0.0@PUBLIC_BASE_URL=$(service_url liro-gateway)@ALLOWED_ORIGINS=$(web_origin)@$(storage_env)@BACKGROUND=tick" \
    --set-secrets="S3_ACCESS_KEY_ID=liro-hmac-access-id:latest,S3_SECRET_ACCESS_KEY=liro-hmac-secret:latest,DATABASE_URL=liro-db-url-gateway:latest,ABUSE_SECRET=liro-abuse-secret:latest,ADMIN_SECRET=liro-admin-secret:latest"
  g run services add-iam-policy-binding liro-gateway-ops --region="$REGION" \
    --member="serviceAccount:$(sa_email $SA_SCHEDULER)" --role=roles/run.invoker >/dev/null
  if [[ -n "${OPERATOR_EMAIL:-}" ]]; then
    g run services add-iam-policy-binding liro-gateway-ops --region="$REGION" --member="user:$OPERATOR_EMAIL" --role=roles/run.invoker >/dev/null
    say "  operator $OPERATOR_EMAIL may call it:  gcloud run services proxy liro-gateway-ops --region $REGION --project $PROJECT"
  else
    say "  no OPERATOR_EMAIL: only the scheduler may call it (set OPERATOR_EMAIL to name the operator)"
  fi
}

do_indexer() {
  say "[indexer] the read API (public, scales to zero) and the catch-up job"
  local img; img="$(cat "$STATE/liro-indexer.image")"
  local env; env="$(common_env)@START_BLOCK=$START_BLOCK@KEYSTATUS_ADDRESS=$KEYSTATUS_ADDRESS@KEYSTATUS_CODE_HASHES=$KEYSTATUS_CODE_HASHES@KEYSTATUS_START_BLOCK=$KEYSTATUS_START_BLOCK@QORE_REST=$QORE_REST@DATA_DIR=/tmp"
  g run deploy liro-indexer --region="$REGION" --image="$img" --service-account="$(sa_email $SA_INDEXER)" \
    --allow-unauthenticated --ingress=all --port=8080 --cpu=1 --memory=512Mi --cpu-throttling \
    --min-instances=0 --max-instances=2 --concurrency=80 --timeout=60 \
    --add-cloudsql-instances="$(sql_conn)" \
    --set-env-vars="^@^$env@HOST=0.0.0.0@INDEXER_MODE=api" \
    --set-secrets="DATABASE_URL=liro-db-url-indexer:latest"
  local action=create
  g run jobs describe liro-indexer-job --region="$REGION" >/dev/null 2>&1 && action=update
  g run jobs "$action" liro-indexer-job --region="$REGION" --image="$img" --service-account="$(sa_email $SA_INDEXER)" \
    --cpu=1 --memory=512Mi --max-retries=0 --task-timeout=300 \
    --set-cloudsql-instances="$(sql_conn)" \
    --set-env-vars="^@^$env@HOST=127.0.0.1@INDEXER_MODE=job@JOB_SECONDS=50@METRICS_ADDR=127.0.0.1:9467" \
    --set-secrets="DATABASE_URL=liro-db-url-indexer:latest"
}

do_scheduler() {
  say "[scheduler] the gateway tick and the indexer run, every minute"
  local ops; ops="$(service_url liro-gateway-ops)"
  g run jobs add-iam-policy-binding liro-indexer-job --region="$REGION" \
    --member="serviceAccount:$(sa_email $SA_SCHEDULER)" --role=roles/run.invoker >/dev/null
  upsert_scheduler liro-gateway-tick "* * * * *" "$ops/v1/ops/tick" --oidc-service-account-email="$(sa_email $SA_SCHEDULER)" --oidc-token-audience="$ops" --attempt-deadline=300s
  upsert_scheduler liro-indexer-run "* * * * *" \
    "https://run.googleapis.com/v2/projects/$PROJECT/locations/$REGION/jobs/liro-indexer-job:run" \
    --oauth-service-account-email="$(sa_email $SA_SCHEDULER)" --attempt-deadline=60s
}

upsert_scheduler() { # name schedule url [flags]
  local name="$1" sched="$2" url="$3"; shift 3
  local action=create
  g scheduler jobs describe "$name" --location="$REGION" >/dev/null 2>&1 && action=update
  g scheduler jobs "$action" http "$name" --location="$REGION" --schedule="$sched" --time-zone=UTC --uri="$url" --http-method=POST "$@"
}

do_exports() {
  say "[exports] a monthly copy of the indexer's tables to a private bucket"
  if ! g storage buckets describe "gs://$EXPORT_BUCKET" >/dev/null 2>&1; then
    g storage buckets create "gs://$EXPORT_BUCKET" --location="$REGION" --uniform-bucket-level-access --public-access-prevention --no-versioning
  fi
  local lc; lc="$(mktemp)"
  echo '{"rule":[{"action":{"type":"Delete"},"condition":{"age":365}}]}' >"$lc"
  g storage buckets update "gs://$EXPORT_BUCKET" --lifecycle-file="$lc"; rm -f "$lc"
  # the database's own service account writes the export
  local sqlsa; sqlsa="$(g sql instances describe "$SQL_INSTANCE" --format='value(serviceAccountEmailAddress)')"
  g storage buckets add-iam-policy-binding "gs://$EXPORT_BUCKET" --member="serviceAccount:$sqlsa" --role=roles/storage.objectCreator >/dev/null
  g projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$(sa_email $SA_EXPORT)" --role=roles/cloudsql.editor --condition=None >/dev/null
  # on the 1st of each month: a plain SQL export (public chain data only) of the indexer database
  local body; body="{\"exportContext\":{\"fileType\":\"SQL\",\"uri\":\"gs://$EXPORT_BUCKET/indexer-monthly.sql.gz\",\"databases\":[\"liro_indexer\"]}}"
  upsert_scheduler liro-db-export "0 3 1 * *" "https://sqladmin.googleapis.com/v1/projects/$PROJECT/instances/$SQL_INSTANCE/export" \
    --oauth-service-account-email="$(sa_email $SA_EXPORT)" --headers="Content-Type=application/json" --message-body="$body" --attempt-deadline=180s
  say "  note: the same object name is overwritten each month (versioning is off); the 1-year rule keeps a lost month recoverable only through the backups"
}

do_doctor() {
  say "[doctor] the gateway's doctor against the real bucket (a Cloud Run job, same image, same service account)"
  local img; img="$(cat "$STATE/liro-gateway.image")"
  local action=create
  g run jobs describe liro-gateway-doctor --region="$REGION" >/dev/null 2>&1 && action=update
  g run jobs "$action" liro-gateway-doctor --region="$REGION" --image="$img" --service-account="$(sa_email $SA_GATEWAY)" \
    --command=node --args=dist/main.js,doctor --max-retries=0 --task-timeout=300 --cpu=1 --memory=512Mi \
    --set-env-vars="^@^$(common_env)@PUBLIC_BASE_URL=$(service_url liro-gateway)@ALLOWED_ORIGINS=$(web_origin)@$(storage_env)" \
    --set-secrets="S3_ACCESS_KEY_ID=liro-hmac-access-id:latest,S3_SECRET_ACCESS_KEY=liro-hmac-secret:latest"
  g run jobs execute liro-gateway-doctor --region="$REGION" --wait || true
  g logging read 'resource.type="cloud_run_job" AND resource.labels.job_name="liro-gateway-doctor"' --limit=60 --freshness=15m \
    --format='value(textPayload)' | tac
}

do_web() {
  say "[web]"
  if [[ -z "${WEB_IMAGE:-}" ]]; then say "  skipped: no WEB_IMAGE (dev-2's static web image, by digest)"; return; fi
  g run deploy liro-web --region="$REGION" --image="$WEB_IMAGE" --allow-unauthenticated --port=8080 --cpu=1 --memory=256Mi \
    --min-instances=0 --max-instances=2 --concurrency=80
}

do_cors() {
  say "[cors] allows only $(web_origin)"
  local f; f="$(mktemp)"
  cat >"$f" <<EOF
[{"origin":["$(web_origin)"],"method":["GET","PUT","HEAD"],"responseHeader":["ETag","Content-Length","Content-Range","Accept-Ranges","Content-Type"],"maxAgeSeconds":3600}]
EOF
  g storage buckets update "gs://$BUCKET" --cors-file="$f"
  rm -f "$f"
}

apply() {
  plan
  say ""
  say "apply creates the resources above in project $PROJECT and costs money."
  read -r -p "type the project name to continue: " typed
  [[ "$typed" == "$PROJECT" ]] || { say "not confirmed"; exit 1; }
  for s in "${STEPS[@]}"; do step_wanted "$s" && "do_$s"; done
  say "done. next: deploy/gcp/liro-gcp.sh status"
}

cmd="${1:-}"; shift || true
ONLY=""
while [[ $# -gt 0 ]]; do case "$1" in --only) ONLY="$2"; shift 2 ;; *) say "unknown argument $1"; exit 2 ;; esac; done
case "$cmd" in
  plan) plan ;;
  status) status ;;
  apply) apply ;;
  *) say "usage: $0 plan | status | apply [--only step,step]"; exit 2 ;;
esac
