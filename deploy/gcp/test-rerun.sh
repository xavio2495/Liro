#!/usr/bin/env bash
# Re-run safety of `liro-gcp.sh up`, against a FAKE gcloud and curl: nothing reaches any cloud (the fakes are first on PATH,
# gcloud gets an empty config directory, and the project id is made up). Exits 0 if every check passes.
# It works in a throwaway git worktree of HEAD, so the repo's working tree is never touched.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/liro-rerun-test.XXXXXX")"
WT="$TMP/wt"
trap 'git -C "$ROOT" worktree remove --force "$WT" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT
git -C "$ROOT" worktree add --detach "$WT" HEAD >/dev/null 2>&1
cp "$ROOT/deploy/gcp/liro-gcp.sh" "$WT/deploy/gcp/liro-gcp.sh"
mkdir -p "$TMP/bin" "$TMP/gcloud-config"

# ---- the fakes ----------------------------------------------------------------------------------------------------------
cat >"$TMP/bin/gcloud" <<'FAKE'
#!/usr/bin/env bash
# FAKE_503 / FAKE_ABSENT: extended regexes matched against the arguments. FAKE_SQL: the instance's current protections.
args="$*"
echo "gcloud $args" >>"$FAKE_LOG"
case "$args" in
  "auth list"*) echo someone@example.com; exit 0 ;;
  "auth print-access-token"*) echo fake-token; exit 0 ;;
  "billing projects describe"*) echo True; exit 0 ;;
  "projects describe"*) echo 123456789012; exit 0 ;;
  "builds submit"*) [[ "${FAKE_FULL:-0}" == 1 ]] && exit 0; echo "fake: stop the run here" >&2; exit 1 ;;
  "artifacts docker images describe"*) echo "sha256:$(printf 'a%.0s' {1..64})"; exit 0 ;;
  "run deploy "*) for a in "$@"; do [[ "$a" == --image=* ]] && printf '%s' "${a#--image=}" >"$FAKE_LOG.img"; done; exit 0 ;;
  "run services describe"*"--format=value(spec.template"*) cat "$FAKE_LOG.img" 2>/dev/null; exit 0 ;;
  "run services describe"*"--format=json"*) echo '{"spec":{"template":{"spec":{"containers":[{"env":[{"name":"TRUSTED_PROXIES","value":"169.254.169.0/24"}]}]}}}}'; exit 0 ;;
  "run services get-iam-policy"*) if [[ -n "${FAKE_503:-}" ]] && grep -Eq "$FAKE_503" <<<"$args"; then echo "ERROR: (gcloud.run.services.get-iam-policy) HTTPError 503: unavailable" >&2; exit 1; fi; if [[ -n "${FAKE_PUBLIC:-}" ]] && grep -Eq "$FAKE_PUBLIC" <<<"$args"; then echo '{"bindings":[{"members":["allUsers"],"role":"roles/run.invoker"}]}'; else echo '{}'; fi; exit 0 ;;
  "run jobs execute"*) exit "${FAKE_DOCTOR_RC:-0}" ;;
  "logging read"*"jsonPayload.peer)"*) echo 169.254.169.126; exit 0 ;;
  "secrets versions add"*) cat >>"$FAKE_LOG.stdin"; exit "${FAKE_VERSION_ADD_RC:-0}" ;;
esac
verb=""; case " $args " in *" describe "*) verb=describe ;; *" list "*) verb=list ;; esac
if [[ -n "${FAKE_503:-}" && -n "$verb" ]] && grep -Eq "$FAKE_503" <<<"$args"; then
  echo "ERROR: (gcloud.secrets.$verb) HTTPError 503: The service is currently unavailable. UNAVAILABLE" >&2; exit 1
fi
if [[ -n "${FAKE_ABSENT:-}" && "$verb" == describe ]] && grep -Eq "$FAKE_ABSENT" <<<"$args"; then
  # the shape gcloud really uses for a missing secret
  echo "ERROR: (gcloud.secrets.describe) NOT_FOUND: Secret [projects/1/secrets/x] not found." >&2; exit 1
fi
case "$args" in
  "sql instances describe"*"--format=value(settings."*) printf '%b\n' "${FAKE_SQL:-True\tTrue\t03:00}"; exit 0 ;;
  "sql users list"*) for u in gateway indexer; do [[ "$args" == *"--filter=name=$u "* ]] && echo "$u"; done; exit 0 ;;
  "sql instances patch"*)
    # how gcloud's confirmation behaves (core/console/console_io.py, PromptContinue, default yes): --quiet or disabled
    # prompts accept; an empty line or end of input accepts; only a typed "n" refuses
    if [[ "${FAKE_RESTART_PROMPT:-0}" == 1 ]]; then
      if [[ " $args " == *" --quiet "* || "${CLOUDSDK_CORE_DISABLE_PROMPTS:-0}" =~ ^(1|true|True)$ ]]; then echo RESTARTED >>"$FAKE_LOG"; exit 0; fi
      echo "WARNING: this patch will restart your instance. Do you want to continue (Y/n)?" >&2
      answer=""; read -r answer || true
      if [[ "$answer" =~ ^(n|no|N)$ ]]; then echo "ERROR: (gcloud.sql.instances.patch) canceled by the user." >&2; exit 1; fi
      echo RESTARTED >>"$FAKE_LOG"
    fi
    exit 0 ;;
esac
exit 0
FAKE
cat >"$TMP/bin/curl" <<'FAKE'
#!/usr/bin/env bash
echo "curl $*" >>"$FAKE_LOG"
exit 0
FAKE
chmod +x "$TMP/bin/gcloud" "$TMP/bin/curl"

cat >"$TMP/test.env" <<'ENV'
PROJECT=liro-fake-test1
REGION=europe-west1
DATABASE=cloudsql
INDEXER=on
EXPORTS=off
WEB_ORIGIN=https://app.example.test
ENV

rotate() { # service, then extra environment
  local svc="$1"; shift
  : >"$TMP/log"; : >"$TMP/log.stdin"
  RC=0
  OUT="$(cd "$WT" && env "$@" PATH="$TMP/bin:$PATH" CLOUDSDK_CONFIG="$TMP/gcloud-config" FAKE_LOG="$TMP/log" \
    LIRO_GCP_STATE="$TMP/state" timeout 60 deploy/gcp/liro-gcp.sh rotate-db-password "$svc" --config "$TMP/test.env" \
    --confirm liro-fake-test1 2>&1)" || RC=$?
  LOG="$(cat "$TMP/log")"; STDIN="$(cat "$TMP/log.stdin")"
}
run() { # extra environment as VAR=value arguments
  : >"$TMP/log"
  RC=0
  OUT="$(cd "$WT" && env "$@" PATH="$TMP/bin:$PATH" CLOUDSDK_CONFIG="$TMP/gcloud-config" FAKE_LOG="$TMP/log" \
    LIRO_GCP_STATE="$TMP/state" timeout 120 deploy/gcp/liro-gcp.sh up --config "$TMP/test.env" --confirm liro-fake-test1 2>&1)" || RC=$?
  LOG="$(cat "$TMP/log")"
}
fail=0
check() { if [[ "$2" == ok ]]; then echo "ok    $1"; else echo "FAIL  $1"; fail=1; fi; }
has() { grep -Eq -- "$1" <<<"$2" && echo ok || echo no; }
hasnt() { grep -Eq -- "$1" <<<"$2" && echo no || echo ok; }
failed() { [[ $RC != 0 ]] && echo ok || echo no; }
WRITES='^gcloud (.* )?(create|add-iam-policy-binding services|patch|delete|deploy)( |$)|^curl .*sqladmin'

# 1. a 503 on every describe: the run stops at the first one and changes nothing
run FAKE_503=' describe '
check "503 on describe: the run fails" "$(failed)"
check "503 on describe: says it could not tell" "$(has 'could not tell whether this exists' "$OUT")"
check "503 on describe: nothing created, patched, deployed or reset" "$(hasnt "$WRITES| create " "$LOG")"

# 2. a 503 on the database-URL secret only (everything else exists): the password must NOT be reset
run FAKE_503='secrets describe liro-db-url-gateway'
check "503 on the db-url secret: the run fails" "$(failed)"
check "503 on the db-url secret: no password call to the SQL API" "$(hasnt '^curl .*sqladmin' "$LOG")"
check "503 on the db-url secret: no secret written" "$(hasnt 'secrets (create|versions add)' "$LOG")"

# 3. a 503 on the HMAC secret: no second HMAC key
run FAKE_503='secrets describe liro-hmac'
check "503 on the HMAC secret: no new HMAC key" "$(hasnt 'storage hmac create' "$LOG")"
check "503 on the HMAC secret: the run fails" "$(failed)"

# 4. a 503 on the user list inside the password step: stop before the API call
run FAKE_ABSENT='secrets describe liro-db-url-gateway' FAKE_503='sql users list'
check "503 on the user list: no password call to the SQL API" "$(hasnt '^curl .*sqladmin' "$LOG")"
check "503 on the user list: the run fails" "$(failed)"

# 5. control: a real not-found still creates (user password set, secret stored)
run FAKE_ABSENT='secrets describe liro-db-url-gateway'
check "not found: the password is set through the SQL API" "$(has '^curl .*-X (POST|PUT) .*sqladmin' "$LOG")"
check "not found: the secret is stored" "$(has 'secrets create liro-db-url-gateway' "$LOG")"

# 6. everything exists and the instance already has the protections: no patch, nothing created before the build
run
check "all present: the run reaches the build" "$(has '^gcloud builds submit' "$LOG")"
check "all present: no create, no password call, no patch" "$(hasnt '(secrets|instances|accounts|buckets|repositories|databases) create|^curl .*sqladmin|sql instances patch' "$LOG")"
check "all present: says nothing was patched" "$(has 'protections already set, nothing patched' "$OUT")"

# 7. a protection is missing and gcloud would restart: the run fails instead of accepting
run FAKE_SQL='True\t\t03:00' FAKE_RESTART_PROMPT=1
check "restart prompt: a patch was attempted" "$(has 'sql instances patch' "$LOG")"
check "restart prompt: not restarted" "$(hasnt '^RESTARTED' "$LOG")"
check "restart prompt: the run fails before the build" "$([[ $RC != 0 ]] && hasnt '^gcloud builds submit' "$LOG" || echo no)"
check "restart prompt: no --quiet on the patch" "$(hasnt 'sql instances patch.*--quiet' "$LOG")"

# 8. the same with prompts disabled in the caller's environment (they are forced back on for this one command)
run FAKE_SQL='False\tTrue\t03:00' FAKE_RESTART_PROMPT=1 CLOUDSDK_CORE_DISABLE_PROMPTS=1
check "prompts disabled by the caller: still not restarted" "$(hasnt '^RESTARTED' "$LOG")"
check "prompts disabled by the caller: the run fails" "$(failed)"

# 9. a protection is missing and gcloud asks nothing: patched, run goes on
run FAKE_SQL='False\tTrue\t03:00'
check "patch without a prompt: applied and the run reaches the build" "$([[ "$(has 'sql instances patch' "$LOG")" == ok ]] && has '^gcloud builds submit' "$LOG" || echo no)"

# 10. rotating a database password: set through the API, stored as a new secret version on standard input
for svc in gateway indexer; do
  rotate "$svc"
  check "rotate $svc: succeeds" "$([[ $RC == 0 ]] && echo ok || echo no)"
  check "rotate $svc: updates the existing user through the API" "$(has "^curl .*-X PUT .*sqladmin.*users\?name=$svc" "$LOG")"
  check "rotate $svc: adds a version to its own secret" "$(has "secrets versions add liro-db-url-$svc --data-file=-" "$LOG")"
  check "rotate $svc: the secret holds the socket URL of that user and database" "$(has "^postgres://$svc:[0-9a-f]{40}@/liro_$svc\?host=/cloudsql/liro-fake-test1:europe-west1:liro-pg$" "$STDIN")"
  pw="$(sed -E 's#^postgres://[a-z]+:([0-9a-f]+)@.*#\1#' <<<"$STDIN")"
  check "rotate $svc: the password is on no command line and in no output" "$([[ ${#pw} == 40 ]] && ! grep -q "$pw" <<<"$LOG$OUT" && echo ok || echo no)"
done
rotate gateway FAKE_503='sql instances describe|secrets describe|sql users list'
check "rotate with a cloud that does not answer: no password is changed" "$([[ $RC != 0 ]] && hasnt '^curl .*sqladmin|versions add' "$LOG" || echo no)"
rotate gateway FAKE_VERSION_ADD_RC=1
check "rotate when the secret cannot be written: fails and says to run again" "$([[ $RC != 0 ]] && has 'Run this command again' "$OUT" || echo no)"
rotate relay
check "rotate an unknown service: refused, nothing called" "$([[ $RC != 0 ]] && hasnt 'curl|versions add' "$LOG" || echo no)"

# 11. a re-run over a live deployment: public services keep serving the old revision until the doctor has passed
PUB='get-iam-policy (liro-gateway|liro-indexer) '
line() { grep -nE -- "$1" <<<"$LOG" | head -1 | cut -d: -f1; }
run FAKE_FULL=1 FAKE_PUBLIC="$PUB"
check "re-run, public: the run finishes" "$([[ $RC == 0 ]] && echo ok || echo no)"
check "re-run, public: gateway and read API get the new revision with no traffic" "$([[ "$(grep -cE '^gcloud run deploy (liro-gateway|liro-indexer) .*--no-traffic' <<<"$LOG")" == 2 ]] && echo ok || echo no)"
check "re-run, public: neither is made private" "$(hasnt '^gcloud run deploy (liro-gateway|liro-indexer) .*--no-allow-unauthenticated' "$LOG")"
check "re-run, public: the ops door stays private" "$(has '^gcloud run deploy liro-gateway-ops .*--no-allow-unauthenticated' "$LOG")"
check "re-run, public: traffic moves for both, only after the doctor ran" "$(d="$(line '^gcloud run jobs execute liro-doctor')"; a="$(line '^gcloud run services update-traffic liro-gateway .*--to-latest')"; b="$(line '^gcloud run services update-traffic liro-indexer .*--to-latest')"; [[ -n "$d" && -n "$a" && -n "$b" && $a -gt $d && $b -gt $d ]] && echo ok || echo no)"
check "re-run, public: nothing to learn about the proxy range, no second gateway deploy" "$([[ "$(grep -cE '^gcloud run deploy liro-gateway ' <<<"$LOG")" == 1 ]] && has 'nothing to learn' "$OUT" || echo no)"
run FAKE_FULL=1 FAKE_PUBLIC="$PUB" FAKE_DOCTOR_RC=1
check "re-run, doctor fails: no traffic moves and nothing is made private" "$([[ $RC != 0 ]] && hasnt 'update-traffic|^gcloud run deploy (liro-gateway|liro-indexer) .*--no-allow-unauthenticated' "$LOG" || echo no)"
run FAKE_FULL=1
check "first publish: deployed private, no traffic flag, opened only after the doctor" "$(d="$(line '^gcloud run jobs execute liro-doctor')"; p="$(line 'add-iam-policy-binding liro-gateway .*allUsers')"; [[ $RC == 0 && -n "$d" && -n "$p" && $p -gt $d ]] && hasnt '--no-traffic' "$LOG" || echo no)"
check "publish of a service that is not public yet: traffic goes to the checked revision before it is opened" "$(for s in liro-gateway liro-indexer; do u="$(line "^gcloud run services update-traffic $s .*--to-latest")"; p="$(line "add-iam-policy-binding $s .*allUsers")"; d="$(line '^gcloud run jobs execute liro-doctor')"; [[ -n "$u" && -n "$p" && $u -gt $d && $p -gt $u ]] || echo bad; done | grep -q bad && echo no || echo ok)"
run FAKE_FULL=1 FAKE_PUBLIC="$PUB" FAKE_503='run services get-iam-policy'
check "who may call it cannot be read: stops before deploying the gateway" "$([[ $RC != 0 ]] && hasnt '^gcloud run deploy liro-gateway ' "$LOG" || echo no)"

[[ $fail == 0 ]] && echo "all checks passed" || { echo "some checks FAILED"; exit 1; }
