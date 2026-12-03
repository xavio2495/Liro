#!/usr/bin/env bash
# Does the real gcloud accept every command the deploy script can issue? A flag gcloud does not know stopped a live run at its
# last step, which no fake can notice. Every command of dry runs of up (fresh, and with everything already there), exports,
# down and rotate-db-password is handed to the installed gcloud with NO credentials, no metadata server and a dead proxy, so it
# can do nothing: arguments it rejects fail here; arguments it accepts get as far as "no active account".
#   deploy/gcp/test-gcloud-args.sh        exit 0 = all accepted; 2 = no gcloud installed
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
command -v gcloud >/dev/null 2>&1 || { echo "gcloud is not installed: nothing checked" >&2; exit 2; }
TMP="$(mktemp -d "${TMPDIR:-/tmp}/liro-args-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/config" "$TMP/cwd/deploy/gcp"
cp "$ROOT/deploy/gcp/cloudbuild.yaml" "$TMP/cwd/deploy/gcp/" # `builds submit` runs from the extracted source
printf 'PROJECT=liro-fake-test1\nREGION=europe-west1\nDATABASE=cloudsql\nINDEXER=on\nEXPORTS=on\nWEB_ORIGIN=https://app.example.test\n' >"$TMP/e.env"
: >"$TMP/argv"
collect() { # exists(0|1) command...
  local exists="$1"; shift
  local extra=()
  [[ "$1" == up ]] && extra=(--commit HEAD)
  LIRO_ARGV_LOG="$TMP/argv" LIRO_DRY_EXISTS="$exists" LIRO_GCP_STATE="$TMP/state-$exists" CLOUDSDK_CONFIG="$TMP/config" \
    timeout 120 "$ROOT/deploy/gcp/liro-gcp.sh" "$@" --config "$TMP/e.env" --dry-run --yes --confirm liro-fake-test1 "${extra[@]}" \
    >"$TMP/run.log" 2>&1 || { echo "FAIL  dry run of '$*' (everything exists: $exists) did not finish:"; tail -8 "$TMP/run.log"; exit 1; }
  echo "ok    dry run of '$*' (everything exists: $exists) finishes"
}
collect 0 up
collect 1 up
collect 0 exports
collect 1 exports
collect 1 down
collect 0 rotate-db-password gateway

cat >"$TMP/check.py" <<'PY'
import os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
tmp = sys.argv[1]
dummy = os.path.join(tmp, "dummy.json")
open(dummy, "w").write('{"rule":[]}')
cmds, cur = [], []
for a in open(os.path.join(tmp, "argv"), "rb").read().split(b"\0")[:-1]:
    if a == b"\x1e":
        cmds.append(tuple(cur)); cur = []
        continue
    s = a.decode()
    # files the script writes just before the call are gone by now: any readable file does for the parser
    s = re.sub(r"^(--(?:cors|lifecycle)-file=).*", lambda m: m.group(1) + dummy, s)
    cur.append(s)
unique = sorted(set(cmds))
env = {**os.environ, "CLOUDSDK_CONFIG": os.path.join(tmp, "config"), "CLOUDSDK_CORE_CHECK_GCE_METADATA": "false",
       "CLOUDSDK_CORE_DISABLE_PROMPTS": "1", "CLOUDSDK_PROXY_TYPE": "http", "CLOUDSDK_PROXY_ADDRESS": "127.0.0.1",
       "CLOUDSDK_PROXY_PORT": "9", "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE": "", "GOOGLE_APPLICATION_CREDENTIALS": ""}
accepted = re.compile(r"do not currently have an active account|There was a problem refreshing|could not be refreshed|credentials|Unable to find the server|ProxyError|Cannot connect to proxy|Network (problem|is unreachable)|Connection refused", re.I)
def check(c):
    r = subprocess.run(["gcloud", *c], env=env, cwd=os.path.join(tmp, "cwd"), capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    err = r.stderr
    bad = re.search(r"unrecognized arguments|Invalid choice|argument [^:]+: |must be specified|Exactly one of|At most one of|expected one argument|Invalid value", err)
    ok = bad is None and (r.returncode == 0 or accepted.search(err) is not None)
    first = next((l for l in err.splitlines() if l.startswith("ERROR")), err.strip().splitlines()[0] if err.strip() else "")
    return c, ok, first
failed = 0
# the check checks itself: the flag that stopped a live run must be rejected
canary = ("storage", "buckets", "create", "gs://liro-fake-test1-x", "--location=europe-west1", "--no-versioning", "--project", "liro-fake-test1")
if check(canary)[1]:
    failed += 1
    print("FAIL  the check accepted a flag gcloud does not have: it proves nothing")
with ThreadPoolExecutor(max_workers=3) as pool:
    for c, ok, first in pool.map(check, unique):
        if not ok:
            failed += 1
            print(f"FAIL  gcloud {' '.join(c)[:150]}\n      {first[:220]}")
groups = sorted({" ".join(w for w in c[:4] if not w.startswith("-") and "/" not in w and not w.startswith("liro")) for c in unique})
print(f"checked {len(unique)} distinct commands of {len(groups)} kinds; {failed} rejected")
sys.exit(1 if failed or len(unique) < 30 else 0)
PY
python3 "$TMP/check.py" "$TMP"
