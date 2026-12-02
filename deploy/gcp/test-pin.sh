#!/usr/bin/env bash
# Dry-run checks of how `liro-gcp.sh up` pins what it builds. Calls nothing in the cloud (every gcloud call is a dry run).
#   deploy/gcp/test-pin.sh          exits 0 if every check passes, 1 otherwise
# It works in a throwaway git worktree of HEAD, so the working tree of the repo is never touched.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WT="$(mktemp -d "${TMPDIR:-/tmp}/liro-pin-test.XXXXXX")"
STATE="$(mktemp -d "${TMPDIR:-/tmp}/liro-pin-state.XXXXXX")"
trap 'git -C "$ROOT" worktree remove --force "$WT" >/dev/null 2>&1 || true; rm -rf "$WT" "$STATE"' EXIT
git -C "$ROOT" worktree add --detach "$WT" HEAD >/dev/null 2>&1
# the worktree holds the committed script; use the one under test if it differs
cp "$ROOT/deploy/gcp/liro-gcp.sh" "$WT/deploy/gcp/liro-gcp.sh"
cp "$ROOT/deploy/gcp/liro-testnet.env" "$WT/deploy/gcp/liro-testnet.env"
cd "$WT"
export LIRO_GCP_STATE="$STATE"
GCP=deploy/gcp/liro-gcp.sh
up() { timeout 120 "$GCP" up --config deploy/gcp/liro-testnet.env --dry-run --yes --confirm liro-testnet-2026 "$@" 2>&1 || true; }
fail=0
check() { # name, condition result
  if [[ "$2" == ok ]]; then echo "ok    $1"; else echo "FAIL  $1"; fail=1; fi
}
has() { grep -q -- "$1" <<<"$2" && echo ok || echo no; }
hasnt() { grep -q -- "$1" <<<"$2" && echo no || echo ok; }

HASH="$($GCP gate-hash)"
COMMIT="$(git rev-parse HEAD)"

out="$(up)"
check "clean tree, no --commit: pins HEAD" "$(has "source pinned: commit $COMMIT" "$out")"
check "clean tree: the build step runs" "$(has "image tag git-${COMMIT:0:12}" "$out")"

out="$(up --commit "$COMMIT" --source-hash "$HASH")"
check "explicit commit and the cleared hash: pinned" "$(has "source pinned: commit $COMMIT, source hash $HASH" "$out")"

out="$(up --commit "$COMMIT" --source-hash deadbeef)"
check "a different hash than cleared: refused before anything is made" "$(has "refused: the source at" "$out")"
check "refusal stops the run (no gcloud call printed)" "$(hasnt '^+ gcloud' "$out")"

# a changed file and an untracked file in a built path
echo "// local edit" >>services/gateway/src/main.ts
echo "stray" >services/gateway/stray-untracked.txt
out="$(up)"
check "dirty tree, no --commit: refused" "$(has "refused: files that go into the image are changed or untracked" "$out")"
check "dirty tree, no --commit: names the files" "$(has "stray-untracked.txt" "$out")"
check "dirty tree, no --commit: nothing created" "$(hasnt '^+ gcloud' "$out")"

out="$(up --commit "$COMMIT" --source-hash "$HASH")"
check "dirty tree, explicit commit: only a note" "$(has "note: not included in the image" "$out")"
check "dirty tree, explicit commit: still pinned" "$(has "source pinned: commit $COMMIT" "$out")"
check "dirty tree, explicit commit: the build step runs" "$(has "image tag git-${COMMIT:0:12}" "$out")"
check "the edit and the stray file are NOT in the archive" "$(
  t="$(mktemp -d)"; git archive "$COMMIT" -- services/gateway | tar -x -C "$t"
  if [[ ! -e "$t/services/gateway/stray-untracked.txt" ]] && ! grep -q "local edit" "$t/services/gateway/src/main.ts"; then echo ok; else echo no; fi
  rm -rf "$t")"

if "$GCP" gate-hash >/dev/null 2>&1; then check "gate-hash keeps refusing a dirty tree" no; else check "gate-hash keeps refusing a dirty tree" ok; fi

[[ $fail == 0 ]] && echo "all checks passed" || { echo "some checks FAILED"; exit 1; }
