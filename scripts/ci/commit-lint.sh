#!/usr/bin/env bash
# Commit rules (REPO_RULES, CON-CI-2): for every commit in <base>..<head>
#   - it carries a signature (the header is checked here; whether the key is trusted is GitHub's "verified" badge)
#   - the subject is one line of at most 120 characters, followed by a blank line if there is a body
#   - the body, if any, is 1 to 3 bullet lines starting with "- "
#   - no trailers (Co-Authored-By, Signed-off-by, ...) and no attribution lines
#   - the message does not mention Markdown files or planning folders
#   - author and committer email are the same, non-empty address
# Usage: scripts/ci/commit-lint.sh <base> <head>     (a range with no commits passes)
#        scripts/ci/commit-lint.sh --message <file>   (the message rules only; the local commit-msg hook calls this)
set -euo pipefail
fail=0
bad() { echo "commit-lint: $1: $2" >&2; fail=1; }
# the rules a message alone can be judged by (used for every commit in a range, and by the commit-msg hook before a commit exists)
check_message() { # label, message
  local label="$1" msg="$2" subject rest bullets n line
  subject="$(printf '%s\n' "$msg" | sed -n 1p)"
  rest="$(printf '%s\n' "$msg" | sed '1d' | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}')"
  [[ -n "$subject" ]] || bad "$label" "empty subject"
  (( ${#subject} <= 120 )) || bad "$label" "subject is ${#subject} characters (max 120)"
  if [[ -n "$rest" ]]; then
    [[ -z "$(printf '%s\n' "$msg" | sed -n 2p)" ]] || bad "$label" "no blank line after the subject"
    bullets="$(printf '%s\n' "$rest" | sed '/^$/d')"
    n="$(printf '%s\n' "$bullets" | wc -l)"
    (( n <= 3 )) || bad "$label" "body has $n lines (max 3 bullets)"
    while IFS= read -r line; do [[ "$line" == "- "* ]] || bad "$label" "body line is not a bullet: ${line:0:50}"; done <<<"$bullets"
  fi
  if printf '%s\n' "$msg" | grep -qiE '^(co-authored-by|signed-off-by|reviewed-by|acked-by|generated with|🤖)'; then bad "$label" "trailer or attribution line"; fi
  if printf '%s\n' "$msg" | grep -qiE 'claude-docs|\.md\b|anthropic'; then bad "$label" "message mentions a markdown file, planning folder or tool vendor"; fi
}

if [[ "${1:-}" == "--message" ]]; then
  # a message file, before the commit exists: comment lines are dropped as git drops them
  check_message "this message" "$(git stripspace --strip-comments <"${2:?message file}")"
  exit "$fail"
fi

base="${1:?base}"; head="${2:?head}"
if [[ "$base" =~ ^0+$ ]]; then base="$(git rev-list --max-parents=0 "$head" | tail -1)"; range="$head"; else range="$base..$head"; fi
count=0
for c in $(git rev-list --reverse "$range"); do
  count=$((count + 1)); short="${c:0:9}"
  git cat-file commit "$c" | sed '/^$/q' | grep -q '^gpgsig' || bad "$short" "not signed (no gpgsig header)"
  check_message "$short" "$(git log -1 --format=%B "$c")"
  ae="$(git log -1 --format=%ae "$c")"; ce="$(git log -1 --format=%ce "$c")"
  [[ -n "$ae" && "$ae" == "$ce" ]] || bad "$short" "author and committer email differ or are empty"
done
if [[ $fail -ne 0 ]]; then exit 1; fi
echo "commit-lint: $count commit(s) ok"
