#!/usr/bin/env bash
# Commit rules (REPO_RULES, CON-CI-2): for every commit in <base>..<head>
#   - it carries a signature (the header is checked here; whether the key is trusted is GitHub's "verified" badge)
#   - the subject is one line of at most 120 characters, followed by a blank line if there is a body
#   - the body, if any, is 1 to 3 bullet lines starting with "- "
#   - no trailers (Co-Authored-By, Signed-off-by, ...) and no attribution lines
#   - the message does not mention Markdown files or planning folders
#   - author and committer email are the same, non-empty address
# Usage: scripts/ci/commit-lint.sh <base> <head>     (a range with no commits passes)
set -euo pipefail
base="${1:?base}"; head="${2:?head}"
if [[ "$base" =~ ^0+$ ]]; then base="$(git rev-list --max-parents=0 "$head" | tail -1)"; range="$head"; else range="$base..$head"; fi
fail=0
bad() { echo "commit-lint: $1: $2" >&2; fail=1; }
count=0
for c in $(git rev-list --reverse "$range"); do
  count=$((count + 1)); short="${c:0:9}"
  git cat-file commit "$c" | sed '/^$/q' | grep -q '^gpgsig' || bad "$short" "not signed (no gpgsig header)"
  msg="$(git log -1 --format=%B "$c")"
  subject="$(printf '%s\n' "$msg" | sed -n 1p)"
  rest="$(printf '%s\n' "$msg" | sed '1d' | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}')"
  [[ -n "$subject" ]] || bad "$short" "empty subject"
  (( ${#subject} <= 120 )) || bad "$short" "subject is ${#subject} characters (max 120)"
  if [[ -n "$rest" ]]; then
    [[ -z "$(printf '%s\n' "$msg" | sed -n 2p)" ]] || bad "$short" "no blank line after the subject"
    bullets="$(printf '%s\n' "$rest" | sed '/^$/d')"
    n="$(printf '%s\n' "$bullets" | wc -l)"
    (( n <= 3 )) || bad "$short" "body has $n lines (max 3 bullets)"
    while IFS= read -r line; do [[ "$line" == "- "* ]] || bad "$short" "body line is not a bullet: ${line:0:50}"; done <<<"$bullets"
  fi
  if printf '%s\n' "$msg" | grep -qiE '^(co-authored-by|signed-off-by|reviewed-by|acked-by|generated with|🤖)'; then bad "$short" "trailer or attribution line"; fi
  if printf '%s\n' "$msg" | grep -qiE 'claude-docs|\.md\b|anthropic'; then bad "$short" "message mentions a markdown file, planning folder or tool vendor"; fi
  ae="$(git log -1 --format=%ae "$c")"; ce="$(git log -1 --format=%ce "$c")"
  [[ -n "$ae" && "$ae" == "$ce" ]] || bad "$short" "author and committer email differ or are empty"
done
if [[ $fail -ne 0 ]]; then exit 1; fi
echo "commit-lint: $count commit(s) ok"
