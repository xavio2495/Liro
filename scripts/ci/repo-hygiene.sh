#!/usr/bin/env bash
# Repository hygiene gate (CON-CI-6, SEC-19). Fails on anything that must never be committed:
#   - tracked Markdown other than the allow-listed final documents
#   - code or config that points at planning documents or names them
#   - env files other than .env.example, private-key blocks, mnemonic assignments
#   - a .gitignore that no longer covers env files
#   - a missing or non-MIT licence
# Usage: scripts/ci/repo-hygiene.sh      (run from anywhere inside the repository)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

# Markdown allowed in the tree (README goes in with `git add -f` at the final commits). SECURITY.md is not allowed
# until the project rule is changed on purpose: add it here in the same commit that changes the rule.
ALLOWED_MD_RE='^(README\.md|AI_USAGE\.md)$'
fail=0
bad() { echo "hygiene: $*" >&2; fail=1; }

# 1. tracked Markdown
while IFS= read -r f; do
  [[ "$f" =~ $ALLOWED_MD_RE ]] || bad "tracked Markdown file: $f"
done < <(git ls-files -- '*.md' '*.mdx' '*.markdown')

# 2. references to planning documents (comments, strings, configs). Ignore patterns are not references, and neither are the
# scripts whose job is the committed README or the rule itself.
SKIP_REF_RE='^(pnpm-lock\.yaml|README\.md|\.gitignore|\.gcloudignore|biome\.json|scripts/ci/repo-hygiene\.sh|scripts/ci/commit-lint\.sh|scripts/gen-readme-limits\.mjs|\.github/workflows/.*|\.gitleaks\.toml)$'
while IFS= read -r f; do
  [[ "$f" =~ $SKIP_REF_RE ]] && continue
  [[ -f "$f" ]] || continue
  if grep -InE 'claude-docs|[A-Za-z0-9_-]+\.md\b' -- "$f" >/tmp/hygiene-ref.$$ 2>/dev/null; then
    while IFS= read -r line; do bad "reference to a planning/markdown file in $f:$line"; done < <(head -3 /tmp/hygiene-ref.$$)
  fi
done < <(git ls-files)
rm -f /tmp/hygiene-ref.$$

# 3. secrets
while IFS= read -r f; do
  # the example files only, each by its exact name: placeholders and public values, never a real setting
  case "$f" in .env.example | deploy/.env.example | deploy/.env.services.example) ;; *) bad "tracked env file: $f" ;; esac
done < <(git ls-files | grep -E '(^|/)\.env(\..*)?$' || true)
if git grep -InE -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' -- . ':!scripts/ci/repo-hygiene.sh' ':!.gitleaks.toml' >/tmp/hygiene-key.$$ 2>/dev/null; then
  bad "private key block committed: $(head -1 /tmp/hygiene-key.$$ | cut -d: -f1-2)"
fi
rm -f /tmp/hygiene-key.$$
if git grep -InE 'QORE_MNEMONIC=["'\'']?[a-z]{3,8}( [a-z]{3,8}){11,}' -- . ':!scripts/ci/repo-hygiene.sh' >/tmp/hygiene-m.$$ 2>/dev/null; then
  bad "a mnemonic is assigned in a tracked file: $(head -1 /tmp/hygiene-m.$$ | cut -d: -f1-2)"
fi
rm -f /tmp/hygiene-m.$$

# 4. .gitignore covers env files (and still allows the example)
grep -qxF '.env' .gitignore || bad ".gitignore does not ignore .env"
grep -qxF '.env.*' .gitignore || bad ".gitignore does not ignore .env.*"
grep -qxF '!.env.example' .gitignore || bad ".gitignore does not un-ignore .env.example"

# 5. licence
[[ -f LICENSE ]] && head -1 LICENSE | grep -q '^MIT License' || bad "LICENSE is missing or not MIT"
for p in package.json packages/*/package.json services/*/package.json web/package.json; do
  [[ -f "$p" ]] || continue
  lic="$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1])).get("license",""))' "$p")"
  [[ "$lic" == "MIT" ]] || bad "$p has license \"$lic\", expected MIT"
done

if [[ $fail -ne 0 ]]; then exit 1; fi
echo "hygiene: ok"
