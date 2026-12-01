#!/usr/bin/env bash
# Liro live demo on QoreChain testnet (diana). Walks one document through the whole story:
#   seal -> register -> grant -> a member reads it -> an outsider is refused
#   -> ROTATION (bob removed) -> bob refused, bob's grant dead, the old envelope no longer anchored.
#
# Usage:  scripts/live-demo.sh <fresh-label> [--broadcast]
#   <fresh-label>  a NEW name per run (^[a-z0-9][a-z0-9._-]{0,63}$), e.g. rehearsal-1, then take-1. It becomes the docId and
#                  the work dir, so use a different label for the rehearsal and for the live take; a label is never reused.
#   --broadcast    send the transactions. Without it nothing is sent: seal runs locally (files under /tmp),
#                  and the chain steps are dry-runs.
# Environment: NO_PAUSE=1 skips the "press enter" pauses.
# Needs: node, jq, a built signer (pnpm build), the persona env files in packages/signer/, and .env at the repo root.
# The signer only sends from the four demo personas (owner, alice, bob, outsider) or accounts made by init-persona:
# a --broadcast from any other mnemonic is refused (NOT_A_PERSONA), so a wrong env file cannot spend a stranger's funds.
# Plaintext is only ever written under /tmp/liro-live-<label>/. Testnet only.
set -u -o pipefail

LABEL="${1:-}"
MODE="${2:-}"
if [[ ! "$LABEL" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]] || [[ -n "$MODE" && "$MODE" != "--broadcast" ]] || (($# > 2)); then
  echo "usage: scripts/live-demo.sh <fresh-label> [--broadcast]" >&2
  echo "  label: ^[a-z0-9][a-z0-9._-]{0,63}\$, new for every run (use one label to rehearse, another for the live take)" >&2
  exit 2
fi
LIVE=0
[[ "$MODE" == "--broadcast" ]] && LIVE=1

cd "$(dirname "$0")/.." || { echo "cannot enter the repo root" >&2; exit 2; }
CLI=packages/signer/dist/cli.js
[[ -f "$CLI" ]] || { echo "build the signer first: pnpm --filter @liro/signer build" >&2; exit 2; }
[[ -f .env ]] || { echo ".env is missing: cp .env.example .env" >&2; exit 2; }
command -v jq > /dev/null || { echo "jq is required" >&2; exit 2; }
for p in owner alice bob outsider; do
  [[ -f "packages/signer/.env.$p" ]] || {
    echo "missing packages/signer/.env.$p: this script signs as the four demo personas, whose mnemonics are not in the repo." >&2
    echo "Without them, reproduce with: pnpm run demo, liro-signer verify-card cards/<p>.card.json, liro-signer status --address <qor1>, liro-signer check-access." >&2
    exit 2
  }
done

OWNER=qor15n3jjkmpc86q79cc6xwwxl5xuh9xmqswzvwvwt
ALICE=qor1lgwn74jvwlqymec04gk2myzqmyl989fz84zx94
BOB=qor1z87d39cs9eqqh5mkrgw9y0g2a4tcudjx69f5fk
OUTSIDER=qor16w5p2cngfumcra2d7yrgzc6960l5ewrz47z3jl

# A fresh, private work dir: refuse one that already exists (a reused label, a leftover, or a symlink planted in /tmp).
W="/tmp/liro-live-$LABEL"
mkdir -m 700 "$W" || { echo "$W already exists or cannot be created: use a new label" >&2; exit 2; }

b() { printf '\033[1m%s\033[0m\n' "$*"; }
dim() { printf '\033[2m%s\033[0m\n' "$*"; }
ok() { printf '\033[32m✔ %s\033[0m\n' "$*"; }
bad() { printf '\033[31m✘ %s\033[0m\n' "$*" >&2; }
die() { bad "$*"; exit 1; }

pause() {
  if [[ -t 0 && -z "${NO_PAUSE:-}" ]]; then read -r -p "  ↵ " _; fi
  echo
}
step() { b "$1"; dim "  $2"; }

# liro <persona> <command...>  (stdout = JSON; stderr passes through)
liro() {
  local p="$1"
  shift
  node --env-file="packages/signer/.env.$p" --env-file=.env "$CLI" "$@"
}

# expect_refused <CODE> <persona> <command...>: the command MUST fail with CODE.
expect_refused() {
  local code="$1" out
  shift
  if out=$(liro "$@" 2>&1 >/dev/null); then
    die "expected refusal $code but the command succeeded"
  fi
  if grep -qE "^liro-signer: ${code}:" <<<"$out"; then
    ok "refused: $(grep -m1 -E "^liro-signer: ${code}:" <<<"$out" | sed 's/^liro-signer: //' | cut -c1-150)"
  else
    die "expected $code, got: $(head -1 <<<"$out")"
  fi
}

# send_tx <persona> <command...>: dry-run by default, live with --broadcast. Prints one short line.
send_tx() {
  local p="$1" out
  shift
  if ((LIVE)); then
    out=$(liro "$p" "$@" --broadcast) || die "$* failed"
    local line hash
    line=$(jq -r '"tx \(.txHash)  block \(.block)  gas \(.gasUsed)  \([.events[]]|unique|join(","))"' <<<"$out") || die "unreadable result from $*"
    hash=$(jq -er .txHash <<<"$out") || die "no txHash in the result of $*"
    ok "$line"
    printf '%s\n' "$hash" >> "$W/txs.txt" || die "cannot write $W/txs.txt"
  else
    out=$(liro "$p" "$@") || die "$* dry-run failed"
    local why gas fits
    why=$(jq -r '.wouldRevert // empty' <<<"$out") || die "unreadable dry-run result from $*"
    if [[ -n "$why" ]]; then
      dim "  dry-run: would revert now ($why), expected before the earlier steps are sent"
    else
      gas=$(jq -er .gasLimit <<<"$out") && fits=$(jq -er .window.ok <<<"$out") || die "unreadable dry-run result from $*"
      dim "  dry-run: ok, ~$gas gas, window fits: $fits"
    fi
  fi
}

# access <persona> <qor1> <expect true|false>
access() {
  local got
  got=$(liro owner check-access --doc "$DOC" --who "$2" | jq -r .hasAccess) || die "check-access failed"
  if [[ "$got" == "$3" ]]; then ok "contract says $1 hasAccess = $got"; else die "$1 hasAccess = $got, expected $3"; fi
}

# The addresses hard-coded below are what the story prints and grants to: make sure each persona file really is that account.
check_persona() {
  local got
  got=$(liro "$1" address | jq -er .address) || die "cannot read the address of persona $1"
  [[ "$got" == "$2" ]] || die "persona $1 is $got, expected $2: wrong env file?"
}
check_persona owner "$OWNER"
check_persona alice "$ALICE"
check_persona bob "$BOB"
check_persona outsider "$OUTSIDER"

# ---------------------------------------------------------------------------------------------
b "LIRO live demo: doc '$LABEL'  ($([[ $LIVE == 1 ]] && echo LIVE on testnet diana || echo dry-run, nothing is sent))"
CONTRACT=$(grep '^LIRO_DATAROOM_ADDRESS=' .env | cut -d= -f2)
dim "  contract $CONTRACT   plaintext and files: $W"
printf 'Liro demo document "%s"\nPublic test content, written %s.\n' "$LABEL" "$(date -u +%FT%TZ)" > "$W/doc.txt" || die "cannot write $W/doc.txt"

if ((LIVE)); then
  # Budget: the owner sends 4 txs, alice 1. Windows are scoped to the contract and can expire.
  for spec in "owner 4" "alice 1"; do
    set -- $spec
    w=$(liro "$1" window-status) || die "cannot read $1's window"
    live=$(jq -r .live <<<"$w")
    txs=$(jq -r .remainingTxs <<<"$w")
    blocks=$(jq -r .remainingBlocks <<<"$w")
    if [[ "$live" != "true" || "$txs" -lt "$2" || "$blocks" -lt 300 ]]; then
      die "$1's EVM window is not enough (live=$live, txs=$txs, blocks=$blocks). Reopen: node --env-file=packages/signer/.env.$1 $CLI open-window --blocks 17280 --max-txs 30 --max-value-uqor 1600000 --targets $CONTRACT --broadcast"
    fi
  done
  ok "windows have room (owner and alice)"
fi
pause

# 1 ------------------------------------------------------------------------------------------
step "1. Seal to owner + alice + bob" "One encryption of the body; the key is wrapped per recipient with ML-KEM-1024 + X25519, and the manifest is signed with ML-DSA-87. Nothing is sent."
S0=$(liro owner seal "$W/doc.txt" --doc "$LABEL" --to "$OWNER,$ALICE,$BOB" --epoch 0 --cards cards --out "$W/e0") || die "seal failed"
echo "$S0" > "$W/seal0.json"
DOC=$(jq -r .docId <<<"$S0")
ok "sealed: members $(jq -r '.members|length' <<<"$S0"), docId ${DOC:0:18}…, uri $(jq -r .uri <<<"$S0" | cut -c1-30)…"
pause

# 2 ------------------------------------------------------------------------------------------
step "2. Register the document on chain" "Only a hash, the uri, the member-set digest and the epoch go on chain. The chain records who uploaded it."
send_tx owner register-doc --seal "$W/seal0.json"
pause

# 3 ------------------------------------------------------------------------------------------
step "3. Grant access" "One grant per member, tied to epoch 0. The grant is the audit trail, not the lock: the lock is the encryption."
send_tx owner grant --doc "$DOC" --to "$OWNER,$ALICE,$BOB" --expiry 0
pause

if ((LIVE)); then
  # 4 ----------------------------------------------------------------------------------------
  step "4. Alice opens it and logs her access" "open reads the uploader, manifest hash and epoch from the contract, never from the envelope."
  O=$(liro alice open "$W/e0/doc-${DOC:2:16}-epoch0.envelope" --doc "$DOC" --out "$W/alice.txt") || die "alice could not open"
  cmp -s "$W/alice.txt" "$W/doc.txt" && ok "alice decrypted it: plaintext identical (epoch $(jq -r .epoch <<<"$O"), grant live: $(jq -r .grantLive <<<"$O"))" || die "plaintext differs"
  send_tx alice record-access --doc "$DOC"
  pause

  # 5 ----------------------------------------------------------------------------------------
  step "5. The outsider has keys but is not a member" "Registered ML-DSA and KEM keys, a valid card, even the files: still no way in."
  expect_refused NOT_A_RECIPIENT outsider open "$W/e0/doc-${DOC:2:16}-epoch0.envelope" --doc "$DOC" --out "$W/outsider.txt"
  [[ -e "$W/outsider.txt" ]] && die "outsider output file exists"
  pause

  # 6 ----------------------------------------------------------------------------------------
  step "6. ROTATION: remove bob" "A new epoch: the document is re-sealed to owner + alice only, with a fresh key, and registered at epoch 1."
  S1=$(liro owner seal "$W/doc.txt" --doc "$LABEL" --to "$OWNER,$ALICE" --epoch 1 --cards cards --out "$W/e1") || die "re-seal failed"
  echo "$S1" > "$W/seal1.json"
  ok "re-sealed at epoch 1: members $(jq -r '.members|length' <<<"$S1")"
  send_tx owner register-doc --seal "$W/seal1.json"
  send_tx owner grant --doc "$DOC" --to "$OWNER,$ALICE" --expiry 0
  pause

  # 7 ----------------------------------------------------------------------------------------
  step "7. Bob after the rotation" "He is refused the new document, his grant is dead on chain, and the envelope he still holds no longer matches the chain."
  expect_refused NOT_A_RECIPIENT bob open "$W/e1/doc-${DOC:2:16}-epoch1.envelope" --doc "$DOC" --out "$W/bob1.txt"
  access bob "$BOB" false
  access alice "$ALICE" true
  expect_refused MANIFEST_NOT_ANCHORED bob open "$W/e0/doc-${DOC:2:16}-epoch0.envelope" --doc "$DOC" --out "$W/bob0.txt"
  dim "  honest limit: bob keeps whatever he already decrypted; rotation protects what is sealed from now on."
  pause

  b "Done."
  echo "  docId     $DOC"
  echo "  contract  $CONTRACT  (diana, EVM 9800)"
  echo "  explorer  https://explore.qore.network   (look up the contract address or the tx hashes in $W/txs.txt)"
  echo "  tx hashes:"
  sed 's/^/    /' "$W/txs.txt"
else
  dim "  (dry-run: the open/refusal/rotation steps need the chain state above, so they are skipped. Re-run with --broadcast.)"
  S1=$(liro owner seal "$W/doc.txt" --doc "$LABEL" --to "$OWNER,$ALICE" --epoch 1 --cards cards --out "$W/e1") || die "re-seal failed"
  ok "rotation seal works locally (epoch 1, members $(jq -r '.members|length' <<<"$S1"))"
  b "Dry-run complete. Nothing was sent. Files are under $W"
fi
