#!/usr/bin/env bash
# Install, or check, the one forge-std the contract tests are built against.
#
#   scripts/forge-std.sh install   forge install the pinned commit (no git metadata) into contracts/lib
#   scripts/forge-std.sh check     fail unless contracts/lib/forge-std/src is byte-for-byte what we tested with
#
# forge-std is test-only (it is not in the deployed bytecode), but an unpinned `forge install` takes whatever the
# default branch holds that day, and the tests would then run against code nobody reviewed.
set -euo pipefail

COMMIT="15b2df92a05d4d2f76a06653872fefb287e0e01c"   # foundry-rs/forge-std master, "chore: sync Vm interface cheatcodes (#948)", 2026-11-12 (after v1.17.0)
SRC_SHA256="c7c08919b63c91af2d765ad8f3954eb9958eb53decdc1e6501c25baf83b0c5b8"   # sha256 of "sha256sum <every file in src/, sorted>" at that commit

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lib="$here/contracts/lib/forge-std"

tree_hash() { (cd "$lib" && find src -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1); }

case "${1:-}" in
  install)
    # repeatable: a matching tree is left alone; a missing or different one is replaced by the pinned commit
    if [ -d "$lib/src" ] && [ "$(tree_hash)" = "$SRC_SHA256" ]; then
      echo "forge-std $COMMIT: already installed"
      exit 0
    fi
    rm -rf "$lib"
    (cd "$here/contracts" && forge install "foundry-rs/forge-std@$COMMIT" --no-git)
    "$0" check
    ;;
  check)
    [ -d "$lib/src" ] || { echo "forge-std is not installed: run scripts/forge-std.sh install" >&2; exit 1; }
    got="$(tree_hash)"
    if [ "$got" != "$SRC_SHA256" ]; then
      echo "forge-std in contracts/lib is NOT the pinned $COMMIT: src hash $got, expected $SRC_SHA256" >&2
      exit 1
    fi
    echo "forge-std $COMMIT: src hash matches"
    ;;
  *)
    echo "usage: $0 install|check" >&2
    exit 2
    ;;
esac
