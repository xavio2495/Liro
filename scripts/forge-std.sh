#!/usr/bin/env bash
# Install, or check, the one forge-std the contract tests are built against.
#
#   scripts/forge-std.sh install   forge install the pinned commit (no git metadata) into contracts/lib
#   scripts/forge-std.sh check     fail unless contracts/lib/forge-std/src is byte-for-byte what we tested with
#
# forge-std is test-only (it is not in the deployed bytecode), but an unpinned `forge install` takes whatever the
# default branch holds that day, and the tests would then run against code nobody reviewed.
set -euo pipefail

COMMIT="f3dae6e6ee381f25eb6a246f7da9b85c91a68219"   # foundry-rs/forge-std v1.17.0 (2026-09-30)
SRC_SHA256="c7c08919b63c91af2d765ad8f3954eb9958eb53decdc1e6501c25baf83b0c5b8"   # sha256 of "sha256sum <every file in src/, sorted>"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lib="$here/contracts/lib/forge-std"

tree_hash() { (cd "$lib" && find src -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1); }

case "${1:-}" in
  install)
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
