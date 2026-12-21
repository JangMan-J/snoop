#!/usr/bin/env bash
# snoop 5-gate verification and binary sync tool
# Usage:
#   ./scripts/gate.sh                  # Run 5 gates & sync ~/.local/bin/snoop
#   ./scripts/gate.sh -c "commit msg"  # Run 5 gates, sync binary, and commit
#   ./scripts/gate.sh -p               # Run 5 gates, sync binary, and push
#   ./scripts/gate.sh -c "msg" -p      # Run 5 gates, sync, commit, and push

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${REPO_ROOT}"

COMMIT_MSG=""
DO_PUSH=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    -c|--commit)
      COMMIT_MSG="${2:-}"
      shift 2 2>/dev/null || shift 1
      ;;
    -p|--push)
      DO_PUSH=true
      shift 1
      ;;
    *)
      # Ignore standard git hook arguments
      shift 1
      ;;
  esac
done

echo "=== [1/5] Checking Git Hygiene & Ignore Policy ==="
"${SCRIPT_DIR}/pre-commit-check.sh"

echo "=== [2/5] Checking Formatting (cargo fmt) ==="
cargo fmt --check

echo "=== [3/5] Running Clippy (-D warnings) ==="
cargo clippy --all-targets -- -D warnings

echo "=== [4/5] Running Test Suite (cargo test) ==="
cargo test

echo "=== [5/5] Building Release Binary & Syncing ~/.local/bin/snoop ==="
cargo build --release
mkdir -p "${HOME}/.local/bin"
# Replace the directory entry, not the inode a running daemon is executing.
SYNC_TMP=$(mktemp "${HOME}/.local/bin/.snoop.XXXXXX")
trap 'rm -f -- "$SYNC_TMP"' EXIT
install -m 755 target/release/snoop "$SYNC_TMP"
mv -f -- "$SYNC_TMP" "${HOME}/.local/bin/snoop"
trap - EXIT

if command -v systemctl >/dev/null 2>&1 && systemctl --user is-active --quiet snoop-watch.service 2>/dev/null; then
  systemctl --user restart snoop-watch.service 2>/dev/null || true
fi

echo ""
echo "All 5 gates passed. snoop binary synced to ${HOME}/.local/bin/snoop"

if [ -n "${COMMIT_MSG}" ]; then
  echo ""
  echo "=== Creating atomic verified commit ==="
  git add -A
  git commit -m "${COMMIT_MSG}"
fi

if [ "${DO_PUSH}" = true ]; then
  echo ""
  echo "=== Pushing verified commit to remote ==="
  git push
fi
