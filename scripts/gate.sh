#!/usr/bin/env bash
# snoop verification and release build
# Usage:
#   ./scripts/gate.sh                  # Verify and build
#   ./scripts/gate.sh -c "commit msg"  # Verify, build, and commit
#   ./scripts/gate.sh -p               # Verify, build, and push
#   ./scripts/gate.sh -c "msg" -p      # Verify, build, commit, and push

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

echo "=== [5/5] Building Release Binary ==="
cargo build --release --locked

echo ""
echo "All 5 gates passed. Release build: ${CARGO_TARGET_DIR:-target}/release/snoop (nothing installed or restarted)"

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
