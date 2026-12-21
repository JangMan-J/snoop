#!/usr/bin/env bash
# Check repository hygiene without reading capture contents.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

# Use Git's ignore rules for tracked files too, including forced additions.
ignored=$(git ls-files --cached --ignored --exclude-standard)
if [[ -n "$ignored" ]]; then
  printf 'Ignored paths in the index:\n%s\n' "$ignored" >&2
  exit 1
fi

# Check the staged blob, even if the working copy was changed or deleted.
git diff --cached --name-only -z --diff-filter=ACMRT |
  while IFS= read -r -d '' file; do
    size=$(git cat-file -s ":$file")
    if (( size > 1048576 )); then
      printf 'Staged file exceeds 1 MiB: %q (%s bytes)\n' "$file" "$size" >&2
      exit 1
    fi
  done
