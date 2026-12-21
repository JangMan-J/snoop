# Repository hygiene

Keep personal captures, local databases, credentials and generated files outside commits. Use synthetic inputs for [tests](../tests/README.md). The reference SQL schema and the configuration examples under `tests/fixtures/` are tracked; a live database or a captured session is not a fixture.

## What Git ignores

[.gitignore](../.gitignore) covers these groups:

- Build outputs, Python bytecode, virtual environments, editor settings and temporary worktrees.
- Agent transcripts, daemon state, process IDs and locks. The Cargo and npm dependency lockfiles remain eligible for tracking.
- JSONL captures, NDJSON exports, sidecars, replay output and local data directories. SQLite files and their journals are excluded at any depth.
- Environment files, credential stores, private keys, certificates, signing requests and key bundles.

Keep a complete export outside the checkout. An export’s `bytes/` directory can contain sensitive data with ordinary filenames. Ignore rules filter names, not content.

## Check the index

Run [`./scripts/pre-commit-check.sh`](../scripts/pre-commit-check.sh) after staging. It asks Git for tracked files that match standard ignore rules, including forced additions, and rejects staged blobs larger than 1 MiB. A failure leaves the files on disk. Use `git restore --staged -- <path>` to unstage an accidental addition and `git check-ignore -v --no-index <path>` to identify the matching rule.

Review `git diff --cached` for sensitive text in otherwise valid files. Removing a file from the current tree does not remove it from earlier commits.
