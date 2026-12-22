# Releasing snoop

The crates.io package is `llm-snoop`; the command it installs is `snoop`. Before the first release, set the project's chosen `license` or `license-file` in `Cargo.toml` and configure the Actions secret `CARGO_REGISTRY_TOKEN`. The first publish needs a crates.io token allowed to create a crate; subsequent publishes can use a token scoped to updates of `llm-snoop`.

To release, increase `[package].version` in `Cargo.toml`, run `cargo check` to refresh `Cargo.lock`, and push both files to `main`. The workflows compare the version before the push with the one at its tip. A dependency edit, unchanged version or rollback does not trigger a release. No Git tag is required.

- **Publish crate** checks the license, runs the tests, then publishes to crates.io. After publication, install with `cargo install --locked llm-snoop`.
- **Build binaries** builds `snoop` natively on Ubuntu 24.04 for x86-64 and ARM64, checks its version, and uploads a tarball for each architecture to the workflow run's **Artifacts** section. This job also supports **Run workflow** without a version bump. It does not need the crates.io token or create a GitHub Release.
