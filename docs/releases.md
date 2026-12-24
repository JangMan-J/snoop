# Releasing snoop

The crates.io package is `llm-snoop`; the command it installs is `snoop`. The project uses the [MIT license](../LICENSE). Before the first release, configure the Actions secret `CARGO_REGISTRY_TOKEN`. The first publish needs a crates.io token allowed to create a crate; subsequent publishes can use a token scoped to updates of `llm-snoop`.

To release, increase `[package].version` in `Cargo.toml`, run `cargo check` to refresh `Cargo.lock`, and push both files to `main`. The workflows compare the version before the push with the one at its tip. A dependency edit, unchanged version or rollback does not trigger a release. No Git tag is required.

- **Publish crate** checks the license, runs the tests, then publishes to crates.io. After publication, install with `cargo install --locked llm-snoop`.
- **Build binaries** builds on native GitHub runners, checks the Rust target and `snoop --version`, and runs two stdio tests: an MCP round trip and child exit with stdin still open. It uploads the archives below to the workflow run.

| Platform | Architectures | Archive |
| --- | --- | --- |
| Linux (Ubuntu 24.04, GNU) | x86-64, ARM64 | `.tar.gz` |
| macOS | Apple silicon, Intel | `.tar.gz` |
| Windows (MSVC) | x86-64 | `.zip` |

The release job downloads the archives without unpacking them and checks for `snoop` or `snoop.exe` in each. On a version bump it creates [the GitHub Release](https://github.com/JangMan-J/snoop/releases) and tag `v<version>` at the pushed commit, with the five archives attached. The build jobs have read access; only the release job requests `contents: write`. It uses GitHub's workflow token, independently of the crates.io publish.

Use **Actions → Build binaries → Run workflow** to test packaging at the current version. Manual runs validate the same files but leave tags and releases alone. Download the archives from the run's **Artifacts** section.
