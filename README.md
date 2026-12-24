<div align="center">

<img src="assets/night-shift.png" width="100%" alt="snoop — LLM packet inspector">

**Record and inspect AI client traffic from the command line on macOS, Windows and Linux.**

**English** · [简体中文](README.zh-CN.md)

[What it does](#what-it-does) · [Get started](#get-started) · [Commands](#commands) · [How it works](#how-it-works) · [Build from source](#build-from-source)

</div>

`snoop` records HTTP requests, server-sent events (SSE) and WebSocket messages between a client and a model provider. It can also run a local JSON-RPC process, such as an MCP server, and record both sides of the conversation. Recordings are local JSONL files, one exchange per line, with references to the payloads stored beside them.

The default `full` profile writes unredacted bytes to disk, including prompts, tool results and credentials. Keep the capture directory private and record only traffic you're authorized to inspect. A recorded request still goes to the provider.

## What it does

- **Records one command.** `snoop capture -- <cmd>` starts a local proxy for that command and leaves your shell's environment alone. Add `--transport stdio` to record a child's input and output instead, or `--transport both` for both.
- **Pairs JSON-RPC messages.** Stdio capture matches requests with replies in either direction and records notifications. It reads newline-delimited and `Content-Length` framing.
- **Shows tool use.** `snoop tool-contract` reports which tools a client offered, which ones the model called and what came back.
- **Compares recordings offline.** `snoop diff` writes a JSON report without resending anything. `--semantic` pairs up exchanges and summarizes structural changes.

## Get started

Choose an archive from [GitHub Releases](https://github.com/JangMan-J/snoop/releases) for your machine:

| System | Processor | Filename ending |
| --- | --- | --- |
| `macOS` | Apple silicon / Intel | `aarch64-apple-darwin.tar.gz` / `x86_64-apple-darwin.tar.gz` |
| `Windows` | x86-64 | `x86_64-pc-windows-msvc.zip` |
| `Linux` (GNU) | ARM64 / x86-64 | `aarch64-unknown-linux-gnu.tar.gz` / `x86_64-unknown-linux-gnu.tar.gz` |

Extract the archive and add the directory containing `snoop` (`snoop.exe` on Windows) to `PATH`.

<details>
<summary>Install from crates.io with Cargo</summary>

You need a current Rust toolchain and a C compiler.

```sh
cargo install --locked llm-snoop
```

The package is `llm-snoop`; the command is `snoop`. macOS and Windows support starts with `0.11.2`.
</details>

Try a local recording on any of the three systems. This runs a second copy of `snoop` and records its version output without a proxy, network connection or API key:

```sh
snoop capture --transport stdio -- snoop --version
```

You’ll see the installed version (for example, `snoop 0.11.2`). Open the recording in the terminal:

```sh
snoop live
```

Look for `Stdio` at the top. Press `Tab` to switch files, `←` and `→` to move between exchanges, `j` and `k` to scroll, and `q` to quit. To record your own client’s network traffic, run `snoop capture -- <cmd>` instead, replacing `<cmd>` with the client command and its arguments.

## Commands

| Command | What it does |
| --- | --- |
| `snoop capture -- <cmd>` | Records network traffic through a local proxy. Add `--transport both` before `--` to include stdio. |
| `snoop capture --transport stdio -- <cmd>` | Records stdin, stdout and stderr with no proxy. |
| `snoop live` | Shows recorded exchanges in the terminal. |
| `snoop status` | Shows proxy status and, on Linux, Watch and Envoy status. |
| `snoop help` | Prints capture directories, routing modes and file layout. |
| `snoop tool-contract <capture.jsonl>` | Prints routes, tools, calls and responses. |
| `snoop diff <left.jsonl> <right.jsonl>` | Compares two recordings. |
| `snoop parity <client.jsonl> <first-party.jsonl>` | Checks a client's requests against a first-party recording and names missing evidence. |
| `snoop db import <capture.jsonl>` | Indexes a capture in SQLite for `snoop db query`. Keep the original files for the payloads. |
| `snoop db export-contract --capture <capture.jsonl> --out <export.ndjson>` | Exports `snoop.contract.v3` records and a `bytes/` directory. Add `--evidence-class mock-serialization` for data from a local fixture. |
| `snoop stub --cassette <capture.jsonl>` | Serves recorded replies on `127.0.0.1:18400`. |
| `snoop replay wire --capture <capture.jsonl> --target-url <url>` | Sends recorded HTTP requests again. This can repeat the original operation, so target a test endpoint you control. |
| `snoop watch` | Linux only. Records selected providers in the background for 24 hours by default. Stop with `snoop watch off`. |
| `snoop setup` | Linux only. Walks through Envoy routing, background recording and the agent skill. |

## How it works

For network capture, `snoop capture` starts a proxy on port 9999 if one isn't running, gives the child its own port, proxy variables and certificate settings, and writes each exchange as it passes through. It stops the proxy it started when the child exits. The client has to honor `HTTPS_PROXY` or `WSS_PROXY`, or be a Node.js program that picks up the hook from `NODE_OPTIONS`.

An existing proxy is reused only if its recording profile matches the one you asked for; otherwise the command is not launched. Set `SNOOP_PORT` to an unused port to run a separate proxy.

### Where recordings go

`snoop help` prints the log root. Set `LOG_DIR` to override it. The default is `~/.cache/snoop` on Linux (under `$XDG_CACHE_HOME` if set), `~/Library/Caches/snoop` on macOS and `%LOCALAPPDATA%\snoop` on Windows. Look for `capture_*.jsonl` under that root.

| Recorded with | Capture directory under the root | Payloads |
| --- | --- | --- |
| `snoop capture`, network | `<port>/<run-id>/` | `sidecars/` |
| `snoop capture`, stdio | `stdio/<channel>/` | `sidecars/` |
| `snoop watch`, proxy | `watch/9990/<channel>/` | `watch/sidecars/` |
| `snoop watch`, Envoy | `watch/443/<channel>/` | `watch/sidecars/` |

Filter on `request.target_host` for the provider and `channel` for the client. The proxy takes the channel from the `X-Snoop-Channel` header, then the port allocation, then (on Linux) the local peer process, and falls back to `default`. `request.harness` is whatever the client says about itself, so it does not identify a process.

### What gets kept

`--targets` overrides `SNOOP_TARGETS`, and the default is `full`.

| Profile | Keeps |
| --- | --- |
| `full` | Bodies and raw transport data, unredacted. |
| `redacted` | Filtered bodies, no raw journals. |
| `shape` | Structural digests, filtered headers and stream statistics, no body files. |
| `minimal` | Transport details and selected parameters only. |

Review a recording before sharing it: URLs, model names and tool names can be sensitive in any profile. A new profile does not clean up old recordings, and exporting later cannot restore omitted bytes.

### Background recording on Linux

`snoop watch` shows the timer, selected providers, route and capture files on one screen. `Space` previews a change, `Enter` applies it and `r` restarts the timer. `--hours 0` removes the time limit, and `--json` prints a read-only snapshot.

`Now listening on …` means the daemon answered. Start your client after that, or restart one that was already running. A listening proxy does not prove your client used it, so check for saved exchanges.

### Envoy routing on Linux

`snoop envoy on` is for clients that ignore proxy settings. It needs elevated privileges and changes DNS and certificate trust for the whole machine, sending the configured API domains to local Envoy on `127.0.0.55`. Routing and recording are separate: you still choose providers with `snoop watch`.

**This can break inference even while recording is off.** If you see timeouts or connection or certificate errors, run `snoop envoy off` and retry. `snoop watch off` does not undo the routing. The check made when routing is enabled is answered by Envoy itself, so passing it does not show that Envoy can reach the provider.

`snoop envoy off` detaches split DNS and keeps the loopback setup. `snoop envoy off --clean` also disables `snoop-dnsmasq` and `dnsmasq.service`, removes the redirect and loopback address, and clears the CA environment settings. It does not remove the CA from trust stores.

## Build from source

`rust-toolchain.toml` pins Rust `1.100.0`. The two stdio tests use Python 3 (`python` on Windows, `python3` on macOS and Linux). From the repository root:

```sh
cargo build --release --locked --bin snoop
cargo test --release --locked --test stdio_capture_test -- --exact mcp_ndjson_roundtrip_is_byte_transparent_and_pairs_exchanges child_exit_with_open_parent_stdin_does_not_hang_and_unanswered_rpc_is_flagged
```

Add `target/release` to `PATH`. To check the executable on any platform, run `snoop --version`. On Linux, run `./scripts/gate.sh` for formatting, Clippy, tests and a release build. The tests also use `node` and `python3`.

---

<div align="center">

[Documentation](docs/README.md) · [Export format](docs/contract-export-v3.md) · [Test guide](tests/README.md) · [MIT License](LICENSE)

</div>
