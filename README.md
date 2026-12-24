<div align="center">

<img src="assets/night-shift.png" width="100%" alt="snoop — LLM packet inspector">

**A command-line recorder for inspecting what AI clients send and what comes back.**

**English** · [简体中文](README.zh-CN.md)

[What it does](#what-it-does) · [Get started](#get-started) · [Commands](#commands) · [How it works](#how-it-works) · [Build from source](#build-from-source)

</div>

`snoop` records HTTP requests, server-sent events (SSE) and WebSocket messages between a client and a model provider. It can also run a local JSON-RPC process, such as an MCP server, and record both sides of the conversation. Recordings are local JSONL files, one exchange per line, with references to the payloads stored beside them.

The default `full` profile writes unredacted bytes to disk, including prompts, tool results and credentials. Keep the capture directory private and record only traffic you're authorized to inspect. A recorded request still goes to the provider. The CLI builds on Linux, macOS and Windows. Background recording and Envoy routing require Linux.

## What it does

- **Records one command.** `snoop capture -- <cmd>` starts a local proxy for that command and leaves your shell's environment alone. Add `--transport stdio` to record a child's input and output instead, or `--transport both` for both.
- **Pairs JSON-RPC messages.** Stdio capture matches requests with replies in either direction and records notifications. It reads newline-delimited and `Content-Length` framing.
- **Shows tool use.** `snoop tool-contract` reports which tools a client offered, which ones the model called and what came back.
- **Compares recordings offline.** `snoop diff` writes a JSON report without resending anything. `--semantic` pairs up exchanges and summarizes structural changes.
- **Records in the background on Linux.** `snoop watch` keeps recording the providers you select, 24 hours by default.

## Get started

Download an archive for your platform from [GitHub Releases](https://github.com/JangMan-J/snoop/releases). Extract it and put the directory containing `snoop` or `snoop.exe` on `PATH`. Version `0.11.1` is Linux-only. For macOS or Windows, [build from source](#build-from-source) if your platform isn't listed.

<details>
<summary>Install from crates.io with Cargo</summary>

You need a current Rust toolchain and a C compiler.

```sh
cargo install --locked llm-snoop
```

The package is `llm-snoop`; the command is `snoop`. Use the source build on macOS and Windows if Cargo selects `0.11.1`.
</details>

On Linux, record a request with `curl`. No API key or model account is needed, but the request does go to Anthropic.

```sh
snoop capture -- curl -sS https://api.anthropic.com/v1/models
```

```text
[snoop capture] Recording (full) on port 46061 into /home/you/.cache/snoop/46061/run_…
{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"},…}
```

The error is expected: the request had no key, and `snoop` recorded both it and the reply. Open the recording, then press `q` to leave:

```sh
snoop live
```

In the viewer, `←` and `→` move between exchanges, `Tab` switches capture files, and `j` and `k` scroll.

## Commands

| Command | What it does |
| --- | --- |
| `snoop capture -- <cmd>` | Records a command's network traffic. `snoop capture -- "$SHELL" -i` records a child shell until you exit it. |
| `snoop capture --transport stdio -- <cmd>` | Records stdin, stdout and stderr with no proxy. |
| `snoop live` | Shows recorded exchanges in the terminal. |
| `snoop watch` | Linux only. Selects providers to record in the background. `snoop watch off` stops. |
| `snoop status` | Shows proxy status and, on Linux, Watch and Envoy status. |
| `snoop help` | Prints capture directories, routing modes and file layout. |
| `snoop tool-contract <capture.jsonl>` | Prints routes, tools, calls and responses. |
| `snoop diff <left.jsonl> <right.jsonl>` | Compares two recordings. |
| `snoop parity <client.jsonl> <first-party.jsonl>` | Checks a client's requests against a first-party recording and names missing evidence. |
| `snoop db import <capture.jsonl>` | Indexes a capture in SQLite for `snoop db query`. Keep the original files for the payloads. |
| `snoop db export-contract --capture <capture.jsonl> --out <export.ndjson>` | Exports `snoop.contract.v3` records and a `bytes/` directory. Add `--evidence-class mock-serialization` for data from a local fixture. |
| `snoop stub --cassette <capture.jsonl>` | Serves recorded replies on `127.0.0.1:18400`. |
| `snoop replay wire --capture <capture.jsonl> --target-url <url>` | Sends recorded HTTP requests again. This can repeat the original operation, so target a test endpoint you control. |
| `snoop setup` | Linux only. Walks through Envoy routing, background recording and the agent skill. |

## How it works

`snoop capture` starts a proxy on port 9999 if one isn't running, gives the child its own port, proxy variables and certificate settings, and writes each exchange as it passes through. It stops the proxy it started when the child exits. The client has to honor `HTTPS_PROXY` or `WSS_PROXY`, or be a Node.js program that picks up the hook from `NODE_OPTIONS`.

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

<details>
<summary>Linux capture modes and file formats: original <code>snoop help</code> output</summary>

```text
MODES
  Capture a command:
    snoop capture -- <cmd>              Record network traffic through a local proxy.
    snoop capture --transport stdio -- <cmd>
                                        Record child stdin, stdout, and stderr;
                                        no proxy.
    snoop capture --transport both -- <cmd>
                                        Record both under one run ID.
    snoop capture -- "$SHELL" -i        Record network traffic until the shell exits.

  Network capture starts a proxy on :9999 if needed and stops only the proxy
  it started. It works with clients that honor HTTPS_PROXY, WSS_PROXY, or
  NODE_OPTIONS. Stdio capture preserves child output and parses JSON-RPC with
  newline or Content-Length framing.

  Record in the background:
    snoop watch                         Select providers and monitor recordings live.
    snoop watch off                     Stop background recording.
    snoop watch --json                  Print a read-only status snapshot.
  Watch uses the :9990 local proxy when Envoy is off.

  Optional machine-wide routing:
    snoop envoy on|off|status
  Split DNS routes configured API domains to local Envoy :443, even when
  recording is off. It can interrupt inference. If requests fail, run `snoop
  envoy off` to detach split DNS and retry.

FILES
  Log root is $LOG_DIR if set, otherwise ~/.cache/snoop
  ($XDG_CACHE_HOME/snoop). Network capture uses an allocated port and run ID
  under the log root. Network-only capture prints the directory. For
  stdio-only capture, use --log-dir to override the root. Files are named
  capture_<YYYYmmdd_HHMMSS>.jsonl.

  capture (network): <root>/<allocated-port>/<run-id>/capture_*.jsonl
  capture (stdio):   <root>/stdio/<channel>/capture_*.jsonl
  watch (envoy):     <root>/watch/443/<channel>/capture_*.jsonl
  watch (proxy):     <root>/watch/9990/<channel>/capture_*.jsonl

  Each JSONL line is one exchange: timestamp, channel, request.harness,
  request.target_host, request.path, request.model, request.headers,
  request.known_params, request.body_ref, response.status,
  response.body_preview, response.body_ref.

  Sidecars live in <root>/sidecars (or <root>/watch/sidecars for watch):
    body      <sha256>.json (request.body_ref),
              <sha256>.body (response.body_ref)
    http-raw  <sha256>.http.body
    ws-raw    <exchange_id>.ws.jsonl, <sha256>.ws-payload,
              <sha256>.ws-frame-tail
    stdio-raw <session_id>.stdio.jsonl, <sha256>.stdio-payload
  --targets full (default) writes all four; redacted keeps body only; shape
  and minimal write none. (/tmp/snoop-bodies is legacy lookup only.)

  Open recordings with `snoop live`. Read or compare saved captures with:
    snoop tool-contract <capture.jsonl>
    snoop diff <left.jsonl> <right.jsonl>
    snoop db import <capture.jsonl>...
    snoop stub --cassette <capture.jsonl>
```

</details>

## Build from source

`rust-toolchain.toml` pins Rust `1.100.0`. From the repository root:

```sh
cargo build --release --locked --bin snoop
```

Add `target/release` to `PATH`. To check the executable on any platform, run `snoop --version`. On Linux, run `./scripts/gate.sh` for formatting, Clippy, tests and a release build. The tests also use `node` and `python3`.

---

<div align="center">

[Documentation](docs/README.md) · [Export format](docs/contract-export-v3.md) · [Test guide](tests/README.md) · [MIT License](LICENSE)

</div>
