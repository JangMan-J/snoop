<div align="center">

# snoop

**A command-line recorder for inspecting what AI clients send and what comes back.**

**English** · [简体中文](README.zh-CN.md)

[What it does](#what-it-does) · [Get started](#get-started) · [Commands](#commands) · [How it works](#how-it-works)

</div>

`snoop` records HTTP requests, server-sent events (SSE) and WebSocket messages between a client and a model provider. It can also run a local JSON-RPC process, such as an MCP server, and record both sides of the conversation. Each exchange gets a line in a local JSONL file. Follow the references in that line to inspect the payloads.

The default `full` profile writes unredacted bytes to disk. Record only traffic you’re authorized to inspect. Keep the capture directory private: it can contain prompts, tool results and credentials. Proxying a request still sends it to the provider. The first example runs offline.

## What it does

- **Trace one command.** `snoop run` runs a client through a proxy. Add `--stdio` to record the child’s input and output alongside its network traffic.
- **Follow a JSON-RPC call.** `snoop stdio` pairs requests with replies in either direction and records notifications. It recognizes both newline and `Content-Length` framing.
- **Compare two recordings.** `snoop diff` produces a JSON report without resending requests. Add `--semantic` to pair exchanges and summarize structural changes.
- **Check tool definitions.** `snoop tool-contract` reads raw HTTP or WebSocket data to show which tools the client offered, which were called and what came back.

## Get started

On Linux, build from the repository root with Cargo. The checkout pins Rust `1.100.0` in `rust-toolchain.toml`. The second line puts the local build first on `PATH` for this shell.

```sh
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
```

The example needs `jq`, but no daemon, API key or model account. The first `jq` acts as a one-request server: it reads a JSON-RPC ping and replies with the same ID. The second `jq` reads the capture.

```sh
logs=$(mktemp -d)
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"ping"}' |
  snoop stdio --targets full --log-dir "$logs" --channel demo -- jq -c '{jsonrpc, id, result: {}}'
jq -c '[.channel, .request.path, .stdio.rpc_id]' "$logs"/stdio/demo/capture_*.jsonl
```

```text
{"jsonrpc":"2.0","id":1,"result":{}}
["demo","/ping",1]
```

The first line is the child’s reply. The second is the channel, request path and RPC ID from the recording. The exchange and its original bytes are in the temporary directory named by `$logs`.

## Commands

| Command | When to use it |
| --- | --- |
| `snoop status` | Check which proxy, watch and Envoy routes are active before starting a capture. |
| `snoop capture -- <cmd>` | Attach a run manifest with the client executable, arguments, working directory and selected environment variables. |
| `snoop watch` | Choose providers to log. `snoop watch status` lists their hosts, file patterns and filters. |
| `snoop help` | Print the resolved capture directories, routing modes and file layout. |
| `snoop parity <client.jsonl> <first-party.jsonl>` | Compare a client’s requests with a first-party recording and check where evidence is missing. |
| `snoop db import <capture.jsonl>` | Index a capture in SQLite for `snoop db query`. Keep the original files for the payloads. |
| `snoop db export-contract --capture <capture.jsonl> --out <export.ndjson>` | Export network or stdio exchanges as `snoop.contract.v3` records with a separate `bytes/` directory. For local fixtures add `--evidence-class mock-serialization` instead of the default `live-observation`. |
| `snoop stub --cassette <capture.jsonl>` | Serve recorded replies locally on `127.0.0.1:18400` by default. Keep the companion files with the capture. |
| `snoop replay wire --capture <capture.jsonl> --target-url <url>` | Send recorded HTTP requests again. Use a local test endpoint you control: replay can repeat the original operation. |

To inspect the ping without replaying it, read the raw journal in the same shell:

```sh
jq -c 'select(.stream) | [.sequence, .stream, .wire.digest.len]' \
  "$logs"/sidecars/*.stdio.jsonl
```

Each row shows a sequence number, the stream and the byte count. For this ping, expect 41 bytes on `stdin` and 37 on `stdout`, including the newlines. A single message can span several reads.

## How it works

### Finding a recording

`snoop help` prints the log root. On Linux `snoop` uses `$LOG_DIR` if set, otherwise `$XDG_CACHE_HOME/snoop` (usually `~/.cache/snoop`). The example overrides it with `--log-dir`. Look for `capture_*.jsonl` in the channel directory:

| Capture path | Directory under the log root | Companion files |
| --- | --- | --- |
| `snoop stdio` | `stdio/<channel>/` | `sidecars/` |
| `snoop run`, `snoop capture`, `snoop start` | `9999/<channel>/` by default; `SNOOP_PORT` overrides the port | `sidecars/` |
| `snoop watch` via proxy | `watch/9990/<channel>/` by default | `watch/sidecars/` |
| `snoop watch` via Envoy | `watch/443/<channel>/` | `watch/sidecars/` |

Filter by `request.target_host` for the provider and by `channel` for the client. The proxy checks `X-Snoop-Channel`, then the port allocation, then the local peer on Linux before falling back to `default`. The client can supply its own `request.harness` label. That label alone doesn’t identify a process.

`src/stdio.rs` relays standard input, output and error. In `full` mode it journals chunks separately from the messages it parses. In the ping record, `stdio.request_sequence` and `stdio.response_sequences` refer to entries in `<session_id>.stdio.jsonl`. The journal points to the original `.stdio-payload` files.

### Choosing what to keep

For a new capture, `--targets` takes precedence over `SNOOP_TARGETS`. With neither set, `full` keeps bodies and raw transport data. `redacted` keeps filtered bodies without raw journals.

`shape` keeps structural digests, filtered headers and stream statistics. `minimal` skips those and keeps transport details and selected parameters. Neither preset saves body files or parsed copies of the bodies. Both keep numeric reasoning budgets and replace other reasoning settings with digests. For unrecognized parameters, `shape` keeps the top-level names and a digest of each value.

Review recordings before sharing them. URLs, model and tool names, and other metadata can still be sensitive. Changing profiles doesn’t clean up earlier recordings. Exporting later won’t restore omitted bytes.

`run` and `capture` stop a proxy they started when the command exits. If a proxy is already running, they reuse it and its existing network capture profile. A new `--targets` won’t override it. If that profile would save too much, don’t send the request. Check for other users before running `snoop stop` and restarting with the new profile. By default this also stops active watch logging, but leaves Envoy routing in place.

### If requests fail with Envoy enabled

**Split DNS can interrupt inference even when recording is off.** It sends traffic for configured API domains through local Envoy for the whole machine. If you start seeing timeouts or connection or certificate errors, run `snoop envoy off` to detach split DNS, then retry the same request. `snoop watch off` stops recording; it does not undo DNS routing.

Snoop probes the local DNS responder before switching and checks the system resolver afterward. Its HTTPS canary is answered by Envoy itself, so a passing check does not verify that Envoy can reach the provider or that your client can complete inference.

### When network traffic is missing

For proxy capture the client needs to honor `HTTPS_PROXY` or `WSS_PROXY`, or load the Node.js hook via `NODE_OPTIONS`. Check `snoop status` before retrying. If Envoy is active, the provider’s traffic may be under `watch/443/` instead. Routing and logging are separate: select providers with `snoop watch`.

`snoop envoy on` uses elevated privileges to change DNS routing and certificate trust on the host. It routes configured API domains to `127.0.0.55` by default, including for processes that ignore proxy settings. An active watch follows the new route.

To return to the proxy, `snoop envoy off` detaches split DNS but keeps the loopback setup. Use `snoop envoy off --clean` with care: it also disables `snoop-dnsmasq` and `dnsmasq.service`, removes the redirect and loopback address, and clears the CA environment settings. It does not remove the CA from trust stores.

<details>
<summary>Capture modes and file formats: original <code>snoop help</code> output</summary>

```text
MODES
  snoop supports three capture paths:

  envoy (sidecar, :443)
    snoop envoy on|off|status
    Routes LLM API domains to 127.0.0.55 via Split-DNS (systemd-resolved +
    snoop-dnsmasq) and Envoy :443. Captures any process without HTTPS_PROXY.
    Non-LLM hosts resolve normally. Logging stays off until providers are
    selected with `snoop watch`. `snoop envoy off` detaches Split-DNS while
    leaving loopback plumbing intact (`--clean` removes everything).

  proxy (in the middle, :9999 or :9990)
    snoop run [--stdio] <cmd> | snoop capture [--stdio] -- <cmd> | eval $(snoop start)
    Captures processes honoring HTTPS_PROXY, WSS_PROXY, or NODE_OPTIONS.
    `run` and `capture` start an ephemeral :9999 proxy and stop it on exit.
    `snoop watch` uses :9990 when `snoop envoy` is off. While `snoop envoy`
    is on, Split-DNS resolves API hosts to Envoy, so run `snoop envoy off`
    before using proxy commands or read Envoy captures under watch/443/.
    Toggling `snoop envoy on|off` moves any active watch onto the new path.

  stdio (pipe wrapper, no daemon needed)
    snoop stdio [--channel <ch>] -- <cmd>
    Relays stdin, stdout, and stderr transparently without banner noise while
    recording a lossless raw frame journal and derived JSON-RPC exchanges
    (NDJSON and Content-Length framing, bidirectional requests, notifications).
    Pass `--stdio` to `snoop capture` or `snoop run` to capture both outbound
    HTTP/WS traffic and child stdio under one channel.

FILES
  Log root is $LOG_DIR if set, otherwise ~/.cache/snoop ($XDG_CACHE_HOME/snoop).

  Capture files: <root>/<port>/<channel>/capture_<YYYYmmdd_HHMMSS>.jsonl
    <channel> is X-Snoop-Channel (e.g. claude, codex, opencode), or default.
    run/capture/start: <root>/9999/<channel>/capture_*.jsonl (or $SNOOP_PORT)
    stdio:             <root>/stdio/<channel>/capture_*.jsonl
    watch (envoy):     <root>/watch/443/<channel>/capture_*.jsonl
    watch (proxy):     <root>/watch/9990/<channel>/capture_*.jsonl

  Each JSONL line is one exchange: timestamp, channel, request.harness,
  request.target_host, request.path, request.model, request.headers,
  request.known_params, request.body_ref, response.status,
  response.body_preview, response.body_ref.

  Sidecars live in <root>/sidecars (or <root>/watch/sidecars for watch):
    body      <sha256>.json (request.body_ref), <sha256>.body (response.body_ref)
    http-raw  <sha256>.http.body
    ws-raw    <exchange_id>.ws.jsonl, <sha256>.ws-payload, <sha256>.ws-frame-tail
    stdio-raw <session_id>.stdio.jsonl, <sha256>.stdio-payload
  --targets full (default) writes all four; redacted keeps body only;
  shape and minimal write none. (/tmp/snoop-bodies is legacy lookup only.)

  `snoop watch status` prints per-provider manifests, globs, and filters
  (filter on request.target_host). Read and replay captures with:
    snoop tool-contract <capture.jsonl>
    snoop diff <left.jsonl> <right.jsonl>
    snoop db import <capture.jsonl>...
    snoop stub --cassette <capture.jsonl>
```

</details>

---

<div align="center">

[Documentation](docs/README.md) · [Export format](docs/contract-export-v3.md) · [Test guide](tests/README.md)

</div>
