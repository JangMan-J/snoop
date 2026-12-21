---
name: snoop
description: Capture, inspect, and diff live LLM HTTP/SSE, WebSocket, and stdio (ACP/MCP JSON-RPC) wire traffic using the snoop CLI. Triggers on requests to capture model API calls or stdio agent/MCP servers, trace what a coding harness sends, check active snoop watch/envoy state, or read capture JSONL and sidecar files.
---

# snoop

Capture and inspect LLM wire traffic (HTTP, SSE streams, WebSocket turns, and bidirectional stdio).

## 1. Check active mode first

```bash
snoop status
```

Snoop has three capture paths:
- **Side path (`snoop envoy`):** machine-wide Split-DNS (`127.0.0.55`) -> local Envoy `:443` (`ext_proc`). Captures any process without proxy env vars. Logging stays off until providers are selected with `snoop watch`.
- **Middle path (`run`, `capture`, `start`, or `watch` when `envoy` is off):** local HTTPS proxy (`:9999` for `run`/`capture`/`start`, `:9990` for `watch`). Only intercepts processes that honor `HTTPS_PROXY`/`WSS_PROXY` or `NODE_OPTIONS`.
- **Stdio path (`snoop stdio` or `--stdio` on `capture`/`run`):** wraps a child process's `stdin`, `stdout`, and `stderr` transparently without banner noise or a proxy daemon, recording both a lossless raw frame journal and derived JSON-RPC exchanges (NDJSON and `Content-Length`).

## 2. Which command to run

- **Single command with provenance (preferred for agents):**
  ```bash
  snoop capture -- <command> [args...]
  ```
- **Stdio server or ACP/MCP agent (drop-in pipe wrapper, no daemon needed):**
  ```bash
  snoop stdio [--channel <ch>] -- <command> [args...]
  ```
  Pass `--stdio` to `snoop capture --stdio -- <command>` or `snoop run --stdio <command>` to capture both outbound HTTP/WS traffic and child stdio under one channel.
- **Single command without provenance:**
  ```bash
  snoop run <command> [args...]
  ```
  Both start an ephemeral `:9999` proxy if none is running and stop it cleanly when the command exits.
- **Multi-command shell session:**
  ```bash
  eval $(snoop start)
  # ...commands...
  eval $(snoop stop)
  ```
- **Selective always-on logging (Envoy or `:9990` proxy):**
  ```bash
  snoop watch on <provider...>
  snoop watch status --json
  snoop watch off [provider...]
  ```

### Switching when `snoop envoy` is on

While `snoop envoy` is on, Split-DNS resolves LLM API hosts to `127.0.0.55`, so middle-proxy commands (`run`, `capture`, `start`) cannot proxy those hosts directly. Either:
1. Flip Envoy routing off temporarily: `snoop envoy off` (detaches DNS only; re-enable with `snoop envoy on`), **or**
2. Keep Envoy on, ensure the provider is watched (`snoop watch on <provider>`), and read captures from the Envoy watch directory below.

## 3. Where captures and sidecars go

Default capture root is `$LOG_DIR`, otherwise `~/.cache/snoop` (`$XDG_CACHE_HOME/snoop`):

| Path | Captures JSONL | Sidecars |
|---|---|---|
| `run` / `capture` / `start` | `<root>/9999/<channel>/capture_*.jsonl` | `<root>/sidecars/` |
| `stdio` / `--stdio` | `<root>/stdio/<channel>/capture_*.jsonl` | `<root>/sidecars/<session_id>.stdio.jsonl` + `<sha256>.stdio-payload` |
| `watch` via `envoy` | `<root>/watch/443/<channel>/capture_*.jsonl` | `<root>/watch/sidecars/` |
| `watch` via proxy | `<root>/watch/9990/<channel>/capture_*.jsonl` | `<root>/watch/sidecars/` |

`<channel>` comes from the `X-Snoop-Channel` request header (or `default`).

## 4. Reading and analyzing captures

Each line in `capture_*.jsonl` is one JSON exchange (`timestamp`, `channel`, `request.target_host`, `request.path`, `request.model`, `request.headers`, `request.known_params`, `request.body_ref`, `response.status`, `response.body_preview`, `response.body_ref`, `response.timing_ref`, `ws`, `stdio`).

- **Tool contract & routes:** `snoop tool-contract <capture.jsonl>` (covers CloudCode/Gemini, Anthropic Messages, OpenAI Chat Completions, and OpenAI Responses over HTTP+SSE and WebSocket)
- **Structural diff between captures:** `snoop diff <left.jsonl> <right.jsonl>` (add `--semantic` for canonical rollup)
- **Cross-dialect field mapping:** `snoop correspond <left.jsonl> <right.jsonl>`
- **Parity & attribution:** `snoop parity <harness.jsonl> <first_party.jsonl>` and `snoop map --control <a.jsonl> --treatment <b.jsonl>`
- **Replay & local cassette stub:** `snoop replay wire|prompts ...` and `snoop stub --cassette <capture.jsonl>`
- **Provider manifest sync:** `snoop providers status|sync|explain`
- **Import & query SQLite:** `snoop db import <capture.jsonl>...`, `snoop db query "SELECT ..."`, `snoop db export-contract --capture <in.jsonl> --out <out.ndjson>`
- **Full CLI guide:** `snoop help`
