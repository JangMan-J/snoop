---
name: snoop
description: Capture, inspect, and diff live LLM HTTP/SSE, WebSocket, and stdio (ACP/MCP JSON-RPC) wire traffic using the snoop CLI. Triggers on requests to capture model API calls or stdio agent/MCP servers, trace what a coding harness sends, check active snoop watch/envoy state, or read capture JSONL and sidecar files.
---

# snoop

Capture and inspect LLM wire traffic (HTTP, SSE streams, WebSocket turns, and bidirectional stdio).

## Capture a process

Check `snoop status` before choosing a network path.

```bash
snoop capture -- <command> [args...]
snoop capture --transport stdio [--channel <ch>] -- <command> [args...]
snoop capture --transport both -- <command> [args...]
```

- Network capture records HTTP/SSE/WebSocket through a local proxy, attaches a run manifest, and stops only a proxy it started. For several commands, capture a child shell with `snoop capture -- "$SHELL" -i`.
- Stdio-only capture wraps stdin, stdout, and stderr without a proxy or banners. It records raw chunks and pairs JSON-RPC exchanges (newline or Content-Length framing). Add `--provenance` if the run needs a manifest.
- Both records network and child stdio under the same run ID.

## Record in the background

```bash
snoop watch on <provider...>
snoop watch --json
snoop watch off [provider...]
```

`snoop watch` shows the recording timer, active route, capture paths, and recent saved exchanges live. Toggling a provider only previews a change. `Enter` applies the selection, prints the listening status, and returns to the shell; `r` also resets the timer. For the local proxy, start or restart the client after applying. Reopen `snoop watch` later to inspect saved exchanges. `snoop watch --json` provides a read-only snapshot for scripts. Verify with a real client request and `snoop live`; an idle recorder alone proves neither successful routing nor failure.

Watch uses the local proxy when Envoy is off. If Envoy is on, split DNS routes configured API hosts through Envoy even when recording is off. Read watched traffic under `watch/443/`, or use `snoop envoy off` to detach split DNS before a command-scoped network capture. Stop background recording with `snoop watch off`; that leaves Envoy routing alone.

## Where captures and sidecars go

Default capture root is `$LOG_DIR`, otherwise `~/.cache/snoop` (`$XDG_CACHE_HOME/snoop`):

| Path | Captures JSONL | Sidecars |
|---|---|---|
| Capture, network | `<root>/<allocated-port>/<run-id>/capture_*.jsonl` | `<root>/sidecars/` |
| Capture, stdio | `<root>/stdio/<channel>/capture_*.jsonl` | `<root>/sidecars/<session_id>.stdio.jsonl` + `<sha256>.stdio-payload` |
| `watch` via `envoy` | `<root>/watch/443/<channel>/capture_*.jsonl` | `<root>/watch/sidecars/` |
| `watch` via proxy | `<root>/watch/9990/<channel>/capture_*.jsonl` | `<root>/watch/sidecars/` |

For `both`, the stdio channel is the network run ID. Use `snoop live` to view recordings or read the JSONL directly.

## Reading and analyzing captures

Each line in `capture_*.jsonl` is one JSON exchange (`timestamp`, `channel`, `request.target_host`, `request.path`, `request.model`, `request.headers`, `request.known_params`, `request.body_ref`, `response.status`, `response.body_preview`, `response.body_ref`, `response.timing_ref`, `ws`, `stdio`).

- **Tool contract & routes:** `snoop tool-contract <capture.jsonl>` (covers CloudCode/Gemini, Anthropic Messages, OpenAI Chat Completions, and OpenAI Responses over HTTP+SSE and WebSocket)
- **Structural diff between captures:** `snoop diff <left.jsonl> <right.jsonl>` (add `--semantic` for canonical rollup)
- **Cross-dialect field mapping:** `snoop correspond <left.jsonl> <right.jsonl>`
- **Parity & attribution:** `snoop parity <harness.jsonl> <first_party.jsonl>` and `snoop map --control <a.jsonl> --treatment <b.jsonl>`
- **Replay & local cassette stub:** `snoop replay wire|prompts ...` and `snoop stub --cassette <capture.jsonl>`
- **Provider manifest sync:** `snoop providers status|sync|explain`
- **Import & query SQLite:** `snoop db import <capture.jsonl>...`, `snoop db query "SELECT ..."`, `snoop db export-contract --capture <in.jsonl> --out <out.ndjson>`
- **Full CLI guide:** `snoop help`
