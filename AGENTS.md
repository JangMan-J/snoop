# snoop

LLM packet inspector, wire proxy, and parity engine.

- [CONTEXT.md](CONTEXT.md) defines domain terms; [docs/README.md](docs/README.md) indexes docs; [tests/README.md](tests/README.md) maps tests.
- Lossless wire bytes live in `model-capture-logs/sidecars/` (digest-named), not `snoop.db`.
- Live inspection: `snoop live`, `snoop db query "SELECT ..."`.

## Gate

Run `./scripts/gate.sh` before finishing. It runs `./scripts/pre-commit-check.sh`, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and installs the release binary to `~/.local/bin/snoop` (which external harnesses execute).

## Repo Hygiene

- See [docs/git-hygiene-guidelines.md](docs/git-hygiene-guidelines.md). Never stage `target/`, `.agents/`, `worktrees/`, `daemon-state.json`, `*.pid`, `model-capture-logs/`, `latest.json`, `*.body`, or credentials.

## Boundaries

- **Provider definitions**: keep endpoints, headers, and body parsing in `providers/*.json`, not hardcoded in `src/proxy.rs` or `src/models.rs`. Provider ids, hosts, and API dialects derive from pi's model store (`snoop providers sync --check`; see [docs/provider-sync.md](docs/provider-sync.md)). The host rule lives in `src/pi_store.rs` and `snoop-hook.cjs`; update both and `tests/fixtures/pi-store/` together.
- **Lossless capture**: record raw wire payloads and JSON keys as-is without renaming or dropping fields. Stream to append-only `capture_*.jsonl` and pretty-printed `capture_*.json` / `latest.json`.
- **Harness vs channel**: `request.harness` is the wire's self-declaration (spoofable). `CaptureRecord.channel` is out-of-band identity, resolved in order: `X-Snoop-Channel` > port allocation > `/proc` peer lookup > `default`. Group parity comparisons by `channel`, not wire label alone.

## Wire & Daemon Traps

- **Codex HTTP**: model payloads use `content-encoding: zstd` and must be decompressed.
- **Antigravity (`agy`)**: uses RFC 9112 chunked transfer encoding; dechunk before upstream dispatch.
- **Stripped headers**: strip `x-snoop-channel`, `x-snoop-probe-id`, and client `host` before forwarding upstream (full list in `src/pipeline.rs`), after recording snoop control headers.
- **Vertex / CloudCode**: target model lives in the endpoint path.
- **OpenCode 1.18**: pin explicit dated model IDs; bare aliases 400 upstream.
- **WebSocket** (`src/websocket.rs`): relays `Upgrade: websocket` inside MITM hosts and `/https://host/path`. Captures one handshake (`GET` 101, `websocket-upgrade`) plus one `WS` record per client message (server frames reframed as SSE blocks, `sec-websocket-extensions` stripped so frames stay plaintext, `sec-websocket-key` kept per turn). **Codex 0.160 routes WS via `WSS_PROXY`, not `HTTPS_PROXY`**; set both or control-plane HTTP passes while model traffic misses the proxy. Codex sends a prewarm `response.create` (`generate:false`) before the real turn and closes the socket after answering (`transport_outcome: downstream-failure` with `response.completed` is normal).
- **Daemon safety**: refuse self-forwarding loops; create `capture_*.jsonl` (`0600`) eagerly on startup; write `daemon-state.json` only when enabled by CLI.
- **Stopping**: Capture and prompt replay stop only their own proxy subprocesses. Use `snoop watch off` to stop background recording. If you need to end a specific daemon, use `SIGTERM` on its PID so open WebSocket sessions can flush.
