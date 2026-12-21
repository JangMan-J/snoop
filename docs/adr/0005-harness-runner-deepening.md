# ADR 0005: HarnessRunner & ReplayOrchestrator Deepening

## Context
Process spawning, environment variable injection (`HTTPS_PROXY`, `NODE_OPTIONS`, `SNOOP_PORT`, `SNOOP_CHANNEL`), and interceptor deployment were duplicated across `src/replay.rs` and `src/main.rs`. In addition:
- `prompt_index` was hardcoded to 0 during batch dispatch.
- Control API channel leases lacked RAII cleanup.
- Asset paths (`snoop-hook.cjs`, `ca.crt`) were hardcoded literals across multiple files.
- `trust_mode` was an unvalidated string.

## Decision
1. Extract single-invocation subprocess execution and environment synthesis into `src/harness_runner.rs`:
   - `TrustMode` typed enum replacing string matching.
   - `InterceptionEnv` single source of truth for both child process overlays (`apply`) and CLI shell exports (`shell_exports`).
   - `append_node_preload` idempotent `NODE_OPTIONS` builder.
   - `HarnessRunner` owning subprocess execution, stdin closure, and timeout supervision.
2. Refactor `src/replay.rs` into a pure batch orchestrator (`ReplayOrchestrator` / `ReplayEngine` façade) with RAII `ChannelSession` for guaranteed channel release.
3. Centralize canonical asset path resolution in `src/interceptor.rs` (`interceptor_path()`, `ca_cert_path()`).
4. Simplify `src/main.rs::run_harness` and `handle_start` to delegate directly to `HarnessRunner` and `InterceptionEnv`.

## Consequences
- **Eliminated Triplication:** All env variables, trust certificates, and hook preloads originate from `InterceptionEnv`.
- **Guaranteed Resource Hygiene:** Channels leased from the daemon control API are automatically released upon drop.
- **Accurate Batch Reporting:** Fixed `prompt_index` propagation across corpus prompts.
