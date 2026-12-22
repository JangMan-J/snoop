# Replay orchestration and the harness runner

Historical design proposal. See [ADR 0005](adr/0005-harness-runner-deepening.md) for the implementation decision. This predates the capture command consolidation; see the [current CLI](../README.md#commands) for usage.

## Context

- `replay.rs` (697 lines) fuses 5 concerns: plan/report data model, env injection (`inject_interception_env`), a channel-allocation HTTP client (`ControlClient`), prompt dispatch + subprocess supervision (`dispatch_prompt`), and an unrelated byte-replay mode (`execute_wire_replay`).
- `main.rs::run_harness` (used by both `snoop run` and `snoop capture`) duplicates `dispatch_prompt`'s env building and NODE_OPTIONS preload logic with different supervision semantics (`cmd.status()`, inherits stdio, no timeout).
- `handle_start` hand-writes the same env block a third time as shell exports.
- Asset paths are hardcoded literals: `INTERCEPTOR_PATH` in main.rs **and** replay.rs; `CA_CERT_PATH` in replay.rs; `~/.snoop/ca.crt` in main.rs's export strings — even though `interceptor::deploy_interceptor()` already returns the deployed path.
- Original defects: `prompt_index` hardcoded to 0, channel release not RAII-guarded, `trust_mode: String`, non-idempotent archive merge.

## Decision 1 — Deepened module interface

**Split by execution granularity, not by feature: two engines, one seam.**

### `src/harness_runner.rs` (new deep module) — single-invocation executor

- `HarnessRunner` = "run one child process under interception, supervised, return one outcome."
- Authoritative home for: `InterceptionConfig` + new `TrustMode` enum (serde `rename_all = "lowercase"` so existing configs/harnesses.json are byte-compatible), env overlay, NODE_OPTIONS preload, subprocess supervision.
- Public surface:

```rust
pub enum TrustMode { Node, Ssl, Both, None }        // replaces trust_mode: String
pub struct InterceptionConfig { honors_proxy_env: bool, trust_mode: TrustMode, extra_env: BTreeMap<String,String> }

pub struct InterceptionEnv { vars: Vec<(String, String)> }
impl InterceptionEnv {
    pub fn new(port: u16, channel: &str, config: &InterceptionConfig) -> Self;
    pub fn apply(&self, cmd: &mut Command);          // child-process rendering
    pub fn shell_exports(&self) -> Vec<String>;      // `snoop start` rendering
}
pub fn append_node_preload(current: Option<&str>, interceptor_path: &Path) -> String;

pub struct RunRequest<'a> { program, args, prompt: Option<&'a str>, port, channel, config, cwd, timeout, inherit_stdio: bool }
pub struct RunOutcome { exit_code: Option<i32>, success: bool, timed_out: bool, duration_ms: u64, error: Option<String>, stdout: Option<String> }

pub struct HarnessRunner { timeout: Duration, inherit_stdio: bool }
impl HarnessRunner {
    pub fn run_prompt(&self, spec: &HarnessSpec, prompt: &str, port: u16, channel: &str) -> RunOutcome;
    pub fn run_command(&self, argv: &[String], port: u16, channel: &str, config: &InterceptionConfig) -> RunOutcome;
    pub fn supervise(&self, child: Child, stdin_payload: Option<&str>) -> RunOutcome;
}
```

- `run_command` (no HarnessSpec) serves `snoop run` / `snoop capture`; `run_prompt` (spec-aware) serves batch replay. Both funnel into one `supervise`.

### `src/replay.rs` (stays authoritative) — batch orchestration

- `ReplayOrchestrator` becomes the plan executor; `ReplayEngine` remains as the public compat façade (existing callers/tests keep `ReplayEngine::run`).
- Owns: `ReplayPlan`/`ReplayReport`/result types (public contract — keep shapes, add `#[serde(default)]` fields only), `ControlClient` (one shared blocking reqwest client instead of one-per-call), new RAII `ChannelSession`, archive discovery/merge, `run_id` channel naming.
- `execute_wire_replay` stays in replay.rs as a clearly delimited section — it shares nothing with prompt replay except the word "replay"; not worth a file move (churn), but it is a distinct engine internally (`WireReplayEngine` free fn group).

```rust
pub struct ChannelSession { control: ControlClient, channel: String }
impl ChannelSession {
    pub fn acquire(control: &ControlClient, name: &str, log_dir: &Path) -> Result<Self>;
    // Drop: best-effort release_channel, error logged — fixes the current silent leak
}
pub struct ReplayOrchestrator { runner: HarnessRunner, control: ControlClient }
impl ReplayOrchestrator {
    pub fn run(plan: ReplayPlan) -> Result<ReplayReport>;
}
```

### `src/harness.rs` — domain/config model only

- Stays the home of `HarnessSpec` + `HarnessRegistry` (invoke templates, built-ins, `~/.snoop/harnesses.json` overlay). Registry is config, not execution.
- Hardens two weak types while keeping serde compat:
  - `resolve_argv` returns `ResolvedInvocation { argv: Vec<String>, stdin_prompt: Option<String> }` instead of the `(Vec<String>, bool)` tuple.
  - `interception.trust_mode` re-exports `TrustMode` from harness_runner.
- Re-export `InterceptionConfig` from harness_runner so `HarnessSpec` field types don't break callers.

### `src/interceptor.rs` — asset-path ownership

- Add `pub fn interceptor_path() -> PathBuf` and `pub fn ca_cert_path() -> PathBuf` next to `deploy_interceptor()` (which already returns the deployed path).
- Deletes all hardcoded `~/.snoop/snoop-hook.cjs` / `ca.crt` literals from main.rs and replay.rs.

## Decision 2 — Env injection & subprocess supervision consolidation

**Single source: `HarnessRunner` is the only place that builds interception env, spawns, and supervises.**

- `InterceptionEnv::new(port, channel, config)` computes the full overlay in one pure value:
  - Universal base-URL block (ANTHROPIC_BASE_URL, OPENAI_BASE_URL `/v1`, GEMINI_BASE_URL, OLLAMA_HOST) — currently triplicated (handle_start exports, run_harness, dispatch_prompt). It is universal to all harnesses, so it belongs in the overlay, not per-caller.
  - Proxy vars gated by `honors_proxy_env`; trust vars gated by `TrustMode` (kills the current `match trust_mode.as_str()` on a String); SNOOP_PORT/SNOOP_CHANNEL; `extra_env` with `{port}` templating.
  - Proxy/trust values only (no base URLs) when injected into plain `snoop run`? No — current `run_harness` does not set base URLs; preserve that distinction via an `include_base_urls: bool` constructor flag. Default overlay for `snoop run` = proxy+trust+snoop vars; replay overlay adds base URLs. Both renderings come from the same value type, so drift is impossible.
- Two renderers of the same overlay kill the three-way duplication:
  - `apply(&mut Command)` — child processes (`snoop run`, `snoop capture`, replay dispatch).
  - `shell_exports()` — `snoop start` prints these instead of hand-written `println!("export ...")` lines.
- `append_node_preload(current, interceptor_path)` — one idempotent NODE_OPTIONS builder (pure, unit-testable), replacing the two duplicated `-r {path}` contains/append blocks.
- `supervise(child, stdin_payload, timeout)` — one supervision core replacing `dispatch_prompt`'s 50ms try_wait polling loop and `run_harness`'s untimed `status()`. Distinct outcomes (`Exit(code)` / `TimedOut` / `SpawnFailed`) instead of string errors; stdin written (and closed) before the wait loop; `SNOOP_REPLAY_TIMEOUT` read at runner construction, not inside dispatch.
- Stdio policy is a runner parameter: `snoop run` inherits (interactive), batch nulls stdout/stderr (or captures for the report). Same supervise core under both.
- `replay::inject_interception_env` stays as a thin shim: `InterceptionEnv::new(port, channel, config).apply(cmd)` — existing tests keep compiling.
- `main.rs::run_harness` shrinks to: `ensure_proxy_running` → `HarnessRunner::new().run_command(argv, port, "run", &InterceptionConfig::default())`.

## Decision 3 — Boundary between batch replay, single-command execution, capture provenance

**Rule: ownership of the invocation lifecycle vs. ownership of artifacts vs. ownership of identity. Three layers, one direction of dependency.**

| Concern | Owner | Must not |
|---|---|---|
| argv/stdin resolution (template, built-ins, registry) | harness.rs | spawn anything |
| interception env overlay + NODE_OPTIONS preload | harness_runner.rs | read ambient process env (take it as a param) |
| spawn, stdin feed, timeout kill, exit code | harness_runner.rs (`supervise`) | know channels, archives, corpora, manifests |
| channel lease (allocate/release via /__snoop/) | replay.rs (`ChannelSession`) | build commands |
| plan execution, archive discovery/merge, report | replay.rs (`ReplayOrchestrator`) | supervise children directly |
| world pinning (harness version, cwd, env allowlist, ext hashes) | provenance.rs | execute anything |
| CLI dispatch, shell exports, JSON printing | main.rs | construct env vars (ask the overlay) |

- **Batch replay** (ReplayOrchestrator): corpus × harnesses → per-harness archives. Composes HarnessRunner per prompt; owns channel naming (`replay-{run_id}-{harness}`), ChannelSession leases, archive assembly. Never touches Command/env.
- **`snoop run`**: HarnessRunner + default overlay. No channel allocation today (channel `"run"`); optionally allocate a real channel per run later — the seam (runner takes port+channel as params) makes that a one-line change.
- **`snoop capture`**: collect a run manifest and associate it with the captured exchanges. See [provenance](../src/provenance.rs) and [CLI dispatch](../src/main.rs).
- **Batch provenance (new):** `HarnessReplayResult` gains `manifest: Option<RunManifest>` — reuse `provenance::probe_harness_version` at dispatch time so replay reports are comparable across harness versions. No new manifest machinery.

## Defects addressed by the design

1. **`prompt_index` always 0** — `dispatch_prompt` hardcodes `prompt_index: 0` and `run_one_harness`'s loop never passes `entry.index`. Every prompt after the first reports the wrong index. Fix: thread `entry.index` through `RunRequest`.
2. **Channel lease leak** — `let _ = control.release_channel(...)` ignores failure, and any early `?` between allocate and release leaks the channel until daemon restart. Fix: RAII `ChannelSession` (Drop releases; error logged).
3. **Env block triplicated** — handle_start / run_harness / dispatch_prompt (see Decision 2).
4. **NODE_OPTIONS builder duplicated** — run_harness / dispatch_prompt (see Decision 2).
5. **Hardcoded asset paths** — INTERCEPTOR_PATH in 2 files, CA_CERT_PATH in 1, ca.crt literal in main.rs export strings (see Decision 1).
6. **`trust_mode: String`** — match on free-text strings; typo = silently no trust injection. Fix: `TrustMode` enum.
7. **Non-idempotent archive merge** — `find_channel_archive` writes merged output as `archive.jsonl`, which does **not** match the `capture_*.jsonl` scan pattern, so a second merge pass over the same dir re-merges and errors ("more than one") later. Fix: exclude the merged name from the scan (e.g. `archive_merged.jsonl` + filter).
8. **Stdin write result ignored** — `stdin.write_all` after `take()` is `let _ =`; also stdin is never explicitly closed before wait. Fix in `supervise` (write, drop, then wait).
9. **ControlClient builds a fresh reqwest client per call** — health/allocate/release each build one. Fix: one shared blocking client on the struct.
10. **Supervision outcome loss** — timeout vs non-zero exit are both `error: String`; `RunOutcome { timed_out, exit_code, duration_ms }` distinguishes them for the report.

## Migration plan

1. **harness_runner.rs** (new): `TrustMode`, `InterceptionConfig`, `InterceptionEnv`, `append_node_preload`, `RunOutcome`, `HarnessRunner`, `supervise`. Unit tests: overlay matrix (honors_proxy_env × 4 trust modes × `{port}` template), preload idempotency, timeout kill via a sleep fixture.
2. **harness.rs**: `TrustMode` + `ResolvedInvocation`; re-export InterceptionConfig from harness_runner. Existing tests (`builtin`, `resolve_argv`, registry) keep passing unchanged.
3. **replay.rs**: swap `dispatch_prompt` internals to `HarnessRunner::run_prompt`; add `ChannelSession`; fix prompt_index; add per-harness manifest; `ReplayEngine::run` delegates to `ReplayOrchestrator`; `inject_interception_env` becomes the shim. Public types and signatures unchanged.
4. **interceptor.rs**: `interceptor_path()` / `ca_cert_path()`; delete literals from main.rs + replay.rs.
5. **main.rs**: `run_harness` → runner; `handle_start` → `overlay.shell_exports()`; `handle_prompt_replay` unchanged at the CLI surface.
6. **provenance link** (decision-3 seam): `snoop capture` persists the manifest and propagates `SNOOP_RUN_ID`. Sized as a follow-up commit after the core deepening if it threatens the gate.
7. **Gate**: `cargo test` (312 current + new runner tests), `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, live `snoop replay prompts --synthetic --harnesses pi,claude` smoke, record **ADR-0005**.

## References

- [Harness runner](../src/harness_runner.rs) and [ADR 0005](adr/0005-harness-runner-deepening.md)
- [Replay orchestration](../src/replay.rs)
- [Channel allocation](../src/control_api.rs)
