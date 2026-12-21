# ADR 0006: LogStreamer & Pure Viewport TUI Scene Renderer Decoupling

## Context
In `src/live.rs` (877 lines), crossterm terminal lifecycle (`TerminalGuard`), event polling (keyboard & mouse), log file scanning (`WalkDir` on every loop tick), full-file re-reading (`read_all_records` every 50ms), SSE streaming aggregation, and ANSI box rendering were tangled together. UI rendering could not be tested without an initialized terminal, and disk I/O was wasteful.

## Decision
1. Extract data ingestion and log discovery into `src/log_streamer.rs`:
   - `LogStreamer` tracks incremental file byte offsets without re-parsing already-processed lines.
   - Zero terminal, stdout, or UI dependencies.
   - Clean `StreamEvent` enumeration (`NoChange`, `NewRecord`, `Rotated`, `Standby`).
2. Deepen `src/viewport.rs` into the authoritative, pure scene layout engine:
   - `RenderScene` (`lines`, `click_targets`, `click_map`).
   - `render_packet_scene` and `render_standby_scene` pure functions taking `CaptureRecord`, `TuiState`, `LiveSseStreamState`, and `ViewportDimensions`.
   - 100% deterministic and unit-testable in memory with no hardware dependencies.
   - `LiveSseStreamState::apply_delta` encapsulating token buffer accumulation.
   - `ViewportLayoutEngine` adapting to `render_packet_scene` for backward compatibility.
3. Reduce `src/live.rs` into a thin shell managing crossterm raw-mode lifecycle and event dispatch, delegating all log tailing to `LogStreamer` and rendering to `viewport`.

## Consequences
- **Performance:** Eliminated full-file re-reads and directory scans per poll tick.
- **Testability:** Complete UI scene generation and layout are testable in memory across viewport dimensions.
- **Zero Breaking Changes:** Backward-compatible re-exports and shims keep existing CLI commands and test suites passing unmodified.
