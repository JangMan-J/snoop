# ADR 0006 Addendum: Live-Token Seam Removed

## Context

ADR-0006 listed `LiveSseStreamState::apply_delta` as part of the pure viewport
API. ADR-0007 then removed the in-process broadcast transport that fed it,
because `tokio::sync::broadcast` can never cross the daemon→live process
boundary — leaving `SseEventDelta` and `apply_delta` as an interface with no
producer anywhere in `src/`. The owner ruled the live token view is a
secondary feature that must not shape the project.

## Decision

Delete the orphaned seam outright rather than keep a producer-less interface:

- `SseEventDelta` (models.rs), `LiveSseStreamState` + `apply_delta`
  (viewport.rs), the viewport token pane, the `live_sse` parameter of
  `render_packet_scene` / `render_tui_packet_display`, and
  `ViewportLayoutEngine`'s `sse_buffer` / `append_sse_chunk`.
- Section 6 of the packet scene now always renders the record-based payload
  summary (`bytes_len`, `sse_events_count`, `body_preview`).
- This intentionally amends ADR-0006's listed API: one adapter never appeared,
  so the seam was hypothetical.

## Consequences

- The live TUI remains fully functional via `LogStreamer` tailing — the path
  that always worked.
- If a live token view is ever wanted, the fidelity-correct source is the raw
  body + timing sidecars (ADR-0007), tailed like everything else — not an
  in-memory channel. Build it as a new seam with a real producer, from the
  sidecar artifacts.
