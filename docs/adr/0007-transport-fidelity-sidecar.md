# ADR 0007: Transport Fidelity — Raw SSE Body + Per-Chunk Timing Sidecar

## Context

The transport layer is a fidelity requirement. Prior to this ADR, the live
per-token stream was carried by a `tokio::sync::broadcast::Sender<SseEventDelta>`
behind a process-global `OnceLock` (`src/proxy.rs`). Because `snoop daemon`,
`snoop live`, and `snoop run` are separate OS processes
(`DaemonLifecycle::ensure_running` spawns `snoop daemon`), and
`tokio::sync::broadcast` is in-process-only, the ordered per-token stream was
generated and then silently dropped — it never crossed the process boundary.

What was persisted to the capture JSONL was only *aggregates* of that stream:
`sse_events_count`, a `sse_event_counts` histogram, and a truncated
`body_preview`. `SseEventDelta` itself was a lossy derived parse
(`String::from_utf8_lossy`, `trim()`, dropping non-text events, provider-specific
reshaping), so it was never the fidelity artifact. The true raw artifact —
`accumulated_bytes`, the complete raw SSE body assembled during
`stream_sse_response` — was discarded after being reduced to a preview.

## Decision

1. Capture the **raw SSE response body** (`accumulated_bytes`) byte-for-byte and
   persist it to a content-addressed sidecar via the existing `BodyRef` pattern
   (`CaptureSink::write_body_sidecar_to`). The canonical `ResponseLogRecord`
   carries a typed reference + content hash, not inline bytes.
2. Capture **per-chunk arrival timing** as monotonic offsets (microseconds since
   request ingress), because timing is part of transport fidelity and raw bytes
   alone cannot reconstruct it. Persist timing to a sibling sidecar.
3. Self-describe the capture in the artifact: `timing_granularity` and
   `timing_version` fields, so consumers can distinguish "transport-read"
   arrival times from SSE-event times without archaeology.
4. Make `timestamp` mean **request ingress** (hoisted to the top of
   `RequestPipeline::run`), anchored to the same `Instant` used for offsets.
5. Make the 502 (upstream-failure) branch's `transport_flags` additive and
   honest (`upstream-error` / `synthesized-response`) rather than falsely
   claiming `reframed-by-snoop`. Fix the reader that fabricates
   `reframed-by-snoop` for missing flags.
6. Flag mid-stream transport truncation (`Err(_) => break`) explicitly, so a
   truncated sidecar is never mistaken for a complete one.
7. Remove the dead cross-process broadcast transport (`get_sse_sender` global,
   `sse_tx` plumbing on `ProxyServer`/`ConnectionHandler`/`RequestPipeline`,
   `publish_sse_delta`, and the starved `live.rs` drain loop). The
   `SseEventDelta` type and `LiveSseStreamState::apply_delta` viewport API are
   retained (ADR-0006) pending a separate live-view decision.
8. Fix the pointer-extractor shadowing bug: a present-but-wrong-typed primary
   pointer must not silently fall through to a later fallback pointer
   (first-present wins), which misattributed which wire field was read.

## Consequences

- **Lossless transport capture:** The raw wire bytes and their arrival timing
  are durable and replayable; no longer discarded after preview aggregation.
- **Locality:** Raw-body + timing sidecar persistence concentrates in
  `CaptureSink`; `RequestPipeline` remains the shaping/forwarding module.
- **Schema additive:** `ResponseLogRecord` gains an optional sidecar reference;
  `body_preview` remains a derived convenience view (non-authoritative).
- **Timing fidelity:** Monotonic offsets are non-decreasing and replay-native;
  a single ingress wall-clock anchor is the only absolute timestamp.
- **Lying flag corrected:** The 502 branch and the parsing reader no longer
  assert transport claims that did not occur (absent flags deserialize empty).
- **Leverage:** `RequestPipeline::run` builds the request half once, not once
  per outcome branch; the response half is the only branch variable.

## Non-goals

- The `SseEventDelta` live-token view is **demoted** to a secondary, non-fidelity
  derived view. Its fate (keep/remove, and the `cumulative_tokens` miscount) is
  deferred to a follow-up ADR on the live view.
- This ADR does not restructure non-SSE reads to streaming; the non-SSE branch
  records coarse whole-body timing only.
- Extractor tri-state representation (distinguishing "absent" from
  "present-but-mistyped" at the observation layer) is a known follow-up; this
  ADR only fixes the misattribution (shadowing), not the tri-state schema.
