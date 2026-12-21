---
status: accepted
---

# ADR 0012: Pipeline Seams — Plug-and-Play Internals, Frozen Exterior

Date: 2026-11-19. Decided with the owner: full internal seams,
staged implementation behind the gate, hard compatibility.

## Why

Today the only capture pipeline is the proxy's: connection handler →
`RequestPipeline` → hyper upstream client → `CaptureSink`. The Envoy
adaptation plan needs a second ingress that produces the same records
without snoop forwarding anything, the wire lab needs cassette
transports, and cadence work needs stream sources with different
timing granularity. None of that should fork the processing core.

## The seams

Data crosses each seam as owned values already in the tree; socket
types never cross S1–S3.

| Seam | Contract | Today | Next implementations |
|---|---|---|---|
| S1 Ingress | Produce an `Exchange` (method, path, upstream URL, headers + evidence, body, received head) | proxy connection handler | Envoy tap importer, replay feed |
| S2 Transport | `UpstreamTransport::send(method, url, headers, body) -> UpstreamResponse` (response + forwarded-head tap observation) | hyper-util tap client | cassette/stub client, Envoy (no forwarding: respond-only path) |
| S3 Processing | `shape_request` + `RequestPipeline::respond`: Exchange + transport outcome → `CaptureRecord` + artifacts | one pipeline | unchanged; shared by every ingress |
| S4 Stream relay | Body-chunk source + downstream writer, `ChunkArrival` timing per read | hyper `Incoming` frames | WS journal replay, finer-grained sources for cadence |
| S5 Sink | `CaptureSpec::apply` + record/sidecar write | `CaptureSink` | in-memory test sink |
| S6 Read views | Read-time over captures (tool-contract, diff, cadence) | views + scripts | unchanged |

## Rules

- Hard compatibility: capture record schema, contract v3, CLI, and
  watch behavior do not change across seam slices. A slice that needs
  a format change needs its own ADR.
- A seam is real only when a test swaps the implementation and the
  pipeline still produces evidence-bearing records. Renames and module
  moves alone do not count.
- No public plugin API. Seams are crate-internal traits and owned
  types; external pipelines wait until two internal implementations
  prove the shapes.

## Slice order

1. **S2 transport trait** (this slice): `UpstreamTransport` implemented
   by the hyper tap client; `RequestPipeline` holds the trait object;
   a refusing stub transport in tests proves the swap.
2. **S5 sink trait** (landed): `RecordSink` implemented by
   `CaptureSink`; HTTP and WebSocket record writes cross it, while the
   concrete sink remains the allocation/journal substrate. An
   in-memory sink in the handler test proves records land swapped.
3. **S1 ingress assembler** (landed): routed requests cross as
   `IngressParts -> IngressEnvelope` through `IngressAssembler`; the
   proxy assembler is a field-for-field move, and a swapped assembler
   in the handler test proves the joint. Socket reading stays with
   the connection handler; an Envoy importer assembles the same
   envelope from tap observations.
4. **S4 chunk source** (landed): both relay loops consume
   `BodyChunkSource`; the hyper source preserves the idle timeout,
   trailer skipping, and `transport-read` granularity verbatim. A
   scripted source in tests drives the SSE relay with its own
   granularity label.

All named seams now exist. Remaining work is second implementations
(Envoy ingress, cassette transport, finer-grained chunk sources for
cadence), each landing behind its seam without touching S3.

## Alternatives considered

- Generic `RequestPipeline<T: UpstreamTransport>`: ripples a type
  parameter through the connection handler for no runtime benefit;
  `Arc<dyn>` keeps construction sites unchanged.
- Big-bang rewrite of all seams at once: rejected by the owner in
  favor of gated slices, each leaving the tree green.
