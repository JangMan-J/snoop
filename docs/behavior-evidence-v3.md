# Behavior evidence v3: timing and boundary evidence in the export

This document defines the recorder and the `exchange_boundary` and `exchange_timing` rows in the [v3 export format](contract-export-v3.md).

## Recording rules

1. The envelope is `snoop.contract.v3`. The reference importer rejects v2 rows.
2. Content-encoded streams export event mapping `unavailable` with reason `content-encoded`. No decode-position map ships in this revision.
3. A reconstructed list describes the request passed to the client library. Only an observation at the upstream socket can include headers added by the library. For HTTP/1, the [upstream connector](upstream-transport.md) copies the head above TLS. HTTP/2 forwarded heads are `unavailable`.
4. WebSocket handshakes forward ordered header occurrences. Record each removal required by filtering as a transformation.

## Envelope and common rules

- Every record has `schema_version: "snoop.contract.v3"`, plus `kind` and `evidence_class`.
- All listed fields are required members. Null means inapplicable or unavailable, never omitted. A present field that the matrices below require to be null is invalid.
- Closed value lists are closed for `snoop.contract.v3`.
- Omission reasons: v2's `unsafe-value`, `unsafe-name`, and `unavailable`, plus the new `non-utf8-value`.
- v3 does not backfill capture lines written before the v3 recorder. Applicability takes precedence over legacy `unknown`:
  - `ws`/`ws-turn` timing rows: both `not-applicable`.
  - HTTP request timing: `not-recorded`.
  - Legacy HTTP/SSE response timing: `unknown`. On `sse` exchanges this row still carries the mandatory `event_mapping: unavailable`, `event_mapping_reason: timing-unavailable`.
  - `ws-turn` boundary rows: `not-applicable`. Legacy handshake and HTTP boundary rows: `unknown`.
  - Every other nullable field on an `unknown` row is null.
- Every non-null timing integer, offset, and duration is nonnegative. Offsets within a timing artifact are nondecreasing in read order.
- Artifacts keep the v2 rules: the artifact ID is the SHA-256 of the exact bytes, paths are relative under `bytes/`, and digest and length are verified before import.
- New media types: `application/x-snoop-timing+json`, `message/http-head`, and `application/x-snoop-header-occurrences+json`. Head and occurrence artifacts contain raw credentials and are protected like entity artifacts.

## `exchange` (changed)

- Removed: `headers`. The header projections move to `exchange_boundary`.
- Added:

| Field | Values |
|---|---|
| `duration_us` | Integer or null. |
| `duration_resolution` | `microsecond`, `millisecond`, or null. Null iff `duration_us` is null. |
| `duration_basis` | `pipeline-start-to-record`, `ws-handshake-start-to-record`, `ws-turn-open-to-last-server-message`, `stdio-request-to-response`, `unknown`. |

Duration semantics:

- The duration is a monotonic observation by the capture record. It makes no semantic-completion claim and is independent of `exchange_timing.last_read_offset_us`.
- `pipeline-start-to-record`: from the start of [`RequestPipeline::run`](../src/pipeline.rs) after reading the client request to record construction after relay or failure.
- `ws-handshake-start-to-record`: from the start of the upgrade to handshake record construction after [`WsRelay::run`](../src/websocket.rs) writes the 101 response.
- `ws-turn-open-to-last-server-message`: [`Turn::finish`](../src/websocket.rs) uses the offset of the last server message from the start of the turn, or 0 if none arrived.
- `stdio-request-to-response`: [`src/stdio.rs`](../src/stdio.rs) measures elapsed time for a JSON-RPC exchange or raw stream turn. A notification has no reply and records a duration of 0.
- The v3 recorder records microseconds natively (`duration_resolution: microsecond`).
- A capture line that carries only `duration_ms` exports `duration_us = duration_ms * 1000`, `duration_resolution: millisecond`, and `duration_basis: unknown`. This avoids false microsecond precision.

## `exchange_timing` (new)

Every exchange has exactly two rows, `side: request` and `side: response`. Row assignment:

- Transport `ws` or `ws-turn`: both rows are `not-applicable`. This overrides the request-side `not-recorded` rule. Message timing stays in `ws_message.timestamp`/`offset_us`, unchanged, and the derived per-turn timing sidecar is not exported.
- Otherwise, the request row is `not-recorded`: the request is read whole before timing starts, and no request timing instrumentation exists.
- Otherwise, the response row takes its state from the response timing observation:

| State | Meaning |
|---|---|
| `complete` | Upstream entity read ended at EOF; the artifact holds every recorded read. |
| `interrupted` | Entity read ended early (upstream error, capture stop). The artifact holds the reads that happened. |
| `capture-disabled` | The profile does not persist timing. Timing persists when `body` or `http-raw` is on, so this means `shape` or `minimal`, not `redacted`. |
| `persistence-failed` | The recorder observed timing but failed to write it. |
| `no-entity` | No response entity: snoop-origin 502, HEAD, 1xx, 204, 304. |
| `unknown` | Pre-v3 capture line. |

Fields:

| Field | Non-null when | Values |
|---|---|---|
| `exchange_id`, `side` | always | FK; `request`, `response`. |
| `state` | always | `complete`, `interrupted`, `capture-disabled`, `persistence-failed`, `no-entity`, `not-recorded`, `not-applicable`, `unknown`. |
| `timing_artifact_id` | state ∈ {complete, interrupted} | Exact persisted sidecar bytes. |
| `timed_entity` | state ∈ {complete, interrupted, persistence-failed} | `http-response-entity`. |
| `clock_origin` | same as `timed_entity` | `pipeline-start`. |
| `granularity`, `version` | same as `timed_entity` | `transport-read`; `1`. |
| `reads`, `bytes_total`, `last_read_offset_us` | state ∈ {complete, interrupted} | Integers. `last_read_offset_us` is null when `reads` is 0. |
| `empty_reads` | same as `timed_entity` | `recorded` or `dropped`. |
| `entity_artifact_id` | state ∈ {complete, interrupted} and the raw response entity artifact exists | Artifact ID. |
| `event_mapping` | side = response and exchange `transport` = `sse` | `identity` or `unavailable`. |
| `event_mapping_reason` | `event_mapping` = `unavailable` | `content-encoded`, `timing-unavailable`, `entity-unavailable`. |
| `event_mapping_derivation` | `event_mapping` = `identity` | `timing-identity-span.v1`. |

Timing semantics:

- Timing state is independent of body evidence and of `terminal.transport_outcome`.
- Example: with `redacted`, timing is `complete` while the entity is `capture-disabled`.
- Example: a [failed write](../tests/default_daemon_acceptance_test.rs) can leave timing and both bodies in `persistence-failed` even when the transport reports `clean-eof`.
- Offsets are microseconds from `pipeline-start`, which is monotonic and not UTC. `exchange.observed_at` is the UTC request-ingress time; the gap from ingress to pipeline start is not recorded.
- Lengths address the content-encoded entity bytes after HTTP transfer decoding. They exclude chunk framing.
- `empty_reads`: in [the response pipeline](../src/pipeline.rs), `stream_sse_response` skips empty reads (`dropped`), while `read_response_entity` records them as `len: 0` (`recorded`).
- Timing artifact format:
  - The exact bytes of the recorder's `*.http.timing.json`: a JSON object with `version` (1), `granularity` (`transport-read` for network traffic, `stdio-message` or `stdio-chunk` for stdio), `chunks` (array of `{offset_us, len}` in read order), and `exchange_id`.
  - Consumers parse it. They must not re-serialize it for identity.

Timing/entity consistency (G). Both artifacts are fed by the same reads (`src/pipeline.rs` SSE and buffered loops), so:

- When `timing_artifact_id` and `entity_artifact_id` are both non-null, `bytes_total` must equal the entity artifact length, and `reads` must equal the artifact's `chunks` length. This holds for both `complete` and `interrupted`, because an interrupted entity artifact holds exactly the prefix that was read.
- Timing `complete` requires `response_evidence` ∈ {complete, capture-disabled, persistence-failed}. Timing `interrupted` requires `response_evidence` ∈ {interrupted, capture-disabled, persistence-failed}. Any other pairing is invalid.
- When the entity artifact is absent, `entity_artifact_id` is null and no length equality applies. The timing record stands alone.
- When timing is absent, no timing check applies to the entity.
- A mismatch in any rule above makes the bundle invalid. The rules make no allowance for "truncated differently".

Event mapping (F). `event_mapping` is null for the request side, for every non-`sse` transport, and for `ws`/`ws-turn`. For a response on an `sse` exchange, the first matching rule applies:

1. Timing state ∉ {complete, interrupted}: `unavailable`, reason `timing-unavailable`. This covers `no-entity`, `capture-disabled`, `persistence-failed`, and `unknown`.
2. `response_decoding` is non-null (a content encoding other than identity): `unavailable`, reason `content-encoded`.
3. `entity_artifact_id` is null: `unavailable`, reason `entity-unavailable`.
4. Otherwise `identity`. The `stream_event` spans index the selected view, which here is exactly the raw entity artifact that the reads cover.

Zero reads with state `complete` map as `identity` with no events.

## `stream_event` (changed)

Added `arrival_read_index` (integer or null):

- It is non-null iff the exchange's response timing row has `event_mapping: identity`.
- Its value is the smallest `i` such that `sum(chunks[0..=i].len) >= byte_end`, where `byte_end` is exclusive.
- The arrival offset is `chunks[arrival_read_index].offset_us`.
- Zero-length reads never satisfy the rule first, because an earlier read already reached the same cumulative length.
- It measures observation at snoop, not provider emission time. Events on `ws-turn` exchanges keep null.

## `exchange_boundary` (new)

Every exchange has exactly four rows, with `boundary` ∈ {`received-request`, `forwarded-request`, `upstream-response`, `relayed-response`}.

| Field | Values |
|---|---|
| `exchange_id`, `boundary` | FK; see above. |
| `state` | `observed`, `reconstructed`, `unavailable`, `not-applicable`, `capture-disabled`, `persistence-failed`, `unknown`. |
| `observation_point` | See the list below. |
| `http_version` | `HTTP/1.0`, `HTTP/1.1`, `HTTP/2`, or null. |
| `http_version_source` | `request-line`, `status-line`, `negotiated-response`, `written-by-snoop`, or null. Null iff `http_version` is null. |
| `status` | Integer or null. |
| `order` | `wire-order`, `library-map-order`, `occurrence-list-order`, `unavailable`. |
| `name_case` | `wire-case`, `library-lowercased`, `unavailable`. |
| `duplicates` | `preserved`, `unavailable`. |
| `head_artifact_id` | Artifact ID or null. |
| `header_count` | Integer or null. |
| `headers` | Array of `[name, value]` pairs, or null. |
| `transformations` | Array of `{code, header_name}`, possibly empty. |
| `transformations_state` | `complete`, `partial`, `not-applicable`. |
| `omissions` | Array of `{pointer, reason}`, possibly empty. |

Observation points:

- `client-socket-head`: bytes parsed from, or written to, the client connection, after TLS termination for MITM.
- `upstream-socket-head`: bytes written to the upstream connection, captured by snoop's upstream connector above TLS (hyper-util client with a byte-teeing connector; see the implementation note under decision 3). HTTP/1 only.
- `snoop-to-client-library`: the ordered occurrence list snoop passed to reqwest.
- `client-library-headermap`: reqwest's response `HeaderMap`.

Order, case, and duplicates describe the raw artifact observation relative to the wire at that boundary, not the safe projection. Projected names are always ASCII-lowercased, so `wire-case` means the artifact keeps wire case, not that `headers` does. When the artifact is absent but `headers` is non-null (`persistence-failed`, `capture-disabled`), the three fields describe the observation that produced the redacted list:

- `wire-order` / `wire-case`: the entries come from the exact head bytes.
- `library-map-order` / `library-lowercased`: the entries come from `HeaderMap` iteration. They are not wire order, and names are normalized.
- `occurrence-list-order`: the order of snoop's own pre-library list. It makes no claim about the wire.
- `duplicates: preserved`: every occurrence at that point is present.
- When `headers` is null, all three are `unavailable`.

### State and nullability matrix

| state | `observation_point` | `head_artifact_id`, `header_count` | `headers` | `http_version` | `status` | `transformations_state` |
|---|---|---|---|---|---|---|
| `observed` | non-null | non-null | non-null | non-null | response boundaries non-null, request null | per boundary (below) |
| `reconstructed` | `snoop-to-client-library` | non-null | non-null | null | null | `partial` |
| `persistence-failed` | non-null | null | non-null from the record's redacted evidence, else null | as observed | as observed | per boundary |
| `capture-disabled` | non-null | null | non-null from the record's redacted evidence, else null | as observed | as observed | per boundary |
| `unavailable` | null | null | null | null | null | `partial` for forwarded, else `not-applicable` |
| `not-applicable` | null | null | null | null | null | `not-applicable` |
| `unknown` | null | null | null | null | null | `not-applicable` |

In the matrix:

- "As observed" means the value is non-null when snoop recorded it, even though the artifact is missing.
- `header_count` equals the number of entries in `headers` whenever both are non-null.
- `transformations` is empty when `transformations_state` is `not-applicable`.

### Rows by boundary

- `received-request`:
  - State: `observed` at `client-socket-head` with `wire-order`, `wire-case`, `preserved`.
  - Artifact: the exact request head bytes.
  - `http_version` from the request line (`request-line`).
  - Transformations: none; `not-applicable`.
- `forwarded-request`:
  - Without the tap: `reconstructed` at `snoop-to-client-library`, with `occurrence-list-order`, `name_case: unavailable`, `duplicates: preserved`, and the occurrence-list artifact.
  - With the tap, HTTP/1: `observed` at `upstream-socket-head` with `wire-order`, `wire-case`, `preserved`, the exact head bytes, and `http_version` from the request line.
  - HTTP/2 or no correlated head: `unavailable`.
  - Transformations: `complete` when `observed` (library changes are derived from the tapped head versus snoop's list), otherwise `partial`.
- `upstream-response`:
  - `observed` at `client-library-headermap` with `library-map-order`, `library-lowercased`, `preserved`.
  - Artifact: the occurrence list.
  - `http_version` from `Response::version()` (`negotiated-response`).
  - `not-applicable` when no upstream response exists (snoop-origin 502).
  - Never `wire-order`.
  - Transformations: none; `not-applicable`.
- `relayed-response`:
  - `observed` at `client-socket-head`.
  - Artifact: the exact head bytes snoop wrote.
  - `http_version: HTTP/1.1` (`written-by-snoop`).
  - Transformations: `complete`, recorded where snoop applies them.

WebSocket:

- A WS handshake (`transport: ws`) gets the same four rows through the WS client, and the tap covers that client too.
- A `ws-turn` exchange gets four `not-applicable` rows, because it inherits its handshake.

### Transformations

Each entry is `{code, header_name}`. Codes apply relative to the preceding boundary on the same side.

Named codes carry the affected header name, lowercase:

- On `forwarded-request`:
  - `removed-proxy-control` (`x-snoop-channel`, `x-snoop-probe-id`), `removed-host`, `removed-accept-encoding`, `removed-content-length`, `removed-transfer-encoding`, `removed-ws-extensions`.
  - Only when observed: `library-added`, `name-lowercased`.
- On `relayed-response`:
  - `removed-content-length`, `removed-transfer-encoding`, `removed-connection`, `removed-keep-alive`, `non-utf8-value-dropped`, `added-connection-close`, `added-transfer-encoding-chunked`, `added-content-length`.

Unnamed codes carry `header_name: null` with no omission:

- On `forwarded-request`: `body-dechunked`.
- On `relayed-response`: `reason-phrase-replaced`, `http-version-changed`, `status-synthesized`.

Transformations never carry values. A named code whose name is unsafe carries null plus an omission at `/transformations/<i>/header_name` with reason `unsafe-name`.

### Protected artifact formats (C)

`message/http-head`:

- The exact bytes from the first byte of the start line through the last byte of the empty line that ends the head. That includes the final CRLF CRLF, or LF LF when the peer used bare LF. No body bytes are included.
- Received heads are the bytes snoop read.
- Relayed heads are the bytes snoop wrote.
- Tapped forwarded heads are the bytes hyper wrote, as seen above TLS.

`application/x-snoop-header-occurrences+json`:

- UTF-8 compact JSON, members in this order, no trailing newline:

```json
{"schema":"snoop.header-occurrences.v1","exchange_id":"<uuid>","boundary":"forwarded-request|upstream-response","observation_point":"snoop-to-client-library|client-library-headermap","http_version":null,"status":null,"occurrences":[{"name":"<name>","value_b64":"<base64>"}]}
```

- `name` is the header name exactly as held at that point: snoop's received name bytes for `snoop-to-client-library`, and the `http::HeaderName` for `client-library-headermap`. Both are RFC 9110 tokens and therefore ASCII.
- `value_b64` is RFC 4648 §4 base64, with padding, of the exact value bytes (`HeaderValue::as_bytes()` or the passed bytes). It is lossless for obs-text and non-UTF-8 bytes, and it keeps optional whitespace.
- `http_version` and `status` are null for `forwarded-request`, and set for `upstream-response`.
- The artifact ID is the digest of these exact bytes. Consumers parse them and must not re-serialize for identity.

### Safe projection (`headers`)

- Entries appear in artifact order, one per occurrence. For head-bytes artifacts that means one per physical field line.
- Name: the exact name bytes, ASCII-lowercased. It becomes null, with omission `/headers/<i>/0` and reason `unsafe-name`, when the name fails the v2 unsafe-name policy or contains a byte outside RFC 9110 `tchar`.
- Value: the exact value bytes with leading and trailing SP/HTAB removed, as a UTF-8 string. It becomes null with omission `/headers/<i>/1` when either rule applies:
  - The v2 credential policy matches: reason `unsafe-value`. This covers secret-named headers, `cookie`/`set-cookie`, credential-shaped values, and `sha256:` markers.
  - The bytes are not valid UTF-8: reason `non-utf8-value`. The projection never converts lossily.
- Every null name or value has exactly one omission. No omission points at a non-null slot.

## Producer changes

- `models.rs`: explicit response timing evidence state and empty-read policy; `duration_us` and `duration_resolution`; boundary records carrying redacted occurrence lists, transformations, versions, and artifact references.
- `connection_handler.rs` / `pipeline.rs`:
  - Retain the received head bytes.
  - Record snoop's forwarded occurrence list and its transformations.
  - Keep non-UTF-8 upstream values: record them, stop dropping them silently, and record `non-utf8-value-dropped` where the relay still drops them.
  - Record `resp.version()`, the relayed head bytes, and relayed transformations.
- `websocket.rs`: forward ordered occurrences (decision 4); boundary rows for the handshake; the tap on the WS client.
- Upstream transport: hyper-util's connector copies the HTTP/1 request head and correlates it with its exchange. HTTP/2 heads are unavailable.
- `capture_sink.rs`: head and occurrence sidecars gated by `http-raw`; timing state.
- `contract_export.rs`, spec, reference importer schema: v3 rows; strict row counts, matrices, and cross-checks; new fixtures.

## Acceptance (producer)

Timing:

- Exported timing artifacts verify with the capture directory moved away.
- Offsets, lengths, `bytes_total`, `reads`, `empty_reads`, and origin match the recorded values.
- States exercised:
  - `complete`: SSE and buffered.
  - `interrupted`: upstream truncation and capture stop.
  - `capture-disabled`: the `shape` profile.
  - `redacted`: timing `complete` with the entity `capture-disabled`.
  - `persistence-failed`: timing fails while the entity persists, and the entity fails while timing persists.
  - `no-entity`: snoop-origin 502 and HEAD.
- Identity SSE, including an event split across reads: `arrival_read_index` is the first read whose cumulative end reaches `byte_end`.
- gzip SSE: `unavailable`/`content-encoded`, with null indexes.
- WS rows are `not-applicable`, and `ws_message` values are unchanged from the previous export format.

Boundaries:

- A controlled HTTP/1 upstream (plain and TLS) records its received head bytes. The observed `forwarded-request` artifact must equal them byte-for-byte, library additions included.
- Repeated headers, OWS values, and mixed-case names are exercised, along with a non-UTF-8 upstream value.
- `http_version` is checked with HTTP/1.1 and h2 (ALPN) fixtures. The h2 forwarded row is `unavailable`, reported as a named limitation.
- Removal of accept-encoding and WS extensions is exercised, as is the WS duplicate-header fix.
- Every relayed transformation matches the bytes the client received.
- `upstream-response` is never `wire-order`.
- Omissions cover every null name and value.

Fixture coverage:

- Exercise complete and incomplete exchanges (upstream truncation, capture stop, WS fragment), persistence failures (entity, timing, journal, head) and content encoding (zstd request, gzip response, gzip SSE).
- Import each export with its source directory unavailable to verify that the bundle stands alone.
