# Contract export v3

Status: implemented interchange revision, 2026-09-27.
The exporter emits `schema_version: "snoop.contract.v3"`.

The [recorder contract](behavior-evidence-v3.md) defines timing and boundary evidence. This page describes how the exporter represents it and how the reference importer checks it.

## Scope of this revision

v3 gives a consumer response-timing and observation-boundary evidence that v2 did not carry:

- Per-exchange duration in microseconds, with an explicit basis, replacing the millisecond-only `duration_ms`.
- Two `exchange_timing` rows per exchange (`request`, `response`): whether, and how, response bytes' arrival was timed.
- Four `exchange_boundary` rows per exchange (`received-request`, `forwarded-request`, `upstream-response`, `relayed-response`): what snoop can state about the header wire form at each point the request or response crossed a boundary, including a safe redacted projection and named transformations.
- `stream_event.arrival_read_index`: which timed read completed each SSE event's bytes, when the timing evidence supports mapping it (identity SSE only).

For HTTP/1, the [upstream connector](upstream-transport.md) can observe the forwarded request head. [Recorder tests](../tests/v3_recorder_test.rs) compare the artifact with the exact bytes received by a controlled upstream. The [synthetic fixtures](../tests/support/synthetic_bundle.rs) also cover unavailable, disabled and missing evidence without a provider connection.

## Envelope and common rules

Same shape as v2, with these changes:

- Every record has `schema_version: "snoop.contract.v3"`. Importing a `v2`-labeled or unrecognized `schema_version` fails the whole import; there is no automatic upgrade.
- Omission reasons: v2's `unsafe-value`, `unsafe-name`, and `unavailable`, plus `non-utf8-value` (a header value the recorder held but could not decode as UTF-8).
- Every non-null timing integer, offset, and duration is nonnegative. Offsets within one timing artifact are nondecreasing in read order.
- New media types: `application/x-snoop-timing+json`, `message/http-head`, `application/x-snoop-header-occurrences+json`. Head and occurrence artifacts carry raw credentials and are protected exactly like entity artifacts.

### Applicability precedence over legacy `unknown`

v3 never backfills evidence for a capture line written before the v3 recorder (`CaptureRecord.evidence` absent or default). Where a row would otherwise be legacy-`unknown`, applicability takes precedence instead:

- `ws`/`ws-turn` `exchange_timing` rows (both sides): always `not-applicable`, regardless of what the record's evidence says. WS timing is never routed through this contract's timing rows.
- HTTP/SSE `request` `exchange_timing`: always `not-recorded` (the request is read to completion before forwarding; the recorder never times it).
- Legacy (pre-v3) HTTP/SSE `response` `exchange_timing`: `unknown`. On an `sse` exchange this row still carries `event_mapping: unavailable`, `event_mapping_reason: timing-unavailable` -- an SSE row's `event_mapping` triad is never absent.
- `ws-turn` `exchange_boundary` rows (all four): always `not-applicable` -- a turn inherits its handshake's boundaries, never restates them.
- Legacy handshake and HTTP `exchange_boundary` rows: `unknown`.
- Every other nullable field on an `unknown` or `not-applicable` row is null, and `transformations` is empty.

Implementation: `build_exchange_timing` / `build_exchange_boundary_rows` in `src/contract_export.rs`.

## `exchange` (changed)

- **Removed:** `headers`. Header projections moved to `exchange_boundary`; a v3 consumer that wants either side's headers reads the matching boundary row, not the exchange row.
- **Added:**

| Field | Values |
|---|---|
| `duration_us` | Integer or null. |
| `duration_resolution` | `microsecond`, `millisecond`, or null. Null iff `duration_us` is null. |
| `duration_basis` | `pipeline-start-to-record`, `ws-handshake-start-to-record`, `ws-turn-open-to-last-server-message`, `stdio-request-to-response`, `unknown`. |

Stdio uses the `http` row layout with `method: STDIO`, `target_port: null` and `duration_basis: stdio-request-to-response`. The importer checks the original capture for stdio metadata. Network exchanges require a positive port.

Duration semantics:

- A monotonic observation by the capture record. It makes no semantic-completion claim, and is independent of `exchange_timing.last_read_offset_us`.
- A capture line carrying only the legacy `duration_ms` (no v3 duration evidence) exports `duration_us: duration_ms * 1000`, `duration_resolution: millisecond`, `duration_basis: unknown` -- the millisecond value scaled up, never claiming microsecond precision the recorder never observed.

Implementation: `duration_fields` in `src/contract_export.rs`.

## `exchange_timing` (new)

Exactly two rows per exchange: `side: "request"` and `side: "response"`. Key `(exchange_id, side)`.

| Field | Meaning |
|---|---|
| `state` | `not-recorded`, `not-applicable`, `complete`, `interrupted`, `capture-disabled`, `persistence-failed`, `no-entity`, `unknown`. |
| `timing_artifact_id` | The `application/x-snoop-timing+json` artifact, non-null only for `complete`/`interrupted`. |
| `timed_entity`, `clock_origin`, `granularity`, `version` | Non-null for `complete`, `interrupted`, `persistence-failed`; null otherwise. `timed_entity` is always `http-response-entity`; `clock_origin` is `pipeline-start`; `granularity` is `transport-read`; `version` is `1`. |
| `reads`, `bytes_total`, `last_read_offset_us` | Derived from the timing artifact's chunks, non-null only for `complete`/`interrupted`. |
| `empty_reads` | `recorded` or `dropped`. Non-null whenever `timed_entity` is non-null (i.e. also for `persistence-failed`); required, never defaulted -- the exporter fails the export rather than guess it. |
| `entity_artifact_id` | The response body artifact the timing covers, when both exist. |
| `event_mapping`, `event_mapping_reason`, `event_mapping_derivation` | SSE only (rule F, below); null on every non-`sse` row. |

Response-side state comes directly from the recorder's `RecordEvidence.response_timing` (an `EvidenceState`), mapped 1:1 to the row's `state` vocabulary; `capture-disabled`/`persistence-failed`/`no-entity`/`unknown` states carry no timing artifact.

### Rule G: timing/entity consistency

Enforced by both the exporter (it refuses to export an inconsistent bundle) and the reference importer (it refuses to import one):

- `bytes_total` (the sum of the timing artifact's chunk lengths) must equal `entity_artifact_id`'s `bytes_len` exactly, whenever both are present.
- `state: complete` requires `response_evidence` to be `complete`, `capture-disabled`, or `persistence-failed`.
- `state: interrupted` requires `response_evidence` to be `interrupted`, `capture-disabled`, or `persistence-failed`.

### Rule F: SSE `event_mapping`

Only `sse` transport rows carry this triad; every other transport's response row has all three null.

| Condition | `event_mapping` | `event_mapping_reason` |
|---|---|---|
| Timing state not `complete`/`interrupted` | `unavailable` | `timing-unavailable` |
| Response is content-encoded (`response_decoding` present) | `unavailable` | `content-encoded` |
| No entity artifact | `unavailable` | `entity-unavailable` |
| Otherwise | `identity` | null (`event_mapping_derivation: "timing-identity-span.v1"`) |

Implementation: `build_exchange_timing`, `exchange_timing_row` in `src/contract_export.rs`; cross-checked by `validate_exchange_timing_cross` in `tests/support/contract_import.rs`.

## `exchange_boundary` (new)

Exactly four rows per exchange, one per named boundary: `received-request`, `forwarded-request`, `upstream-response`, `relayed-response`. Key `(exchange_id, boundary)`.

| Field | Meaning |
|---|---|
| `state` | `observed`, `reconstructed`, `unavailable`, `not-applicable`, `capture-disabled`, `persistence-failed`, `unknown`. |
| `observation_point` | `client-socket-head`, `upstream-socket-head`, `snoop-to-client-library`, `client-library-headermap`, or null. |
| `http_version`, `http_version_source`, `status` | Wire facts where known; `http_version_source` is one of `request-line`, `status-line`, `negotiated-response`, `written-by-snoop`. |
| `order`, `name_case`, `duplicates` | Describe the **raw artifact's** relation to the wire at that point (`wire-order`/`wire-case`, `library-map-order`/`library-lowercased`, `occurrence-list-order`, `preserved`, `unavailable`) -- not the safe projection, which is always lowercase-name/artifact-order regardless. |
| `head_artifact_id`, `header_count` | The raw artifact (when persisted) and its occurrence count; `header_count` equals `headers.length` whenever both are non-null. |
| `headers` | The safe redacted projection: array of `[name, value]` pairs in artifact order (see below), or null. |
| `transformations`, `transformations_state` | Ordered `{code, header_name}` entries relative to the preceding boundary on the same side, and `complete`/`partial`/`not-applicable`. |
| `omissions` | `{pointer, reason}` for every null `headers`/`transformations` slot; exactly one per null slot, none pointing at a non-null slot. |

### Observation points and what each boundary produces

| Boundary | Typical state | `observation_point` | Artifact media type | `http_version` source |
|---|---|---|---|---|
| `received-request` | `observed` | `client-socket-head` | `message/http-head` | `request-line` |
| `forwarded-request` (no connector tap) | `reconstructed` | `snoop-to-client-library` | `application/x-snoop-header-occurrences+json` | null |
| `forwarded-request` (HTTP/1, tapped) | `observed` | `upstream-socket-head` | `message/http-head` | `request-line` |
| `forwarded-request` (HTTP/2, or no correlated head) | `unavailable` | null | -- | -- |
| `upstream-response` | `observed` | `client-library-headermap` | `application/x-snoop-header-occurrences+json` | `negotiated-response` |
| `upstream-response` (no upstream response, e.g. snoop-origin 502) | `not-applicable` | null | -- | -- |
| `relayed-response` | `observed` | `client-socket-head` | `message/http-head` | `written-by-snoop` |

`upstream-response` is never `wire-order`: it always reads through `reqwest`'s `HeaderMap`.

A WS handshake (`transport: ws`) gets the same four rows through the WS client, tapped the same way. A `ws-turn` exchange gets four `not-applicable` rows unconditionally: it inherits its handshake's boundaries.

### State x nullability matrix

| state | `observation_point` | `head_artifact_id`, `header_count` | `headers` | `http_version` | `status` | `transformations_state` |
|---|---|---|---|---|---|---|
| `observed` | non-null | non-null | non-null | non-null | response boundaries non-null, request null | per boundary |
| `reconstructed` | `snoop-to-client-library` | non-null | non-null | null | null | `partial` |
| `persistence-failed` | non-null | null | non-null from the record's redacted evidence, else null | as observed | as observed | per boundary |
| `capture-disabled` | non-null | null | non-null from the record's redacted evidence, else null | as observed | as observed | per boundary |
| `unavailable` | null | null | null | null | null | `partial` for `forwarded-request`, else `not-applicable` |
| `not-applicable` | null | null | null | null | null | `not-applicable` |
| `unknown` | null | null | null | null | null | `not-applicable` |

"As observed" means non-null when the recorder actually recorded it, even with the artifact missing. `header_count` equals `headers.length` whenever both are non-null. `transformations` is empty whenever `transformations_state` is `not-applicable`.

### Transformations

Each entry is `{code, header_name}`, relative to the preceding boundary on the same side. Named codes carry the lowercased header name; unnamed codes carry `header_name: null`.

- `forwarded-request` (named): `removed-proxy-control` (`x-snoop-channel`, `x-snoop-probe-id`), `removed-host`, `removed-accept-encoding`, `removed-content-length`, `removed-transfer-encoding`, `removed-ws-extensions`; when `observed`, also `library-added`, `name-lowercased`. Unnamed: `body-dechunked`.
- `relayed-response` (named): `removed-connection`, `removed-keep-alive`, `non-utf8-value-dropped`, `added-connection-close`, `added-transfer-encoding-chunked`, `added-content-length`. Unnamed: `reason-phrase-replaced`, `http-version-changed`, `status-synthesized`.

A named code whose name is unsafe carries `header_name: null` plus an omission at `/transformations/<i>/header_name`, reason `unsafe-name`.

### Protected artifact formats

`message/http-head` (`received-request`, `relayed-response`, and a tapped HTTP/1 `forwarded-request`):

- The exact bytes from the first byte of the start line through the last byte of the empty line ending the head, including the terminating CRLF CRLF (or bare LF LF). No body bytes.

`application/x-snoop-header-occurrences+json` (`forwarded-request` untapped, `upstream-response`):

- UTF-8 compact JSON: `{"schema":"snoop.header-occurrences.v1","exchange_id":"<uuid>","boundary":"forwarded-request|upstream-response","observation_point":"snoop-to-client-library|client-library-headermap","http_version":null,"status":null,"occurrences":[{"name":"<name>","value_b64":"<base64>"}]}`.
- `name` is the header name exactly as held at that point (snoop's received name bytes, or the `http::HeaderName`); both are RFC 9110 tokens, so ASCII.
- `value_b64` is RFC 4648 §4 base64 (with padding) of the exact value bytes -- lossless for obs-text and non-UTF-8, and it keeps optional whitespace.
- `http_version`/`status` are null for `forwarded-request`, set for `upstream-response`.

`*.http.timing.json` (`application/x-snoop-timing+json`, referenced from `exchange_timing.timing_artifact_id`):

- `{"version":1,"granularity":"transport-read","chunks":[{"offset_us":...,"len":...}, ...],"exchange_id":"<uuid>"}`.
- The `exchange_timing` row uses `transport-read`. For stdio, the sidecar records `stdio-message` for JSON-RPC or `stdio-chunk` for raw streams instead.
- `exchange_id` binds the sidecar to its owning exchange; the reference importer rejects a mismatch (source-binding, below). **Implementation note:** the shared `models::TimingLog` Rust struct does not yet carry this field; see "Open items" below.

### Safe projection (`headers`)

- One entry per occurrence, in artifact order (one per physical field line for head-bytes artifacts).
- Name: exact bytes, ASCII-lowercased; null with omission reason `unsafe-name` when the name fails the v2 unsafe-name policy or contains a byte outside RFC 9110 `tchar`.
- Value: exact bytes with leading/trailing SP/HTAB trimmed, as UTF-8; null with omission reason `unsafe-value` (v2 credential policy: secret-named headers, `cookie`/`set-cookie`, credential-shaped values, `sha256:` markers) or `non-utf8-value` (bytes are not valid UTF-8 -- never converted lossily).
- Every null name/value has exactly one omission; no omission points at a non-null slot.

Implementation: `project_boundary_row`, `project_boundary_headers` in `src/contract_export.rs`.

## `stream_event.arrival_read_index` (new field)

The smallest read index `i` such that the timing artifact's cumulative chunk length through `i` reaches the event's `byte_end`. Non-null iff the exchange's response `exchange_timing` row mapped `event_mapping: identity` (SSE only) **and** the event is not a `ws-turn` server-message event (those never carry it: a turn's events point at whole journal payloads, not identity-mapped SSE spans).

This is deliberately not the same as the event's own `event_index`: an event's bytes can complete only partway through a later transport read than the one that started them, when the event spans a read boundary. `tests/contract_export_contract_test.rs` exercises this directly (`e2_arrival_read_index_lands_in_the_read_that_completed_the_event_not_its_own_index`).

Implementation: `compute_arrival_read_index` in `src/contract_export.rs`.

## Mandatory source binding

Every v3 boundary and timing claim is bound to its *own* source capture line, not merely internally self-consistent. The reference importer (`validate_v3_source_binding`, `validate_source_boundary_binding` in `tests/support/contract_import.rs`) re-derives each of the following independently from the capture line's own `RecordEvidence`, and rejects any row that disagrees:

- `exchange.duration_us`/`duration_resolution`/`duration_basis` against `evidence.duration_us`/`duration_basis`.
- `exchange_timing.timing_artifact_id` against `evidence`'s recorded `response.timing_ref` digest.
- `exchange_timing.entity_artifact_id` against `response.http_raw_body_ref` digest.
- Every `exchange_boundary` row's `state`, `observation_point`, `http_version(_source)`, `status`, `order`, `name_case`, `duplicates`, `head_artifact_id` (by digest), `transformations`, and `headers` (re-projected independently from the capture line's own redacted evidence) against `evidence.boundaries.<name>`.

This defends specifically against a donor swap between two well-formed exchanges: an artifact and its projection moved verbatim from a different exchange's boundary are each internally consistent, so a same-exchange structural check alone cannot see the swap. `tests/contract_export_contract_test.rs` exercises this for a donor-swapped `received-request` head artifact, a donor-swapped timing artifact, a donor-swapped `upstream-response` occurrence artifact, and a `duration_us` mutated by a valid unit -- all four are rejected and roll back the whole import.

## Reference importer and fixture

`tests/support/contract_import.rs` checks the field sets, state matrices, rules F and G, and source binding. `tests/contract_export_ws_test.rs` compares the exporter's fields with the importer’s `TABLES` definitions.

`tests/fixtures/contract-v3/schema.sql` defines the reference SQLite projection. `tests/support/synthetic_bundle.rs` generates a temporary export and removes its source before import. Cases cover header redaction, split and compressed SSE, legacy records, disabled capture, gateway listings and unpersisted forwarded requests.
