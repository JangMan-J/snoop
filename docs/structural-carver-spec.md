# Structural Carver + Annotation Views — Design Spec (proposal)

*Status: **implemented** (ADR 0009 accepted). Gates G0–G4 landed 2026-08-16; SSE per-event carving (v1.1) landed 2026-08-17. See `src/carver.rs`, `src/views/`, and tests `carver_test`, `sse_carver_test`, `legacy_views_test`, `volatility_view_test`, `correspondence_view_test`, `g4_demotion_test`.*

## Role framing

* snoop is a **differential witness**: captures are evidence; the product is comparisons (same-dialect drift, cross-dialect parity, replay).
* Semantic identification of a parameter's *function* is load-bearing in exactly one place: **cross-dialect correspondence** (and human-vocabulary queries derived from it). Everywhere else, structure + digests suffice.
* Misidentification is worse than non-identification: an unlabeled field still diffs (path + digest); a mislabeled field can corrupt a parity verdict.
* Therefore: **capture-time layer is semantics-free and deterministic; all semantic judgment is a read-time, regenerable view.**

## Invariants

1. Annotations never modify capture records. Structure is ground truth.
2. Carving is deterministic: same bytes → byte-identical serialized carving, regardless of corpus state or snoop version-to-version heuristic drift (thresholds frozen per `carve_version`).
3. No segment is ever silently dropped: everything unclaimed is still a digested, path-addressed segment. "Unknown" = residue, at any depth, not just top level.
4. Labels/correspondences carry confidence and cite structural evidence; parity verdicts consult structure and correspondence, never cosmetic labels.

## Vocabulary

* **Carving** — the full structural decomposition of one body (request or response).
* **Segment** — one addressable unit in a carving (path + kind + digest/value + meta).
* **KeySignature** — sorted key-set profile of a homogeneous object-array (e.g. `{content, role}×12`). The structural stand-in for "this is a message array" — without saying so.
* **Axis** — a correspondence-layer concept: one parameter dimension that appears at different paths in different dialects.
* *"Finding" deliberately avoided — reserved by `CONTEXT.md` (specimen-driven discovery vocabulary).*

## Layer 1: carver (`src/carver.rs`, capture time)

* **Input:** body bytes + content-type + direction (request/response). Deliberately *no* headers, host, path, or provider — the carver cannot be biased by attribution.
* **Output:** `Carving { carve_version, root: Segment }`, stored on both `RequestLogRecord` and `ResponseLogRecord` (closes the response-shape gap). `capture_schema` bumps `snoop.v1 → snoop.v2` (additive; legacy records deserialize with `carving: None`).

### SegmentKind taxonomy (structural only)

| Kind | Trigger | Meta captured |
|---|---|---|
| `Envelope` | JSON object | sorted key list; children |
| `Sequence` | array of objects w/ coherent KeySignature | len, KeySignature, per-item children |
| `MixedArray` | array w/o coherent signature | len; children |
| `TextBlob` | string ≥ 64 chars | `ContentDigest` (len + sha256) |
| `ShortText` | string < 64 chars | inline value (post-redaction-policy) |
| `IdLike` | string matching format/entropy profile (uuid, ulid, hex ≥ 16, base64 ≥ 22) | format class + digest + inline value¹ |
| `NumberVal` / `BoolVal` / `NullVal` | scalar | inline value |
| `SchemaShaped` | object structurally JSON-Schema (`type`+`properties`/`required`) | whole-subtree digest; **no recursion** (a schema is a value, not structure) |
| `Opaque` | non-JSON / unparseable body | bytes len + sha256 (closes the non-JSON gap) |
| `SseStream` | `text/event-stream` body (carve.v1.1, via `carve_sse_bytes`) | raw-byte len + sha256 + event count; children = per-event segments at `/sse/{index}` |
| `SseEvent` | one dispatched SSE event block | wire event name (empty for data-only) + data-payload digest; child at `/sse/{index}/data` carves the payload (JSON subtree when parseable, else string classification) |

* Container segments (`Envelope`, `Sequence`, `MixedArray`) carry a whole-subtree `ContentDigest`: legacy `BodyShape` digests and fast diff pruning both need subtree equality without re-serialization. Scalar leaves stay digest-free (recomputable from inline values).
* ¹`IdLike` retains its inline value: legacy-view fidelity requires it (model ids like `meta-llama/Llama-3-70B-Instruct` match the base64 profile), and body ids are already present in the raw sidecar — classification, not concealment, is the point.
* `Carving::reconstruct_value(path)` returns the exact original subtree when every leaf under it is inline-representable (`ShortText`/`IdLike`/`NumberVal`/`BoolVal`/`NullVal` under containers); `None` when any leaf was digested away (`TextBlob`/`SchemaShaped`/`Opaque`). This is what lets small semantic values (e.g. a `thinking` config object) be derived losslessly without consulting raw bodies.
* SSE responses, v1.1 (implemented): per-event carving via `carve_sse_bytes` — see the SSE section above; `sse_event_counts` remains the cheap aggregate cross-check.
* `BodyShape` and `KnownParams` become **derived views** over the carving (`derive_legacy_views(&Carving) -> (BodyShape, KnownParams)`) for backward compatibility with existing records, tests, and the viewport.

### Type sketch

```rust
pub struct Carving {
    pub carve_version: String,        // "carve.v1"
    pub root: Segment,
}

pub struct Segment {
    pub path: String,                 // JSON pointer
    pub kind: SegmentKind,
    pub children: Vec<Segment>,       // empty for leaves and SchemaShaped/Opaque
}

pub enum SegmentKind {
    Envelope { keys: Vec<String> },
    Sequence { len: usize, key_signature: Vec<String> },
    MixedArray { len: usize },
    TextBlob { digest: ContentDigest },
    ShortText { value: String },
    IdLike { format: IdFormat, digest: ContentDigest },
    NumberVal { value: serde_json::Number },
    BoolVal { value: bool },
    NullVal,
    SchemaShaped { digest: ContentDigest },
    Opaque { len: usize, sha256: String },
    SseStream { len: usize, sha256: String, events: usize },
    SseEvent { event: String, digest: ContentDigest },
}
```

### SSE carving (v1.1, implemented)

`carve_sse_bytes` carves `text/event-stream` bodies per event — never across events. Framing follows the WHATWG server-sent-events grammar, provider-blind: `LF`/`CRLF`/lone-`CR` line ends, blank line dispatches, `:` comments ignored, one optional leading space after the field colon, multiple `data:` lines join with `\n`, last `event:` in a block wins. `id:`/`retry:` and unknown fields are connection-control noise (raw sidecar keeps them). A block is an event iff it carried an `event:` or `data:` line — which keeps carved event counts equal to the pipeline's `sse_events_count` (the cheap cross-check) — and a final unterminated block at EOF is still emitted (witness, not dispatch emulation).

* Path scheme: root `SseStream` (raw-byte identity exactly as the v1 `Opaque` root recorded it) → `/sse/{index}` `SseEvent` → `/sse/{index}/data` payload carve. Per-event only: cross-event reassembly (openai chunk-shape vs anthropic event-shape) is dialect semantics and stays out of the capture layer (ADR 0009). `response.raw_body_json` stays `None` for SSE — a stream is not one JSON document.
* Versioning: `carve.v1.1`. JSON-body carving is unchanged; stored v1 carvings still deserialize (the kind tag enum is additive). Binaries older than v1.1 cannot deserialize carvings containing `SseStream`/`SseEvent` tags — accepted additive evolution, same rule as any heuristic change (version bump, never in-place).

## Layer 2: annotation views (`src/views/`, read time)

* Stored as regenerable artifacts in the archive dir, **never** in capture records. Independently versioned (`views.volatility.v1`, …). One recompute command re-derives all views from the corpus.

### Volatility view

* Group exchanges by (harness, host, path, root KeySignature fingerprint); per-path value-change statistics → `Stable | Volatile | Mixed`.
* Learns that `requestId` / `sessionId` / timestamps churn — **empirically, with zero registry hints**. Feeds `DiffPolicy` masks. Precedent: `semantic_diff::HeaderCategory` volatility classes, generalized to body paths.

### Correspondence view

* Cross-dialect axis map. Evidence: equal inline scalars, equal `TextBlob` digests, matching `Sequence` KeySignatures + lengths across **scenario-paired captures** (same harness scenario against two dialects). Each axis: `{ paths_by_dialect, evidence_count, confidence }`.
* `providers/*.json` is **demoted to seed + sanity-check** for this view. It is no longer on the extraction path.
* Feeds parity cross-dialect alignment. Unmapped segments are reported residue — never dropped, never force-matched.

### Label view

* Cosmetic naming from key-stem normalization (`maxOutputTokens` ≈ `max_tokens` ≈ `max_completion_tokens`). Presentation only (viewport/map). Never consulted for parity verdicts.

## Diff/parity integration

* Same-dialect diff: path-aligned digest compare over carvings + volatility mask. No semantics.
* Cross-dialect parity: correspondence-aligned axes; residue surfaced explicitly.

## Migration gates (each gates the next; failed gate stops the pipeline)

* **G0 determinism** — carve synthetic JSON and SSE inputs twice; serialized outputs byte-identical; zero panics.
* **G1 reproduction** — `derive_legacy_views` output == current extractor output on synthetic cases for anthropic/openai-dialect records (strict supersets allowed).
* **G2 superset** — cloudcode/gemini/ollama records show non-empty message/tool shapes where current `BodyShape` is empty; target: message shapes on 100% of cloudcode records containing `request/contents`.
* **G3 view sanity** — volatility view classifies `requestId`/`sessionId`/timestamp paths Volatile with no hints.
* **G4 demotion** — extraction path drops `payload_aliases`; `providers/*.json` reduced to correspondence seed + naming; full test suite green throughout.

## Non-goals

* No semantic identification at capture time. No per-provider extraction tables as a prerequisite. No model/NLP-based classification. No response *semantic* parsing (usage/stop-reason extraction, if wanted later, is an annotation view over carved responses — not a capture change).

## Sizing (estimate)

* `carver.rs` ~400–600 + tests · `views/volatility.rs` ~200 · `views/correspondence.rs` ~300–400 · legacy-view shim ~150. Total ≤ ~1.5k lines, comparable to what it eventually retires (`shape_extractor` 660 + `provider_matcher` 433 + 8 provider defs).
