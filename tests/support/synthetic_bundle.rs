use snoop::contract_export::{EvidenceClass, ExportOptions, export_capture_with};
use snoop::models::{
    Boundaries, Boundary, BoundaryState, CaptureRecord, DurationBasis, EmptyReads, EvidenceState,
    HeaderOrder, HttpVersionSource, NameCase, ObservationPoint, RecordEvidence, RequestLogRecord,
    ResponseLogRecord, TransformationCode, TransformationsState,
};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

#[path = "v3_synthetic.rs"]
mod v3;

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

// ---------------------------------------------------------------------------
// Synthetic exchanges. Each covers a distinct combination of response-timing
// and boundary states the frozen contract defines, plus one WS-adjacent
// applicability fact already covered end-to-end (with a real proxy) by
// `contract_export_ws_test.rs`.

pub const E1: &str = "019a0000-0000-7000-8000-000000000001"; // complete timing, full boundaries, redaction
pub const E2: &str = "019a0000-0000-7000-8000-000000000002"; // sse identity, arrival_read_index split
pub const E3: &str = "019a0000-0000-7000-8000-000000000003"; // sse + gzip -> event_mapping unavailable
pub const E4: &str = "019a0000-0000-7000-8000-000000000004"; // legacy: evidence entirely unknown
pub const E5: &str = "019a0000-0000-7000-8000-000000000005"; // capture-disabled response + no-entity request
pub const E6: &str = "019a0000-0000-7000-8000-000000000006"; // gateway model-catalog listing
pub const E7: &str = "019a0000-0000-7000-8000-000000000007"; // tapped forwarded head, artifact lost

fn headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// E1: a plain JSON exchange with every v3 fact an observing recorder can
/// state: microsecond duration, complete response timing with a matching
/// sidecar, and all four boundaries filled in, including a non-UTF-8 header
/// value and an unsafe header name on `received-request` to exercise safe
/// projection and its omissions.
fn exchange_http_complete(dir: &Path) -> CaptureRecord {
    let id = E1;
    let request_bytes = br#"{"model":"fixture-model","stream":false,"input":"hello"}"#;
    let response_bytes =
        br#"{"id":"resp_1","model":"fixture-model","output":[{"type":"message"}]}"#;
    let timing = v3::timing_sidecar(
        dir,
        &format!("{id}-response.timing.json"),
        id,
        &[(1_000, response_bytes.len())],
    );
    CaptureRecord {
        exchange_id: id.to_string(),
        timestamp: "2026-09-27T00:00:00.000Z".to_string(),
        duration_ms: 42,
        request: RequestLogRecord {
            method: "POST".to_string(),
            target_url: "http://api.fixture.test/v1/responses".to_string(),
            target_host: "api.fixture.test".to_string(),
            target_port: Some(443),
            path: "/v1/responses".to_string(),
            raw_path: "/v1/responses".to_string(),
            headers: headers(&[("content-type", "application/json")]),
            http_raw_body_ref: Some(v3::sidecar(
                dir,
                &format!("{id}-request.json"),
                request_bytes,
            )),
            http_raw_evidence: EvidenceState::Complete,
            model: "fixture-model".to_string(),
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: headers(&[("content-type", "application/json")]),
            bytes_len: response_bytes.len(),
            http_raw_body_ref: Some(v3::sidecar(
                dir,
                &format!("{id}-response.json"),
                response_bytes,
            )),
            http_raw_evidence: EvidenceState::Complete,
            timing_ref: Some(timing),
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: "probe".to_string(),
        probe_id: Some("http-complete".to_string()),
        transport_flags: vec![],
        evidence: RecordEvidence {
            duration_us: Some(42_500),
            duration_basis: Some(DurationBasis::PipelineStartToRecord),
            response_timing: EvidenceState::Complete,
            response_timing_empty_reads: Some(EmptyReads::Recorded),
            boundaries: Some(Boundaries {
                received_request: v3::received_request_boundary(
                    dir,
                    id,
                    "POST /v1/responses HTTP/1.1",
                    "HTTP/1.1",
                    &[
                        ("Host", b"api.fixture.test"),
                        ("Content-Type", b"application/json"),
                        ("X-Custom-Bin", &[0xff, 0xfe]),
                        ("Bad\u{7}Name", b"fine"),
                    ],
                ),
                forwarded_request: v3::forwarded_request_boundary(
                    dir,
                    id,
                    &[("content-type", b"application/json")],
                    vec![
                        v3::named_transformation(TransformationCode::RemovedHost, "host"),
                        v3::unnamed_transformation(TransformationCode::BodyDechunked),
                    ],
                ),
                upstream_response: v3::upstream_response_boundary(
                    dir,
                    id,
                    "HTTP/1.1",
                    200,
                    &[("content-type", b"application/json")],
                ),
                relayed_response: v3::relayed_response_boundary(
                    dir,
                    id,
                    "HTTP/1.1 200 OK",
                    200,
                    &[("content-type", b"application/json")],
                    vec![v3::named_transformation(
                        TransformationCode::AddedContentLength,
                        "content-length",
                    )],
                ),
            }),
        },
    }
}

/// E2: an SSE stream whose timing sidecar reads arrive such that the first
/// event's bytes are only complete partway through the *second* transport
/// read (`arrival_read_index: 1`, not the event's own `event_index: 0`).
/// Boundaries additionally cover `unavailable` (forwarded-request, no tap)
/// and `persistence-failed` (upstream-response, headers retained without an
/// artifact).
fn exchange_sse_identity_split(dir: &Path) -> CaptureRecord {
    let id = E2;
    let request_bytes = br#"{"model":"fixture-model","stream":true}"#;
    let event0 = b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"Hi\"}\n\n".to_vec();
    let event1 = b"data: {\"type\":\"response.completed\"}\n\n".to_vec();
    let mut response_bytes = event0.clone();
    response_bytes.extend_from_slice(&event1);
    // Read 0 stops five bytes short of event0's end; read 1 completes event0
    // and starts event1; read 2 finishes event1. Event 0 therefore arrives in
    // read 1 (not 0), and a later legal read (2) exists, so a consumer can
    // test rejection of a late-shifted arrival index.
    let split = event0.len() - 5;
    let second = 5 + event1.len() / 2;
    let chunks = [
        (1_000u64, split),
        (2_000u64, second),
        (3_000u64, response_bytes.len() - split - second),
    ];
    let timing = v3::timing_sidecar(dir, &format!("{id}-response.timing.json"), id, &chunks);
    CaptureRecord {
        exchange_id: id.to_string(),
        timestamp: "2026-09-27T00:01:00.000Z".to_string(),
        duration_ms: 120,
        request: RequestLogRecord {
            method: "POST".to_string(),
            target_url: "http://api.fixture.test/v1/responses".to_string(),
            target_host: "api.fixture.test".to_string(),
            target_port: Some(443),
            path: "/v1/responses".to_string(),
            raw_path: "/v1/responses".to_string(),
            headers: headers(&[("content-type", "application/json")]),
            http_raw_body_ref: Some(v3::sidecar(
                dir,
                &format!("{id}-request.json"),
                request_bytes,
            )),
            http_raw_evidence: EvidenceState::Complete,
            model: "fixture-model".to_string(),
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: headers(&[("content-type", "text/event-stream")]),
            bytes_len: response_bytes.len(),
            http_raw_body_ref: Some(v3::sidecar(
                dir,
                &format!("{id}-response.sse"),
                &response_bytes,
            )),
            http_raw_evidence: EvidenceState::Complete,
            timing_ref: Some(timing),
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: "probe".to_string(),
        probe_id: Some("sse-identity-split".to_string()),
        transport_flags: vec!["sse".to_string()],
        evidence: RecordEvidence {
            duration_us: Some(120_000),
            duration_basis: Some(DurationBasis::PipelineStartToRecord),
            response_timing: EvidenceState::Complete,
            response_timing_empty_reads: Some(EmptyReads::Dropped),
            boundaries: Some(Boundaries {
                received_request: v3::received_request_boundary(
                    dir,
                    id,
                    "POST /v1/responses HTTP/1.1",
                    "HTTP/1.1",
                    &[("Host", b"api.fixture.test")],
                ),
                forwarded_request: Boundary {
                    state: BoundaryState::Unavailable,
                    observation_point: None,
                    http_version: None,
                    http_version_source: None,
                    status: None,
                    order: HeaderOrder::Unavailable,
                    name_case: NameCase::Unavailable,
                    duplicates: v3_dup_unavailable(),
                    artifact: None,
                    headers: None,
                    transformations: Vec::new(),
                    transformations_state: TransformationsState::Partial,
                },
                upstream_response: Boundary {
                    state: BoundaryState::PersistenceFailed,
                    observation_point: Some(ObservationPoint::ClientLibraryHeadermap),
                    http_version: Some("HTTP/1.1".to_string()),
                    http_version_source: Some(HttpVersionSource::NegotiatedResponse),
                    status: Some(200),
                    order: HeaderOrder::LibraryMapOrder,
                    name_case: NameCase::LibraryLowercased,
                    duplicates: v3_dup_preserved(),
                    artifact: None,
                    headers: Some(v3::boundary_headers(&[(
                        "content-type",
                        b"text/event-stream",
                    )])),
                    transformations: Vec::new(),
                    transformations_state: TransformationsState::NotApplicable,
                },
                relayed_response: v3::relayed_response_boundary(
                    dir,
                    id,
                    "HTTP/1.1 200 OK",
                    200,
                    &[("content-type", b"text/event-stream")],
                    Vec::new(),
                ),
            }),
        },
    }
}

fn v3_dup_preserved() -> snoop::models::Duplicates {
    snoop::models::Duplicates::Preserved
}
fn v3_dup_unavailable() -> snoop::models::Duplicates {
    snoop::models::Duplicates::Unavailable
}

/// E3: a gzip-encoded SSE response. Complete timing measures the wire
/// (encoded) entity, so `event_mapping` falls back to
/// `unavailable`/`content-encoded` rather than `identity`. Boundaries are
/// left legacy (`None`) to also cover the `unknown` fallback.
fn exchange_sse_gzip(dir: &Path) -> CaptureRecord {
    let id = E3;
    let request_bytes = br#"{"model":"fixture-model","stream":true}"#;
    let plaintext = b"data: {\"type\":\"response.completed\"}\n\n".to_vec();
    let wire = gzip(&plaintext);
    let timing = v3::timing_sidecar(
        dir,
        &format!("{id}-response.timing.json"),
        id,
        &[(1_000, wire.len())],
    );
    CaptureRecord {
        exchange_id: id.to_string(),
        timestamp: "2026-09-27T00:02:00.000Z".to_string(),
        duration_ms: 80,
        request: RequestLogRecord {
            method: "POST".to_string(),
            target_url: "http://api.fixture.test/v1/responses".to_string(),
            target_host: "api.fixture.test".to_string(),
            target_port: Some(443),
            path: "/v1/responses".to_string(),
            raw_path: "/v1/responses".to_string(),
            headers: headers(&[("content-type", "application/json")]),
            http_raw_body_ref: Some(v3::sidecar(
                dir,
                &format!("{id}-request.json"),
                request_bytes,
            )),
            http_raw_evidence: EvidenceState::Complete,
            model: "fixture-model".to_string(),
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: headers(&[
                ("content-type", "text/event-stream"),
                ("content-encoding", "gzip"),
            ]),
            content_encoding: Some("gzip".to_string()),
            bytes_len: wire.len(),
            http_raw_body_ref: Some(v3::sidecar(dir, &format!("{id}-response.sse.gz"), &wire)),
            http_raw_evidence: EvidenceState::Complete,
            timing_ref: Some(timing),
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: "probe".to_string(),
        probe_id: Some("sse-gzip".to_string()),
        transport_flags: vec!["sse".to_string()],
        evidence: RecordEvidence {
            duration_us: Some(80_000),
            duration_basis: Some(DurationBasis::PipelineStartToRecord),
            response_timing: EvidenceState::Complete,
            response_timing_empty_reads: Some(EmptyReads::Dropped),
            boundaries: None,
        },
    }
}

/// E6: a gateway model-catalog listing (real registry match: `openrouter.ai`
/// `/api/v1/models`, `origin: gateway`) so `model_catalog` rows exist and a
/// gateway listing's models are exercised as never becoming provider facts.
fn exchange_gateway_catalog(dir: &Path) -> CaptureRecord {
    let id = E6;
    let response_bytes = br#"{"data":[{"id":"anthropic/claude-x-2026","context_length":199000}]}"#;
    CaptureRecord {
        exchange_id: id.to_string(),
        timestamp: "2026-09-27T00:05:00.000Z".to_string(),
        duration_ms: 9,
        request: RequestLogRecord {
            method: "GET".to_string(),
            target_url: "https://openrouter.ai/api/v1/models".to_string(),
            target_host: "openrouter.ai".to_string(),
            target_port: Some(443),
            path: "/api/v1/models".to_string(),
            raw_path: "/api/v1/models".to_string(),
            headers: headers(&[("accept", "application/json")]),
            http_raw_body_ref: None,
            http_raw_evidence: EvidenceState::NoEntity,
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: headers(&[("content-type", "application/json")]),
            bytes_len: response_bytes.len(),
            http_raw_body_ref: Some(v3::sidecar(
                dir,
                &format!("{id}-response.json"),
                response_bytes,
            )),
            http_raw_evidence: EvidenceState::Complete,
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: "probe".to_string(),
        probe_id: Some("catalog:openrouter".to_string()),
        transport_flags: vec![],
        evidence: RecordEvidence::default(),
    }
}

/// E4: a legacy capture line, written before the v3 recorder: `evidence` is
/// entirely default. Duration falls back to the millisecond value with
/// `duration_basis: unknown`; timing and every boundary fall back to
/// `unknown`.
fn exchange_http_legacy(dir: &Path) -> CaptureRecord {
    let id = E4;
    let request_bytes = br#"{"model":"fixture-model","stream":false,"input":"legacy"}"#;
    let response_bytes = br#"{"id":"resp_4","model":"fixture-model","output":[]}"#;
    CaptureRecord {
        exchange_id: id.to_string(),
        timestamp: "2026-09-27T00:03:00.000Z".to_string(),
        duration_ms: 7,
        request: RequestLogRecord {
            method: "POST".to_string(),
            target_url: "http://api.fixture.test/v1/responses".to_string(),
            target_host: "api.fixture.test".to_string(),
            target_port: Some(443),
            path: "/v1/responses".to_string(),
            raw_path: "/v1/responses".to_string(),
            headers: headers(&[("content-type", "application/json")]),
            http_raw_body_ref: Some(v3::sidecar(
                dir,
                &format!("{id}-request.json"),
                request_bytes,
            )),
            http_raw_evidence: EvidenceState::Complete,
            model: "fixture-model".to_string(),
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: headers(&[("content-type", "application/json")]),
            bytes_len: response_bytes.len(),
            http_raw_body_ref: Some(v3::sidecar(
                dir,
                &format!("{id}-response.json"),
                response_bytes,
            )),
            http_raw_evidence: EvidenceState::Complete,
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: "probe".to_string(),
        probe_id: Some("http-legacy".to_string()),
        transport_flags: vec![],
        evidence: RecordEvidence::default(),
    }
}

/// E5: a rejected request (400) whose response entity was never captured
/// (`capture-disabled`) and whose request entity was never sent at all
/// (`no-entity`) -- two more `EvidenceState` combinations the earlier
/// exchanges do not reach. `relayed-response`'s boundary is also
/// `capture-disabled`: headers survive from redacted evidence, no artifact.
fn exchange_http_error_capture_disabled(dir: &Path) -> CaptureRecord {
    exchange_http_error_capture_disabled_as(dir, E5)
}

fn exchange_http_error_capture_disabled_as(dir: &Path, id: &str) -> CaptureRecord {
    CaptureRecord {
        exchange_id: id.to_string(),
        timestamp: "2026-09-27T00:04:00.000Z".to_string(),
        duration_ms: 5,
        request: RequestLogRecord {
            method: "POST".to_string(),
            target_url: "http://api.fixture.test/v1/responses".to_string(),
            target_host: "api.fixture.test".to_string(),
            target_port: Some(443),
            path: "/v1/responses".to_string(),
            raw_path: "/v1/responses".to_string(),
            headers: headers(&[("content-type", "application/json")]),
            http_raw_body_ref: None,
            http_raw_evidence: EvidenceState::NoEntity,
            model: "fixture-model".to_string(),
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 400,
            headers: headers(&[("content-type", "application/json")]),
            bytes_len: 0,
            http_raw_body_ref: None,
            http_raw_evidence: EvidenceState::CaptureDisabled,
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: "probe".to_string(),
        probe_id: Some("http-error-capture-disabled".to_string()),
        transport_flags: vec![],
        evidence: RecordEvidence {
            duration_us: Some(5_000),
            duration_basis: Some(DurationBasis::PipelineStartToRecord),
            response_timing: EvidenceState::CaptureDisabled,
            response_timing_empty_reads: None,
            boundaries: Some(Boundaries {
                received_request: v3::received_request_boundary(
                    dir,
                    id,
                    "POST /v1/responses HTTP/1.1",
                    "HTTP/1.1",
                    &[("Host", b"api.fixture.test")],
                ),
                forwarded_request: v3::forwarded_request_boundary(
                    dir,
                    id,
                    &[("content-type", b"application/json")],
                    Vec::new(),
                ),
                upstream_response: v3::upstream_response_boundary(
                    dir,
                    id,
                    "HTTP/1.1",
                    400,
                    &[("content-type", b"application/json")],
                ),
                relayed_response: Boundary {
                    state: BoundaryState::CaptureDisabled,
                    observation_point: Some(ObservationPoint::ClientSocketHead),
                    http_version: Some("HTTP/1.1".to_string()),
                    http_version_source: Some(HttpVersionSource::WrittenBySnoop),
                    status: Some(400),
                    order: HeaderOrder::WireOrder,
                    name_case: NameCase::WireCase,
                    duplicates: v3_dup_preserved(),
                    artifact: None,
                    headers: Some(v3::boundary_headers(&[(
                        "content-type",
                        b"application/json",
                    )])),
                    transformations: Vec::new(),
                    // Relayed transformations are recorded where snoop applies
                    // them, so the state is complete even without an artifact.
                    transformations_state: TransformationsState::Complete,
                },
            }),
        },
    }
}

pub fn synthetic_records(dir: &Path) -> Vec<CaptureRecord> {
    let mut records = vec![
        exchange_http_complete(dir),
        exchange_sse_identity_split(dir),
        exchange_sse_gzip(dir),
        exchange_http_legacy(dir),
        exchange_http_error_capture_disabled(dir),
        exchange_gateway_catalog(dir),
    ];
    // Both agreed unpersisted-forwarded cases. E5: pre-library list
    // with raw capture off (partial). E7: a copy of E5 whose forwarded head
    // the tap observed before its artifact write failed (complete, with an
    // observed library-added).
    let mut e7 = exchange_http_error_capture_disabled_as(dir, E7);
    e7.probe_id = Some("forwarded-tap-artifact-lost".to_string());
    e7.evidence.boundaries.as_mut().unwrap().forwarded_request = forwarded_row(
        ObservationPoint::UpstreamSocketHead,
        BoundaryState::PersistenceFailed,
        TransformationsState::Complete,
        true,
    );
    records.push(e7);
    let e5 = records.iter_mut().find(|r| r.exchange_id == E5).unwrap();
    e5.evidence.boundaries.as_mut().unwrap().forwarded_request = forwarded_row(
        ObservationPoint::SnoopToClientLibrary,
        BoundaryState::CaptureDisabled,
        TransformationsState::Partial,
        false,
    );
    records
}

pub fn write_capture(dir: &Path, records: &[CaptureRecord]) -> PathBuf {
    let path = dir.join("capture_fixture.jsonl");
    let mut text = String::new();
    for record in records {
        text.push_str(&serde_json::to_string(record).unwrap());
        text.push('\n');
    }
    std::fs::write(&path, text).unwrap();
    path
}

// ---------------------------------------------------------------------------
// For unpersisted forwarded requests, the observation point determines
// the completeness of the transformations. Tap-observed lists are
// complete; pre-library lists are partial; library-added/name-lowercased only
// exist at the tap point.

pub fn forwarded_row(
    point: ObservationPoint,
    state: BoundaryState,
    ts: TransformationsState,
    library_added: bool,
) -> Boundary {
    let tap = point == ObservationPoint::UpstreamSocketHead;
    let mut transformations = vec![v3::named_transformation(
        TransformationCode::RemovedHost,
        "host",
    )];
    if library_added {
        transformations.push(v3::named_transformation(
            TransformationCode::LibraryAdded,
            "host",
        ));
    }
    Boundary {
        state,
        observation_point: Some(point),
        http_version: tap.then(|| "HTTP/1.1".to_string()),
        http_version_source: tap.then_some(HttpVersionSource::RequestLine),
        status: None,
        order: if tap {
            HeaderOrder::WireOrder
        } else {
            HeaderOrder::OccurrenceListOrder
        },
        name_case: if tap {
            NameCase::WireCase
        } else {
            NameCase::Unavailable
        },
        duplicates: v3_dup_preserved(),
        artifact: None,
        headers: Some(v3::boundary_headers(&[(
            "content-type",
            b"application/json",
        )])),
        transformations,
        transformations_state: ts,
    }
}

// Keep one disposable export per test thread. Drop its source capture before
// opening the bundle so the importer cannot fall back to the original files.
pub fn root() -> PathBuf {
    thread_local! {
        static BUNDLE: tempfile::TempDir = {
            let target = tempfile::tempdir().unwrap();
    let source = tempfile::tempdir().unwrap();
    let records = synthetic_records(source.path());
    let capture = write_capture(source.path(), &records);
    export_capture_with(
        &capture,
        &target.path().join("export.ndjson"),
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap();

            target
        };
    }
    BUNDLE.with(|dir| dir.path().to_owned())
}
