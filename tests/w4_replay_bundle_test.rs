//! Work 4 (replay): `snoop replay wire` and the prompt corpus running from
//! a `snoop.contract.v3` bundle ALONE, with the original capture directory
//! unavailable.
//!
//! Shared helper `export_and_isolate` builds a capture, exports it with
//! `snoop::contract_export::export_capture_with`, then deletes the capture
//! directory before the tool under test ever sees the bundle.

use snoop::contract_export::{EvidenceClass, ExportOptions, export_capture_with};
use snoop::models::{
    Boundaries, CaptureRecord, EvidenceState, RecordEvidence, RequestLogRecord, ResponseLogRecord,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[path = "support/v3_synthetic.rs"]
mod v3;

fn headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn write_capture(dir: &Path, records: &[CaptureRecord]) -> PathBuf {
    let path = dir.join("capture.jsonl");
    let mut text = String::new();
    for record in records {
        text.push_str(&serde_json::to_string(record).unwrap());
        text.push('\n');
    }
    std::fs::write(&path, text).unwrap();
    path
}

/// Build records against `work`, write the capture there, export to
/// `bundle/`, then delete `work/`. Returns the bundle directory.
fn build_export_isolate(
    tmp: &tempfile::TempDir,
    build: impl FnOnce(&Path) -> Vec<CaptureRecord>,
) -> PathBuf {
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let records = build(&work);
    let capture = write_capture(&work, &records);
    let bundle = tmp.path().join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    export_capture_with(
        &capture,
        &bundle.join("export.ndjson"),
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap();
    std::fs::remove_dir_all(&work).unwrap();
    assert!(
        !work.exists(),
        "capture dir must be gone before the bundle-only tool runs"
    );
    bundle
}

fn zstd_encode(bytes: &[u8]) -> Vec<u8> {
    zstd::encode_all(bytes, 3).unwrap()
}

// ---------------------------------------------------------------------------
// Recording upstream: accepts connections, parses one HTTP/1 request per
// read (responding `connection: close`), records method/target/headers/body.
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Received {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_one_request(
    reader: &mut tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Option<Received> {
    use tokio::io::AsyncBufReadExt;
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await.ok()?;
    if n == 0 {
        return None;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.ok()?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    if len > 0 {
        use tokio::io::AsyncReadExt;
        reader.read_exact(&mut body).await.ok()?;
    }
    Some(Received {
        method,
        target,
        headers,
        body,
    })
}

async fn record_requests(listener: tokio::net::TcpListener, expected: usize) -> Vec<Received> {
    use tokio::io::AsyncWriteExt;
    let mut out = Vec::new();
    while out.len() < expected {
        let (socket, _) = tokio::time::timeout(Duration::from_secs(20), listener.accept())
            .await
            .expect("upstream timed out waiting for replayed request")
            .unwrap();
        let (rh, mut wh) = socket.into_split();
        let mut reader = tokio::io::BufReader::new(rh);
        if let Some(rec) = read_one_request(&mut reader).await {
            out.push(rec);
            wh.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await
                .unwrap();
            wh.flush().await.unwrap();
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Wire-bundle fixtures: plain JSON, zstd-encoded JSON, and a no-entity
// request. Responses are small 200 JSON bodies (legacy evidence, like E4).
// ---------------------------------------------------------------------------

const EX_PLAIN: &str = "019b0000-0000-7000-8000-000000000001";
const EX_ZSTD: &str = "019b0000-0000-7000-8000-000000000002";
const EX_EMPTY: &str = "019b0000-0000-7000-8000-000000000003";

fn plain_raw() -> Vec<u8> {
    b"{\n  \"model\" : \"fixture-model\",\n  \"messages\" : [ {\"role\" : \"user\", \"content\" : \"hi\"} ],\n  \"stream\" : false\n}"
        .to_vec()
}

fn zstd_json() -> Vec<u8> {
    br#"{"model":"fixture-model","messages":[{"role":"user","content":"zstd hi"}]}"#.to_vec()
}

fn response_record(status: u16, body: &[u8], dir: &Path, id: &str) -> ResponseLogRecord {
    ResponseLogRecord {
        status,
        headers: headers(&[("content-type", "application/json")]),
        bytes_len: body.len(),
        http_raw_body_ref: Some(v3::sidecar(dir, &format!("{id}-response.json"), body)),
        http_raw_evidence: EvidenceState::Complete,
        ..Default::default()
    }
}

fn wire_records(dir: &Path) -> Vec<CaptureRecord> {
    let plain = plain_raw();
    let zstd_raw = zstd_encode(&zstd_json());
    vec![
        CaptureRecord {
            exchange_id: EX_PLAIN.to_string(),
            timestamp: "2026-09-27T00:00:00.000Z".to_string(),
            duration_ms: 10,
            request: RequestLogRecord {
                method: "POST".to_string(),
                target_url: "http://api.fixture.test/v1/messages".to_string(),
                target_host: "api.fixture.test".to_string(),
                target_port: Some(443),
                path: "/v1/messages".to_string(),
                raw_path: "/v1/messages".to_string(),
                headers: headers(&[("content-type", "application/json")]),
                http_raw_body_ref: Some(v3::sidecar(
                    dir,
                    &format!("{EX_PLAIN}-request.json"),
                    &plain,
                )),
                http_raw_evidence: EvidenceState::Complete,
                model: "fixture-model".to_string(),
                ..Default::default()
            },
            response: response_record(200, br#"{"ok":true}"#, dir, EX_PLAIN),
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: "probe".to_string(),
            probe_id: None,
            transport_flags: vec![],
            evidence: RecordEvidence {
                boundaries: Some(Boundaries {
                    received_request: v3::received_request_boundary(
                        dir,
                        EX_PLAIN,
                        "POST /v1/messages HTTP/1.1",
                        "HTTP/1.1",
                        &[
                            ("Host", b"api.fixture.test"),
                            ("Content-Type", b"application/json"),
                            ("X-Custom", b"custom-value"),
                            ("Authorization", b"Bearer sk-test"),
                        ],
                    ),
                    forwarded_request: v3::forwarded_request_boundary(
                        dir,
                        EX_PLAIN,
                        &[("content-type", b"application/json")],
                        Vec::new(),
                    ),
                    upstream_response: v3::upstream_response_boundary(
                        dir,
                        EX_PLAIN,
                        "HTTP/1.1",
                        200,
                        &[("content-type", b"application/json")],
                    ),
                    relayed_response: v3::relayed_response_boundary(
                        dir,
                        EX_PLAIN,
                        "HTTP/1.1 200 OK",
                        200,
                        &[("content-type", b"application/json")],
                        Vec::new(),
                    ),
                }),
                ..Default::default()
            },
        },
        CaptureRecord {
            exchange_id: EX_ZSTD.to_string(),
            timestamp: "2026-09-27T00:01:00.000Z".to_string(),
            duration_ms: 11,
            request: RequestLogRecord {
                method: "POST".to_string(),
                target_url: "http://api.fixture.test/v1/messages".to_string(),
                target_host: "api.fixture.test".to_string(),
                target_port: Some(443),
                path: "/v1/messages".to_string(),
                raw_path: "/v1/messages".to_string(),
                headers: headers(&[
                    ("content-type", "application/json"),
                    ("content-encoding", "zstd"),
                ]),
                http_raw_body_ref: Some(v3::sidecar(
                    dir,
                    &format!("{EX_ZSTD}-request.zstd"),
                    &zstd_raw,
                )),
                http_raw_evidence: EvidenceState::Complete,
                model: "fixture-model".to_string(),
                ..Default::default()
            },
            response: response_record(200, br#"{"ok":true}"#, dir, EX_ZSTD),
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: "probe".to_string(),
            probe_id: None,
            transport_flags: vec![],
            evidence: RecordEvidence {
                boundaries: Some(Boundaries {
                    received_request: v3::received_request_boundary(
                        dir,
                        EX_ZSTD,
                        "POST /v1/messages HTTP/1.1",
                        "HTTP/1.1",
                        &[
                            ("Host", b"api.fixture.test"),
                            ("Content-Type", b"application/json"),
                            ("Content-Encoding", b"zstd"),
                            ("X-Custom", b"zstd-marker"),
                        ],
                    ),
                    forwarded_request: v3::forwarded_request_boundary(
                        dir,
                        EX_ZSTD,
                        &[("content-type", b"application/json")],
                        Vec::new(),
                    ),
                    upstream_response: v3::upstream_response_boundary(
                        dir,
                        EX_ZSTD,
                        "HTTP/1.1",
                        200,
                        &[("content-type", b"application/json")],
                    ),
                    relayed_response: v3::relayed_response_boundary(
                        dir,
                        EX_ZSTD,
                        "HTTP/1.1 200 OK",
                        200,
                        &[("content-type", b"application/json")],
                        Vec::new(),
                    ),
                }),
                ..Default::default()
            },
        },
        // No request entity at all: replay must skip with a limitation,
        // never re-serialize or treat the absence as field-absent.
        CaptureRecord {
            exchange_id: EX_EMPTY.to_string(),
            timestamp: "2026-09-27T00:02:00.000Z".to_string(),
            duration_ms: 5,
            request: RequestLogRecord {
                method: "GET".to_string(),
                target_url: "http://api.fixture.test/v1/models".to_string(),
                target_host: "api.fixture.test".to_string(),
                target_port: Some(443),
                path: "/v1/models".to_string(),
                raw_path: "/v1/models".to_string(),
                headers: headers(&[]),
                http_raw_body_ref: None,
                http_raw_evidence: EvidenceState::NoEntity,
                model: "fixture-model".to_string(),
                ..Default::default()
            },
            response: ResponseLogRecord {
                status: 200,
                headers: headers(&[("content-type", "application/json")]),
                bytes_len: 0,
                http_raw_body_ref: None,
                ..Default::default()
            },
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: "probe".to_string(),
            probe_id: None,
            transport_flags: vec![],
            evidence: RecordEvidence::default(),
        },
    ]
}

fn result_for<'a>(
    report: &'a snoop::replay::WireReplayReport,
    exchange_id: &str,
) -> &'a snoop::replay::WireReplayExchangeResult {
    report
        .exchange_results
        .iter()
        .find(|r| r.exchange_id == exchange_id)
        .unwrap_or_else(|| panic!("no result for {exchange_id}"))
}

#[tokio::test]
async fn bundle_wire_replay_sends_exact_raw_entity_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle = build_export_isolate(&tmp, wire_records);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorder = tokio::spawn(record_requests(listener, 2));

    let report = snoop::replay::ReplayEngine::execute_wire_replay(
        &bundle,
        &format!("http://127.0.0.1:{port}/replay-target"),
        None,
    )
    .await
    .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(30), recorder)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(report.input_kind, "bundle");
    assert_eq!(report.capture_path, bundle.to_string_lossy());
    assert_eq!(report.total_exchanges, 3);
    assert_eq!(report.successful_replays, 2);
    assert_eq!(report.failed_replays, 0);
    assert_eq!(report.skipped_websocket, 0);
    assert_eq!(report.skipped_unavailable, 1);

    // Body bytes on the wire equal the original raw entities byte-for-byte,
    // including the zstd-encoded one (never the decoded view as wire).
    assert_eq!(received.len(), 2);
    assert_eq!(received[0].method, "POST");
    assert_eq!(received[0].target, "/replay-target");
    assert_eq!(received[0].body, plain_raw());
    assert_eq!(received[1].body, zstd_encode(&zstd_json()));
    // The zstd entity keeps its content-encoding header; custom headers
    // reproduce from the received-request projection.
    assert_eq!(
        received[1]
            .headers
            .get("content-encoding")
            .map(String::as_str),
        Some("zstd")
    );
    assert_eq!(
        received[1].headers.get("x-custom").map(String::as_str),
        Some("zstd-marker")
    );
    assert_eq!(
        received[0].headers.get("x-custom").map(String::as_str),
        Some("custom-value")
    );
    // Framing is owned by the replay client; snoop control headers are
    // never relayed.
    assert!(!received[0].headers.contains_key("x-snoop-channel"));

    // Per-exchange report: bundle path, exchange id, artifact id, source.
    let plain = result_for(&report, EX_PLAIN);
    assert!(!plain.skipped);
    assert!(plain.match_status);
    assert_eq!(plain.replayed_status, 200);
    assert_eq!(plain.bundle_path.as_deref(), bundle.to_str());
    assert!(plain.request_artifact_id.is_some());
    assert_eq!(plain.body_source, "bundle-raw");
    assert!(
        plain
            .limitations
            .iter()
            .any(|l| l.contains("header-value-unavailable:authorization")),
        "credential null-slot must be a limitation: {:?}",
        plain.limitations
    );

    let zstd = result_for(&report, EX_ZSTD);
    assert!(!zstd.skipped);
    assert!(zstd.match_status);
    assert!(
        zstd.body_source
            .starts_with("bundle-raw-from-decoded-source:"),
        "decoded view must never be sent as wire: {}",
        zstd.body_source
    );
    assert!(zstd.body_source.contains("not sent"));
    assert!(zstd.request_artifact_id.is_some());

    let empty = result_for(&report, EX_EMPTY);
    assert!(empty.skipped);
    assert_eq!(
        empty.skip_reason.as_deref(),
        Some("unavailable-request-body")
    );
    assert!(
        empty
            .limitations
            .iter()
            .any(|l| l.contains("unavailable-request-body")),
        "missing body must be a limitation: {:?}",
        empty.limitations
    );
}

#[tokio::test]
async fn bundle_wire_replay_auth_token_supplies_credential() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle = build_export_isolate(&tmp, wire_records);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorder = tokio::spawn(record_requests(listener, 2));

    let report = snoop::replay::ReplayEngine::execute_wire_replay(
        &bundle,
        &format!("http://127.0.0.1:{port}/replay-target"),
        Some("test-token-123"),
    )
    .await
    .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(30), recorder)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        received[0].headers.get("authorization").map(String::as_str),
        Some("test-token-123")
    );
    let plain = result_for(&report, EX_PLAIN);
    assert!(
        plain
            .limitations
            .iter()
            .any(|l| l.contains("credential-supplied-via-replay-auth:authorization")),
        "supplied credential must be explicit: {:?}",
        plain.limitations
    );
}

#[tokio::test]
async fn bundle_wire_replay_skips_ws_with_explicit_reason() {
    // A minimal hand-written ws-handshake bundle: no artifacts at all, so
    // any attempt to resolve a body would fail loudly instead of skipping.
    let tmp = tempfile::tempdir().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    std::fs::create_dir_all(bundle_dir.join("bytes")).unwrap();
    let sv = "snoop.contract.v3";
    let lines = vec![
        serde_json::json!({
            "schema_version": sv, "kind": "exchange",
            "exchange_id": "ws-handshake-1", "observed_at": "2026-09-27T00:00:00.000Z",
            "target_host": "api.fixture.test", "method": "GET", "raw_path": "/ws",
            "reported_models": [], "transport": "ws",
            "status": 101, "response_origin": "upstream",
            "request_evidence": "unknown", "response_evidence": "unknown",
            "request_interpretation": "unavailable", "response_interpretation": "unavailable",
            "duration_basis": "unknown", "omissions": [],
        }),
        serde_json::json!({
            "schema_version": sv, "kind": "exchange_timing",
            "exchange_id": "ws-handshake-1", "side": "request", "state": "not-applicable",
        }),
        serde_json::json!({
            "schema_version": sv, "kind": "exchange_timing",
            "exchange_id": "ws-handshake-1", "side": "response", "state": "not-applicable",
        }),
        serde_json::json!({
            "schema_version": sv, "kind": "exchange_boundary",
            "exchange_id": "ws-handshake-1", "boundary": "received-request",
            "state": "unknown", "order": "unavailable", "name_case": "unavailable",
            "duplicates": "unavailable", "transformations": [],
            "transformations_state": "not-applicable", "omissions": [],
        }),
        serde_json::json!({
            "schema_version": sv, "kind": "exchange_boundary",
            "exchange_id": "ws-handshake-1", "boundary": "forwarded-request",
            "state": "unknown", "order": "unavailable", "name_case": "unavailable",
            "duplicates": "unavailable", "transformations": [],
            "transformations_state": "not-applicable", "omissions": [],
        }),
        serde_json::json!({
            "schema_version": sv, "kind": "exchange_boundary",
            "exchange_id": "ws-handshake-1", "boundary": "upstream-response",
            "state": "unknown", "order": "unavailable", "name_case": "unavailable",
            "duplicates": "unavailable", "transformations": [],
            "transformations_state": "not-applicable", "omissions": [],
        }),
        serde_json::json!({
            "schema_version": sv, "kind": "exchange_boundary",
            "exchange_id": "ws-handshake-1", "boundary": "relayed-response",
            "state": "unknown", "order": "unavailable", "name_case": "unavailable",
            "duplicates": "unavailable", "transformations": [],
            "transformations_state": "not-applicable", "omissions": [],
        }),
    ];
    let mut text = String::new();
    for row in &lines {
        text.push_str(&serde_json::to_string(row).unwrap());
        text.push('\n');
    }
    std::fs::write(bundle_dir.join("export.ndjson"), text).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let report = snoop::replay::ReplayEngine::execute_wire_replay(
        &bundle_dir,
        &format!("http://127.0.0.1:{port}/replay-target"),
        None,
    )
    .await
    .unwrap();

    assert_eq!(report.total_exchanges, 1);
    assert_eq!(report.skipped_websocket, 1);
    assert_eq!(report.successful_replays, 0);
    let row = &report.exchange_results[0];
    assert!(row.skipped);
    assert_eq!(
        row.skip_reason.as_deref(),
        Some("websocket-exchange-not-http")
    );

    // Nothing was sent: no connection arrives within a short window.
    let arrived = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
    assert!(
        arrived.is_err(),
        "ws exchange must not be re-issued as HTTP"
    );
}

// ---------------------------------------------------------------------------
// Prompt corpus from a bundle.
// ---------------------------------------------------------------------------

const CX_MSG: &str = "019b0000-0000-7000-8000-000000000011";
const CX_NOBODY: &str = "019b0000-0000-7000-8000-000000000012";
const CX_NOTJSON: &str = "019b0000-0000-7000-8000-000000000013";

fn corpus_records(dir: &Path) -> Vec<CaptureRecord> {
    let msg_raw = b"{ \"model\" : \"fixture-model\", \"messages\" : [\n    {\"role\" : \"system\", \"content\" : \"sys\"},\n    {\"role\" : \"user\", \"content\" : \"bundle prompt one\"}\n  ] }".to_vec();
    let notjson = b"this is not json".to_vec();
    let mut records = Vec::new();
    for (id, body) in [
        (CX_MSG, Some(msg_raw)),
        (CX_NOBODY, None),
        (CX_NOTJSON, Some(notjson)),
    ] {
        let (body_ref, evidence) = match body {
            Some(bytes) => (
                Some(v3::sidecar(dir, &format!("{id}-request.bin"), &bytes)),
                EvidenceState::Complete,
            ),
            None => (None, EvidenceState::NoEntity),
        };
        records.push(CaptureRecord {
            exchange_id: id.to_string(),
            timestamp: "2026-09-27T00:00:00.000Z".to_string(),
            duration_ms: 5,
            request: RequestLogRecord {
                method: "POST".to_string(),
                target_url: "http://api.fixture.test/v1/messages".to_string(),
                target_host: "api.fixture.test".to_string(),
                target_port: Some(443),
                path: "/v1/messages".to_string(),
                raw_path: "/v1/messages".to_string(),
                headers: headers(&[("content-type", "application/json")]),
                http_raw_body_ref: body_ref,
                http_raw_evidence: evidence,
                model: "fixture-model".to_string(),
                ..Default::default()
            },
            response: response_record(200, br#"{"ok":true}"#, dir, id),
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: "probe".to_string(),
            probe_id: None,
            transport_flags: vec![],
            evidence: RecordEvidence::default(),
        });
    }
    records
}

#[test]
fn bundle_prompt_corpus_carries_provenance_and_limitations() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle = build_export_isolate(&tmp, corpus_records);

    // `from_archive` detects the bundle dir; the capture dir is gone.
    let corpus = snoop::corpus::PromptCorpus::from_archive(&bundle).unwrap();
    assert_eq!(corpus.len(), 1);
    assert_eq!(corpus.prompts[0].text, "bundle prompt one");
    assert_eq!(
        corpus.prompts[0].origin,
        snoop::corpus::PromptOrigin::Archive
    );
    let prov = corpus.prompts[0].provenance.as_ref().expect("provenance");
    assert_eq!(prov.exchange_id, CX_MSG);
    assert!(!prov.artifact_id.is_empty());
    assert_eq!(prov.view, "raw");
    assert_eq!(prov.derivation, None);

    // Exchanges without an authorized JSON view are limitations, not skips.
    assert_eq!(corpus.limitations.len(), 2);
    let kinds: Vec<(&str, &str)> = corpus
        .limitations
        .iter()
        .map(|l| (l.exchange_id.as_str(), l.kind.as_str()))
        .collect();
    assert!(
        kinds.contains(&(CX_NOBODY, "body-unavailable")),
        "{kinds:?}"
    );
    assert!(kinds.contains(&(CX_NOTJSON, "non-json-view")), "{kinds:?}");

    // The provenance artifact resolves inside the bundle to the exact bytes.
    let archive = snoop::bundle::BundleArchive::open(&bundle).unwrap();
    let bytes = archive.artifact_bytes(&prov.artifact_id).unwrap();
    assert!(bytes.windows(17).any(|w| w == b"bundle prompt one"));
}

// ---------------------------------------------------------------------------
// Capture-path regression: behavior unchanged, body source labelled.
// ---------------------------------------------------------------------------

fn capture_regression_records(dir: &Path) -> Vec<CaptureRecord> {
    let raw = b"{\"z\" : 1, \"model\" : \"m\", \"messages\" : [{\"role\" : \"user\", \"content\" : \"cap prompt\"}], \"a\" : 2}".to_vec();
    let inline: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    vec![
        CaptureRecord {
            exchange_id: "cap-raw-1".to_string(),
            timestamp: "2026-09-27T00:00:00.000Z".to_string(),
            duration_ms: 5,
            request: RequestLogRecord {
                method: "POST".to_string(),
                target_url: "http://api.fixture.test/v1/messages".to_string(),
                target_host: "api.fixture.test".to_string(),
                path: "/v1/messages".to_string(),
                raw_path: "/v1/messages".to_string(),
                headers: headers(&[("content-type", "application/json")]),
                raw_body_json: Some(inline.clone()),
                http_raw_body_ref: Some(v3::sidecar(dir, "cap-raw-1-request.json", &raw)),
                http_raw_evidence: EvidenceState::Complete,
                model: "m".to_string(),
                ..Default::default()
            },
            response: ResponseLogRecord {
                status: 200,
                ..Default::default()
            },
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: String::new(),
            probe_id: None,
            transport_flags: vec![],
            evidence: RecordEvidence::default(),
        },
        CaptureRecord {
            exchange_id: "cap-view-1".to_string(),
            timestamp: "2026-09-27T00:00:00.000Z".to_string(),
            duration_ms: 5,
            request: RequestLogRecord {
                method: "POST".to_string(),
                target_url: "http://api.fixture.test/v1/other".to_string(),
                target_host: "api.fixture.test".to_string(),
                path: "/v1/other".to_string(),
                raw_path: "/v1/other".to_string(),
                headers: headers(&[("content-type", "application/json")]),
                raw_body_json: Some(serde_json::json!({"b": 2, "a": 1})),
                http_raw_body_ref: None,
                model: "m".to_string(),
                ..Default::default()
            },
            response: ResponseLogRecord {
                status: 200,
                ..Default::default()
            },
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: String::new(),
            probe_id: None,
            transport_flags: vec![],
            evidence: RecordEvidence::default(),
        },
    ]
}

#[tokio::test]
async fn capture_wire_replay_prefers_raw_but_keeps_recorder_view() {
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let capture = write_capture(&work, &capture_regression_records(&work));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorder = tokio::spawn(record_requests(listener, 2));

    let report = snoop::replay::ReplayEngine::execute_wire_replay(
        &capture,
        &format!("http://127.0.0.1:{port}/replay-target"),
        None,
    )
    .await
    .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(30), recorder)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(report.input_kind, "capture-jsonl");
    assert_eq!(report.total_exchanges, 2);
    assert_eq!(report.successful_replays, 2);

    // Exact sidecar bytes win when they resolve...
    assert_eq!(
        received[0].body,
        b"{\"z\" : 1, \"model\" : \"m\", \"messages\" : [{\"role\" : \"user\", \"content\" : \"cap prompt\"}], \"a\" : 2}".to_vec()
    );
    assert_eq!(report.exchange_results[0].body_source, "http_raw_body_ref");
    // ...otherwise today's re-serialization is kept, labelled as a view.
    assert_eq!(
        received[1].body,
        serde_json::to_vec(&serde_json::json!({"b": 2, "a": 1})).unwrap()
    );
    assert_eq!(
        report.exchange_results[1].body_source,
        "recorder-view raw_body_json"
    );
}

#[test]
fn capture_corpus_regression() {
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let capture = write_capture(&work, &capture_regression_records(&work));

    let corpus = snoop::corpus::PromptCorpus::from_archive(&capture).unwrap();
    assert_eq!(corpus.len(), 1);
    assert_eq!(corpus.prompts[0].text, "cap prompt");
    assert_eq!(corpus.prompts[0].provenance, None);
    assert!(corpus.limitations.is_empty());
}
