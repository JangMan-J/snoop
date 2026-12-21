//! Work 4 (wire-lab stub): bundle-only inputs for `snoop stub`.
//!
//! Every bundle test here follows the same discipline: build a capture,
//! export it with [`snoop::contract_export::export_capture_with`], then
//! move the capture directory away *before* the stub ever sees the bundle.
//! The stub must serve exact wire bytes from the bundle alone, refuse
//! exchanges with no authorized source (with a machine-readable limitation),
//! and never substitute recorder views for wire evidence.

#[path = "support/v3_synthetic.rs"]
mod v3_synthetic;

use serde_json::{Value, json};
use snoop::contract_export::{ExportOptions, export_capture_with};
use snoop::models::{
    Boundaries, CaptureRecord, DurationBasis, EvidenceState, RecordEvidence, RecorderInfo,
    RequestLogRecord, ResponseLogRecord, TransformationCode, WsLink,
};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MODEL: &str = "stub-model";

// ---------------------------------------------------------------------------
// Synthetic capture builders (live class: channel "w4test", no fixture marks)
// ---------------------------------------------------------------------------

fn base_record(exchange_id: &str, method: &str, raw_path: &str, flags: &[&str]) -> CaptureRecord {
    CaptureRecord {
        exchange_id: exchange_id.to_string(),
        timestamp: "2026-09-27T00:00:00.000Z".to_string(),
        duration_ms: 5,
        request: RequestLogRecord {
            method: method.to_string(),
            target_url: format!("https://example.test{raw_path}"),
            target_host: "example.test".to_string(),
            path: raw_path.to_string(),
            headers: BTreeMap::from([("content-type".to_string(), "application/json".to_string())]),
            raw_path: raw_path.to_string(),
            raw_query: None,
            harness: "w4test".to_string(),
            model: MODEL.to_string(),
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            ..Default::default()
        },
        provenance: None,
        recorder: Some(RecorderInfo {
            snoop_version: "0.11.0".to_string(),
            capture_schema: "snoop.v2".to_string(),
            redaction_policy: "hash_secrets_v1".to_string(),
        }),
        ws: None,
        stdio: None,
        channel: "w4test".to_string(),
        probe_id: None,
        transport_flags: flags.iter().map(|s| s.to_string()).collect(),
        evidence: RecordEvidence {
            duration_us: Some(5_000),
            duration_basis: Some(DurationBasis::PipelineStartToRecord),
            ..Default::default()
        },
    }
}

/// The four v3 boundary rows for an HTTP/SSE exchange. `resp_entries` is the
/// upstream (and, plus `content-length`, relayed) header projection.
#[allow(clippy::too_many_arguments)]
fn http_boundaries(
    capdir: &Path,
    exchange_id: &str,
    method: &str,
    raw_path: &str,
    status: u16,
    reason: &str,
    resp_entries: &[(&str, &[u8])],
    body_len: usize,
) -> Boundaries {
    let mut relayed_entries: Vec<(&str, &[u8])> = resp_entries.to_vec();
    let content_length = body_len.to_string();
    relayed_entries.push(("content-length", content_length.as_bytes()));
    Boundaries {
        received_request: v3_synthetic::received_request_boundary(
            capdir,
            exchange_id,
            &format!("{method} {raw_path} HTTP/1.1"),
            "HTTP/1.1",
            &[
                ("host", b"example.test".as_slice()),
                ("content-type", b"application/json".as_slice()),
            ],
        ),
        forwarded_request: v3_synthetic::forwarded_request_boundary(
            capdir,
            exchange_id,
            &[
                ("host", b"example.test".as_slice()),
                ("content-type", b"application/json".as_slice()),
            ],
            vec![v3_synthetic::named_transformation(
                TransformationCode::RemovedHost,
                "host",
            )],
        ),
        upstream_response: v3_synthetic::upstream_response_boundary(
            capdir,
            exchange_id,
            "HTTP/1.1",
            status,
            resp_entries,
        ),
        relayed_response: v3_synthetic::relayed_response_boundary(
            capdir,
            exchange_id,
            &format!("HTTP/1.1 {status} {reason}"),
            status,
            &relayed_entries,
            vec![v3_synthetic::named_transformation(
                TransformationCode::AddedContentLength,
                "content-length",
            )],
        ),
    }
}

fn resp_headers(marker: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("content-type".to_string(), "application/json".to_string()),
        ("x-test-marker".to_string(), marker.to_string()),
    ])
}

/// Plain HTTP POST exchange with complete raw evidence both ways.
fn http_post_record(
    capdir: &Path,
    exchange_id: &str,
    raw_path: &str,
    req_body: &[u8],
    resp_body: &[u8],
    marker: &str,
    resp_evidence: EvidenceState,
) -> Value {
    let req_ref = v3_synthetic::sidecar(capdir, &format!("{exchange_id}.req.bin"), req_body);
    let mut rec = base_record(exchange_id, "POST", raw_path, &[]);
    rec.request.http_raw_body_ref = Some(req_ref);
    rec.request.http_raw_evidence = EvidenceState::Complete;
    rec.response.headers = resp_headers(marker);
    if !resp_body.is_empty() || resp_evidence == EvidenceState::Complete {
        rec.response.http_raw_body_ref = Some(v3_synthetic::sidecar(
            capdir,
            &format!("{exchange_id}.resp.bin"),
            resp_body,
        ));
    }
    rec.response.http_raw_evidence = resp_evidence;
    let entries: Vec<(&str, &[u8])> = vec![
        ("content-type", b"application/json".as_slice()),
        ("x-test-marker", marker.as_bytes()),
    ];
    rec.evidence.boundaries = Some(http_boundaries(
        capdir,
        exchange_id,
        "POST",
        raw_path,
        200,
        "OK",
        &entries,
        resp_body.len(),
    ));
    serde_json::to_value(&rec).unwrap()
}

/// Identity SSE exchange (GET, no request entity).
fn sse_record(
    capdir: &Path,
    exchange_id: &str,
    raw_path: &str,
    sse_body: &[u8],
    marker: &str,
) -> Value {
    let mut rec = base_record(exchange_id, "GET", raw_path, &["sse"]);
    rec.request.model = "Unknown".to_string();
    rec.request.http_raw_evidence = EvidenceState::NoEntity;
    rec.response.headers = BTreeMap::from([
        ("content-type".to_string(), "text/event-stream".to_string()),
        ("x-test-marker".to_string(), marker.to_string()),
    ]);
    rec.response.http_raw_body_ref = Some(v3_synthetic::sidecar(
        capdir,
        &format!("{exchange_id}.resp.bin"),
        sse_body,
    ));
    rec.response.http_raw_evidence = EvidenceState::Complete;
    let entries: Vec<(&str, &[u8])> = vec![
        ("content-type", b"text/event-stream".as_slice()),
        ("x-test-marker", marker.as_bytes()),
    ];
    rec.evidence.boundaries = Some(http_boundaries(
        capdir,
        exchange_id,
        "GET",
        raw_path,
        200,
        "OK",
        &entries,
        sse_body.len(),
    ));
    serde_json::to_value(&rec).unwrap()
}

/// gzip-wrapped SSE exchange: the bundle's raw artifact stays encoded.
fn gzip_record(
    capdir: &Path,
    exchange_id: &str,
    raw_path: &str,
    req_body: &[u8],
    plain_sse: &[u8],
    marker: &str,
) -> Vec<u8> {
    fn gzip_bytes(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    let raw = gzip_bytes(plain_sse);
    let req_ref = v3_synthetic::sidecar(capdir, &format!("{exchange_id}.req.bin"), req_body);
    let mut rec = base_record(exchange_id, "POST", raw_path, &["sse"]);
    rec.request.http_raw_body_ref = Some(req_ref);
    rec.request.http_raw_evidence = EvidenceState::Complete;
    rec.response.headers = BTreeMap::from([
        ("content-type".to_string(), "text/event-stream".to_string()),
        ("content-encoding".to_string(), "gzip".to_string()),
        ("x-test-marker".to_string(), marker.to_string()),
    ]);
    rec.response.content_encoding = Some("gzip".to_string());
    rec.response.http_raw_body_ref = Some(v3_synthetic::sidecar(
        capdir,
        &format!("{exchange_id}.resp.bin"),
        &raw,
    ));
    rec.response.http_raw_evidence = EvidenceState::Complete;
    let entries: Vec<(&str, &[u8])> = vec![
        ("content-type", b"text/event-stream".as_slice()),
        ("content-encoding", b"gzip".as_slice()),
        ("x-test-marker", marker.as_bytes()),
    ];
    rec.evidence.boundaries = Some(http_boundaries(
        capdir,
        exchange_id,
        "POST",
        raw_path,
        200,
        "OK",
        &entries,
        raw.len(),
    ));
    let value = serde_json::to_value(&rec).unwrap();
    fs::write(
        capdir.join(format!("{exchange_id}.record.json")),
        serde_json::to_string(&value).unwrap(),
    )
    .unwrap();
    raw
}

fn gzip_record_value(capdir: &Path, exchange_id: &str) -> Value {
    serde_json::from_str(
        &fs::read_to_string(capdir.join(format!("{exchange_id}.record.json"))).unwrap(),
    )
    .unwrap()
}

/// WS handshake exchange with a journal: two complete server messages and
/// one truncated (`snoop.ws-incomplete.v1`) message.
fn ws_record(capdir: &Path, exchange_id: &str, raw_path: &str) -> Value {
    let mut rec = base_record(exchange_id, "GET", raw_path, &["websocket-upgrade"]);
    rec.request.model = "Unknown".to_string();
    rec.request.http_raw_evidence = EvidenceState::NoEntity;
    rec.response.status = 101;
    rec.response.headers = BTreeMap::from([
        ("upgrade".to_string(), "websocket".to_string()),
        ("connection".to_string(), "upgrade".to_string()),
    ]);

    let payload = |name: &str, bytes: &[u8]| {
        let r = v3_synthetic::sidecar(capdir, name, bytes);
        json!({"path": r.path, "digest": {"len": r.digest.len, "sha256": r.digest.sha256}})
    };
    let mut journal = String::new();
    let mut push = |line: Value| {
        journal.push_str(&serde_json::to_string(&line).unwrap());
        journal.push('\n');
    };
    push(json!({
        "schema_version": "snoop.ws-message.v1",
        "sequence": 0,
        "session_id": exchange_id,
        "direction": "client",
        "opcode": 1,
        "timestamp": "2026-09-27T00:00:00.000Z",
        "offset_us": 100,
        "payload": payload("ws-p0.bin", br#"{"type":"response.create","input":"hi"}"#),
    }));
    push(json!({
        "schema_version": "snoop.ws-message.v1",
        "sequence": 1,
        "session_id": exchange_id,
        "direction": "server",
        "opcode": 1,
        "timestamp": "2026-09-27T00:00:01.000Z",
        "offset_us": 200,
        "payload": payload("ws-p1.bin", b"hello-ws-1"),
    }));
    push(json!({
        "schema_version": "snoop.ws-message.v1",
        "sequence": 2,
        "session_id": exchange_id,
        "direction": "server",
        "opcode": 1,
        "timestamp": "2026-09-27T00:00:02.000Z",
        "offset_us": 300,
        "payload": payload("ws-p2.bin", b"hello-ws-2"),
    }));
    push(json!({
        "schema_version": "snoop.ws-incomplete.v1",
        "sequence": 3,
        "session_id": exchange_id,
        "direction": "server",
        "opcode": 1,
        "timestamp": "2026-09-27T00:00:03.000Z",
        "offset_us": 400,
        "payload_prefix": payload("ws-p3.bin", b"half-"),
        "frame_tail": payload("ws-p3-tail.bin", b"tail!"),
    }));
    push(json!({
        "schema_version": "snoop.ws-session-end.v1",
        "sequence": 4,
        "session_id": exchange_id,
        "reason": "server-eof",
    }));
    let journal_name = format!("{exchange_id}.journal.jsonl");
    fs::write(capdir.join(&journal_name), &journal).unwrap();
    rec.ws = Some(WsLink {
        journal_path: Some(journal_name),
        ..Default::default()
    });

    let upstream_entries: Vec<(&str, &[u8])> = vec![
        ("upgrade", b"websocket".as_slice()),
        ("connection", b"upgrade".as_slice()),
    ];
    rec.evidence.boundaries = Some(Boundaries {
        received_request: v3_synthetic::received_request_boundary(
            capdir,
            exchange_id,
            &format!("GET {raw_path} HTTP/1.1"),
            "HTTP/1.1",
            &[
                ("host", b"example.test".as_slice()),
                ("upgrade", b"websocket".as_slice()),
                ("connection", b"upgrade".as_slice()),
            ],
        ),
        forwarded_request: v3_synthetic::forwarded_request_boundary(
            capdir,
            exchange_id,
            &[
                ("host", b"example.test".as_slice()),
                ("upgrade", b"websocket".as_slice()),
                ("connection", b"upgrade".as_slice()),
            ],
            vec![v3_synthetic::named_transformation(
                TransformationCode::RemovedHost,
                "host",
            )],
        ),
        upstream_response: v3_synthetic::upstream_response_boundary(
            capdir,
            exchange_id,
            "HTTP/1.1",
            101,
            &upstream_entries,
        ),
        relayed_response: v3_synthetic::relayed_response_boundary(
            capdir,
            exchange_id,
            "HTTP/1.1 101 Switching Protocols",
            101,
            &upstream_entries,
            vec![],
        ),
    });
    serde_json::to_value(&rec).unwrap()
}

struct FullFixture {
    records: Vec<Value>,
    http_body: Vec<u8>,
    sse_body: Vec<u8>,
    gzip_raw: Vec<u8>,
    gzip_plain: Vec<u8>,
    cut_prefix: Vec<u8>,
}

/// One capture exercising every stub input class: plain HTTP, identity SSE,
/// gzip SSE, an interrupted entity, an unavailable entity, and a WS session.
fn build_full_capture(capdir: &Path) -> FullFixture {
    let http_body = br#"{"ok":true,"msg":"hello"}"#.to_vec();
    let sse_body = b"data: {\"a\":1}\n\ndata: {\"a\":2}\n\ndata: [DONE]\n\n".to_vec();
    let gzip_plain = b"data: {\"g\":1}\n\ndata: [DONE]\n\n".to_vec();
    let cut_prefix = b"data: {\"part\":\"one\"}\n\n".to_vec();
    let req = br#"{"model":"stub-model","input":"hi"}"#.as_slice();

    let mut records = vec![
        http_post_record(
            capdir,
            "ex-http-1",
            "/v1/messages",
            req,
            &http_body,
            "m-http",
            EvidenceState::Complete,
        ),
        sse_record(capdir, "ex-sse-1", "/v1/stream", &sse_body, "m-sse"),
        http_post_record(
            capdir,
            "ex-cut-1",
            "/v1/cut",
            req,
            &cut_prefix,
            "m-cut",
            EvidenceState::Interrupted,
        ),
        http_post_record(
            capdir,
            "ex-gone-1",
            "/v1/missing",
            req,
            &[],
            "m-gone",
            EvidenceState::CaptureDisabled,
        ),
        ws_record(capdir, "ex-ws-1", "/ws/chat"),
    ];
    // The gzip record's raw bytes are computed inside its builder; insert its
    // already-serialized value here to keep exchange order stable.
    let gzip_raw = gzip_record(capdir, "ex-gzip-1", "/v1/gzip", req, &gzip_plain, "m-gzip");
    records.insert(2, gzip_record_value(capdir, "ex-gzip-1"));

    FullFixture {
        records,
        http_body,
        sse_body,
        gzip_raw,
        gzip_plain,
        cut_prefix,
    }
}

/// Capture -> export -> move the capture dir away -> bundle path. The bundle
/// must stand alone: every tool under test runs with the original capture
/// directory gone.
fn export_then_isolate(temp: &tempfile::TempDir, records: &[Value]) -> PathBuf {
    let capdir = temp.path().join("cap");
    fs::write(
        capdir.join("capture.jsonl"),
        records.iter().map(|r| format!("{r}\n")).collect::<String>(),
    )
    .unwrap();
    let bundle_dir = temp.path().join("bundle");
    let summary = export_capture_with(
        &capdir.join("capture.jsonl"),
        &bundle_dir.join("export.ndjson"),
        ExportOptions::default(),
    )
    .unwrap();
    assert_eq!(
        summary.exchanges,
        records.len(),
        "every synthetic exchange must export"
    );
    assert!(
        summary.skipped.is_empty(),
        "no synthetic exchange may be skipped: {:?}",
        summary.skipped
    );
    fs::rename(&capdir, temp.path().join("cap-moved-away")).unwrap();
    assert!(
        !capdir.exists(),
        "the capture directory must be gone before the tool runs"
    );
    bundle_dir
}

// ---------------------------------------------------------------------------
// Stub driving helpers
// ---------------------------------------------------------------------------

fn stub_args(listen: SocketAddr, cassette: PathBuf) -> snoop::stub::StubArgs {
    snoop::stub::StubArgs {
        listen,
        cassette,
        only: None,
        encode: None,
        status: None,
        body: None,
        truncate_after: None,
        drop_terminator: false,
        headers: vec![],
        ws_close: None,
        ws_eof: false,
        accept_extensions: false,
        delay_ms: 0,
        speed: 1.0,
    }
}

#[path = "support/port.rs"]
mod port;

async fn wait_ready(addr: SocketAddr) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if TcpStream::connect(addr).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("stub startup timed out");
}

async fn spawn_stub(cassette: PathBuf) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let (port, _reservation) = port::reserve();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let handle = tokio::spawn(async move {
        let _ = snoop::stub::run(stub_args(addr, cassette)).await;
    });
    wait_ready(addr).await;
    (addr, handle)
}

/// Raw HTTP over TCP: returns (head, body-after-head). Reads until EOF, so
/// truncated entities are observable instead of being decoded away.
async fn raw_http(addr: SocketAddr, request: &[u8]) -> (String, Vec<u8>) {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(request).await.unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let n = socket.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let pos = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response has a head");
    (
        String::from_utf8_lossy(&buf[..pos]).to_string(),
        buf[pos + 4..].to_vec(),
    )
}

fn post(path: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes()
    .into_iter()
    .chain(body.iter().copied())
    .collect()
}

fn limitation_kinds(cassette: &snoop::stub::Cassette) -> Vec<Value> {
    cassette
        .limitations()
        .iter()
        .map(|l| serde_json::to_value(l).unwrap())
        .collect()
}

fn has_limitation(cassette: &snoop::stub::Cassette, kind: &str, exchange_id: &str) -> bool {
    limitation_kinds(cassette)
        .iter()
        .any(|l| l["kind"] == kind && l["exchange_id"] == exchange_id)
}

// ---------------------------------------------------------------------------
// Bundle tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bundle_http_and_sse_replay_exact_bytes_status_and_headers() {
    let temp = tempfile::tempdir().unwrap();
    let capdir = temp.path().join("cap");
    fs::create_dir_all(&capdir).unwrap();
    let fixture = build_full_capture(&capdir);
    let bundle_dir = export_then_isolate(&temp, &fixture.records);

    let cassette = snoop::stub::Cassette::load(&bundle_dir).unwrap();
    assert!(
        cassette
            .summary()
            .contains(&bundle_dir.display().to_string()),
        "output names the bundle input: {}",
        cassette.summary()
    );
    // Limitations are machine-readable and name their exchanges.
    assert!(has_limitation(&cassette, "truncated-entity", "ex-cut-1"));
    assert!(has_limitation(&cassette, "body-unavailable", "ex-gone-1"));
    assert!(has_limitation(&cassette, "truncated-ws-message", "ex-ws-1"));
    for limitation in limitation_kinds(&cassette) {
        assert!(limitation.get("kind").is_some(), "{limitation}");
        assert!(limitation.get("exchange_id").is_some(), "{limitation}");
        assert!(limitation.get("input").is_some(), "{limitation}");
    }

    let (addr, handle) = spawn_stub(bundle_dir).await;
    let client = reqwest::Client::new();

    let response = client
        .post(format!("http://{addr}/v1/messages"))
        .header("content-type", "application/json")
        .body(r#"{"model":"stub-model","input":"hi"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["x-test-marker"],
        "m-http",
        "boundary projection headers are served"
    );
    assert_eq!(response.bytes().await.unwrap().as_ref(), fixture.http_body);

    let response = client
        .get(format!("http://{addr}/v1/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-test-marker"], "m-sse");
    assert_eq!(response.bytes().await.unwrap().as_ref(), fixture.sse_body);

    handle.abort();
}

#[tokio::test]
async fn bundle_gzip_serves_exact_raw_bytes_with_encoding_preserved() {
    let temp = tempfile::tempdir().unwrap();
    let capdir = temp.path().join("cap");
    fs::create_dir_all(&capdir).unwrap();
    let fixture = build_full_capture(&capdir);
    let bundle_dir = export_then_isolate(&temp, &fixture.records);
    let (addr, handle) = spawn_stub(bundle_dir).await;

    // Raw TCP: the wire bytes must be the gzip entity, never a decoded view.
    let (head, body) = raw_http(
        addr,
        &post("/v1/gzip", br#"{"model":"stub-model","input":"hi"}"#),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("content-encoding: gzip"),
        "{head}"
    );
    assert_eq!(body, fixture.gzip_raw);

    // Through a decoding client the entity still round-trips to the plain SSE.
    let client = reqwest::Client::new();
    let response = client
        .post(format!("http://{addr}/v1/gzip"))
        .header("content-type", "application/json")
        .body(r#"{"model":"stub-model","input":"hi"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().as_ref(), fixture.gzip_plain);

    handle.abort();
}

#[tokio::test]
async fn bundle_interrupted_replays_prefix_then_drops() {
    let temp = tempfile::tempdir().unwrap();
    let capdir = temp.path().join("cap");
    fs::create_dir_all(&capdir).unwrap();
    let fixture = build_full_capture(&capdir);
    let bundle_dir = export_then_isolate(&temp, &fixture.records);

    let cassette = snoop::stub::Cassette::load(&bundle_dir).unwrap();
    let kinds = limitation_kinds(&cassette);
    let truncated: Vec<&Value> = kinds
        .iter()
        .filter(|l| l["kind"] == "truncated-entity")
        .collect();
    assert_eq!(truncated.len(), 1);
    assert_eq!(truncated[0]["exchange_id"], "ex-cut-1");
    assert!(
        truncated[0].get("artifact_id").is_some(),
        "the limitation names the retained artifact: {truncated:?}"
    );

    let (addr, handle) = spawn_stub(bundle_dir).await;
    let (head, body) = raw_http(
        addr,
        &post("/v1/cut", br#"{"model":"stub-model","input":"hi"}"#),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let content_length: usize = head
        .lines()
        .find_map(|line| {
            line.strip_prefix("content-length:")
                .or_else(|| line.strip_prefix("Content-Length:"))
                .and_then(|v| v.trim().parse().ok())
        })
        .expect("interrupted replay advertises a length");
    assert_eq!(
        content_length,
        fixture.cut_prefix.len() + 1,
        "the stub claims more than the retained prefix, then drops"
    );
    assert_eq!(body, fixture.cut_prefix, "the retained prefix is exact");

    handle.abort();
}

#[tokio::test]
async fn bundle_unavailable_entity_is_refused_with_limitation() {
    let temp = tempfile::tempdir().unwrap();
    let capdir = temp.path().join("cap");
    fs::create_dir_all(&capdir).unwrap();
    let fixture = build_full_capture(&capdir);
    let bundle_dir = export_then_isolate(&temp, &fixture.records);
    let (addr, handle) = spawn_stub(bundle_dir.clone()).await;

    let client = reqwest::Client::new();
    let response = client
        .post(format!("http://{addr}/v1/missing"))
        .header("content-type", "application/json")
        .body(r#"{"model":"stub-model","input":"hi"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    let refusal: Value = response.json().await.unwrap();
    assert_eq!(refusal["error"], "exchange-not-servable");
    assert_eq!(refusal["exchange_id"], "ex-gone-1");
    assert_eq!(refusal["raw_path"], "/v1/missing");
    assert_eq!(refusal["limitation"]["kind"], "body-unavailable");
    assert_eq!(refusal["limitation"]["side"], "response");
    assert_eq!(
        refusal["input"],
        bundle_dir.display().to_string(),
        "the refusal names the bundle input"
    );

    handle.abort();
}

fn ws_masked_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    assert!(payload.len() < 126);
    out.push(0x80 | payload.len() as u8);
    let mask = [1u8, 2, 3, 4];
    out.extend_from_slice(&mask);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

async fn read_ws_text_frames(socket: &mut TcpStream, count: usize) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    while frames.len() < count {
        let mut hdr = [0u8; 2];
        socket.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x81, "server sends single text frames");
        let len = (hdr[1] & 0x7F) as usize;
        assert!(hdr[1] & 0x80 == 0, "server frames are unmasked");
        let mut payload = vec![0u8; len];
        socket.read_exact(&mut payload).await.unwrap();
        frames.push(payload);
    }
    frames
}

#[tokio::test]
async fn bundle_ws_replays_frames_from_message_rows() {
    let temp = tempfile::tempdir().unwrap();
    let capdir = temp.path().join("cap");
    fs::create_dir_all(&capdir).unwrap();
    let fixture = build_full_capture(&capdir);
    let bundle_dir = export_then_isolate(&temp, &fixture.records);
    let (addr, handle) = spawn_stub(bundle_dir).await;

    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket
        .write_all(
            b"GET /ws/chat HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await.unwrap());
    }
    assert!(
        head.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&head)
    );

    socket
        .write_all(&ws_masked_frame(1, b"ping"))
        .await
        .unwrap();
    let frames = tokio::time::timeout(Duration::from_secs(10), read_ws_text_frames(&mut socket, 3))
        .await
        .expect("server frames timed out");
    assert_eq!(
        frames,
        vec![
            b"hello-ws-1".to_vec(),
            b"hello-ws-2".to_vec(),
            b"half-".to_vec(),
        ],
        "frames come from ws_message rows in sequence, truncated prefix included"
    );

    handle.abort();
}

// ---------------------------------------------------------------------------
// Capture-path source discipline
// ---------------------------------------------------------------------------

/// Minimal capture-JSONL line: only the fields the stub reads.
fn capture_line(
    method: &str,
    raw_path: &str,
    status: u16,
    response_ref: &str,
    sidecar_name: &str,
    sidecar_bytes: &[u8],
    capdir: &Path,
) -> Value {
    fs::write(capdir.join(sidecar_name), sidecar_bytes).unwrap();
    json!({
        "exchange_id": format!("cap-{raw_path}"),
        "request": {"method": method, "raw_path": raw_path},
        "response": {
            "status": status,
            "headers": {"content-type": "application/json"},
            response_ref: {"path": sidecar_name, "digest": {"len": sidecar_bytes.len(), "sha256": "test"}},
        },
    })
}

#[tokio::test]
async fn capture_recorder_view_refused_by_default_served_labelled_with_opt_in() {
    let temp = tempfile::tempdir().unwrap();
    let capdir = temp.path().join("cap");
    fs::create_dir_all(&capdir).unwrap();
    let wire_body = br#"{"echoed":true}"#.as_slice();
    let view_body = br#"{"legacy":true}"#.as_slice();
    let lines = [
        capture_line(
            "POST",
            "/v1/echo",
            200,
            "http_raw_body_ref",
            "echo.bin",
            wire_body,
            &capdir,
        ),
        capture_line(
            "POST",
            "/v1/legacy",
            200,
            "body_ref",
            "legacy.bin",
            view_body,
            &capdir,
        ),
    ];
    let capture = capdir.join("capture.jsonl");
    fs::write(
        &capture,
        lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
    )
    .unwrap();

    // Default: the recorder view is refused, never silently served.
    let cassette = snoop::stub::Cassette::load(&capture).unwrap();
    assert!(has_limitation(
        &cassette,
        "recorder-view-refused",
        "cap-/v1/legacy"
    ));
    let (addr, handle) = spawn_stub(capture.clone()).await;
    let client = reqwest::Client::new();
    let response = client
        .post(format!("http://{addr}/v1/echo"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    // The stub handles one request per TCP connection. A client must not
    // pool a connection the stub is about to close.
    assert_eq!(response.headers().get("connection").unwrap(), "close");
    assert_eq!(response.bytes().await.unwrap().as_ref(), wire_body);

    let response = client
        .post(format!("http://{addr}/v1/legacy"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    let refusal: Value = response.json().await.unwrap();
    assert_eq!(refusal["error"], "exchange-not-servable");
    assert_eq!(refusal["limitation"]["kind"], "recorder-view-refused");
    assert_eq!(refusal["exchange_id"], "cap-/v1/legacy");
    handle.abort();

    // Explicit opt-in: served, and labelled as a recorder view.
    let cassette = snoop::stub::Cassette::load_with_options(
        &capture,
        snoop::stub::CassetteOptions {
            allow_recorder_view_body: true,
        },
    )
    .unwrap();
    assert!(has_limitation(
        &cassette,
        "recorder-view-served",
        "cap-/v1/legacy"
    ));
    let (port, _reservation) = port::reserve();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let capture_path = capture.clone();
    let server = tokio::spawn(async move {
        let _ = snoop::stub::run_with_options(
            stub_args(addr, capture_path),
            snoop::stub::CassetteOptions {
                allow_recorder_view_body: true,
            },
        )
        .await;
    });
    wait_ready(addr).await;
    let response = client
        .post(format!("http://{addr}/v1/legacy"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().as_ref(), view_body);
    server.abort();
}

// ---------------------------------------------------------------------------
// CLI: the existing flags already accept a bundle directory
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cli_stub_serves_bundle_dir_with_existing_flags() {
    let temp = tempfile::tempdir().unwrap();
    let capdir = temp.path().join("cap");
    fs::create_dir_all(&capdir).unwrap();
    let fixture = build_full_capture(&capdir);
    let bundle_dir = export_then_isolate(&temp, &fixture.records);

    let (port, _reservation) = port::reserve();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(["stub", "--listen", &addr.to_string(), "--cassette"])
        .arg(&bundle_dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    wait_ready(addr).await;
    let client = reqwest::Client::new();
    let response = client
        .post(format!("http://{addr}/v1/messages"))
        .header("content-type", "application/json")
        .body(r#"{"model":"stub-model","input":"hi"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().as_ref(), fixture.http_body);

    let response = client
        .post(format!("http://{addr}/v1/missing"))
        .header("content-type", "application/json")
        .body(r#"{"model":"stub-model","input":"hi"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    let refusal: Value = response.json().await.unwrap();
    assert_eq!(refusal["limitation"]["kind"], "body-unavailable");

    let _ = std::process::Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status();
    let _ = child.wait();
}
