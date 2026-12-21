//! R5.1–R5.4: export exchanges that came off the wire, then import them into
//! the contract-v3 reference schema.
//!
//! Everything here starts from proxy-captured bytes: a local upstream answers
//! through the snoop proxy, the capture file is exported, and the export is
//! imported into a temporary SQLite database built from the checked-in
//! reference schema.

use rusqlite::Connection;
use serde_json::Value;
use sha2::{Digest, Sha256};
use snoop::capture_spec::CaptureSpec;
use snoop::proxy::ProxyServer;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use walkdir::WalkDir;

const SCHEMA: &str = include_str!("fixtures/contract-v3/schema.sql");
const SECRET_SENTINEL: &str = "sk-ant-api03-secret-sentinel-value";

// ---------------------------------------------------------------------------
// Minimal wire harness
// ---------------------------------------------------------------------------

async fn spawn_raw_upstream(response: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 16384];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
        }
    });
    port
}

async fn start_proxy(log_dir: &Path) -> (u16, tokio::task::JoinHandle<()>) {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();
    let listener = TcpListener::from_std(std_listener).unwrap();
    let mut spec = CaptureSpec::full();
    spec.http_raw = true;
    let proxy = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(listener, log_dir.to_str().unwrap(), spec, 0)
            .unwrap(),
    );
    let (listener, pool) = proxy.bind().await.unwrap();
    let run = Arc::clone(&proxy);
    let task = tokio::spawn(async move {
        let _ = run.run_with_listeners(listener, pool).await;
    });
    (port, task)
}

async fn plain_request(
    proxy_port: u16,
    upstream_port: u16,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let mut head = format!(
        "POST /http://127.0.0.1:{upstream_port}{target} HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len(),
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    response
}

async fn plain_get(
    proxy_port: u16,
    upstream_port: u16,
    target: &str,
    headers: &[(&str, &str)],
) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let mut head = format!(
        "GET /http://127.0.0.1:{upstream_port}{target} HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nConnection: close\r\n",
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    response
}

async fn capture_file(dir: &Path, expected_lines: usize) -> PathBuf {
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
    loop {
        let found = WalkDir::new(dir)
            .into_iter()
            .filter_map(Result::ok)
            .find(|entry| {
                let name = entry.file_name().to_string_lossy();
                entry.file_type().is_file()
                    && name.starts_with("capture_")
                    && name.ends_with(".jsonl")
                    && std::fs::read_to_string(entry.path())
                        .map(|text| text.lines().filter(|l| !l.trim().is_empty()).count())
                        .unwrap_or(0)
                        >= expected_lines
            });
        if let Some(entry) = found {
            return entry.path().to_path_buf();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "capture file with {expected_lines} records never appeared"
        );
        tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;
    }
}

// ---------------------------------------------------------------------------
// Reference importer
// ---------------------------------------------------------------------------

fn records(export: &Path) -> Vec<Value> {
    std::fs::read_to_string(export)
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("export line is JSON"))
        .collect()
}

fn text<'a>(record: &'a Value, field: &str) -> &'a str {
    record[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} must be a string in {record}"))
}

/// Verify every artifact digest against the bundle before importing anything,
/// exactly as the contract requires (R5.3).
fn verify_artifacts(export: &Path, records: &[Value]) {
    let root = export.parent().unwrap();
    let mut seen = 0;
    for record in records.iter().filter(|r| r["kind"] == "artifact") {
        let path = root.join(text(record, "path"));
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|err| panic!("artifact {} unreadable: {err}", path.display()));
        let digest = format!("{:x}", Sha256::digest(&bytes));
        assert_eq!(digest, text(record, "artifact_id"), "digest mismatch");
        assert_eq!(
            record["bytes_len"].as_u64().unwrap(),
            bytes.len() as u64,
            "length mismatch"
        );
        seen += 1;
    }
    assert!(
        seen >= 3,
        "expected capture plus body artifacts, saw {seen}"
    );
}

fn import(db: &Connection, records: &[Value]) {
    db.execute_batch("BEGIN").unwrap();
    for record in records {
        let body = serde_json::to_string(record).unwrap();
        match record["kind"].as_str().expect("kind") {
            "artifact" => db
                .execute(
                    "INSERT OR IGNORE INTO capture_artifacts (artifact_id, record) VALUES (?1, ?2)",
                    (text(record, "artifact_id"), &body),
                )
                .unwrap(),
            "exchange" => db
                .execute(
                    "INSERT OR IGNORE INTO exchanges (exchange_id, capture_artifact_id, request_artifact_id, response_artifact_id, session_id, record) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    (
                        text(record, "exchange_id"),
                        text(record, "capture_artifact_id"),
                        record["request_artifact_id"].as_str(),
                        record["response_artifact_id"].as_str(),
                        record["session_id"].as_str(),
                        &body,
                    ),
                )
                .unwrap(),
            "request_path" => db
                .execute(
                    "INSERT OR IGNORE INTO request_observed (exchange_id, path, record) VALUES (?1, ?2, ?3)",
                    (text(record, "exchange_id"), text(record, "path"), &body),
                )
                .unwrap(),
            "stream_event" => db
                .execute(
                    "INSERT OR IGNORE INTO stream_events (exchange_id, event_index, raw_artifact_id, record) VALUES (?1, ?2, ?3, ?4)",
                    (
                        text(record, "exchange_id"),
                        record["event_index"].as_i64().unwrap(),
                        text(record, "raw_artifact_id"),
                        &body,
                    ),
                )
                .unwrap(),
            "model_catalog" => db
                .execute(
                    "INSERT OR IGNORE INTO model_catalog_observed (exchange_id, model, field, raw_artifact_id, record) VALUES (?1, ?2, ?3, ?4, ?5)",
                    (
                        text(record, "exchange_id"),
                        text(record, "model"),
                        text(record, "field"),
                        text(record, "raw_artifact_id"),
                        &body,
                    ),
                )
                .unwrap(),
            "response_path" => db
                .execute(
                    "INSERT OR IGNORE INTO response_observed (exchange_id, event_index, path, raw_artifact_id, record) VALUES (?1, ?2, ?3, ?4, ?5)",
                    (
                        text(record, "exchange_id"),
                        record["event_index"].as_i64().unwrap(),
                        text(record, "path"),
                        text(record, "raw_artifact_id"),
                        &body,
                    ),
                )
                .unwrap(),
            "exchange_timing" => db
                .execute(
                    "INSERT OR IGNORE INTO exchange_timing (exchange_id, side, timing_artifact_id, entity_artifact_id, record) VALUES (?1, ?2, ?3, ?4, ?5)",
                    (
                        text(record, "exchange_id"),
                        text(record, "side"),
                        record["timing_artifact_id"].as_str(),
                        record["entity_artifact_id"].as_str(),
                        &body,
                    ),
                )
                .unwrap(),
            "exchange_boundary" => db
                .execute(
                    "INSERT OR IGNORE INTO exchange_boundary (exchange_id, boundary, head_artifact_id, record) VALUES (?1, ?2, ?3, ?4)",
                    (
                        text(record, "exchange_id"),
                        text(record, "boundary"),
                        record["head_artifact_id"].as_str(),
                        &body,
                    ),
                )
                .unwrap(),
            other => panic!("unknown record kind {other}"),
        };
    }
    db.execute_batch("COMMIT").unwrap();
    let violations: i64 = db
        .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(violations, 0, "foreign key violations after import");
}

fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn database() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    db.execute_batch("PRAGMA foreign_keys = ON").unwrap();
    db
}

// ---------------------------------------------------------------------------
// The test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wire_capture_exports_and_imports_into_the_contract_schema() {
    let temp = tempfile::tempdir().unwrap();
    let log_dir = temp.path().join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();

    let sse = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-x-2026\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_vec();
    let mut ok_wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nx-ratelimit-remaining-tokens: 1999\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        sse.len()
    )
    .into_bytes();
    ok_wire.extend_from_slice(&sse);

    let error_body =
        br#"{"error":{"type":"invalid_request_error","message":"top_p must be <= 1"}}"#.to_vec();
    let mut error_wire = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        error_body.len()
    )
    .into_bytes();
    error_wire.extend_from_slice(&error_body);

    let ok_upstream = spawn_raw_upstream(ok_wire).await;
    let error_upstream = spawn_raw_upstream(error_wire).await;
    let (proxy_port, proxy) = start_proxy(&log_dir).await;

    let tool_request = br#"{"model":"claude-x","stream":true,"tools":[{"type":"function","function":{"name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}},"additionalProperties":false}}}]}"#;
    let _ = plain_request(
        proxy_port,
        ok_upstream,
        "/v1/messages?beta=tools",
        &[
            ("Content-Type", "application/json"),
            ("X-Api-Key", SECRET_SENTINEL),
            ("X-Snoop-Probe-Id", "tool-call-turn"),
        ],
        tool_request,
    )
    .await;
    let _ = plain_request(
        proxy_port,
        error_upstream,
        "/v1/messages",
        &[("Content-Type", "application/json")],
        br#"{"model":"claude-x","top_p":5}"#,
    )
    .await;

    let capture = capture_file(&log_dir, 2).await;
    let export = temp.path().join("bundle/export.ndjson");
    let summary = snoop::contract_export::export_capture(&capture, &export).unwrap();
    assert_eq!(summary.exchanges, 2, "both wire exchanges must export");
    assert!(
        summary.skipped.is_empty(),
        "unexpected skips: {:?}",
        summary.skipped
    );

    let exported = records(&export);
    verify_artifacts(&export, &exported);

    // R5.2: no raw or hashed secret reaches the interchange file.
    let text_export = std::fs::read_to_string(&export).unwrap();
    assert!(
        !text_export.contains(SECRET_SENTINEL),
        "the planted secret leaked into the export"
    );
    assert!(
        !text_export.contains("sha256:"),
        "a redaction hash leaked into the export"
    );
    assert!(text_export.ends_with('\n'), "JSONL needs a final LF");

    // R5.1: it imports cleanly into the reference schema.
    let db = database();
    import(&db, &exported);
    assert_eq!(count(&db, "SELECT count(*) FROM exchanges"), 2);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM exchanges WHERE transport = 'sse'"
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM exchanges WHERE evidence_class = 'live-observation'"
        ),
        2,
        "wire captures are live observations"
    );

    // R1.2 through the database: the schema interior survived to a query.
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM request_observed WHERE path = '/tools/0/function/parameters/properties/city/type'"
        ),
        1
    );

    // R5.4: verdicts per request path.
    assert_eq!(
        count(
            &db,
            "SELECT count(DISTINCT verdict) FROM request_observed WHERE verdict = 'accepted-unverified'"
        ),
        1
    );
    assert!(
        count(
            &db,
            "SELECT count(*) FROM request_observed WHERE verdict = 'rejected'"
        ) > 0,
        "the 400 with a message must reject its exchange"
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM request_observed WHERE verdict = 'honored'"
        ),
        0,
        "the first exporter never claims honored"
    );

    // R2.3/R2.4 through the database: ordered events and the terminator.
    assert_eq!(count(&db, "SELECT count(*) FROM stream_events"), 2);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM response_observed WHERE event_index = 0 AND path = '/message/model'"
        ),
        1
    );
    let terminal: String = db
        .query_row(
            "SELECT json_extract(record, '$.terminal.semantic') FROM exchanges WHERE transport = 'sse'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(terminal, "message_stop");

    // R3.5 joins through: probe identity survived capture and export.
    let probe: String = db
        .query_row(
            "SELECT json_extract(record, '$.probe_id') FROM exchanges WHERE transport = 'sse'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(probe, "tool-call-turn");

    // R5.2: exporting twice is byte-identical, and reimport changes nothing.
    let export_again = temp.path().join("bundle-again/export.ndjson");
    snoop::contract_export::export_capture(&capture, &export_again).unwrap();
    assert_eq!(
        std::fs::read(&export).unwrap(),
        std::fs::read(&export_again).unwrap(),
        "export must be deterministic"
    );
    let before = count(&db, "SELECT count(*) FROM request_observed")
        + count(&db, "SELECT count(*) FROM response_observed")
        + count(&db, "SELECT count(*) FROM exchanges");
    import(&db, &records(&export_again));
    let after = count(&db, "SELECT count(*) FROM request_observed")
        + count(&db, "SELECT count(*) FROM response_observed")
        + count(&db, "SELECT count(*) FROM exchanges");
    assert_eq!(before, after, "reimport must be idempotent on exchange_id");

    proxy.abort();
}

/// R5.5: catalog listings captured through the proxy export as
/// `(model, field, value)` rows, and a gateway listing never becomes a
/// catalog fact: only direct-origin rows are asserted, keyed by the host
/// that served them (a wire fact). No host map is seeded or consulted.
#[tokio::test]
async fn catalog_listings_export_with_origin_and_gateway_rows_stay_out_of_provider_facts() {
    let temp = tempfile::tempdir().unwrap();
    let log_dir = temp.path().join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();

    let direct_body =
        br#"{"data":[{"id":"claude-x-2026","type":"model","context_length":200000}]}"#.to_vec();
    let gateway_body =
        br#"{"data":[{"id":"anthropic/claude-x-2026","context_length":199000}]}"#.to_vec();
    let listing_wire = |body: &[u8]| {
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-ratelimit-remaining-requests: 998\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(body);
        wire
    };

    let direct_upstream = spawn_raw_upstream(listing_wire(&direct_body)).await;
    let gateway_upstream = spawn_raw_upstream(listing_wire(&gateway_body)).await;
    let (proxy_port, proxy) = start_proxy(&log_dir).await;

    // `snoop catalog <provider>` names the provider on the wire exactly this
    // way; the exporter reads the declaration, never guesses from the body.
    let _ = plain_get(
        proxy_port,
        direct_upstream,
        "/v1/models",
        &[("X-Snoop-Probe-Id", "catalog:anthropic")],
    )
    .await;
    let _ = plain_get(
        proxy_port,
        gateway_upstream,
        "/api/v1/models",
        &[("X-Snoop-Probe-Id", "catalog:openrouter")],
    )
    .await;

    let capture = capture_file(&log_dir, 2).await;
    let export = temp.path().join("catalog/export.ndjson");
    let summary = snoop::contract_export::export_capture(&capture, &export).unwrap();
    assert_eq!(summary.exchanges, 2);

    let exported = records(&export);
    let db = database();
    import(&db, &exported);

    // v3: the recorder fills all four boundaries on live proxy captures.
    // R2.5 header survival now reads the upstream-response boundary.
    assert_eq!(
        count(&db, "SELECT count(*) FROM exchange_boundary"),
        8,
        "every exchange gets its four boundary rows"
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM exchange_boundary WHERE state = 'unknown'"
        ),
        0,
        "v3 recorder lines are never legacy-unknown"
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM exchange_boundary WHERE boundary = 'forwarded-request' AND state = 'observed'"
        ),
        2,
        "the socket-head tap observes both listings' forwarded heads"
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM exchange_boundary WHERE boundary = 'upstream-response' AND record LIKE '%[\"x-ratelimit-remaining-requests\",\"998\"]%'"
        ),
        2,
        "rate-limit headers survive on both listings' upstream-response boundaries"
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM exchanges WHERE json_extract(record, '$.duration_resolution') = 'microsecond'"
        ),
        2,
        "v3 recorder durations are native microseconds"
    );

    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM model_catalog_observed WHERE field = '/data/0/context_length'"
        ),
        2,
        "each listing contributes its own catalog rows"
    );
    let direct_value: i64 = db
        .query_row(
            "SELECT json_extract(record, '$.value') FROM model_catalog_observed WHERE model = 'claude-x-2026' AND field = '/data/0/context_length'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(direct_value, 200000);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM model_catalog_observed WHERE json_extract(record, '$.origin') = 'gateway'"
        ),
        2,
        "the gateway listing must be tagged gateway"
    );

    // No seeding: catalog_facts is direct-origin rows keyed by serving host.
    let facts: Vec<(String, String)> = {
        let mut stmt = db
            .prepare("SELECT target_host, model FROM catalog_facts ORDER BY model")
            .unwrap();
        stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>()
    };
    assert!(
        facts.iter().all(|(_, model)| model == "claude-x-2026"),
        "a gateway listing must never become a catalog fact: {facts:?}"
    );
    assert!(
        !facts.is_empty(),
        "the direct listing is a catalog fact under the host that served it"
    );

    proxy.abort();
}
