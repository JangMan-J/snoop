//! v3 recorder evidence probes (Works 2\u20133).
//!
//! Frozen contract: docs/behavior-evidence-v3.md.
//! These are black-box probes against loopback upstreams through the
//! in-process proxy, in the style of `tests/phase1_evidence_proxy_test.rs`:
//! `record.evidence.duration_us`/`duration_basis`, `response_timing`/
//! `response_timing_empty_reads`, and the four `boundaries` (received /
//! forwarded / upstream / relayed) with their artifacts and transformations.

use std::fs;
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};
use snoop::capture_spec::CaptureSpec;
use snoop::proxy::ProxyServer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use walkdir::WalkDir;

// ---------------------------------------------------------------------------
// Shared test infrastructure (mirrors tests/phase1_evidence_proxy_test.rs;
// each `tests/*.rs` file is its own compilation unit, so this is not code
// duplication across a shared module boundary).
// ---------------------------------------------------------------------------

/// Two tests in this file inject faults via process-global env vars
/// (`SNOOP_TEST_FAIL_*`). `cargo test` runs every test in this binary on
/// its own OS thread by default, so an unguarded env var would leak into
/// concurrently-running tests that also write records. Every test takes
/// this lock for its full body, serializing the file rather than only the
/// two fault-injection tests, since the leak isn't otherwise contained.
static TEST_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn serial_guard() -> tokio::sync::MutexGuard<'static, ()> {
    TEST_SERIAL.lock().await
}

fn bind_primary_listener() -> (TcpListener, u16) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    (TcpListener::from_std(listener).unwrap(), port)
}

async fn start_proxy(
    log_dir: &std::path::Path,
    spec: CaptureSpec,
) -> (u16, tokio::task::JoinHandle<()>) {
    let (listener, port) = bind_primary_listener();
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

async fn records(dir: &std::path::Path, expected: usize) -> Vec<Value> {
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(8);
    loop {
        let mut found = Vec::new();
        for entry in WalkDir::new(dir).into_iter().filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy();
            if entry.file_type().is_file()
                && name.starts_with("capture_")
                && name.ends_with(".jsonl")
            {
                found.extend(
                    fs::read_to_string(entry.path())
                        .unwrap_or_default()
                        .lines()
                        .filter(|line| !line.is_empty())
                        .map(|line| serde_json::from_str(line).expect("capture JSON")),
                );
            }
        }
        if found.len() >= expected || tokio::time::Instant::now() >= deadline {
            found.sort_by(|a: &Value, b: &Value| {
                a["timestamp"].as_str().cmp(&b["timestamp"].as_str())
            });
            return found;
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;
    }
}

/// Read exactly through the terminating blank line; returns `(head bytes
/// including the CRLFCRLF, leftover bytes read past it)`.
async fn read_raw_head<S: AsyncRead + Unpin>(stream: &mut S) -> (Vec<u8>, Vec<u8>) {
    let mut all = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await.expect("read head");
        assert!(n > 0, "EOF before HTTP head");
        all.extend_from_slice(&chunk[..n]);
        if let Some(end) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            return (all[..end + 4].to_vec(), all[end + 4..].to_vec());
        }
    }
}

fn content_length_from_head(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
}

/// One accepted plain-TCP connection: records the exact request head bytes
/// it received (byte-for-byte, no parsing), drains any declared body, then
/// writes the exact `response` bytes and closes.
async fn spawn_controlled_upstream(response: Vec<u8>) -> (u16, Arc<Mutex<Option<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(None));
    let seen_task = Arc::clone(&seen);
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (head, mut rest) = read_raw_head(&mut stream).await;
        if let Some(len) = content_length_from_head(&head) {
            while rest.len() < len {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                rest.extend_from_slice(&buf[..n]);
            }
        }
        *seen_task.lock().unwrap() = Some(head);
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
    });
    (port, seen)
}

/// Send exact raw request bytes through the proxy's `/http://host:port/path`
/// form and read the full response (the proxy always closes or terminates
/// framing, so read-to-EOF is safe for these small test bodies).
async fn send_raw(proxy_port: u16, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    response
}

fn split_head(bytes: &[u8]) -> (&[u8], &[u8]) {
    let end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response must have a head");
    (&bytes[..end + 4], &bytes[end + 4..])
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Resolve a `BodyRef`-shaped JSON value (`{"path":..,"digest":{"len":..,
/// "sha256":..}}`) to its sidecar bytes, verifying the digest and
/// content-addressed filename along the way \u2014 the same contract every v2
/// artifact reference carries.
fn artifact_bytes(reference: &Value) -> Vec<u8> {
    let path = reference["path"].as_str().expect("artifact path");
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("artifact readable at {path}: {e}"));
    assert_eq!(
        reference["digest"]["len"].as_u64().unwrap(),
        bytes.len() as u64,
        "artifact digest length must match {path}"
    );
    let sha256 = sha256_hex(&bytes);
    assert_eq!(
        reference["digest"]["sha256"].as_str().unwrap(),
        sha256,
        "artifact digest must be the sha256 of the artifact {path}"
    );
    let file_name = std::path::Path::new(path)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(
        file_name.starts_with(&sha256),
        "artifact filename must be content-addressed: {file_name}"
    );
    bytes
}

/// Decode a `message/http-head` artifact's field lines into `(name, raw
/// value bytes)` pairs, in wire order (one per physical field line,
/// start line skipped). Values keep hyper's single leading space after
/// the colon.
fn decode_occurrences(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    if let Ok(json) = serde_json::from_slice::<Value>(bytes)
        && json.get("schema").and_then(Value::as_str) == Some("snoop.header-occurrences.v1")
    {
        return json["occurrences"]
            .as_array()
            .expect("occurrences array")
            .iter()
            .map(|entry| {
                let name = entry["name"].as_str().unwrap().to_string();
                let value = base64::engine::general_purpose::STANDARD
                    .decode(entry["value_b64"].as_str().unwrap())
                    .expect("valid base64 value_b64");
                (name, value)
            })
            .collect();
    }
    occurrences_from_head(bytes)
}

/// Parse raw head bytes (start line + field lines through the terminating
/// empty line) into `(name, raw value bytes)` pairs, one per physical
/// field line, in wire order.
fn occurrences_from_head(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split("\r\n");
    lines.next().expect("head has a start line");
    lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            (!name.is_empty()).then(|| (name.to_string(), value.as_bytes().to_vec()))
        })
        .collect()
}

fn transformation_codes(boundary: &Value) -> Vec<(String, Value)> {
    boundary["transformations"]
        .as_array()
        .expect("transformations array")
        .iter()
        .map(|t| {
            (
                t["code"].as_str().unwrap().to_string(),
                t["header_name"].clone(),
            )
        })
        .collect()
}

fn full_http_raw_spec() -> CaptureSpec {
    CaptureSpec::full()
}

// ---------------------------------------------------------------------------
// received-request
// ---------------------------------------------------------------------------

#[tokio::test]
async fn received_request_artifact_is_exact_client_bytes_and_http_version_from_request_line() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = spawn_controlled_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;

    let request = format!(
        "POST /http://127.0.0.1:{upstream_port}/v1/chat HTTP/1.1\r\n\
         Host: proxy.invalid:{proxy_port}\r\n\
         X-Custom: value\r\n\
         Content-Length: 4\r\n\
         Connection: close\r\n\
         \r\n\
         body"
    );
    let _ = send_raw(proxy_port, request.as_bytes()).await;

    let captured = records(temp.path(), 1).await;
    assert_eq!(captured.len(), 1);
    let received = &captured[0]["evidence"]["boundaries"]["received_request"];
    assert_eq!(received["state"], "observed");
    assert_eq!(received["observation_point"], "client-socket-head");
    assert_eq!(received["http_version"], "HTTP/1.1");
    assert_eq!(received["http_version_source"], "request-line");
    assert_eq!(received["order"], "wire-order");
    assert_eq!(received["name_case"], "wire-case");
    assert_eq!(received["duplicates"], "preserved");
    assert_eq!(received["transformations"], serde_json::json!([]));
    assert_eq!(received["transformations_state"], "not-applicable");
    assert!(
        received["status"].is_null(),
        "request boundaries carry no status"
    );

    let (expected_head, _rest) = split_head(request.as_bytes());
    let artifact = artifact_bytes(&received["artifact"]);
    assert_eq!(
        artifact, expected_head,
        "received-request artifact must be the exact client head bytes, body excluded"
    );

    let headers = received["headers"].as_array().unwrap();
    // `received-request` reuses `header_occurrences_from_raw` + the existing
    // `redact_header_value` redaction verbatim (frozen contract text for
    // this boundary specifically); unlike the other three boundaries it does
    // not apply the general OWS-trimmed safe projection, so the leading
    // space after `:` survives exactly as received.
    assert!(
        headers
            .iter()
            .any(|h| h["name"] == "x-custom" && h["value"] == " value"),
        "{headers:?}"
    );

    proxy.abort();
}

// ---------------------------------------------------------------------------
// forwarded-request
// ---------------------------------------------------------------------------

#[tokio::test]
async fn forwarded_request_observed_head_is_byte_equal_with_library_transformations() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, seen) = spawn_controlled_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;

    let request = format!(
        "POST /http://127.0.0.1:{upstream_port}/v1/chat HTTP/1.1\r\n\
         Host: proxy.invalid:{proxy_port}\r\n\
         X-Snoop-Channel: pi\r\n\
         X-Snoop-Probe-Id: probe-1\r\n\
         Accept-Encoding: gzip\r\n\
         Authorization: Bearer sk-test-secret\r\n\
         Content-Length: 4\r\n\
         Connection: close\r\n\
         \r\n\
         body"
    );
    let _ = send_raw(proxy_port, request.as_bytes()).await;
    let captured = records(temp.path(), 1).await;
    let record = &captured[0];
    let forwarded = &record["evidence"]["boundaries"]["forwarded_request"];

    // The tap correlated this exchange: observed at the upstream socket.
    assert_eq!(forwarded["state"], "observed");
    assert_eq!(forwarded["observation_point"], "upstream-socket-head");
    assert_eq!(forwarded["order"], "wire-order");
    assert_eq!(forwarded["name_case"], "wire-case");
    assert_eq!(forwarded["duplicates"], "preserved");
    assert_eq!(forwarded["http_version"], "HTTP/1.1");
    assert_eq!(forwarded["http_version_source"], "request-line");
    assert!(forwarded["status"].is_null());
    assert_eq!(forwarded["transformations_state"], "complete");

    // The observed artifact is byte-for-byte the head
    // the controlled upstream received, library additions included.
    let artifact = artifact_bytes(&forwarded["artifact"]);
    let actual_upstream_head = seen
        .lock()
        .unwrap()
        .clone()
        .expect("upstream saw a request");
    assert_eq!(
        artifact, actual_upstream_head,
        "forwarded-request artifact must equal the exact upstream head bytes"
    );

    let occurrences = decode_occurrences(&artifact);
    // x-snoop-channel/x-snoop-probe-id/accept-encoding never reach the
    // library; authorization does, verbatim (evidence at this boundary is
    // unredacted). `host` and `content-length` below are hyper's own
    // re-added headers, observed on the wire.
    assert!(
        !occurrences
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("x-snoop-channel"))
    );
    assert!(
        !occurrences
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("x-snoop-probe-id"))
    );
    assert!(
        !occurrences
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("accept-encoding"))
    );
    let auth = occurrences
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("authorization"))
        .expect("authorization forwarded");
    assert_eq!(auth.1, b" Bearer sk-test-secret");

    let codes = transformation_codes(forwarded);
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "removed-proxy-control" && n == "x-snoop-channel"),
        "{codes:?}"
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "removed-proxy-control" && n == "x-snoop-probe-id"),
        "{codes:?}"
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "removed-host" && n == "host")
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "removed-accept-encoding" && n == "accept-encoding")
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "removed-content-length" && n == "content-length")
    );
    assert!(
        !codes.iter().any(|(c, _)| c == "body-dechunked"),
        "request was not chunked"
    );
    // Library changes observed on the wire, not inferred: hyper re-adds
    // `host` and `content-length`, and lowercases the names it normalizes
    // through `http::HeaderMap`.
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "library-added" && n == "host"),
        "{codes:?}"
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "library-added" && n == "content-length"),
        "{codes:?}"
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "name-lowercased" && n == "authorization"),
        "{codes:?}"
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "name-lowercased" && n == "connection"),
        "{codes:?}"
    );
    // Intended behavior change vs reqwest (documented in
    // docs/upstream-transport.md): hyper adds no `accept`
    // header of its own.
    assert!(
        !occurrences
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("accept")),
        "hyper must not add an accept header: {}",
        String::from_utf8_lossy(&artifact)
    );

    proxy.abort();
}

#[tokio::test]
async fn forwarded_request_records_body_dechunked_for_chunked_client_requests() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = spawn_controlled_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;

    let request = format!(
        "POST /http://127.0.0.1:{upstream_port}/v1/chat HTTP/1.1\r\n\
         Host: proxy.invalid:{proxy_port}\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\
         \r\n\
         4\r\nbody\r\n0\r\n\r\n"
    );
    let _ = send_raw(proxy_port, request.as_bytes()).await;
    let captured = records(temp.path(), 1).await;
    let forwarded = &captured[0]["evidence"]["boundaries"]["forwarded_request"];
    let codes = transformation_codes(forwarded);
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "body-dechunked" && n.is_null()),
        "{codes:?}"
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "removed-transfer-encoding" && n == "transfer-encoding"),
        "{codes:?}"
    );

    proxy.abort();
}

// ---------------------------------------------------------------------------
// upstream-response
// ---------------------------------------------------------------------------

#[tokio::test]
async fn upstream_response_preserves_duplicate_names_and_keeps_a_non_utf8_value() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    response.extend_from_slice(b"X-Multi: a\r\n");
    response.extend_from_slice(b"X-Multi: b\r\n");
    response.extend_from_slice(b"X-Binary: \xff\xfe\r\n");
    response.extend_from_slice(b"Content-Length: 2\r\nConnection: close\r\n\r\nok");
    let (upstream_port, _seen) = spawn_controlled_upstream(response).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;

    let request = format!(
        "GET /http://127.0.0.1:{upstream_port}/v1/dup HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    let _ = send_raw(proxy_port, request.as_bytes()).await;
    let captured = records(temp.path(), 1).await;
    let record = &captured[0];
    let exchange_id = record["exchange_id"].as_str().unwrap();
    let upstream = &record["evidence"]["boundaries"]["upstream_response"];

    assert_eq!(upstream["state"], "observed");
    assert_eq!(upstream["observation_point"], "client-library-headermap");
    assert_eq!(upstream["http_version"], "HTTP/1.1");
    assert_eq!(upstream["http_version_source"], "negotiated-response");
    assert_eq!(upstream["status"], 200);
    assert_eq!(upstream["order"], "library-map-order");
    assert_ne!(
        upstream["order"], "wire-order",
        "upstream-response is never wire-order"
    );
    assert_eq!(upstream["name_case"], "library-lowercased");
    assert_eq!(upstream["duplicates"], "preserved");
    assert_eq!(upstream["transformations"], serde_json::json!([]));
    assert_eq!(upstream["transformations_state"], "not-applicable");

    let artifact = artifact_bytes(&upstream["artifact"]);
    let prefix = format!(
        "{{\"schema\":\"snoop.header-occurrences.v1\",\"exchange_id\":\"{exchange_id}\",\"boundary\":\"upstream-response\",\"observation_point\":\"client-library-headermap\",\"http_version\":\"HTTP/1.1\",\"status\":200,\"occurrences\":["
    );
    assert!(
        artifact.starts_with(prefix.as_bytes()),
        "{}",
        String::from_utf8_lossy(&artifact)
    );
    let occurrences = decode_occurrences(&artifact);
    let multis: Vec<_> = occurrences
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("x-multi"))
        .collect();
    assert_eq!(multis.len(), 2, "duplicate occurrences must both survive");
    assert_eq!(multis[0].1, b"a");
    assert_eq!(multis[1].1, b"b");
    let binary = occurrences
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("x-binary"))
        .expect("binary header present");
    assert_eq!(
        binary.1,
        vec![0xff, 0xfe],
        "non-UTF-8 bytes preserved losslessly"
    );

    // Safe projection: the non-UTF-8 value is null in `headers`, the name
    // survives, and the duplicate name/values both appear.
    let headers = upstream["headers"].as_array().unwrap();
    let binary_row = headers
        .iter()
        .find(|h| h["name"] == "x-binary")
        .expect("x-binary row present");
    assert!(binary_row["value"].is_null(), "{binary_row:?}");
    let multi_rows: Vec<_> = headers.iter().filter(|h| h["name"] == "x-multi").collect();
    assert_eq!(multi_rows.len(), 2);
    assert_eq!(multi_rows[0]["value"], "a");
    assert_eq!(multi_rows[1]["value"], "b");

    proxy.abort();
}

#[tokio::test]
async fn upstream_response_is_not_applicable_on_snoop_origin_502() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;
    // 127.0.0.2 with no listener: connection refused, snoop-origin 502.
    let request = "GET /http://127.0.0.2:1/x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let _ = send_raw(proxy_port, request.as_bytes()).await;
    let captured = records(temp.path(), 1).await;
    let record = &captured[0];
    assert_eq!(record["response"]["status"], 502);
    let upstream = &record["evidence"]["boundaries"]["upstream_response"];
    assert_eq!(upstream["state"], "not-applicable");
    assert!(upstream["artifact"].is_null());
    assert!(upstream["headers"].is_null());
    assert_eq!(upstream["transformations_state"], "not-applicable");

    let relayed = &record["evidence"]["boundaries"]["relayed_response"];
    assert_eq!(relayed["status"], 502);
    let codes = transformation_codes(relayed);
    assert_eq!(
        codes,
        vec![("status-synthesized".to_string(), Value::Null)],
        "{codes:?}"
    );

    proxy.abort();
}

// ---------------------------------------------------------------------------
// relayed-response
// ---------------------------------------------------------------------------

#[tokio::test]
async fn relayed_response_sse_artifact_matches_client_bytes_with_framing_transformations() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    response.extend_from_slice(b"Content-Type: text/event-stream\r\n");
    response.extend_from_slice(b"Content-Length: 999\r\n"); // dropped by relay
    response.extend_from_slice(b"Connection: keep-alive\r\n"); // dropped by relay
    response.extend_from_slice(b"\r\n");
    response.extend_from_slice(b"data: hello\n\n");
    let (upstream_port, _seen) = spawn_controlled_upstream(response).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;

    let request = format!(
        "GET /http://127.0.0.1:{upstream_port}/v1/sse HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    let raw_response = send_raw(proxy_port, request.as_bytes()).await;
    let (client_head, _body) = split_head(&raw_response);

    let captured = records(temp.path(), 1).await;
    let relayed = &captured[0]["evidence"]["boundaries"]["relayed_response"];
    assert_eq!(relayed["state"], "observed");
    assert_eq!(relayed["observation_point"], "client-socket-head");
    assert_eq!(relayed["http_version"], "HTTP/1.1");
    assert_eq!(relayed["http_version_source"], "written-by-snoop");
    assert_eq!(relayed["status"], 200);
    assert_eq!(relayed["order"], "wire-order");
    assert_eq!(relayed["name_case"], "wire-case");
    assert_eq!(relayed["transformations_state"], "complete");

    let artifact = artifact_bytes(&relayed["artifact"]);
    assert_eq!(
        artifact, client_head,
        "relayed-response artifact must be the exact bytes the client received"
    );

    let codes = transformation_codes(relayed);
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "removed-content-length" && n == "content-length")
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "removed-connection" && n == "connection")
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "added-connection-close" && n == "connection")
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "added-transfer-encoding-chunked" && n == "transfer-encoding")
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "reason-phrase-replaced" && n.is_null())
    );
    assert!(
        !codes.iter().any(|(c, _)| c == "http-version-changed"),
        "upstream was already HTTP/1.1"
    );

    proxy.abort();
}

#[tokio::test]
async fn relayed_response_buffered_artifact_matches_client_bytes_with_added_content_length() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let response =
        b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: 13\r\n\r\n{\"ok\":true}\r\n"
            .to_vec();
    let (upstream_port, _seen) = spawn_controlled_upstream(response).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;

    let request = format!(
        "GET /http://127.0.0.1:{upstream_port}/v1/json HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    let raw_response = send_raw(proxy_port, request.as_bytes()).await;
    let (client_head, _body) = split_head(&raw_response);

    let captured = records(temp.path(), 1).await;
    let relayed = &captured[0]["evidence"]["boundaries"]["relayed_response"];
    assert_eq!(relayed["status"], 201);
    let artifact = artifact_bytes(&relayed["artifact"]);
    assert_eq!(artifact, client_head);

    let codes = transformation_codes(relayed);
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "added-content-length" && n == "content-length")
    );
    assert!(
        !codes
            .iter()
            .any(|(c, _)| c == "added-transfer-encoding-chunked"),
        "{codes:?}"
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "removed-connection" && n == "connection")
    );

    proxy.abort();
}

// ---------------------------------------------------------------------------
// response_timing / response_timing_empty_reads
// ---------------------------------------------------------------------------

#[tokio::test]
async fn timing_complete_sse_drops_empty_reads_buffered_records_them() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let sse_response =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: hi\n\n"
            .to_vec();
    let buffered_response =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            .to_vec();
    let (sse_port, _s1) = spawn_controlled_upstream(sse_response).await;
    let (buf_port, _s2) = spawn_controlled_upstream(buffered_response).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;

    let sse_req = format!(
        "GET /http://127.0.0.1:{sse_port}/s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    let _ = send_raw(proxy_port, sse_req.as_bytes()).await;
    let buf_req = format!(
        "GET /http://127.0.0.1:{buf_port}/b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    let _ = send_raw(proxy_port, buf_req.as_bytes()).await;

    let captured = records(temp.path(), 2).await;
    let sse = captured
        .iter()
        .find(|r| {
            r["transport_flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f == "sse")
        })
        .expect("sse record");
    assert_eq!(sse["evidence"]["response_timing"], "complete");
    assert_eq!(sse["evidence"]["response_timing_empty_reads"], "dropped");

    let buffered = captured
        .iter()
        .find(|r| {
            r["transport_flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f == "http")
        })
        .expect("buffered record");
    assert_eq!(buffered["evidence"]["response_timing"], "complete");
    assert_eq!(
        buffered["evidence"]["response_timing_empty_reads"],
        "recorded"
    );

    proxy.abort();
}

#[tokio::test]
async fn timing_interrupted_on_truncated_upstream() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_raw_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99\r\nConnection: close\r\n\r\n{\"partial\":true")
            .await
            .unwrap();
        let _ = stream.shutdown().await;
    });
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;
    let request = format!(
        "GET /http://127.0.0.1:{upstream_port}/t HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    let _ = send_raw(proxy_port, request.as_bytes()).await;
    let captured = records(temp.path(), 1).await;
    assert_eq!(captured[0]["evidence"]["response_timing"], "interrupted");
    assert_eq!(
        captured[0]["evidence"]["response_timing_empty_reads"],
        "recorded"
    );
    proxy.abort();
}

#[tokio::test]
async fn timing_no_entity_on_head_request_and_on_snoop_origin_502() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = spawn_controlled_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;

    let head_req = format!(
        "HEAD /http://127.0.0.1:{upstream_port}/h HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    let _ = send_raw(proxy_port, head_req.as_bytes()).await;
    let refused = "GET /http://127.0.0.2:1/x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let _ = send_raw(proxy_port, refused.as_bytes()).await;

    let captured = records(temp.path(), 2).await;
    for record in &captured {
        assert_eq!(
            record["evidence"]["response_timing"], "no-entity",
            "{record:#?}"
        );
        assert!(record["evidence"]["response_timing_empty_reads"].is_null());
    }
    proxy.abort();
}

#[tokio::test]
async fn timing_capture_disabled_under_shape_profile() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = spawn_controlled_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::shape()).await;
    let request = format!(
        "GET /http://127.0.0.1:{upstream_port}/s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    let _ = send_raw(proxy_port, request.as_bytes()).await;
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured[0]["evidence"]["response_timing"],
        "capture-disabled"
    );
    assert!(captured[0]["evidence"]["response_timing_empty_reads"].is_null());

    // http-raw off => no raw boundary artifacts, but the redacted
    // observation (state degraded to capture-disabled, headers kept) stays.
    let boundaries = &captured[0]["evidence"]["boundaries"];
    for name in ["received_request", "forwarded_request", "relayed_response"] {
        let b = &boundaries[name];
        assert_eq!(b["state"], "capture-disabled", "{name}: {b:#?}");
        assert!(
            b["artifact"].is_null(),
            "{name} must not persist a raw artifact"
        );
        assert!(!b["headers"].is_null(), "{name} keeps its redacted headers");
    }
    proxy.abort();
}

#[tokio::test]
async fn timing_redacted_profile_is_complete_while_the_entity_is_capture_disabled() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = spawn_controlled_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::redacted()).await;
    let request = format!(
        "GET /http://127.0.0.1:{upstream_port}/r HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    let _ = send_raw(proxy_port, request.as_bytes()).await;
    let captured = records(temp.path(), 1).await;
    assert_eq!(captured[0]["evidence"]["response_timing"], "complete");
    assert_eq!(
        captured[0]["response"]["http_raw_evidence"],
        "capture-disabled"
    );
    proxy.abort();
}

#[tokio::test]
async fn entity_persistence_failure_leaves_timing_complete() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = spawn_controlled_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;
    let request = format!(
        "GET /http://127.0.0.1:{upstream_port}/e HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    // SAFETY (test isolation): this env var is a `#[cfg]`-free, purely
    // additive test seam in `capture_sink.rs` (`test_inject_timing_fault`'s
    // sibling for the response entity write). It is read once, synchronously,
    // inside the single in-process request below.
    unsafe {
        std::env::set_var("SNOOP_TEST_FAIL_RESPONSE_ENTITY_SIDECAR", "1");
    }
    let _ = send_raw(proxy_port, request.as_bytes()).await;
    unsafe {
        std::env::remove_var("SNOOP_TEST_FAIL_RESPONSE_ENTITY_SIDECAR");
    }
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured[0]["response"]["http_raw_evidence"],
        "persistence-failed"
    );
    assert!(captured[0]["response"]["http_raw_body_ref"].is_null());
    assert_eq!(
        captured[0]["evidence"]["response_timing"], "complete",
        "timing must not be dragged down by an unrelated entity sidecar failure"
    );
    proxy.abort();
}

#[tokio::test]
async fn timing_persistence_failure_is_isolated_from_entity_persistence() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = spawn_controlled_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;
    let request = format!(
        "GET /http://127.0.0.1:{upstream_port}/t HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    unsafe {
        std::env::set_var("SNOOP_TEST_FAIL_TIMING_SIDECAR", "1");
    }
    let _ = send_raw(proxy_port, request.as_bytes()).await;
    unsafe {
        std::env::remove_var("SNOOP_TEST_FAIL_TIMING_SIDECAR");
    }
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured[0]["evidence"]["response_timing"],
        "persistence-failed"
    );
    assert!(captured[0]["response"]["timing_ref"].is_null());
    assert!(
        captured[0]["transport_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "timing-persistence-failed")
    );
    assert_eq!(
        captured[0]["response"]["http_raw_evidence"], "complete",
        "the entity sidecar must persist normally while only timing fails"
    );
    proxy.abort();
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

/// Minimal raw-TCP WS upstream: records the exact handshake head bytes it
/// received, answers 101 immediately, then silently drains whatever the
/// client relay forwards (never replies \u2014 a turn opens and closes on the
/// client's own messages regardless of any server answer).
async fn spawn_ws_handshake_upstream() -> (u16, Arc<Mutex<Option<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(None));
    let seen_task = Arc::clone(&seen);
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (head, _rest) = read_raw_head(&mut stream).await;
        *seen_task.lock().unwrap() = Some(head);
        let _ = stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            )
            .await;
        let mut sink = [0u8; 4096];
        loop {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
    (port, seen)
}

/// One RFC 6455 masked text frame (client-to-server frames must be masked).
fn masked_text_frame(payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut f = vec![0x81_u8];
    if payload.len() < 126 {
        f.push(0x80 | payload.len() as u8);
    } else {
        f.push(0x80 | 126);
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    f.extend_from_slice(&mask);
    f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    f
}

#[tokio::test]
async fn ws_duplicate_client_headers_reach_upstream_in_order_and_boundaries_are_none_on_turns() {
    let _guard = serial_guard().await;
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, seen) = spawn_ws_handshake_upstream().await;
    let (proxy_port, proxy) = start_proxy(temp.path(), full_http_raw_spec()).await;

    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let upgrade = format!(
        "GET /http://127.0.0.1:{upstream_port}/ws HTTP/1.1\r\n\
         Host: x\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         X-Dup: first\r\n\
         X-Dup: second\r\n\
         \r\n"
    );
    client.write_all(upgrade.as_bytes()).await.unwrap();
    let (client_head, _rest) = read_raw_head(&mut client).await;
    assert!(client_head.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));

    let captured = records(temp.path(), 1).await;
    let handshake = &captured[0];
    let handshake_boundaries = &handshake["evidence"]["boundaries"];
    assert!(
        !handshake_boundaries.is_null(),
        "handshake carries boundaries"
    );
    assert_eq!(
        handshake["evidence"]["duration_basis"],
        "ws-handshake-start-to-record"
    );

    let forwarded = &handshake_boundaries["forwarded_request"];
    // The tap covers the WS handshake client too: observed head bytes.
    assert_eq!(forwarded["state"], "observed");
    assert_eq!(forwarded["observation_point"], "upstream-socket-head");
    assert_eq!(forwarded["http_version"], "HTTP/1.1");
    let forwarded_head = artifact_bytes(&forwarded["artifact"]);
    let occurrences = decode_occurrences(&forwarded_head);
    let dups: Vec<_> = occurrences
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("x-dup"))
        .collect();
    assert_eq!(dups.len(), 2, "{occurrences:?}");
    // Raw head values keep hyper's single space after the colon.
    assert_eq!(dups[0].1, b" first");
    assert_eq!(dups[1].1, b" second");

    // Same duplicates must have actually reached the upstream socket, in
    // the same order (the WS decision-4 fidelity fix).
    let upstream_head = seen
        .lock()
        .unwrap()
        .clone()
        .expect("upstream saw the handshake");
    let upstream_text = String::from_utf8_lossy(&upstream_head).to_ascii_lowercase();
    let first_at = upstream_text
        .find("x-dup: first")
        .expect("first duplicate present");
    let second_at = upstream_text
        .find("x-dup: second")
        .expect("second duplicate present");
    assert!(
        first_at < second_at,
        "duplicates must preserve client order on the wire"
    );

    assert_eq!(
        forwarded_head, upstream_head,
        "handshake forwarded artifact must equal the exact upstream head bytes"
    );

    let relayed = &handshake_boundaries["relayed_response"];
    assert_eq!(relayed["status"], 101);
    assert_eq!(relayed["http_version_source"], "written-by-snoop");
    let relayed_artifact = artifact_bytes(&relayed["artifact"]);
    assert_eq!(relayed_artifact, client_head);

    // One client message, then a normal close: opens and finalizes exactly
    // one turn (Turn::finish, `ws-turn-open-to-last-server-message`), which
    // must inherit its handshake's boundaries as `null`, not restate them.
    client
        .write_all(&masked_text_frame(br#"{"hello":"turn"}"#, [1, 2, 3, 4]))
        .await
        .unwrap();
    let close_payload = [0x03, 0xe8];
    let mut close_frame = vec![0x88_u8, 0x80 | close_payload.len() as u8];
    let mask = [9, 8, 7, 6];
    close_frame.extend_from_slice(&mask);
    close_frame.extend(
        close_payload
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4]),
    );
    client.write_all(&close_frame).await.unwrap();

    let captured = records(temp.path(), 2).await;
    assert_eq!(captured.len(), 2, "handshake + one turn: {captured:#?}");
    let turn = captured
        .iter()
        .find(|r| r["request"]["method"] == "WS")
        .expect("turn record present");
    assert!(
        turn["evidence"]["boundaries"].is_null(),
        "a ws-turn exchange inherits its handshake's boundaries, not its own: {turn:#?}"
    );
    assert_eq!(
        turn["evidence"]["duration_basis"], "ws-turn-open-to-last-server-message",
        "{turn:#?}"
    );
    assert!(turn["evidence"]["duration_us"].is_u64());

    client.shutdown().await.ok();
    proxy.abort();
}
