//! Upstream transport acceptance tests.
//!
//! The proxy forwards through hyper-util's legacy Client with a snoop
//! connector that tees the exact head bytes written above TLS. These are
//! black-box probes against controlled loopback upstreams (plain TCP, TLS,
//! and TLS+ALPN-h2) through the in-process proxy:
//!
//! 1. `forwarded-request` artifact bytes == the exact head bytes the
//!    controlled upstream received (plain HTTP/1 and TLS HTTP/1).
//! 2. Sequential pooled requests with hostile bodies (Content-Length and
//!    chunked) never desynchronize the tap.
//! 3. Concurrent requests correlate to their own heads.
//! 4. Repeated/mixed-case/library-added headers are observed with
//!    `library-added` / `name-lowercased` transformations.
//! 5. Negotiated versions recorded for HTTP/1.1 and h2; h2 forwarded is
//!    `unavailable` (named limitation, never fabricated).
//! 6. SSE streaming still relays incrementally, gzip bytes stay exact,
//!    truncation and capture stop mark `interrupted`, client abandon is
//!    recorded.

use std::fs;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{Request, Response};

use serde_json::Value;
use snoop::capture_spec::CaptureSpec;
use snoop::proxy::{ProxyServer, create_leaf_server_config, ensure_ca_cert_and_key};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use walkdir::WalkDir;

// ---------------------------------------------------------------------------
// Shared infrastructure
// ---------------------------------------------------------------------------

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
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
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

async fn send_raw(proxy_port: u16, request: Vec<u8>) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    stream.write_all(&request).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    response
}

async fn read_raw_head(stream: &mut TcpStream) -> (Vec<u8>, Vec<u8>) {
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
    String::from_utf8_lossy(head)
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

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
    bytes
}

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

fn by_probe<'a>(records: &'a [Value], probe: &str) -> &'a Value {
    records
        .iter()
        .find(|r| r["probe_id"] == probe)
        .unwrap_or_else(|| panic!("no record for probe {probe}"))
}

/// One upstream hit: the exact head bytes plus the drained body.
#[derive(Debug, Clone)]
struct UpstreamHit {
    conn: usize,
    head: Vec<u8>,
    body: Vec<u8>,
}

/// Read one request (head + declared body) from a keep-alive stream.
/// Returns `None` at clean EOF before a head starts.
async fn read_hit<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut all = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        all.extend_from_slice(&chunk[..n]);
        if let Some(end) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
    };
    let head = all[..head_end].to_vec();
    let mut body = all[head_end..].to_vec();
    if let Some(len) = content_length_from_head(&head) {
        while body.len() < len {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(len);
    }
    Some((head, body))
}

/// Plain-TCP keep-alive upstream: serves every request on every accepted
/// connection with `response`, recording exact heads and bodies.
async fn spawn_keepalive_upstream(response: Vec<u8>) -> (u16, Arc<Mutex<Vec<UpstreamHit>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits: Arc<Mutex<Vec<UpstreamHit>>> = Arc::new(Mutex::new(Vec::new()));
    let task_hits = Arc::clone(&hits);
    let response = Arc::new(response);
    tokio::spawn(async move {
        let mut conn_idx = 0usize;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let task_hits = Arc::clone(&task_hits);
            let response = Arc::clone(&response);
            conn_idx += 1;
            let conn = conn_idx;
            tokio::spawn(async move {
                loop {
                    let Some((head, body)) = read_hit(&mut stream).await else {
                        return;
                    };
                    task_hits
                        .lock()
                        .unwrap()
                        .push(UpstreamHit { conn, head, body });
                    if stream.write_all(&response).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, hits)
}

/// TLS keep-alive upstream with snoop's own leaf cert (the proxy accepts
/// invalid certs; the ALPN offer selects the negotiated version).
async fn spawn_tls_keepalive_upstream(
    response: Vec<u8>,
    server_alpn: Option<Vec<u8>>,
) -> (u16, Arc<Mutex<Vec<UpstreamHit>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits: Arc<Mutex<Vec<UpstreamHit>>> = Arc::new(Mutex::new(Vec::new()));
    let task_hits = Arc::clone(&hits);
    let response = Arc::new(response);
    tokio::spawn(async move {
        let mut conn_idx = 0usize;
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (cert_pem, key_pem) = ensure_ca_cert_and_key().unwrap();
            let mut config = create_leaf_server_config("127.0.0.1", &cert_pem, &key_pem).unwrap();
            if let Some(alpn) = server_alpn.clone() {
                Arc::get_mut(&mut config).unwrap().alpn_protocols = vec![alpn];
            }
            let task_hits = Arc::clone(&task_hits);
            let response = Arc::clone(&response);
            conn_idx += 1;
            let conn = conn_idx;
            tokio::spawn(async move {
                let Ok(mut stream) = tokio_rustls::TlsAcceptor::from(config).accept(stream).await
                else {
                    return;
                };
                loop {
                    let Some((head, body)) = read_hit(&mut stream).await else {
                        return;
                    };
                    task_hits
                        .lock()
                        .unwrap()
                        .push(UpstreamHit { conn, head, body });
                    if stream.write_all(&response).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, hits)
}

/// Send one request through the proxy's MITM path (CONNECT + TLS with the
/// snoop CA, like phase1's `mitm_request`): 127.0.0.1 is a capture host
/// via the ollama provider entry, so it is TLS-intercepted.
async fn mitm_request(
    proxy_port: u16,
    upstream_port: u16,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    use rustls::pki_types::ServerName;
    use std::sync::Arc as StdArc;
    let (ca, _) = ensure_ca_cert_and_key().unwrap();
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    tcp.write_all(
        format!(
            "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (head, _) = read_raw_head(&mut tcp).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(ca.as_bytes())) {
        roots.add(cert.unwrap()).unwrap();
    }
    let connector = tokio_rustls::TlsConnector::from(StdArc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let mut stream = connector
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let mut head = format!(
        "POST /https://127.0.0.1:{upstream_port}{target} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len(),
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    response
}

// ---------------------------------------------------------------------------
// (1) byte-equal forwarded heads: plain HTTP/1 and TLS HTTP/1
// ---------------------------------------------------------------------------

#[tokio::test]
async fn forwarded_head_byte_equal_plain_http1() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, hits) = spawn_keepalive_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    let request = format!(
        "POST /http://127.0.0.1:{upstream_port}/v1/chat HTTP/1.1\r\n\
         Host: proxy.invalid:{proxy_port}\r\n\
         X-Snoop-Probe-Id: byte-equal-plain\r\n\
         X-Dup: first\r\n\
         X-Dup: second\r\n\
         X-MixedCase: value\r\n\
         Content-Length: 5\r\n\
         Connection: close\r\n\
         \r\n\
         hello"
    );
    let response = send_raw(proxy_port, request.into_bytes()).await;
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));

    let captured = records(temp.path(), 1).await;
    let forwarded = &captured[0]["evidence"]["boundaries"]["forwarded_request"];
    assert_eq!(forwarded["state"], "observed");
    assert_eq!(forwarded["observation_point"], "upstream-socket-head");
    assert_eq!(forwarded["http_version"], "HTTP/1.1");
    assert_eq!(forwarded["http_version_source"], "request-line");

    let artifact = artifact_bytes(&forwarded["artifact"]);
    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), 1, "upstream saw exactly one request");
    assert_eq!(
        artifact, hits[0].head,
        "artifact must equal the exact upstream head bytes"
    );
    assert_eq!(hits[0].body, b"hello");
    // Duplicates preserved in order on the wire (lowercased by the library).
    let text = String::from_utf8_lossy(&artifact);
    let first = text.find("x-dup: first").expect("first duplicate");
    let second = text.find("x-dup: second").expect("second duplicate");
    assert!(first < second);
    assert!(text.contains("x-mixedcase: value"));
    proxy.abort();
}

#[tokio::test]
async fn forwarded_head_byte_equal_tls_http1() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, hits) = spawn_tls_keepalive_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok".to_vec(),
        None,
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    let response = mitm_request(
        proxy_port,
        upstream_port,
        "/v1/chat",
        &[
            ("X-Snoop-Probe-Id", "byte-equal-tls"),
            ("X-Dup", "first"),
            ("X-Dup", "second"),
        ],
        b"hello",
    )
    .await;
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK"),
        "{}",
        String::from_utf8_lossy(&response)
    );

    let captured = records(temp.path(), 1).await;
    let forwarded = &captured[0]["evidence"]["boundaries"]["forwarded_request"];
    assert_eq!(forwarded["state"], "observed");
    assert_eq!(forwarded["observation_point"], "upstream-socket-head");
    assert_eq!(forwarded["http_version"], "HTTP/1.1");

    let artifact = artifact_bytes(&forwarded["artifact"]);
    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), 1, "TLS upstream saw exactly one request");
    assert_eq!(
        artifact, hits[0].head,
        "artifact must equal the exact TLS head bytes above encryption"
    );
    assert_eq!(hits[0].body, b"hello");
    proxy.abort();
}

// ---------------------------------------------------------------------------
// (2) sequential pooled requests with hostile bodies
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sequential_pooled_requests_with_hostile_bodies_stay_correlated() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, hits) = spawn_keepalive_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    // Body with an embedded fake head: CRLFCRLF plus a request line and
    // field lines that must never parse as another tapped head.
    let hostile = b"prefix GET /evil HTTP/1.1\r\nX-Injected: yes\r\n\r\nsuffix".to_vec();
    let req_a = format!(
        "POST /http://127.0.0.1:{upstream_port}/a HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: hostile-cl\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\
         \r\n",
        hostile.len()
    );
    let mut raw_a = req_a.into_bytes();
    raw_a.extend_from_slice(&hostile);
    send_raw(proxy_port, raw_a).await;

    // Chunked client body with the same hostile shape: the proxy dechunks
    // before forwarding, so the tap skips it via Content-Length.
    let chunk = b"second POST /fake HTTP/1.1\r\nY: 2\r\n\r\nchunk-body".to_vec();
    let req_b = format!(
        "POST /http://127.0.0.1:{upstream_port}/b HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: hostile-chunked\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: keep-alive\r\n\
         \r\n\
         {:X}\r\n",
        chunk.len()
    );
    let mut raw_b = req_b.into_bytes();
    raw_b.extend_from_slice(&chunk);
    raw_b.extend_from_slice(b"\r\n0\r\n\r\n");
    send_raw(proxy_port, raw_b).await;

    // Empty-body GET: no framing, next head follows immediately.
    let req_c = format!(
        "GET /http://127.0.0.1:{upstream_port}/c HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: hostile-empty\r\n\
         Connection: close\r\n\
         \r\n"
    );
    send_raw(proxy_port, req_c.into_bytes()).await;

    let captured = records(temp.path(), 3).await;
    assert_eq!(captured.len(), 3);
    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), 3, "exactly three upstream heads: {hits:?}");
    assert_eq!(
        hits.iter()
            .map(|h| h.conn)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        1,
        "sequential requests reuse one pooled connection"
    );

    for probe in ["hostile-cl", "hostile-chunked", "hostile-empty"] {
        let record = by_probe(&captured, probe);
        let forwarded = &record["evidence"]["boundaries"]["forwarded_request"];
        assert_eq!(forwarded["state"], "observed", "{probe}");
        let artifact = artifact_bytes(&forwarded["artifact"]);
        let hit = hits
            .iter()
            .find(|h| {
                String::from_utf8_lossy(&h.head)
                    .to_ascii_lowercase()
                    .contains(&format!("x-snoop-probe-id: {probe}").to_ascii_lowercase())
                    || upstream_path(&h.head).contains(probe_path(probe))
            })
            .unwrap_or_else(|| panic!("upstream saw {probe}: {hits:?}"));
        assert_eq!(
            artifact, hit.head,
            "tap head must equal upstream head for {probe}"
        );
    }
    // Bodies arrived intact, hostile bytes included.
    let body_a = &hits
        .iter()
        .find(|h| upstream_path(&h.head).contains("/a"))
        .unwrap()
        .body;
    assert_eq!(body_a, &hostile);
    let body_b = &hits
        .iter()
        .find(|h| upstream_path(&h.head).contains("/b"))
        .unwrap()
        .body;
    assert_eq!(body_b, &chunk);
    // The chunked client request is recorded as dechunked on forward.
    let codes = transformation_codes(
        &by_probe(&captured, "hostile-chunked")["evidence"]["boundaries"]["forwarded_request"],
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "body-dechunked" && n.is_null()),
        "{codes:?}"
    );
    proxy.abort();
}

fn upstream_path(head: &[u8]) -> String {
    String::from_utf8_lossy(head)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string()
}

fn probe_path(probe: &str) -> &str {
    match probe {
        "hostile-cl" => "/a",
        "hostile-chunked" => "/b",
        _ => "/c",
    }
}

// ---------------------------------------------------------------------------
// (3) concurrent requests correlate to their own heads
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_requests_correlate_to_their_own_heads() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, hits) = spawn_keepalive_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    let probes: Vec<String> = (0..6).map(|i| format!("concurrent-{i}")).collect();
    let sends = probes.iter().map(|probe| {
        let request = format!(
            "POST /http://127.0.0.1:{upstream_port}/c HTTP/1.1\r\n\
             Host: x\r\n\
             X-Snoop-Probe-Id: {probe}\r\n\
             X-Probe-N: {probe}\r\n\
             Content-Length: 4\r\n\
             Connection: keep-alive\r\n\
             \r\n\
             body"
        );
        send_raw(proxy_port, request.into_bytes())
    });
    let responses = futures_util::future::join_all(sends).await;
    for response in &responses {
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));
    }

    let captured = records(temp.path(), probes.len()).await;
    assert_eq!(captured.len(), probes.len());
    let hits = hits.lock().unwrap();
    assert_eq!(hits.len(), probes.len(), "one upstream head per exchange");

    // Each exchange's artifact equals exactly one upstream head, and that
    // head carries the exchange's own probe marker.
    let mut matched = vec![false; hits.len()];
    for probe in &probes {
        let record = by_probe(&captured, probe);
        let forwarded = &record["evidence"]["boundaries"]["forwarded_request"];
        assert_eq!(forwarded["state"], "observed", "{probe}");
        let artifact = artifact_bytes(&forwarded["artifact"]);
        let text = String::from_utf8_lossy(&artifact);
        assert!(
            text.contains(&format!("x-probe-n: {probe}")),
            "{probe} head must carry its own marker: {text}"
        );
        let idx = hits
            .iter()
            .position(|h| h.head == artifact)
            .expect("artifact must equal an upstream head byte-for-byte");
        assert!(!matched[idx], "two exchanges claimed one head");
        matched[idx] = true;
    }
    assert!(matched.iter().all(|m| *m));
    proxy.abort();
}

// ---------------------------------------------------------------------------
// (4) repeated headers, mixed case, library-added transformations
// ---------------------------------------------------------------------------

#[tokio::test]
async fn repeated_mixed_case_and_library_added_headers_are_observed() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, hits) = spawn_keepalive_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    let request = format!(
        "POST /http://127.0.0.1:{upstream_port}/m HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: mixed-case\r\n\
         X-Dup: one\r\n\
         x-dup: two\r\n\
         X-MIXED: value\r\n\
         Content-Length: 1\r\n\
         Connection: close\r\n\
         \r\n\
         z"
    );
    send_raw(proxy_port, request.into_bytes()).await;

    let captured = records(temp.path(), 1).await;
    let forwarded = &captured[0]["evidence"]["boundaries"]["forwarded_request"];
    assert_eq!(forwarded["state"], "observed");
    let artifact = artifact_bytes(&forwarded["artifact"]);
    let hits = hits.lock().unwrap();
    assert_eq!(artifact, hits[0].head);

    // The library lowercases through `http::HeaderMap`: both duplicates
    // survive as `x-dup` lines, in order.
    let occurrences = occurrences_from_head(&artifact);
    let dups: Vec<_> = occurrences.iter().filter(|(n, _)| n == "x-dup").collect();
    assert_eq!(dups.len(), 2, "{occurrences:?}");
    assert_eq!(dups[0].1, b" one");
    assert_eq!(dups[1].1, b" two");

    let codes = transformation_codes(forwarded);
    // `X-Dup` arrived mixed-case across its occurrences: at least one
    // lowercasing is recorded; `host`/`content-length` are library-added.
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "name-lowercased" && n == "x-dup"),
        "{codes:?}"
    );
    assert!(
        codes
            .iter()
            .any(|(c, n)| c == "name-lowercased" && n == "x-mixed"),
        "{codes:?}"
    );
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
    // The safe projection keeps both occurrences, lowercased names.
    let headers = forwarded["headers"].as_array().unwrap();
    assert_eq!(
        headers.iter().filter(|h| h["name"] == "x-dup").count(),
        2,
        "{headers:?}"
    );
    proxy.abort();
}

// ---------------------------------------------------------------------------
// (5) negotiated versions: HTTP/1.1 and h2 (forwarded unavailable)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn negotiated_version_recorded_for_http1() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _) = spawn_keepalive_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    let request = format!(
        "GET /http://127.0.0.1:{upstream_port}/v HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: version-h1\r\n\
         Connection: close\r\n\
         \r\n"
    );
    send_raw(proxy_port, request.into_bytes()).await;

    let captured = records(temp.path(), 1).await;
    let upstream = &captured[0]["evidence"]["boundaries"]["upstream_response"];
    assert_eq!(upstream["state"], "observed");
    assert_eq!(upstream["http_version"], "HTTP/1.1");
    assert_eq!(upstream["http_version_source"], "negotiated-response");
    proxy.abort();
}

/// TLS upstream that negotiates h2: serves one POST over HTTP/2.
async fn spawn_h2_upstream() -> u16 {
    use std::convert::Infallible;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let mut server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into()),
            )
            .unwrap();
        server_config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let (stream, _) = listener.accept().await.unwrap();
        let stream = acceptor.accept(stream).await.unwrap();
        assert_eq!(
            stream.get_ref().1.alpn_protocol(),
            Some(b"h2".as_slice()),
            "test upstream must negotiate h2"
        );
        let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, Bytes::from_static(b"hello"));
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"h2-ok"))))
        });
        hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
            .await
            .unwrap();
    });
    port
}

#[tokio::test]
async fn negotiated_h2_marks_forwarded_unavailable() {
    let temp = tempfile::tempdir().unwrap();
    let upstream_port = spawn_h2_upstream().await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    let request = format!(
        "POST /https://127.0.0.1:{upstream_port}/h2 HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: version-h2\r\n\
         Content-Length: 5\r\n\
         Connection: close\r\n\
         \r\n\
         hello"
    );
    let response = send_raw(proxy_port, request.into_bytes()).await;
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert!(
        response.ends_with(b"h2-ok"),
        "h2 response entity must relay: {}",
        String::from_utf8_lossy(&response)
    );

    let captured = records(temp.path(), 1).await;
    let record = by_probe(&captured, "version-h2");
    let upstream = &record["evidence"]["boundaries"]["upstream_response"];
    assert_eq!(upstream["http_version"], "HTTP/2");
    assert_eq!(upstream["http_version_source"], "negotiated-response");
    let forwarded = &record["evidence"]["boundaries"]["forwarded_request"];
    assert_eq!(forwarded["state"], "unavailable", "{forwarded}");
    assert!(forwarded["observation_point"].is_null());
    assert!(forwarded["artifact"].is_null());
    assert!(forwarded["headers"].is_null());
    assert!(forwarded["http_version"].is_null());
    assert_eq!(forwarded["transformations_state"], "partial");
    proxy.abort();
}

// ---------------------------------------------------------------------------
// (6) streaming, gzip, truncation, capture stop, abandon
// ---------------------------------------------------------------------------

/// Scripted SSE upstream: sends `first`, waits for `release`, sends `rest`.
async fn spawn_scripted_sse(first: Vec<u8>, rest: Vec<u8>) -> (u16, Arc<Mutex<bool>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let got_release: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
    let task_release = Arc::clone(&got_release);
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (_head, _rest) = read_raw_head(&mut stream).await;
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n";
        stream.write_all(head).await.unwrap();
        let frame = |b: &[u8]| format!("{:X}\r\n", b.len()).into_bytes();
        stream.write_all(&frame(&first)).await.unwrap();
        stream.write_all(&first).await.unwrap();
        stream.write_all(b"\r\n").await.unwrap();
        stream.flush().await.unwrap();
        // Wait until the test confirms the client saw the first event.
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
        loop {
            {
                if *task_release.lock().unwrap() {
                    break;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
        }
        stream.write_all(&frame(&rest)).await.unwrap();
        stream.write_all(&rest).await.unwrap();
        stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        let _ = stream.shutdown().await;
    });
    (port, got_release)
}

#[tokio::test]
async fn sse_relays_incrementally_before_upstream_finishes() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, release) =
        spawn_scripted_sse(b"data: one\n\n".to_vec(), b"data: two\n\n".to_vec()).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    let request = format!(
        "POST /http://127.0.0.1:{upstream_port}/sse HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: sse-incremental\r\n\
         Content-Length: 2\r\n\
         \r\n\
         {}",
        "{}"
    );
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    // The client must see the first event while the upstream is still
    // holding the stream open (release not yet signaled): backpressure
    // preserved, no store-and-forward.
    let mut buf = vec![0u8; 4096];
    let mut seen = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "upstream closed before first event");
            seen.extend_from_slice(&buf[..n]);
            if seen.windows(9).any(|w| w == b"data: one") {
                break;
            }
        }
    })
    .await
    .expect("first SSE event must arrive before upstream finishes");
    assert!(
        !*release.lock().unwrap(),
        "upstream must still be waiting: the event arrived incrementally"
    );
    *release.lock().unwrap() = true;
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    seen.extend_from_slice(&rest);
    assert!(seen.windows(9).any(|w| w == b"data: two"));

    let captured = records(temp.path(), 1).await;
    let record = by_probe(&captured, "sse-incremental");
    assert_eq!(record["response"]["sse_events_count"], 2);
    proxy.abort();
}

#[tokio::test]
async fn gzip_entity_bytes_relay_unchanged() {
    let temp = tempfile::tempdir().unwrap();
    let raw = br#"{"model":"gzip","text":"hello"}"#;
    let gzipped = {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    };
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        gzipped.len()
    )
    .into_bytes();
    response.extend_from_slice(&gzipped);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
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
        stream.write_all(&response).await.unwrap();
        let _ = stream.shutdown().await;
    });
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    let request = format!(
        "POST /http://127.0.0.1:{upstream_port}/gz HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: gzip-exact\r\n\
         Content-Length: 2\r\n\
         \r\n\
         {}",
        "{}"
    );
    let response = send_raw(proxy_port, request.into_bytes()).await;
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response head");
    // No automatic decompression: the exact gzip bytes reach the client.
    assert_eq!(&response[end + 4..], gzipped.as_slice());

    let captured = records(temp.path(), 1).await;
    let record = by_probe(&captured, "gzip-exact");
    assert_eq!(record["response"]["content_encoding"], "gzip");
    proxy.abort();
}

#[tokio::test]
async fn upstream_truncation_marks_interrupted_with_prefix() {
    let temp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (_head, _rest) = read_raw_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789")
            .await
            .unwrap();
        let _ = stream.shutdown().await;
    });
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    let request = format!(
        "POST /http://127.0.0.1:{upstream_port}/trunc HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: trunc-interrupted\r\n\
         Content-Length: 2\r\n\
         \r\n\
         {}",
        "{}"
    );
    let response = send_raw(proxy_port, request.into_bytes()).await;
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));

    let captured = records(temp.path(), 1).await;
    let record = by_probe(&captured, "trunc-interrupted");
    assert_eq!(record["response"]["http_raw_evidence"], "interrupted");
    assert!(
        record["transport_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "upstream-body-interrupted"),
        "{}",
        record["transport_flags"]
    );
    proxy.abort();
}

#[tokio::test]
async fn capture_stop_during_sse_marks_interrupted() {
    let temp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (_head, _rest) = read_raw_head(&mut stream).await;
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n",
            )
            .await
            .unwrap();
        stream.flush().await.unwrap();
        // Hold the stream open; the proxy stop must end the read.
        tokio::time::sleep(tokio::time::Duration::from_secs(30)).await;
    });

    // Stoppable proxy: firing `stop` ends in-flight upstream reads.
    let (primary, port) = bind_primary_listener();
    let proxy = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary,
            temp.path().to_str().unwrap(),
            CaptureSpec::full(),
            0,
        )
        .unwrap(),
    );
    let (primary_listener, pool) = proxy.bind().await.unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let run = Arc::clone(&proxy);
    let server = tokio::spawn(async move {
        let _ = run
            .run_with_listeners_until(primary_listener, pool, async move {
                let _ = stop_rx.clone().changed().await;
            })
            .await;
    });

    let request = format!(
        "POST /http://127.0.0.1:{upstream_port}/stop HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: capture-stop\r\n\
         Content-Length: 2\r\n\
         \r\n\
         {}",
        "{}"
    );
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    // Wait for the relayed head + first event, then stop the capture.
    let mut buf = vec![0u8; 4096];
    let mut seen = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            seen.extend_from_slice(&buf[..n]);
            if seen.windows(7).any(|w| w == b"data: 1") {
                break;
            }
        }
    })
    .await
    .expect("first event must arrive");
    stop_tx.send(true).unwrap();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(8), server).await;

    let captured = records(temp.path(), 1).await;
    let record = by_probe(&captured, "capture-stop");
    assert_eq!(record["response"]["http_raw_evidence"], "interrupted");
    assert!(
        record["transport_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "stream-truncated-by-capture-stop"),
        "{}",
        record["transport_flags"]
    );
}

#[tokio::test]
async fn client_abandon_mid_stream_is_recorded() {
    let temp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (_head, _rest) = read_raw_head(&mut stream).await;
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
        // A large first chunk: the abandoned client's RST fails the relay
        // write deterministically.
        let big = vec![b'x'; 512 * 1024];
        let frame = format!("{:X}\r\n", big.len()).into_bytes();
        stream.write_all(&frame).await.unwrap();
        stream.write_all(&big).await.unwrap();
        stream.write_all(b"\r\n").await.unwrap();
        stream.flush().await.unwrap();
        // Hold well under the test deadline: the proxy writes the record
        // only after upstream EOF, so a 10s hold raced the 10s deadline.
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
    });
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    let request = format!(
        "POST /http://127.0.0.1:{upstream_port}/abandon HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: client-abandon\r\n\
         Content-Length: 2\r\n\
         \r\n\
         {}",
        "{}"
    );
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    // Read only the relayed head, then abandon with body unread (RST).
    let (head, _) = read_raw_head(&mut stream).await;
    assert!(head.starts_with(b"HTTP/1.1 200 OK"));
    drop(stream);

    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
    let record = loop {
        let found = records(temp.path(), 1).await;
        if !found.is_empty() {
            let flags = found[0]["transport_flags"].as_array().unwrap().clone();
            if flags
                .iter()
                .any(|f| f == "downstream-body-write-error" || f == "downstream-flush-error")
            {
                break found.into_iter().next().unwrap();
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "abandon never recorded as downstream failure"
        );
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    };
    assert_eq!(record["probe_id"], "client-abandon");
    proxy.abort();
}

// ---------------------------------------------------------------------------
// Recorded header evidence still redacts (spot check through new transport)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn record_header_evidence_redacts_secrets_through_new_transport() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, hits) = spawn_keepalive_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    )
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::full()).await;

    let request = format!(
        "POST /http://127.0.0.1:{upstream_port}/s HTTP/1.1\r\n\
         Host: x\r\n\
         X-Snoop-Probe-Id: redact-spot\r\n\
         Authorization: Bearer sk-live-secret\r\n\
         Content-Length: 2\r\n\
         \r\n\
         {}",
        "{}"
    );
    send_raw(proxy_port, request.into_bytes()).await;

    let captured = records(temp.path(), 1).await;
    let _ = hits;
    // The forwarded head carries the raw secret (wire truth)...
    let forwarded = &captured[0]["evidence"]["boundaries"]["forwarded_request"];
    let artifact = artifact_bytes(&forwarded["artifact"]);
    assert!(artifact.windows(14).any(|w| w == b"sk-live-secret"));
    // ...while the record's redacted evidence does not.
    let record_text = serde_json::to_string(&captured[0]).unwrap();
    assert!(
        !record_text.contains("sk-live-secret"),
        "record evidence must redact the secret"
    );
    proxy.abort();
}
