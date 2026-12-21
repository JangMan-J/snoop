//! Phase 1 black-box evidence probes.
//!
//! These use only loopback upstreams. They are regression probes for the
//! proxy boundary, not provider-acceptance tests.

use std::fs;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use serde_json::Value;
use sha2::{Digest, Sha256};
use snoop::capture_spec::CaptureSpec;
use snoop::models::{CaptureRecord, EvidenceState};
use snoop::pipeline::{Exchange, RequestPipeline};
use snoop::proxy::{ProxyServer, create_leaf_server_config, ensure_ca_cert_and_key};
use snoop::upstream::{UpstreamError, UpstreamResponse, UpstreamTransport};
use std::future::Future;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
struct SeenRequest {
    head: String,
    path: String,
    body: Vec<u8>,
}

#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

fn bind_primary_listener() -> (TcpListener, u16) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    (TcpListener::from_std(listener).unwrap(), port)
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await.expect("read HTTP head");
        assert!(n > 0, "EOF before HTTP head");
        all.extend_from_slice(&chunk[..n]);
        if let Some(end) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            return (
                String::from_utf8_lossy(&all[..end + 4]).to_string(),
                all[end + 4..].to_vec(),
            );
        }
    }
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> SeenRequest {
    let (head, mut body) = read_head(stream).await;
    let first = head.lines().next().expect("request line");
    let path = first
        .split_whitespace()
        .nth(1)
        .expect("request target")
        .to_string();
    let content_length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim().parse::<usize>().expect("content length"))
        .unwrap_or(0);
    while body.len() < content_length {
        let mut chunk = vec![0; content_length - body.len()];
        let n = stream.read(&mut chunk).await.expect("read request body");
        assert!(n > 0, "EOF in request entity");
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    SeenRequest { head, path, body }
}

async fn write_reply<S: AsyncWrite + Unpin>(stream: &mut S, reply: Reply) {
    let mut head = format!("HTTP/1.1 {} Test\r\n", reply.status);
    for (name, value) in reply.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        reply.body.len()
    ));
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&reply.body).await.unwrap();
    stream.flush().await.unwrap();
}

async fn spawn_upstream(replies: Vec<Reply>) -> (u16, Arc<Mutex<Vec<SeenRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let task_seen = Arc::clone(&seen);
    tokio::spawn(async move {
        for reply in replies {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream).await;
            task_seen.lock().unwrap().push(request);
            write_reply(&mut stream, reply).await;
        }
    });
    (port, seen)
}

async fn spawn_tls_upstream(reply: Reply) -> (u16, Arc<Mutex<Vec<SeenRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let task_seen = Arc::clone(&seen);
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (cert, key) = ensure_ca_cert_and_key().unwrap();
        let config = create_leaf_server_config("127.0.0.1", &cert, &key).unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(config)
            .accept(stream)
            .await
            .unwrap();
        let request = read_request(&mut stream).await;
        task_seen.lock().unwrap().push(request);
        write_reply(&mut stream, reply).await;
    });
    (port, seen)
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
            // Records can land in per-channel directories; the ingress
            // timestamp, not the walk order, defines exchange order.
            found.sort_by(|a: &Value, b: &Value| {
                a["timestamp"].as_str().cmp(&b["timestamp"].as_str())
            });
            return found;
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;
    }
}

async fn plain_request(
    proxy_port: u16,
    upstream_port: u16,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let method = if headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("upgrade"))
    {
        "GET"
    } else {
        "POST"
    };
    let mut head = format!(
        "{method} /http://127.0.0.1:{upstream_port}{target} HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nContent-Length: {}\r\nConnection: close\r\n",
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

/// A request to an upstream that must refuse the connection. The target
/// host is explicit so a dead listener on any other loopback address is
/// never involved.
async fn dead_upstream_request(
    proxy_port: u16,
    upstream_port: u16,
    target: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let head = format!(
        "POST /http://127.0.0.2:{upstream_port}{target} HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len(),
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    response
}

async fn mitm_request(
    proxy_port: u16,
    upstream_port: u16,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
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
    let (head, rest) = read_head(&mut tcp).await;
    assert!(head.starts_with("HTTP/1.1 200"), "CONNECT failed: {head}");
    assert!(rest.is_empty(), "CONNECT unexpectedly carried a body");

    let mut roots = RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(ca.as_bytes())) {
        roots.add(cert.unwrap()).unwrap();
    }
    let connector = TlsConnector::from(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let mut stream = connector
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let method = if headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("upgrade"))
    {
        "GET"
    } else {
        "POST"
    };
    let mut head = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: {}\r\nConnection: close\r\n",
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

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Shared sidecar contract: the digest matches the artifact bytes, the
/// filename is content-addressed by that digest, and the file is owner-only.
fn assert_artifact_metadata(reference: &Value, what: &str) -> Vec<u8> {
    let path = reference["path"]
        .as_str()
        .unwrap_or_else(|| panic!("{what} must reference a sidecar path"));
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("{what} sidecar readable: {err}"));
    assert_eq!(
        reference["digest"]["len"].as_u64().unwrap(),
        bytes.len() as u64,
        "{what} digest length must match the artifact"
    );
    let sha256 = sha256_hex(&bytes);
    assert_eq!(
        reference["digest"]["sha256"].as_str().unwrap(),
        sha256,
        "{what} digest must be the full sha256 of the artifact"
    );
    let file_name = std::path::Path::new(path)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(
        file_name.starts_with(&sha256),
        "{what} filename must be content-addressed by the digest: {file_name}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{what} artifact must be owner-only (0600)");
    }
    bytes
}

fn assert_artifact_ref(reference: &Value, expected: &[u8], what: &str) {
    let bytes = assert_artifact_metadata(reference, what);
    assert_eq!(bytes, expected, "{what} artifact must be byte-exact");
}

/// Content-encode for the wire. HTTP `deflate` is the zlib wrapper
/// (RFC 1950), not raw deflate.
fn content_encode(encoding: &str, plain: &[u8]) -> Vec<u8> {
    use std::io::Write;
    match encoding {
        "gzip" => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(plain).unwrap();
            encoder.finish().unwrap()
        }
        "deflate" => {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(plain).unwrap();
            encoder.finish().unwrap()
        }
        "br" => {
            let mut encoder = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
            encoder.write_all(plain).unwrap();
            encoder.into_inner()
        }
        other => unreachable!("unsupported test encoding {other}"),
    }
}

/// Plain upstream that writes exact raw response bytes and closes.
async fn spawn_raw_upstream(response: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request(&mut stream).await;
        stream.write_all(&response).await.unwrap();
        let _ = stream.shutdown().await;
    });
    port
}

/// TLS upstream that writes exact raw response bytes and closes.
async fn spawn_tls_raw_upstream(response: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (cert, key) = ensure_ca_cert_and_key().unwrap();
        let config = create_leaf_server_config("127.0.0.1", &cert, &key).unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(config)
            .accept(stream)
            .await
            .unwrap();
        let _ = read_request(&mut stream).await;
        stream.write_all(&response).await.unwrap();
        let _ = stream.shutdown().await;
    });
    port
}

fn raw_spec() -> CaptureSpec {
    let mut spec = CaptureSpec::full();
    spec.http_raw = true;
    spec
}

#[test]
fn http_raw_is_the_default_and_legacy_records_default_to_unknown() {
    for spec in [CaptureSpec::default(), CaptureSpec::full()] {
        assert!(
            spec.http_raw,
            "the normal profile retains raw HTTP entities"
        );
    }
    for spec in [
        CaptureSpec::redacted(),
        CaptureSpec::shape(),
        CaptureSpec::minimal(),
    ] {
        assert!(!spec.http_raw, "reduced presets must not retain raw HTTP");
    }
    for targets in [
        "http-raw",
        "shape,http-raw",
        "redacted,http-raw",
        "full,http-raw",
    ] {
        let spec: CaptureSpec = targets.parse().unwrap();
        assert!(spec.http_raw);
        assert_eq!(spec.to_string().parse::<CaptureSpec>().unwrap(), spec);
    }
    let mut legacy = serde_json::to_value(snoop::models::RequestLogRecord::default()).unwrap();
    legacy.as_object_mut().unwrap().remove("http_raw_evidence");
    let decoded: snoop::models::RequestLogRecord = serde_json::from_value(legacy).unwrap();
    assert_eq!(
        decoded.http_raw_evidence,
        snoop::models::EvidenceState::Unknown
    );
}

#[tokio::test]
async fn bodyless_profiles_keep_metrics_without_storing_payloads_or_credentials() {
    let body = br#"{
        "max_tokens": 17,
        "messages": [{"role":"user","content":"private-prompt"}],
        "api_key": "private-key",
        "extra": {"password":"private-password", "private-map-key":12309843254672},
        "text": "private-text",
        "thinking": {"value":"private-thinking", "api_key":17493985190977, "budget_tokens":12}
    }"#;
    let reply = br#"{"answer":"private-reply"}"#;
    for spec in [CaptureSpec::shape(), CaptureSpec::minimal()] {
        let temp = tempfile::tempdir().unwrap();
        let (upstream, seen) = spawn_upstream(vec![Reply {
            status: 200,
            headers: vec![("Content-Type", "application/json".into())],
            body: reply.to_vec(),
        }])
        .await;
        let (port, proxy) = start_proxy(temp.path(), spec).await;
        let response = plain_request(
            port,
            upstream,
            "/v1/messages?api_key=private-query",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer private-header"),
                ("X-Trace", "trace-metadata"),
            ],
            body,
        )
        .await;
        assert!(response.ends_with(reply));
        let captured = records(temp.path(), 1).await;
        proxy.abort();
        let requests = seen.lock().unwrap();
        assert_eq!(requests[0].body, body);
        assert!(requests[0].path.ends_with("api_key=private-query"));
        let request = &captured[0]["request"];
        assert_eq!(request["known_params"]["max_tokens"], 17);
        assert_eq!(request["known_params"]["thinking"]["budget_tokens"], 12);
        assert_eq!(request["body_shape"].is_object(), spec.bodyshape);
        assert_eq!(
            captured[0].to_string().contains("trace-metadata"),
            spec.headers
        );
        assert_eq!(captured[0]["response"]["status"], 200);
        let stored = captured[0].to_string();
        for marker in ["private-", "12309843254672", "17493985190977"] {
            assert!(!stored.contains(marker), "{spec} retained {marker}");
        }
        assert!(request["carving"].is_null());
        assert!(captured[0]["response"]["carving"].is_null());
    }
}

#[tokio::test]
async fn plain_proxy_keeps_exact_entities_headers_queries_statuses_and_redirects() {
    let temp = tempfile::tempdir().unwrap();
    let compressed_response = zstd::stream::encode_all(&b"{\"compressed\":true}"[..], 1).unwrap();
    let redirect_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_port = redirect_target.local_addr().unwrap().port();
    let redirected = Arc::new(Mutex::new(0_usize));
    let redirected_count = Arc::clone(&redirected);
    tokio::spawn(async move {
        if redirect_target.accept().await.is_ok() {
            *redirected_count.lock().unwrap() += 1;
        }
    });
    let replies = vec![
        Reply {
            status: 200,
            headers: vec![
                ("Content-Type", "application/json".into()),
                ("Content-Encoding", "zstd".into()),
                ("X-Trace", "one".into()),
                ("x-trace", "two".into()),
            ],
            body: compressed_response.clone(),
        },
        Reply {
            status: 400,
            headers: vec![("Content-Type", "application/json".into())],
            body: br#"{"error":"bad request"}"#.to_vec(),
        },
        Reply {
            status: 500,
            headers: vec![("Content-Type", "application/json".into())],
            body: br#"{"error":"server"}"#.to_vec(),
        },
        Reply {
            status: 302,
            headers: vec![(
                "Location",
                format!("http://127.0.0.1:{redirect_port}/follow"),
            )],
            body: b"redirect".to_vec(),
        },
        Reply {
            status: 200,
            headers: vec![("Content-Type", "application/json".into())],
            body: b"zstd-ok".to_vec(),
        },
    ];
    let (upstream_port, seen) = spawn_upstream(replies).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;

    let whitespace = b"{ \"model\": \"m\", \"dup\": 1, \"dup\": 2 }\n".to_vec();
    let non_json = b"\x00not-json\r\n".to_vec();
    let zstd_request = zstd::stream::encode_all(&b"{\"model\":\"zstd\"}"[..], 1).unwrap();
    let redirect_body = b"redirect-body".to_vec();
    let stream_json = br#"{"stream":true}"#.to_vec();
    let common = [
        ("X-Repeat", "first"),
        ("x-repeat", "second"),
        ("X-Exact", "  preserve me  "),
        ("Authorization", "Bearer sk-phase1-secret"),
        ("X-Snoop-Channel", "phase1-probe"),
    ];

    let first = plain_request(
        proxy_port,
        upstream_port,
        "/v1/%2Fescaped?x=1&x=2&mixed=%2f",
        &common,
        &whitespace,
    )
    .await;
    assert!(
        first.ends_with(&compressed_response),
        "client must receive encoded response bytes unchanged"
    );
    let second = plain_request(
        proxy_port,
        upstream_port,
        "/json400",
        &[("Content-Type", "application/json")],
        &stream_json,
    )
    .await;
    assert!(String::from_utf8_lossy(&second).starts_with("HTTP/1.1 400"));
    let third = plain_request(
        proxy_port,
        upstream_port,
        "/non-json",
        &[("Content-Type", "application/octet-stream")],
        &non_json,
    )
    .await;
    assert!(String::from_utf8_lossy(&third).starts_with("HTTP/1.1 500"));
    let fourth = plain_request(
        proxy_port,
        upstream_port,
        "/redirect",
        &[("Content-Type", "application/octet-stream")],
        &redirect_body,
    )
    .await;
    assert!(String::from_utf8_lossy(&fourth).starts_with("HTTP/1.1 302"));
    let fifth = plain_request(
        proxy_port,
        upstream_port,
        "/zstd-request",
        &[("Content-Encoding", "zstd")],
        &zstd_request,
    )
    .await;
    assert!(String::from_utf8_lossy(&fifth).starts_with("HTTP/1.1 200"));

    let captured = records(temp.path(), 5).await;
    assert_eq!(captured.len(), 5, "one record per local upstream exchange");
    assert_eq!(
        *redirected.lock().unwrap(),
        0,
        "proxy must not follow redirect and pair its response with another request"
    );
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen.iter()
            .map(|request| request.body.clone())
            .collect::<Vec<_>>(),
        vec![
            whitespace.clone(),
            stream_json,
            non_json.clone(),
            redirect_body.clone(),
            zstd_request.clone(),
        ]
    );
    assert_eq!(seen[0].path, "/v1/%2Fescaped?x=1&x=2&mixed=%2f");
    let upstream_head = &seen[0].head;
    let authorization = upstream_head
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("authorization:"))
        .unwrap_or_else(|| panic!("Authorization must be forwarded upstream:\n{upstream_head}"));
    let authorization_value = authorization.split_once(':').unwrap().1;
    assert_eq!(
        authorization_value.trim(),
        "Bearer sk-phase1-secret",
        "upstream must receive the original Authorization value, not the redacted marker"
    );
    assert!(
        !authorization_value.contains("sha256:"),
        "the redaction marker must never reach the upstream"
    );
    assert_eq!(
        upstream_head
            .lines()
            .filter(|line| line.to_ascii_lowercase().starts_with("x-repeat:"))
            .count(),
        2,
        "duplicate X-Repeat fields must survive forwarding, not collapse in the relay map:\n{upstream_head}"
    );
    assert!(
        !upstream_head
            .to_ascii_lowercase()
            .contains("x-snoop-channel"),
        "channel header is proxy-local and must be stripped before upstream dispatch:\n{upstream_head}"
    );

    let first = &captured[0];
    assert_eq!(
        first["channel"], "phase1-probe",
        "channel header must attribute the record before being stripped upstream"
    );
    assert_eq!(first["request"]["http_raw_evidence"], "complete");
    assert_eq!(
        fs::read(
            first["request"]["http_raw_body_ref"]["path"]
                .as_str()
                .unwrap()
        )
        .unwrap(),
        whitespace
    );
    assert_eq!(
        fs::read(
            first["response"]["http_raw_body_ref"]["path"]
                .as_str()
                .unwrap()
        )
        .unwrap(),
        compressed_response
    );
    assert_eq!(first["response"]["content_encoding"], "zstd");
    let exchange = uuid::Uuid::parse_str(first["exchange_id"].as_str().unwrap()).unwrap();
    assert_eq!(
        exchange.get_version_num(),
        7,
        "ingress identity must be UUID v7"
    );
    assert!(
        chrono::DateTime::parse_from_rfc3339(first["timestamp"].as_str().unwrap()).is_ok(),
        "timestamp must be the RFC3339 ingress anchor"
    );
    let timing = first["response"]["timing_ref"]["path"]
        .as_str()
        .expect("full capture must persist timing evidence");
    let timing: Value = serde_json::from_slice(&fs::read(timing).unwrap()).unwrap();
    assert!(
        timing["granularity"]
            .as_str()
            .is_some_and(|value| !value.is_empty()),
        "timing must name its capture granularity"
    );
    assert!(
        timing["chunks"][0]["offset_us"].as_u64().is_some(),
        "timing must be relative to ingress"
    );
    assert_eq!(first["request"]["raw_path"], "/v1/%2Fescaped");
    assert_eq!(first["request"]["raw_query"], "x=1&x=2&mixed=%2f");
    assert!(
        first["request"]["client_target"]
            .as_str()
            .unwrap()
            .starts_with("/http://")
    );
    let request_headers = first["request"]["header_evidence"].as_array().unwrap();
    assert_eq!(
        request_headers
            .iter()
            .filter(|h| h["name"] == "x-repeat" || h["name"] == "X-Repeat")
            .count(),
        2
    );
    // Evidence retains every byte after ':', including the formatting space
    // inserted by plain_request in addition to the two spaces in the value.
    assert!(
        request_headers
            .iter()
            .any(|h| h["name"] == "X-Exact" && h["value"] == "   preserve me  ")
    );
    assert!(
        request_headers
            .iter()
            .any(|h| h["name"] == "Authorization"
                && h["value"].as_str().unwrap().contains("sha256:"))
    );
    let response_headers = first["response"]["header_evidence"].as_array().unwrap();
    assert_eq!(
        response_headers
            .iter()
            .filter(|h| h["name"] == "X-Trace" || h["name"] == "x-trace")
            .count(),
        2
    );
    for record in &captured[1..] {
        assert_eq!(
            record["response"]["sse_events_count"], 0,
            "JSON HTTP response must not become SSE because request set stream:true"
        );
    }
    assert_eq!(captured[3]["response"]["status"], 302);
    assert_eq!(
        fs::read(
            captured[4]["request"]["http_raw_body_ref"]["path"]
                .as_str()
                .unwrap()
        )
        .unwrap(),
        zstd_request,
        "raw request sidecar must retain zstd bytes before decoding"
    );
    proxy.abort();
}

#[tokio::test]
async fn connect_mitm_keeps_zstd_request_and_response_entities_exact() {
    let temp = tempfile::tempdir().unwrap();
    let request =
        zstd::stream::encode_all(&b"{\"model\":\"mitm\", \"dup\":1, \"dup\":2}"[..], 1).unwrap();
    let response = zstd::stream::encode_all(&b"non-json\x00response"[..], 1).unwrap();
    let (upstream_port, seen) = spawn_tls_upstream(Reply {
        status: 200,
        headers: vec![
            ("Content-Type", "application/octet-stream".into()),
            ("Content-Encoding", "zstd".into()),
        ],
        body: response.clone(),
    })
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let client = mitm_request(
        proxy_port,
        upstream_port,
        "/v1/mitm?repeat=a&repeat=b",
        &[("Content-Encoding", "zstd"), ("X-Phase", "mitm")],
        &request,
    )
    .await;
    assert!(
        client.ends_with(&response),
        "MITM client must receive encoded bytes unchanged"
    );
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        seen.lock().unwrap()[0].body,
        request,
        "upstream must receive original zstd entity"
    );
    assert_eq!(
        fs::read(
            captured[0]["request"]["http_raw_body_ref"]["path"]
                .as_str()
                .unwrap()
        )
        .unwrap(),
        request
    );
    assert_eq!(
        fs::read(
            captured[0]["response"]["http_raw_body_ref"]["path"]
                .as_str()
                .unwrap()
        )
        .unwrap(),
        response
    );
    assert_eq!(captured[0]["request"]["raw_query"], "repeat=a&repeat=b");
    assert_eq!(captured[0]["response"]["content_encoding"], "zstd");
    proxy.abort();
}

#[tokio::test]
async fn redacted_preset_does_not_write_http_raw_sidecars() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _) = spawn_upstream(vec![Reply {
        status: 200,
        headers: vec![],
        body: b"ok".to_vec(),
    }])
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), CaptureSpec::redacted()).await;
    let _ = plain_request(proxy_port, upstream_port, "/no-raw", &[], b"secret-body").await;
    let captured = records(temp.path(), 1).await;
    for side in ["request", "response"] {
        assert_eq!(captured[0][side]["http_raw_evidence"], "capture-disabled");
        assert!(
            captured[0][side]["http_raw_body_ref"].is_null(),
            "{side} raw capture is off in the redacted profile"
        );
    }
    proxy.abort();
}

#[tokio::test]
async fn persistence_failure_has_no_bogus_raw_reference() {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("sidecars"), b"not a directory").unwrap();
    let (upstream_port, _) = spawn_upstream(vec![Reply {
        status: 200,
        headers: vec![],
        body: b"ok".to_vec(),
    }])
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let _ = plain_request(proxy_port, upstream_port, "/persist", &[], b"body").await;
    let captured = records(temp.path(), 1).await;
    assert!(captured[0]["response"]["timing_ref"].is_null());
    assert!(
        captured[0]["transport_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "timing-persistence-failed")
    );
    for side in ["request", "response"] {
        assert_eq!(captured[0][side]["http_raw_evidence"], "persistence-failed");
        assert!(
            captured[0][side]["http_raw_body_ref"].is_null(),
            "{side} must not claim a missing sidecar"
        );
    }
    proxy.abort();
}

#[tokio::test]
async fn truncated_upstream_response_keeps_prefix_and_marks_it_interrupted() {
    let temp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    let prefix = b"{\"partial\":true".to_vec();
    let upstream_prefix = prefix.clone();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request(&mut stream).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99\r\nConnection: close\r\n\r\n").await.unwrap();
        stream.write_all(&upstream_prefix).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    // The shape,http-raw spec keeps the legacy body facet off, so only the
    // raw sidecar can carry the observed prefix -- a loss cannot hide behind
    // body_ref or a verbatim preview.
    let spec: CaptureSpec = "shape,http-raw"
        .parse()
        .expect("shape preset with explicit http-raw opt-in");
    let (proxy_port, proxy) = start_proxy(temp.path(), spec).await;
    let _ = plain_request(proxy_port, upstream_port, "/partial", &[], b"request").await;
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured.len(),
        1,
        "partial upstream response must still finalize one record"
    );
    assert_eq!(captured[0]["response"]["http_raw_evidence"], "interrupted");
    assert!(
        captured[0]["transport_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "upstream-body-interrupted"),
        "transport flags must record the interrupted upstream entity"
    );
    assert!(
        captured[0]["response"]["body_ref"].is_null(),
        "shape capture keeps the legacy body facet off so it cannot mask raw evidence loss"
    );
    assert_artifact_ref(
        &captured[0]["response"]["http_raw_body_ref"],
        &prefix,
        "interrupted response prefix",
    );
    assert_artifact_ref(
        &captured[0]["request"]["http_raw_body_ref"],
        b"request",
        "request entity",
    );
    proxy.abort();
}

#[tokio::test]
async fn downstream_disconnect_still_finalizes_received_stream_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let tail = vec![b'x'; 4 * 1024 * 1024];
    let body = [b"data: first\n\n".as_slice(), tail.as_slice()].concat();
    let (upstream_port, _) = spawn_upstream(vec![Reply {
        status: 200,
        headers: vec![("Content-Type", "text/event-stream".into())],
        body,
    }])
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    client.write_all(format!("POST /http://127.0.0.1:{upstream_port}/drop HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}") .as_bytes()).await.unwrap();
    let mut first = [0_u8; 128];
    let _ = client.read(&mut first).await.unwrap();
    drop(client);
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured.len(),
        1,
        "downstream disconnect must not discard the upstream observation"
    );
    let raw = captured[0]["response"]["http_raw_body_ref"]["path"]
        .as_str()
        .expect("received stream bytes must remain referenced");
    assert!(fs::read(raw).unwrap().starts_with(b"data: first\n\n"));
    assert!(
        captured[0]["transport_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag.as_str().unwrap().starts_with("downstream-")),
        "the downstream delivery failure must be flagged on the record: {:?}",
        captured[0]["transport_flags"]
    );
    proxy.abort();
}

#[test]
fn legacy_records_without_phase1_fields_deserialize_to_unknown_evidence() {
    let record = CaptureRecord {
        evidence: Default::default(),
        exchange_id: "ex-legacy-keeper".to_string(),
        timestamp: "2025-01-01T00:00:00Z".to_string(),
        duration_ms: 3,
        request: snoop::models::RequestLogRecord::default(),
        response: snoop::models::ResponseLogRecord::default(),
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: "legacy-channel".to_string(),
        probe_id: None,
        transport_flags: vec!["http".to_string()],
    };
    let mut legacy = serde_json::to_value(&record).unwrap();
    // Drop ONLY the fields Phase 1 added to the request/response records.
    let request = legacy["request"].as_object_mut().unwrap();
    request.remove("http_raw_evidence");
    request.remove("http_raw_body_ref");
    let response = legacy["response"].as_object_mut().unwrap();
    response.remove("http_raw_evidence");
    response.remove("http_raw_body_ref");
    response.remove("timing_ref");
    let decoded: CaptureRecord = serde_json::from_value(legacy).unwrap();
    assert_eq!(decoded.request.http_raw_evidence, EvidenceState::Unknown);
    assert_eq!(decoded.response.http_raw_evidence, EvidenceState::Unknown);
    assert_eq!(decoded.request.http_raw_body_ref, None);
    assert_eq!(decoded.response.http_raw_body_ref, None);
    assert_eq!(decoded.response.timing_ref, None);
    assert_eq!(
        decoded.exchange_id, "ex-legacy-keeper",
        "exchange_id predates Phase 1 and must survive legacy deserialization"
    );
    assert_eq!(decoded.channel, "legacy-channel");
    assert_eq!(decoded.transport_flags, vec!["http".to_string()]);
}

/// One gzip/deflate/brotli response-entity fidelity case through either the
/// plain or the CONNECT/MITM path.
async fn encoding_fidelity_case(mitm: bool, encoding: &'static str) {
    let temp = tempfile::tempdir().unwrap();
    let json = format!(
        "{{ \"encoding\": \"{encoding}\", \"compressed\": true, \"pad\": \"          \" }}\n"
    )
    .into_bytes();
    let encoded = content_encode(encoding, &json);
    let reply = Reply {
        status: 200,
        headers: vec![
            ("Content-Type", "application/json".into()),
            ("Content-Encoding", encoding.into()),
        ],
        body: encoded.clone(),
    };
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let request_body = br#"{"q":1}"#.to_vec();
    let client = if mitm {
        let (upstream_port, seen) = spawn_tls_upstream(reply).await;
        let client = mitm_request(
            proxy_port,
            upstream_port,
            "/v1/encoding",
            &[("Content-Type", "application/json")],
            &request_body,
        )
        .await;
        assert_eq!(
            seen.lock().unwrap()[0].body,
            request_body,
            "{encoding}: upstream must receive the request entity unchanged"
        );
        client
    } else {
        let (upstream_port, seen) = spawn_upstream(vec![reply]).await;
        let client = plain_request(
            proxy_port,
            upstream_port,
            "/v1/encoding",
            &[("Content-Type", "application/json")],
            &request_body,
        )
        .await;
        assert_eq!(
            seen.lock().unwrap()[0].body,
            request_body,
            "{encoding}: upstream must receive the request entity unchanged"
        );
        client
    };
    let head = String::from_utf8_lossy(&client).into_owned();
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "{encoding}: client status line: {}",
        head.lines().next().unwrap_or_default()
    );
    assert!(
        head.to_ascii_lowercase()
            .contains(&format!("content-encoding: {encoding}")),
        "{encoding}: relayed response must keep the Content-Encoding header"
    );
    assert!(
        client.ends_with(&encoded),
        "{encoding}: client must receive the encoded entity bytes unchanged"
    );
    let captured = records(temp.path(), 1).await;
    assert_eq!(captured.len(), 1, "{encoding}: one record");
    let record = &captured[0];
    assert_eq!(record["response"]["content_encoding"], encoding);
    assert_eq!(record["response"]["http_raw_evidence"], "complete");
    assert_artifact_ref(
        &record["response"]["http_raw_body_ref"],
        &encoded,
        "{encoding} raw response entity",
    );
    let decoded: Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(
        record["response"]["raw_body_json"], decoded,
        "{encoding}: compatibility view must decode the entity"
    );
    assert_eq!(
        record["response"]["decoded_body_encoding"], "identity",
        "{encoding}: decoded view must report identity after explicit decoding"
    );
    let body_ref = &record["response"]["body_ref"];
    assert!(
        !body_ref.is_null(),
        "{encoding}: legacy body_ref must stay populated for old readers"
    );
    assert_eq!(
        fs::read(body_ref["path"].as_str().unwrap()).unwrap(),
        json,
        "{encoding}: legacy body_ref must hold the decoded entity, not the wire encoding"
    );
    proxy.abort();
}

#[tokio::test]
async fn plain_proxy_gzip_deflate_brotli_entities_stay_exact() {
    for encoding in ["gzip", "deflate", "br"] {
        encoding_fidelity_case(false, encoding).await;
    }
}

#[tokio::test]
async fn connect_mitm_gzip_deflate_brotli_entities_stay_exact() {
    for encoding in ["gzip", "deflate", "br"] {
        encoding_fidelity_case(true, encoding).await;
    }
}

/// Shared assertions for a proxy-synthesized 502: the failure is attributed
/// to snoop, no upstream entity is claimed, and the request evidence remains.
fn assert_snoop_origin_502(record: &Value, request_body: &[u8], path_label: &str) {
    assert_eq!(record["response"]["status"], 502, "{path_label}");
    let flags: Vec<&str> = record["transport_flags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|flag| flag.as_str().unwrap())
        .collect();
    assert!(
        flags.contains(&"snoop-origin"),
        "{path_label}: synthesized failure must be attributed to snoop: {flags:?}"
    );
    assert!(
        flags.contains(&"synthesized-response"),
        "{path_label}: synthesized failure must not pose as a provider response: {flags:?}"
    );
    assert_eq!(
        record["response"]["http_raw_evidence"], "no-entity",
        "{path_label}: a connect failure has no upstream entity"
    );
    assert!(
        record["response"]["http_raw_body_ref"].is_null(),
        "{path_label}: no raw upstream artifact may be claimed for a synthesized 502"
    );
    assert!(
        record["response"]["raw_body_json"].is_null(),
        "{path_label}: synthesized error text is not a provider body"
    );
    assert_eq!(
        record["request"]["http_raw_evidence"], "complete",
        "{path_label}: the client request evidence survives the upstream failure"
    );
    assert_artifact_ref(
        &record["request"]["http_raw_body_ref"],
        request_body,
        "{path_label} request entity",
    );
}

#[tokio::test]
async fn plain_upstream_connect_failure_yields_snoop_origin_502() {
    let temp = tempfile::tempdir().unwrap();
    // Bind AND HOLD a loopback address no other test claims (they all use
    // 127.0.0.1), so the upstream connect is refused deterministically. The
    // previous bind-then-release on 127.0.0.1 let a parallel test claim the
    // released port before the proxy connected, turning "refused" into a
    // live upstream and failing the 502 assertion (seen once in a full
    // parallel run on 2026-09-25; 10/10 isolated reruns passed).
    // Target privileged port 1 on a loopback alias. Nothing in this suite
    // (or the system) can bind it, so connect is refused deterministically.
    // A previous version held a dead listener on 127.0.0.2:ephemeral and
    // targeted 127.0.0.1:ephemeral, but parallel tests bind ephemeral ports
    // on both addresses, so a parallel upstream occasionally served the
    // request and the 502 assertion failed (full parallel run, 2026-09-25).
    let dead_port = 1u16;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let response = dead_upstream_request(proxy_port, dead_port, "/unreachable", b"ping").await;
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 502"),
        "client must see the synthesized 502, got: {}",
        String::from_utf8_lossy(&response)
            .chars()
            .take(200)
            .collect::<String>()
    );
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured.len(),
        1,
        "upstream failure must finalize one record"
    );
    assert_snoop_origin_502(&captured[0], b"ping", "plain");
    proxy.abort();
}

#[tokio::test]
async fn connect_mitm_upstream_tls_failure_yields_snoop_origin_502() {
    let temp = tempfile::tempdir().unwrap();
    // Upstream accepts TCP but speaks garbage, so the TLS handshake fails.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(b"this is not a TLS handshake").await;
            let _ = stream.shutdown().await;
        }
    });
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let response = tokio::time::timeout(
        tokio::time::Duration::from_secs(10),
        mitm_request(proxy_port, upstream_port, "/tls-failure", &[], b"ping"),
    )
    .await
    .expect("MITM request against a failing TLS upstream must be bounded");
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 502"),
        "client must see the synthesized 502"
    );
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured.len(),
        1,
        "upstream failure must finalize one record"
    );
    assert_snoop_origin_502(&captured[0], b"ping", "mitm");
    proxy.abort();
}

#[tokio::test]
async fn timing_sidecar_is_digest_addressed_and_linked_to_the_exchange() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _) = spawn_upstream(vec![Reply {
        status: 200,
        headers: vec![("Content-Type", "application/json".into())],
        body: br#"{"ok":true}"#.to_vec(),
    }])
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let before = chrono::Utc::now();
    let _ = plain_request(proxy_port, upstream_port, "/timed", &[], b"request").await;
    let after = chrono::Utc::now();
    let captured = records(temp.path(), 1).await;
    assert_eq!(captured.len(), 1);
    let record = &captured[0];
    let timestamp = chrono::DateTime::parse_from_rfc3339(record["timestamp"].as_str().unwrap())
        .expect("ingress timestamp parses");
    assert!(
        timestamp >= before - chrono::Duration::seconds(1)
            && timestamp <= after + chrono::Duration::seconds(1),
        "ingress timestamp must be bounded by the exchange, not just parseable"
    );
    let bytes = assert_artifact_metadata(&record["response"]["timing_ref"], "HTTP timing");
    let timing: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        timing["exchange_id"].as_str().unwrap(),
        record["exchange_id"].as_str().unwrap(),
        "timing payload must name its capture exchange"
    );
    assert_eq!(timing["granularity"], "transport-read");
    let chunks = timing["chunks"].as_array().unwrap();
    assert!(
        !chunks.is_empty(),
        "a real response must record chunk arrivals"
    );
    let mut previous = None;
    for chunk in chunks {
        let offset = chunk["offset_us"].as_u64().unwrap();
        assert!(chunk["len"].as_u64().unwrap() > 0);
        if let Some(previous) = previous {
            assert!(offset >= previous, "chunk offsets must be monotonic");
        }
        previous = Some(offset);
    }
    let budget_us = (record["duration_ms"].as_u64().unwrap() + 1000) * 1000;
    assert!(
        previous.unwrap() <= budget_us,
        "chunk offsets must be relative to request ingress"
    );
    proxy.abort();
}

#[tokio::test]
async fn sse_upstream_interruption_keeps_exact_prefix_flag_and_raw_ref() {
    let temp = tempfile::tempdir().unwrap();
    let prefix = b"data: first\n\n".to_vec();
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 100\r\nConnection: close\r\n\r\n".to_vec();
    wire.extend_from_slice(&prefix);
    let upstream_port = spawn_raw_upstream(wire).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let client = plain_request(proxy_port, upstream_port, "/sse-partial", &[], b"request").await;
    assert!(
        !client.ends_with(b"0\r\n\r\n"),
        "an interrupted upstream must not become a successfully terminated chunked response"
    );
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured.len(),
        1,
        "interrupted SSE upstream must still finalize one record"
    );
    assert_eq!(captured[0]["response"]["http_raw_evidence"], "interrupted");
    assert!(
        captured[0]["transport_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "stream-truncated-by-transport-error"),
        "the interrupted SSE stream must be flagged"
    );
    assert_artifact_ref(
        &captured[0]["response"]["http_raw_body_ref"],
        &prefix,
        "interrupted SSE prefix",
    );
    proxy.abort();
}

/// R1.2 end to end: the walker runs over a body that came off the wire, not a
/// hand-written fixture, and still sees inside the tool schema.
#[tokio::test]
async fn export_walker_enumerates_schema_pointers_from_a_captured_body() {
    use snoop::contract_walker::{JsonType, walk_json, walk_sse_bytes};

    let temp = tempfile::tempdir().unwrap();
    let request_body = br#"{"model":"gpt-5","tools":[{"type":"function","function":{"name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}},"additionalProperties":false}}}]}"#;
    let sse = b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":{\"text\":\"hi\"}}\n\ndata: [DONE]\n\n"
        .to_vec();
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        sse.len()
    )
    .into_bytes();
    wire.extend_from_slice(&sse);
    let upstream_port = spawn_raw_upstream(wire).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let _ = plain_request(
        proxy_port,
        upstream_port,
        "/v1/responses",
        &[("Content-Type", "application/json")],
        request_body,
    )
    .await;
    let captured = records(temp.path(), 1).await;

    // The sink offloads request bodies to a content-addressed sidecar, so the
    // export view starts from those bytes, exactly as the exporter will.
    let body_bytes = assert_artifact_metadata(&captured[0]["request"]["body_ref"], "request body");
    let body: Value = serde_json::from_slice(&body_bytes).expect("captured request body is JSON");
    let observed = walk_json(&body);
    let city_type = observed
        .iter()
        .find(|o| o.path == "/tools/0/function/parameters/properties/city/type")
        .expect("schema interior pointer missing from a captured body");
    assert_eq!(city_type.json_type, JsonType::String);
    assert_eq!(city_type.event_index, -1);
    assert!(
        observed.iter().any(
            |o| o.path == "/tools/0/function/parameters/additionalProperties"
                && o.json_type == JsonType::Boolean
        ),
        "additionalProperties must be visible to the precision audit"
    );

    // The same walker over the captured stream bytes, addressed per event.
    let stream = walk_sse_bytes(&sse);
    assert!(
        stream
            .iter()
            .any(|o| o.event_index == 0 && o.path == "/delta/text"),
        "per-event pointers missing: {stream:?}"
    );
    proxy.abort();
}

/// `model` join key: an aliased request yields both the client-sent value and
/// every provider-reported observation, with sources.
#[tokio::test]
async fn aliased_request_records_client_and_reported_models() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = spawn_upstream(vec![Reply {
        status: 200,
        headers: vec![
            ("Content-Type", "application/json".into()),
            ("OpenAI-Model", "gpt-5-2026-01-01".into()),
        ],
        body: br#"{"model":"gpt-5-2026-01-01","object":"response"}"#.to_vec(),
    }])
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let _ = plain_request(
        proxy_port,
        upstream_port,
        "/v1/responses",
        &[("Content-Type", "application/json")],
        br#"{"model":"gpt-5"}"#,
    )
    .await;
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured[0]["request"]["model"], "gpt-5",
        "the client-sent alias must survive"
    );
    assert_eq!(
        captured[0]["response"]["reported_models"],
        serde_json::json!([
            {"model": "gpt-5-2026-01-01", "source": "openai-model", "pointer": null, "event_index": -1},
            {"model": "gpt-5-2026-01-01", "source": "body", "pointer": "/model", "event_index": -1},
        ]),
        "both reported observations must be retained with their sources"
    );
    proxy.abort();
}

/// Stream observations keep their event index and the pointer inside that
/// event's data, and a disagreement with the header is not resolved.
#[tokio::test]
async fn streamed_reported_models_keep_event_index_and_disagreements() {
    let temp = tempfile::tempdir().unwrap();
    let body = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-x-2026-03-03\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_vec();
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nOpenAI-Model: claude-x-preview\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(&body);
    let upstream_port = spawn_raw_upstream(wire).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let _ = plain_request(
        proxy_port,
        upstream_port,
        "/v1/messages",
        &[],
        br#"{"model":"claude-x"}"#,
    )
    .await;
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured[0]["response"]["reported_models"],
        serde_json::json!([
            {"model": "claude-x-preview", "source": "openai-model", "pointer": null, "event_index": -1},
            {"model": "claude-x-2026-03-03", "source": "body", "pointer": "/message/model", "event_index": 0},
        ]),
        "stream observations keep their event index; disagreements stay"
    );
    proxy.abort();
}

/// The Codex subscription upstream can send SSE without a Content-Type.
/// Classify observed framing without inventing a header or using request intent.
#[tokio::test]
async fn untyped_sse_is_captured_without_reclassifying_json_or_declared_text() {
    let sse = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"reported-model\"}}\n\n";
    for (content_type, body, expected_sse) in [
        (None, sse.as_slice(), true),
        (Some(""), sse.as_slice(), true),
        (Some("text/plain"), sse.as_slice(), false),
        (
            None,
            br#"{"error":{"message":"bad input"}}"#.as_slice(),
            false,
        ),
        (None, b"datapoint: 1\n\n".as_slice(), false),
        (None, b": keepalive\n\n".as_slice(), false),
        (None, b"unrelated prose\ndata: {}\n\n".as_slice(), false),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let headers = content_type
            .map(|value| vec![("Content-Type", value.to_string())])
            .unwrap_or_default();
        let (upstream, _) = spawn_upstream(vec![Reply {
            status: 200,
            headers,
            body: body.to_vec(),
        }])
        .await;
        let (port, proxy) = start_proxy(temp.path(), raw_spec()).await;
        let _ = plain_request(
            port,
            upstream,
            "/responses",
            &[],
            br#"{"model":"requested-model","stream":true}"#,
        )
        .await;
        let captured = records(temp.path(), 1).await;
        let record = &captured[0];
        let flags = record["transport_flags"].as_array().unwrap();
        assert_eq!(
            flags.contains(&serde_json::json!("sse")),
            expected_sse,
            "content_type={content_type:?}, body={body:?}"
        );
        assert_eq!(
            record["response"]["headers"]
                .get("content-type")
                .and_then(Value::as_str),
            content_type
        );
        assert_artifact_ref(
            &record["response"]["http_raw_body_ref"],
            body,
            "untyped upstream entity",
        );
        if expected_sse {
            assert!(flags.contains(&serde_json::json!("sse-inferred-absent-content-type")));
            assert_eq!(record["response"]["sse_events_count"], 1);
            assert_eq!(
                record["response"]["stream_terminator"]["value"],
                "response.completed"
            );
            assert_eq!(
                record["response"]["reported_models"][0]["model"],
                "reported-model"
            );
        } else {
            assert_eq!(record["response"]["sse_events_count"], 0);
            assert!(record["response"]["stream_terminator"].is_null());
        }
        proxy.abort();
    }
}

/// Plain proxy connections serve one request, so the downstream must not
/// inherit an upstream keep-alive promise (or HTTP/1.1's implicit persistence).
#[tokio::test]
async fn one_shot_http_relay_announces_close_without_rewriting_upstream_evidence() {
    for (content_type, body) in [
        ("application/json", b"{\"ok\":true}".as_slice()),
        (
            "text/event-stream",
            b"data: {\"type\":\"response.completed\"}\n\n".as_slice(),
        ),
    ] {
        for keep_alive in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let persistence = if keep_alive {
                "Connection: keep-alive\r\nKeep-Alive: timeout=30\r\n"
            } else {
                ""
            };
            let mut wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n{persistence}Content-Length: {}\r\n\r\n",
                body.len()
            ).into_bytes();
            wire.extend_from_slice(body);
            let upstream = spawn_raw_upstream(wire).await;
            let (port, proxy) = start_proxy(temp.path(), raw_spec()).await;
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            client.write_all(format!(
                "POST /http://127.0.0.1:{upstream}/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 2\r\n\r\n{{}}"
            ).as_bytes()).await.unwrap();
            let (head, _) = read_head(&mut client).await;
            let connection: Vec<_> = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
                .map(|(_, value)| value.trim().to_ascii_lowercase())
                .collect();
            assert_eq!(
                connection,
                ["close"],
                "one-shot relay must announce close: {head}"
            );
            assert!(!head.to_ascii_lowercase().contains("keep-alive:"));
            let mut remainder = Vec::new();
            client.read_to_end(&mut remainder).await.unwrap();
            let captured = records(temp.path(), 1).await;
            assert_eq!(
                captured[0]["response"]["headers"]
                    .get("connection")
                    .and_then(Value::as_str),
                keep_alive.then_some("keep-alive")
            );
            assert_artifact_ref(
                &captured[0]["response"]["http_raw_body_ref"],
                body,
                "upstream body stays exact",
            );
            proxy.abort();
        }
    }
}

/// R3.5: probe identity reaches the record and the control header never
/// reaches the provider.
#[tokio::test]
async fn probe_id_is_recorded_and_never_forwarded_upstream() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, seen) = spawn_upstream(vec![Reply {
        status: 200,
        headers: vec![("Content-Type", "application/json".into())],
        body: b"{\"ok\":true}".to_vec(),
    }])
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let _ = plain_request(
        proxy_port,
        upstream_port,
        "/v1/messages",
        &[
            ("X-Snoop-Probe-Id", "top-p-5-400"),
            ("X-Snoop-Channel", "probe"),
        ],
        b"{\"probe\":true}",
    )
    .await;
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured[0]["probe_id"], "top-p-5-400",
        "the probe id must name the wire body in the record"
    );
    assert_eq!(captured[0]["channel"], "probe");

    let head = seen.lock().unwrap()[0].head.to_ascii_lowercase();
    assert!(
        !head.contains("x-snoop-probe-id"),
        "upstream received snoop's probe header: {head}"
    );
    assert!(
        !head.contains("x-snoop-channel"),
        "upstream received snoop's channel header: {head}"
    );
    proxy.abort();
}

/// Same guarantee on the CONNECT/MITM path, where headers are re-emitted
/// inside the tunnel rather than on the outer request.
#[tokio::test]
async fn probe_id_is_stripped_on_the_mitm_path_too() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, seen) = spawn_tls_upstream(Reply {
        status: 200,
        headers: vec![("Content-Type", "application/json".into())],
        body: b"{\"ok\":true}".to_vec(),
    })
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let _ = mitm_request(
        proxy_port,
        upstream_port,
        "/v1/messages",
        &[("X-Snoop-Probe-Id", "tool-call-turn")],
        b"{\"probe\":true}",
    )
    .await;
    let captured = records(temp.path(), 1).await;
    assert_eq!(captured[0]["probe_id"], "tool-call-turn");
    let head = seen.lock().unwrap()[0].head.to_ascii_lowercase();
    assert!(
        !head.contains("x-snoop-probe-id"),
        "upstream received snoop's probe header through the tunnel: {head}"
    );
    proxy.abort();
}

/// Harness traffic carries no probe identity, and the field stays absent
/// rather than being invented.
#[tokio::test]
async fn harness_traffic_has_no_probe_id() {
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, _seen) = spawn_upstream(vec![Reply {
        status: 200,
        headers: vec![("Content-Type", "application/json".into())],
        body: b"{\"ok\":true}".to_vec(),
    }])
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let _ = plain_request(proxy_port, upstream_port, "/v1/messages", &[], b"{}").await;
    let captured = records(temp.path(), 1).await;
    assert!(
        captured[0].get("probe_id").is_none(),
        "harness traffic must not carry a probe id"
    );
    proxy.abort();
}

/// R2.4: the terminal condition is recorded as a record field on a cleanly
/// finished stream.
#[tokio::test]
async fn sse_text_terminator_is_recorded_on_the_response_record() {
    let temp = tempfile::tempdir().unwrap();
    let body = b"data: {\"id\":\"a\"}\n\ndata: [DONE]\n\n".to_vec();
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(&body);
    let upstream_port = spawn_raw_upstream(wire).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let _ = plain_request(proxy_port, upstream_port, "/sse-done", &[], b"request").await;
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured[0]["response"]["stream_terminator"],
        serde_json::json!({"kind": "text", "value": "[DONE]"}),
        "the text terminator must be recorded verbatim"
    );
    assert!(
        !captured[0]["transport_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "stream-truncated-by-transport-error"),
        "a complete stream must not be flagged truncated"
    );
    proxy.abort();
}

/// Capped and failed Responses turns are terminal even on a clean transport.
/// Exercise both declared SSE and the absent-Content-Type fallback.
#[tokio::test]
async fn response_incomplete_or_failed_is_captured_on_both_http_sse_paths() {
    for (kind, body) in [
        ("response.incomplete", b"event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n".as_slice()),
        ("response.failed", b"event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"server_error\",\"message\":\"Generation failed\"}}}\n\n".as_slice()),
    ] {
    for content_type in ["Content-Type: text/event-stream\r\n", ""] {
        let temp = tempfile::tempdir().unwrap();
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\n{content_type}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(body);
        let upstream_port = spawn_raw_upstream(wire).await;
        let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
        let _ = plain_request(proxy_port, upstream_port, "/v1/responses", &[], b"request").await;
        let captured = records(temp.path(), 1).await;
        assert_eq!(
            captured[0]["response"]["stream_terminator"],
            serde_json::json!({"kind": "json_type", "value": kind})
        );
        assert_eq!(captured[0]["response"]["http_raw_evidence"], "complete");
        assert_artifact_ref(&captured[0]["response"]["body_ref"], body, "SSE body");
        assert!(
            !captured[0]["transport_flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|flag| flag == "stream-truncated-by-transport-error")
        );
        proxy.abort();
    }
    }
}

/// R2.4: the terminator and the transport outcome are independent fields — a
/// stream that carried `message_stop` and was then cut off records both.
#[tokio::test]
async fn sse_terminator_survives_transport_truncation_after_it() {
    let temp = tempfile::tempdir().unwrap();
    let body =
        b"event: message_delta\ndata: {\"type\":\"message_delta\"}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
            .to_vec();
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n".to_vec();
    wire.extend_from_slice(&body);
    let upstream_port = spawn_raw_upstream(wire).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let _ = plain_request(proxy_port, upstream_port, "/sse-stop-cut", &[], b"request").await;
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured[0]["response"]["stream_terminator"],
        serde_json::json!({"kind": "json_type", "value": "message_stop"}),
        "the JSON terminator must be recorded even though the transport was cut"
    );
    assert!(
        captured[0]["transport_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "stream-truncated-by-transport-error"),
        "the transport outcome must still be flagged independently"
    );
    proxy.abort();
}

/// R2.4: a stream cut before any terminator records null, not a guess.
#[tokio::test]
async fn sse_without_a_terminator_records_null() {
    let temp = tempfile::tempdir().unwrap();
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 100\r\nConnection: close\r\n\r\n".to_vec();
    wire.extend_from_slice(b"event: message_delta\ndata: {\"type\":\"message_de");
    let upstream_port = spawn_raw_upstream(wire).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let _ = plain_request(proxy_port, upstream_port, "/sse-cut", &[], b"request").await;
    let captured = records(temp.path(), 1).await;
    assert_eq!(
        captured[0]["response"]["stream_terminator"],
        serde_json::Value::Null,
        "an unterminated stream must record null"
    );
    proxy.abort();
}

#[tokio::test]
async fn connect_mitm_truncated_upstream_keeps_prefix_flags_and_raw_ref() {
    let temp = tempfile::tempdir().unwrap();
    let prefix = b"{\"partial\":true".to_vec();
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99\r\nConnection: close\r\n\r\n".to_vec();
    wire.extend_from_slice(&prefix);
    let upstream_port = spawn_tls_raw_upstream(wire).await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let client = tokio::time::timeout(
        tokio::time::Duration::from_secs(10),
        mitm_request(proxy_port, upstream_port, "/v1/partial", &[], b"request"),
    )
    .await
    .expect("MITM partial response read must be bounded");
    assert!(
        client.ends_with(&prefix),
        "client must receive the observed prefix bytes"
    );
    assert!(
        String::from_utf8_lossy(&client)
            .to_ascii_lowercase()
            .contains("content-length: 99\r\n"),
        "upstream truncation must not be hidden by advertising the prefix as a complete body"
    );
    let captured = records(temp.path(), 1).await;
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0]["response"]["http_raw_evidence"], "interrupted");
    assert!(
        captured[0]["transport_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "upstream-body-interrupted"),
        "the interrupted MITM upstream entity must be flagged"
    );
    assert_artifact_ref(
        &captured[0]["response"]["http_raw_body_ref"],
        &prefix,
        "MITM interrupted response prefix",
    );
    proxy.abort();
}

/// Deterministic downstream writer that fails after a fixed number of writes.
/// This is a unit-level AsyncWrite probe, not an emulated MITM client.
struct FailAfterWrites {
    remaining: usize,
    fail_flush: bool,
}

impl AsyncWrite for FailAfterWrites {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.remaining == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "synthetic downstream failure",
            )));
        }
        self.remaining -= 1;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(if self.fail_flush {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "synthetic flush failure",
            ))
        } else {
            Ok(())
        })
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn record_with_failing_downstream(
    writes_before_failure: usize,
    fail_flush: bool,
) -> CaptureRecord {
    let (upstream_port, _) = spawn_upstream(vec![Reply {
        status: 200,
        headers: vec![("Content-Type", "application/json".into())],
        body: br#"{"ok":true}"#.to_vec(),
    }])
    .await;
    let pipeline = RequestPipeline::new(snoop::upstream::UpstreamClient::new(false).unwrap());
    let exchange = Exchange {
        method: "POST".to_string(),
        path: "/unit".to_string(),
        upstream_url: format!("http://127.0.0.1:{upstream_port}/unit"),
        target_host: "127.0.0.1".to_string(),
        headers: Default::default(),
        header_evidence: Vec::new(),
        body: br#"{"q":1}"#.to_vec(),
        received_head: b"POST /unit HTTP/1.1\r\n\r\n".to_vec(),
        request_chunked: false,
    };
    let mut writer = FailAfterWrites {
        remaining: writes_before_failure,
        fail_flush,
    };
    let (record, _) = pipeline
        .run(&mut writer, exchange)
        .await
        .expect("pipeline must finalize the record despite downstream failure");
    record
}

struct RefusingTransport;

impl UpstreamTransport for RefusingTransport {
    fn send<'a>(
        &'a self,
        _method: &'a str,
        _url: &'a str,
        _headers: &'a [(String, String)],
        _body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, UpstreamError>> + Send + 'a>> {
        Box::pin(async { Err(UpstreamError::Connect("synthetic refusal".into())) })
    }
}

#[tokio::test]
async fn pipeline_runs_on_a_swapped_transport() {
    let pipeline = RequestPipeline::with_transport(Arc::new(RefusingTransport));
    let exchange = Exchange {
        method: "POST".to_string(),
        path: "/v1/responses".to_string(),
        upstream_url: "https://cli-chat-proxy.grok.com/v1/responses".to_string(),
        target_host: "cli-chat-proxy.grok.com".to_string(),
        headers: Default::default(),
        header_evidence: Vec::new(),
        body: br#"{"model":"grok-4.7-build-fast","input":"Ping"}"#.to_vec(),
        received_head: b"POST /v1/responses HTTP/1.1\r\n\r\n".to_vec(),
        request_chunked: false,
    };
    let mut writer: Vec<u8> = Vec::new();
    let (record, _) = pipeline
        .run(&mut writer, exchange)
        .await
        .expect("a swapped transport still finalizes an evidence record");
    assert_eq!(record.response.status, 502);
    assert!(
        record.transport_flags.iter().any(|f| f == "snoop-origin"),
        "got {:?}",
        record.transport_flags
    );
    assert_eq!(record.request.model, "grok-4.7-build-fast");
}

#[tokio::test]
async fn downstream_flush_failure_still_finalizes_the_exchange_record() {
    let record = record_with_failing_downstream(usize::MAX, true).await;
    assert_eq!(record.response.http_raw_evidence, EvidenceState::Complete);
    assert!(
        record
            .transport_flags
            .iter()
            .any(|flag| flag == "downstream-flush-error")
    );
}

#[tokio::test]
async fn downstream_header_write_failure_still_finalizes_the_exchange_record() {
    let record = record_with_failing_downstream(0, false).await;
    assert_eq!(record.response.status, 200);
    assert_eq!(
        record.response.http_raw_evidence,
        EvidenceState::Complete,
        "the upstream observation is unaffected by downstream delivery"
    );
    assert!(
        record
            .transport_flags
            .iter()
            .any(|flag| flag == "downstream-header-write-error"),
        "got {:?}",
        record.transport_flags
    );
}

#[tokio::test]
async fn refused_websocket_upgrades_are_http_evidence() {
    for tls in [false, true] {
        for partial in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let body = br#"{"error":"refused"}"#;
            let length = if partial { body.len() + 12 } else { body.len() };
            let mut wire = format!("HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n").into_bytes();
            wire.extend_from_slice(body);
            let upstream_port = if tls {
                spawn_tls_raw_upstream(wire).await
            } else {
                spawn_raw_upstream(wire).await
            };
            let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
            let headers = [
                ("Connection", "Upgrade"),
                ("Upgrade", "websocket"),
                ("Sec-WebSocket-Version", "13"),
                ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ];
            let client = if tls {
                mitm_request(proxy_port, upstream_port, "/refused", &headers, b"").await
            } else {
                plain_request(proxy_port, upstream_port, "/refused", &headers, b"").await
            };
            assert!(client.starts_with(b"HTTP/1.1 400"));
            assert!(client.ends_with(body));
            let captures = records(temp.path(), 1).await;
            assert_eq!(captures.len(), 1);
            let record = &captures[0];
            let flags = record["transport_flags"].as_array().unwrap();
            assert!(flags.iter().any(|flag| flag == "http"));
            assert!(!flags.iter().any(|flag| flag == "websocket-upgrade"));
            assert_eq!(
                record["response"]["http_raw_evidence"],
                if partial { "interrupted" } else { "complete" }
            );
            assert_artifact_ref(
                &record["response"]["http_raw_body_ref"],
                body,
                "refused upgrade",
            );
            proxy.abort();
        }
    }
}

#[tokio::test]
async fn downstream_body_write_failure_still_finalizes_the_exchange_record() {
    let record = record_with_failing_downstream(1, false).await;
    assert_eq!(record.response.status, 200);
    assert!(
        record
            .transport_flags
            .iter()
            .any(|flag| flag == "downstream-body-write-error"),
        "got {:?}",
        record.transport_flags
    );
    assert!(
        !record
            .transport_flags
            .iter()
            .any(|flag| flag == "downstream-header-write-error"),
        "the head was delivered before the failure: {:?}",
        record.transport_flags
    );
}
#[tokio::test]
async fn collapsed_single_slash_prefix_routes_like_double_slash() {
    // URL-normalizing clients (undici collapses `//` inside request targets)
    // send `/http:/127.0.0.1:port/...` instead of `/http://...`. Both must
    // reach the same upstream path.
    let temp = tempfile::tempdir().unwrap();
    let (upstream_port, seen) = spawn_upstream(vec![Reply {
        status: 200,
        headers: vec![],
        body: b"collapsed-prefix-ok".to_vec(),
    }])
    .await;
    let (proxy_port, proxy) = start_proxy(temp.path(), raw_spec()).await;
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let head = format!(
        "GET /http:/127.0.0.1:{upstream_port}/v1/models?client_version=pi HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"),
        "collapsed prefix must route to the upstream: {}",
        String::from_utf8_lossy(&response),
    );
    assert_eq!(seen.lock().unwrap()[0].path, "/v1/models?client_version=pi");
    proxy.abort();
}
