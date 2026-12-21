//! End-to-end WebSocket relay + capture through the in-process proxy.
//!
//! A raw mock upstream speaks RFC 6455 on plain TCP; a raw client sends the
//! upgrade through the proxy's `/http://host:port/path` form, drives two
//! turns, then closes. Assertions cover the relay (client sees the server's
//! frames verbatim), header hygiene on the forwarded upgrade, and the capture
//! shape (one handshake record + one record per client message).

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use snoop::capture_spec::CaptureSpec;
use snoop::proxy::{ProxyServer, create_leaf_server_config, ensure_ca_cert_and_key};
use snoop::websocket::{Message, MessageAssembler};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use walkdir::WalkDir;

fn bind_primary_listener() -> (TcpListener, u16) {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();
    (TcpListener::from_std(std_listener).unwrap(), port)
}

fn text_frame(payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    frame(0x1, payload, mask)
}

fn frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut f = vec![0x80 | opcode];
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    if payload.len() < 126 {
        f.push(mask_bit | payload.len() as u8);
    } else {
        f.push(mask_bit | 126);
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    match mask {
        Some(m) => {
            f.extend_from_slice(&m);
            f.extend(payload.iter().enumerate().map(|(i, b)| b ^ m[i % 4]));
        }
        None => f.extend_from_slice(payload),
    }
    f
}

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "eof before http head");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos + 4]).to_string();
            let rest = buf[pos + 4..].to_vec();
            return (head, rest);
        }
    }
}

/// Mock server body: answers the upgrade, then replies to every client text
/// message with three Responses-style events, echoing the message back in
/// the delta. Records the upgrade head it received.
async fn serve_mock_ws<S: AsyncRead + AsyncWrite + Unpin>(
    mut sock: S,
    seen_head: Arc<Mutex<String>>,
) {
    let (head, rest) = read_http_head(&mut sock).await;
    *seen_head.lock().unwrap() = head;
    sock.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
    )
    .await
    .unwrap();
    let mut asm = MessageAssembler::default();
    let mut pending = asm.push(&rest);
    let mut buf = [0u8; 8192];
    loop {
        for msg in pending.drain(..) {
            match msg {
                Message::Text(p) => {
                    let input: Value = serde_json::from_slice(&p).unwrap();
                    let echo = input["input"][0]["content"].as_str().unwrap_or("");
                    let events = [
                        r#"{"type":"response.created","response":{"id":"resp_1"}}"#.to_string(),
                        format!(
                            r#"{{"type":"response.output_text.delta","delta":"echo:{echo}"}}"#
                        ),
                        r#"{"type":"response.completed","response":{"id":"resp_1","status":"completed"}}"#.to_string(),
                    ];
                    for ev in events {
                        sock.write_all(&text_frame(ev.as_bytes(), None))
                            .await
                            .unwrap();
                    }
                }
                Message::Close(_) => {
                    let _ = sock.write_all(&frame(0x8, &[0x03, 0xe8], None)).await;
                    let _ = sock.shutdown().await;
                    return;
                }
                _ => {}
            }
        }
        let n = match sock.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        pending = asm.push(&buf[..n]);
    }
}

async fn spawn_mock_ws_upstream(seen_head: Arc<Mutex<String>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        serve_mock_ws(sock, seen_head).await;
    });
    port
}

/// Same mock behind TLS, with a leaf cert for 127.0.0.1 signed by the snoop
/// CA (the proxy's upstream client accepts it; the relay must also
/// terminate the client-side TLS it MITMs).
async fn spawn_mock_ws_upstream_tls(seen_head: Arc<Mutex<String>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (ca_crt, ca_key) = ensure_ca_cert_and_key().unwrap();
        let config = create_leaf_server_config("127.0.0.1", &ca_crt, &ca_key).unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(config)
            .accept(sock)
            .await
            .unwrap();
        serve_mock_ws(tls, seen_head).await;
    });
    port
}

async fn read_messages<S: AsyncRead + Unpin>(
    stream: &mut S,
    asm: &mut MessageAssembler,
    want: usize,
) -> Vec<Message> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    while out.len() < want {
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("timed out waiting for server frames")
            .unwrap();
        assert!(n > 0, "eof while waiting for server frames");
        out.extend(asm.push(&buf[..n]));
    }
    out
}

async fn wait_for_capture_lines(dir: &Path, expected: usize) -> Vec<Value> {
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
    loop {
        let mut lines = Vec::new();
        for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
            let name = entry.file_name().to_string_lossy().to_string();
            if entry.file_type().is_file()
                && name.starts_with("capture_")
                && name.ends_with(".jsonl")
            {
                let content = fs::read_to_string(entry.path()).unwrap_or_default();
                lines.extend(
                    content
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .map(|l| serde_json::from_str::<Value>(l).unwrap()),
                );
            }
        }
        if lines.len() >= expected || tokio::time::Instant::now() >= deadline {
            return lines;
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn websocket_session_relays_frames_and_captures_one_record_per_client_message() {
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("ws_log");
    let (primary_listener, proxy_port) = bind_primary_listener();
    let server = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary_listener,
            log_dir.to_str().unwrap(),
            CaptureSpec::full(),
            0,
        )
        .unwrap(),
    );
    let (primary_listener, pool_listeners) = server.bind().await.unwrap();
    let server_run = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let _ = server_run
            .run_with_listeners(primary_listener, pool_listeners)
            .await;
    });

    let seen_head = Arc::new(Mutex::new(String::new()));
    let mock_port = spawn_mock_ws_upstream(Arc::clone(&seen_head)).await;

    // --- upgrade through the proxy ---
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let upgrade = format!(
        "GET /http://127.0.0.1:{mock_port}/v1/responses HTTP/1.1\r\n\
         Host: 127.0.0.1:{proxy_port}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\
         User-Agent: codex_cli_rs/0.154.0\r\n\
         Authorization: Bearer sk-test-secret-token\r\n\
         \r\n"
    );
    client.write_all(upgrade.as_bytes()).await.unwrap();
    let (head, rest) = read_http_head(&mut client).await;
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "expected 101 from proxy, got:\n{head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="),
        "upstream accept header must be mirrored:\n{head}"
    );
    assert!(
        rest.is_empty(),
        "no frames expected before the client speaks"
    );

    // --- two turns ---
    let mut asm = MessageAssembler::default();
    let turn1 = br#"{"type":"response.create","model":"gpt-5.6-sol","stream":true,"input":[{"role":"user","content":"ping 1"}]}"#;
    client
        .write_all(&text_frame(turn1, Some([0x11, 0x22, 0x33, 0x44])))
        .await
        .unwrap();
    let msgs = read_messages(&mut client, &mut asm, 3).await;
    assert_eq!(msgs.len(), 3);
    assert_eq!(
        msgs[1],
        Message::Text(br#"{"type":"response.output_text.delta","delta":"echo:ping 1"}"#.to_vec())
    );

    let turn2 = br#"{"type":"response.create","model":"gpt-5.6-sol","input":[{"role":"user","content":"ping 2"}]}"#;
    client
        .write_all(&text_frame(turn2, Some([0xaa, 0xbb, 0xcc, 0xdd])))
        .await
        .unwrap();
    let msgs = read_messages(&mut client, &mut asm, 3).await;
    assert_eq!(
        msgs[1],
        Message::Text(br#"{"type":"response.output_text.delta","delta":"echo:ping 2"}"#.to_vec())
    );

    // --- close ---
    client
        .write_all(&frame(0x8, &[0x03, 0xe8], Some([1, 2, 3, 4])))
        .await
        .unwrap();
    let msgs = read_messages(&mut client, &mut asm, 1).await;
    assert_eq!(msgs[0], Message::Close(vec![0x03, 0xe8]));

    // --- forwarded upgrade hygiene ---
    let forwarded = seen_head.lock().unwrap().to_ascii_lowercase();
    assert!(
        forwarded.starts_with("get /v1/responses http/1.1\r\n"),
        "{forwarded}"
    );
    assert!(forwarded.contains("upgrade: websocket"), "{forwarded}");
    assert!(
        forwarded.contains("sec-websocket-key: dghlihnhbxbszsbub25jzq=="),
        "{forwarded}"
    );
    assert!(
        forwarded.contains("authorization: bearer sk-test-secret-token"),
        "{forwarded}"
    );
    assert!(
        !forwarded.contains("sec-websocket-extensions"),
        "compression offer must be stripped so frames stay plaintext:\n{forwarded}"
    );
    assert!(
        forwarded.contains(&format!("host: 127.0.0.1:{mock_port}")),
        "host must be rewritten to upstream:\n{forwarded}"
    );

    // --- capture shape ---
    let records = wait_for_capture_lines(&log_dir, 3).await;
    assert_eq!(records.len(), 3, "handshake + 2 turns, got {records:#?}");

    let handshake = &records[0];
    assert_eq!(handshake["request"]["method"], "GET");
    assert_eq!(handshake["response"]["status"], 101);
    assert_eq!(
        handshake["request"]["target_url"],
        format!("ws://127.0.0.1:{mock_port}/v1/responses")
    );
    let flags = handshake["transport_flags"].as_array().unwrap();
    assert!(
        flags.contains(&Value::from("websocket-upgrade")),
        "{flags:?}"
    );
    assert!(
        flags.contains(&Value::from("ws-extensions-stripped")),
        "{flags:?}"
    );

    for (i, turn) in records[1..].iter().enumerate() {
        assert_eq!(turn["request"]["method"], "WS", "turn {i}");
        assert_eq!(turn["request"]["model"], "gpt-5.6-sol", "turn {i}");
        assert_eq!(turn["request"]["harness"], "codex", "turn {i}");
        assert_eq!(turn["response"]["status"], 101, "turn {i}");
        assert_eq!(turn["response"]["sse_events_count"], 3, "turn {i}");
        assert_eq!(
            turn["response"]["sse_event_counts"]["response.completed"], 1,
            "turn {i}"
        );
        assert_eq!(
            turn["transport_flags"],
            serde_json::json!(["websocket", "reframed-by-snoop"]),
            "turn {i}"
        );
        let auth = turn["request"]["headers"]["authorization"]
            .as_str()
            .unwrap();
        assert!(
            auth.starts_with("Bearer <len="),
            "secret must be redacted: {auth}"
        );
        assert!(
            turn["request"]["headers"]["sec-websocket-key"].is_string(),
            "session correlator must survive on every turn"
        );
        assert!(!turn["exchange_id"].as_str().unwrap().is_empty());
        assert_eq!(
            turn["response"]["carving"]["root"]["kind"]["events"], 3,
            "turn {i}"
        );
        assert!(
            turn["response"]["timing_ref"].is_object(),
            "timing sidecar must be written under the full spec: {turn:#?}"
        );
    }
    // Stream intent is read from the payload like any HTTP request.
    assert_eq!(records[1]["request"]["known_params"]["stream"], true);

    server_task.abort();
}

/// The path Codex actually takes: CONNECT → snoop terminates TLS with its
/// CA → the upgrade arrives inside the decrypted stream → relay to a TLS
/// upstream. Verifies detection in `serve_http_stream`, not just the plain
/// `/http://…` form.
#[tokio::test]
async fn websocket_upgrade_inside_mitm_tls_tunnel_is_relayed_and_captured() {
    let (ca_crt_pem, _) = ensure_ca_cert_and_key().unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("ws_tls_log");
    let (primary_listener, proxy_port) = bind_primary_listener();
    let server = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary_listener,
            log_dir.to_str().unwrap(),
            CaptureSpec::full(),
            0,
        )
        .unwrap(),
    );
    let (primary_listener, pool_listeners) = server.bind().await.unwrap();
    let server_run = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let _ = server_run
            .run_with_listeners(primary_listener, pool_listeners)
            .await;
    });

    let seen_head = Arc::new(Mutex::new(String::new()));
    let mock_port = spawn_mock_ws_upstream_tls(Arc::clone(&seen_head)).await;

    // CONNECT to a capture host (127.0.0.1 is registered via ollama), so
    // snoop MITMs instead of blind-tunneling.
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    tcp.write_all(
        format!("CONNECT 127.0.0.1:{mock_port} HTTP/1.1\r\nHost: 127.0.0.1:{mock_port}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let (connect_head, rest) = read_http_head(&mut tcp).await;
    assert!(
        connect_head.contains("200 Connection Established"),
        "{connect_head}"
    );
    assert!(rest.is_empty());

    let mut roots = RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(ca_crt_pem.as_bytes())) {
        roots.add(cert.unwrap()).unwrap();
    }
    let connector = TlsConnector::from(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let mut tls = connector
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .expect("client must accept snoop's leaf cert");

    let upgrade = format!(
        "GET /backend-api/codex/responses HTTP/1.1\r\n\
         Host: 127.0.0.1:{mock_port}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         User-Agent: codex_cli_rs/0.154.0\r\n\
         \r\n"
    );
    tls.write_all(upgrade.as_bytes()).await.unwrap();
    let (head, rest) = read_http_head(&mut tls).await;
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "{head}"
    );
    assert!(rest.is_empty());

    let mut asm = MessageAssembler::default();
    let turn = br#"{"type":"response.create","model":"gpt-5.6-sol","input":[{"role":"user","content":"tls ping"}]}"#;
    tls.write_all(&text_frame(turn, Some([9, 8, 7, 6])))
        .await
        .unwrap();
    let msgs = read_messages(&mut tls, &mut asm, 3).await;
    assert_eq!(
        msgs[1],
        Message::Text(br#"{"type":"response.output_text.delta","delta":"echo:tls ping"}"#.to_vec())
    );
    tls.write_all(&frame(0x8, &[0x03, 0xe8], Some([1, 2, 3, 4])))
        .await
        .unwrap();
    let msgs = read_messages(&mut tls, &mut asm, 1).await;
    assert_eq!(msgs[0], Message::Close(vec![0x03, 0xe8]));

    let forwarded = seen_head.lock().unwrap().to_ascii_lowercase();
    assert!(
        forwarded.starts_with("get /backend-api/codex/responses http/1.1\r\n"),
        "{forwarded}"
    );
    assert!(forwarded.contains("upgrade: websocket"), "{forwarded}");

    let records = wait_for_capture_lines(&log_dir, 2).await;
    assert_eq!(records.len(), 2, "handshake + 1 turn, got {records:#?}");
    assert_eq!(records[0]["response"]["status"], 101);
    assert_eq!(
        records[0]["request"]["target_url"],
        format!("wss://127.0.0.1:{mock_port}/backend-api/codex/responses")
    );
    assert_eq!(records[1]["request"]["method"], "WS");
    assert_eq!(records[1]["request"]["model"], "gpt-5.6-sol");
    assert_eq!(
        records[1]["request"]["path"],
        "/backend-api/codex/responses"
    );
    assert_eq!(records[1]["response"]["sse_events_count"], 3);

    server_task.abort();
}
