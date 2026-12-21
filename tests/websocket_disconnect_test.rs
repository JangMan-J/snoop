//! Local wire regressions for disconnect-side attribution, independent of terminals.
use serde_json::Value;
use snoop::capture_spec::CaptureSpec;
use snoop::contract_export::{EvidenceClass, ExportOptions, export_capture_with};
use snoop::proxy::ProxyServer;
use snoop::websocket::{Message, MessageAssembler};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn frame(payload: &[u8], masked: bool) -> Vec<u8> {
    assert!(payload.len() < 126);
    let mut bytes = vec![0x81, payload.len() as u8 | if masked { 0x80 } else { 0 }];
    if masked {
        bytes.extend_from_slice(&[0; 4]);
    }
    bytes.extend_from_slice(payload);
    bytes
}

async fn head(socket: &mut TcpStream) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(socket.read_u8().await.unwrap());
    }
}

async fn message(socket: &mut TcpStream) {
    let mut assembler = MessageAssembler::default();
    let mut buf = [0; 4096];
    loop {
        let n = socket.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        if assembler
            .push(&buf[..n])
            .iter()
            .any(|m| matches!(m, Message::Text(_)))
        {
            return;
        }
    }
}

#[tokio::test]
async fn ws_disconnect_side_is_independent_of_semantic_completion() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for client_aborts in [true, false] {
            for completed in [false, true] {
                check_disconnect(client_aborts, completed).await;
            }
        }
    })
    .await
    .expect("bounded local disconnect cases");
}

async fn check_disconnect(client_aborts: bool, completed: bool) {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut spec = CaptureSpec::full();
    spec.ws_raw = true;
    let proxy = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            listener,
            dir.path().to_str().unwrap(),
            spec,
            0,
        )
        .unwrap(),
    );
    let (listener, pool) = proxy.bind().await.unwrap();
    let proxy_task = tokio::spawn(proxy.run_with_listeners(listener, pool));
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let payload: &[u8] = if completed {
        br#"{"type":"response.completed","response":{"id":"r","status":"completed"}}"#
    } else {
        br#"{"type":"response.output_text.delta","delta":"one"}"#
    };
    let server_task = tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await.unwrap();
        head(&mut socket).await;
        socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
        message(&mut socket).await;
        socket.write_all(&frame(payload, false)).await.unwrap();
        if client_aborts {
            let mut rest = Vec::new();
            socket.read_to_end(&mut rest).await.unwrap();
        }
        // No WS close frame: EOF must retain the side that caused it.
    });
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(format!("GET /http://127.0.0.1:{upstream_port}/v1/responses HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Snoop-Channel: fixture\r\n\r\n").as_bytes()).await.unwrap();
    head(&mut client).await;
    client
        .write_all(&frame(br#"{"type":"response.create"}"#, true))
        .await
        .unwrap();
    message(&mut client).await;
    if !client_aborts {
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
    }
    drop(client);
    server_task.await.unwrap();
    let capture = loop {
        let found = walkdir::WalkDir::new(dir.path())
            .into_iter()
            .filter_map(Result::ok)
            .find(|e| {
                e.path().extension().is_some_and(|x| x == "jsonl")
                    && e.file_name().to_string_lossy().starts_with("capture_")
                    && std::fs::read_to_string(e.path()).unwrap().lines().count() >= 2
            });
        if let Some(found) = found {
            break found.path().to_path_buf();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    proxy_task.abort();
    let _ = proxy_task.await;
    let export = dir.path().join("export/export.ndjson");
    export_capture_with(
        &capture,
        &export,
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap();
    let rows: Vec<Value> = std::fs::read_to_string(export)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let handshake = rows
        .iter()
        .find(|r| r["kind"] == "exchange" && r["transport"] == "ws")
        .unwrap();
    let turn = rows
        .iter()
        .find(|r| r["kind"] == "exchange" && r["transport"] == "ws-turn")
        .unwrap();
    assert_eq!(
        handshake["ws_end"]["reason"],
        if client_aborts {
            "client-eof"
        } else {
            "server-eof"
        }
    );
    assert_eq!(
        turn["terminal"]["semantic"],
        if completed {
            Value::from("response.completed")
        } else {
            Value::Null
        }
    );
    assert_eq!(turn["response_evidence"], "interrupted");
    assert_eq!(
        turn["terminal"]["transport_outcome"],
        if client_aborts {
            "downstream-failure"
        } else if completed {
            // The session EOF is retained above, but this turn completed.
            "clean-eof"
        } else {
            "upstream-failure"
        }
    );
    let artifact = rows
        .iter()
        .find(|r| r["kind"] == "artifact" && r["artifact_id"] == turn["response_artifact_id"])
        .unwrap();
    let bytes = std::fs::read(
        dir.path()
            .join("export")
            .join(artifact["path"].as_str().unwrap()),
    )
    .unwrap();
    assert!(
        bytes.windows(payload.len()).any(|w| w == payload),
        "exact response payload survives"
    );
}
