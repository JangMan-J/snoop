//! Raw interleaved WS messages must not become asserted request/response pairs.
use serde_json::Value;
use snoop::capture_spec::CaptureSpec;
use snoop::contract_export::{EvidenceClass, ExportOptions, export_capture_with};
use snoop::proxy::ProxyServer;
use snoop::websocket::{Message, MessageAssembler};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn frame(opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    assert!(payload.len() < 126);
    let mut b = vec![
        0x80 | opcode,
        payload.len() as u8 | if masked { 0x80 } else { 0 },
    ];
    if masked {
        b.extend_from_slice(&[0; 4]);
    }
    b.extend_from_slice(payload);
    b
}

async fn head(socket: &mut TcpStream) {
    let mut b = Vec::new();
    while !b.ends_with(b"\r\n\r\n") {
        b.push(socket.read_u8().await.unwrap());
    }
}

async fn receive(socket: &mut TcpStream, assembler: &mut MessageAssembler, count: usize) {
    let mut seen = 0;
    let mut b = [0; 4096];
    while seen < count {
        let n = socket.read(&mut b).await.unwrap();
        assert_ne!(n, 0);
        seen += assembler
            .push(&b[..n])
            .iter()
            .filter(|m| matches!(m, Message::Text(_)))
            .count();
    }
    assert_eq!(seen, count);
}

#[tokio::test]
async fn overlapping_turns_retain_raw_messages_without_exporting_false_pairs() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for partial_first_response in [false, true] {
            check_overlap(partial_first_response, false).await;
        }
    })
    .await
    .expect("bounded overlap fixture");
}

#[tokio::test]
async fn unsolicited_terminal_is_not_exported_as_a_client_request() {
    tokio::time::timeout(Duration::from_secs(10), check_overlap(false, true))
        .await
        .expect("bounded unsolicited fixture");
}

async fn check_overlap(partial_first_response: bool, unsolicited: bool) {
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
    let task = tokio::spawn(proxy.run_with_listeners(listener, pool));
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = upstream.local_addr().unwrap().port();
    let mut events: Vec<Vec<u8>> = [
        ("response.created", "A"),
        ("response.created", "B"),
        ("response.output_text.delta", "A"),
        ("response.output_text.delta", "B"),
        ("response.output_text.delta", "A"),
        ("response.completed", "B"),
        ("response.output_text.delta", "A"),
        ("response.completed", "A"),
    ]
    .iter()
    .enumerate()
    .map(|(i, (kind, lane))| {
        format!(r#"{{"type":"{kind}","stream_id":"{lane}","sequence_number":{i}}}"#).into_bytes()
    })
    .collect();
    if unsolicited {
        events = vec![events.pop().unwrap()];
    }
    let sent = events.clone();
    let server = tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await.unwrap();
        head(&mut socket).await;
        socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
        let mut assembler = MessageAssembler::default();
        if partial_first_response {
            receive(&mut socket, &mut assembler, 1).await;
            socket.write_all(&frame(1, &sent[0], false)).await.unwrap();
            receive(&mut socket, &mut assembler, 1).await;
        } else if !unsolicited {
            receive(&mut socket, &mut assembler, 2).await;
        }
        for payload in &sent[usize::from(partial_first_response)..] {
            socket.write_all(&frame(1, payload, false)).await.unwrap();
        }
        let mut b = [0; 4096];
        loop {
            let n = socket.read(&mut b).await.unwrap();
            assert_ne!(n, 0);
            for m in assembler.push(&b[..n]) {
                if let Message::Close(p) = m {
                    socket.write_all(&frame(8, &p, false)).await.unwrap();
                    return;
                }
            }
        }
    });
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(format!("GET /http://127.0.0.1:{up_port}/v1/responses HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Snoop-Channel: fixture\r\n\r\n").as_bytes()).await.unwrap();
    head(&mut client).await;
    let mut assembler = MessageAssembler::default();
    if !unsolicited {
        client
            .write_all(&frame(
                1,
                br#"{"type":"response.create","stream_id":"A"}"#,
                true,
            ))
            .await
            .unwrap();
        if partial_first_response {
            receive(&mut client, &mut assembler, 1).await;
        }
        client
            .write_all(&frame(
                1,
                br#"{"type":"response.create","stream_id":"B"}"#,
                true,
            ))
            .await
            .unwrap();
    }
    receive(
        &mut client,
        &mut assembler,
        events.len() - usize::from(partial_first_response),
    )
    .await;
    client.write_all(&frame(8, &[3, 232], true)).await.unwrap();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await.unwrap();
    server.await.unwrap();
    let capture = loop {
        let p = walkdir::WalkDir::new(dir.path())
            .into_iter()
            .filter_map(Result::ok)
            .find(|e| {
                e.path().extension().is_some_and(|x| x == "jsonl")
                    && e.file_name().to_string_lossy().starts_with("capture_")
                    && std::fs::read_to_string(e.path()).unwrap().lines().count()
                        == if unsolicited { 2 } else { 3 }
            });
        if let Some(p) = p {
            break p.path().to_path_buf();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    task.abort();
    let _ = task.await;
    let export = dir.path().join("export/export.ndjson");
    let summary = export_capture_with(
        &capture,
        &export,
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap();
    let rows: Vec<Value> = std::fs::read_to_string(&export)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let handshake = rows
        .iter()
        .find(|r| r["kind"] == "exchange" && r["transport"] == "ws")
        .unwrap();
    assert_eq!(
        rows.iter()
            .filter(|r| r["kind"] == "exchange" && r["transport"] == "ws-turn")
            .count(),
        0,
        "overlapping positional groups must not assert request/response pairs"
    );
    assert_eq!(handshake["ws_turn_attribution"], "ambiguous");
    assert_eq!(
        summary
            .skipped
            .iter()
            .filter(|s| s.contains("ambiguous WS turn attribution"))
            .count(),
        if unsolicited { 1 } else { 2 }
    );
    let messages: Vec<_> = rows.iter().filter(|r| r["kind"] == "ws_message").collect();
    assert_eq!(
        messages.len(),
        if unsolicited { 3 } else { 12 },
        "all requests, responses and both close frames"
    );
    let raw_server: Vec<_> = messages
        .iter()
        .filter(|r| r["direction"] == "server" && r["opcode"] == 1)
        .collect();
    assert_eq!(raw_server.len(), events.len());
    for (row, expected) in raw_server.iter().zip(&events) {
        let artifact = rows
            .iter()
            .find(|r| r["kind"] == "artifact" && r["artifact_id"] == row["raw_artifact_id"])
            .unwrap();
        assert_eq!(
            &std::fs::read(
                export
                    .parent()
                    .unwrap()
                    .join(artifact["path"].as_str().unwrap())
            )
            .unwrap(),
            expected
        );
    }
}
