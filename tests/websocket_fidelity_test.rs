//! Fidelity checks at the proxy and persisted-artifact boundaries.
use serde_json::Value;
use snoop::capture_spec::CaptureSpec;
use snoop::proxy::ProxyServer;
use snoop::websocket::{Message, MessageAssembler};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn frame(opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mut bytes = vec![0x80 | opcode];
    let bit = if masked { 0x80 } else { 0 };
    if payload.len() < 126 {
        bytes.push(bit | payload.len() as u8);
    } else {
        bytes.push(bit | 126);
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    // A zero mask keeps test payload bytes directly inspectable.
    if masked {
        bytes.extend_from_slice(&[0; 4]);
    }
    bytes.extend_from_slice(payload);
    bytes
}

async fn head(sock: &mut TcpStream) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(sock.read_u8().await.unwrap());
    }
}

async fn session(spec: CaptureSpec, messages: &[(u8, Vec<u8>)]) -> (tempfile::TempDir, Vec<Value>) {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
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
    tokio::spawn(proxy.run_with_listeners(listener, pool));
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let echo = tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        head(&mut sock).await;
        sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
        let mut assembler = MessageAssembler::default();
        let mut buf = [0; 4096];
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            for message in assembler.push(&buf[..n]) {
                let (opcode, payload) = match message {
                    Message::Text(p) => (1, p),
                    Message::Binary(p) => (2, p),
                    Message::Close(p) => (8, p),
                    Message::Ping(p) => (9, p),
                    Message::Pong(p) => (10, p),
                };
                sock.write_all(&frame(opcode, &payload, false))
                    .await
                    .unwrap();
                if opcode == 8 {
                    sock.shutdown().await.unwrap();
                    return;
                }
            }
        }
    });
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(format!("GET /http://127.0.0.1:{upstream_port}/generic HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Snoop-Channel: fidelity-test\r\n\r\n").as_bytes()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), head(&mut client))
        .await
        .unwrap();
    for (index, (opcode, payload)) in messages
        .iter()
        .chain(std::iter::once(&(8, vec![3, 232])))
        .enumerate()
    {
        client
            .write_all(&frame(*opcode, payload, true))
            .await
            .unwrap();
        let expected = frame(*opcode, payload, false);
        let mut received = vec![0; expected.len()];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, expected, "wire payload changed");
        if spec.ws_raw {
            // Journal entries must be visible while the connection remains
            // open, not only when the derived turn eventually closes.
            let journals: Vec<_> = std::fs::read_dir(dir.path().join("sidecars"))
                .unwrap()
                .map(Result::unwrap)
                .filter(|e| e.file_name().to_string_lossy().ends_with(".ws.jsonl"))
                .collect();
            assert_eq!(journals.len(), 1);
            let content = std::fs::read_to_string(journals[0].path()).unwrap();
            let count = content.lines().count();
            let expected = 2 * (index + 1);
            assert!(count == expected || (*opcode == 8 && count == expected + 1));
        }
    }
    echo.await.unwrap();
    let mut eof = Vec::new();
    // TLS is not used here; wait for the relay's final capture write and shutdown.
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut eof))
        .await
        .unwrap()
        .unwrap();
    let records = walkdir::WalkDir::new(dir.path())
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name().to_string_lossy().starts_with("capture_")
                && e.path().extension().is_some_and(|x| x == "jsonl")
        })
        .flat_map(|e| {
            std::fs::read_to_string(e.path())
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str::<Value>(l).unwrap())
                .collect::<Vec<_>>()
        })
        .collect();
    (dir, records)
}

#[tokio::test]
async fn unicode_response_preview_does_not_destroy_the_capture() {
    // SSE prefix is six bytes: byte 1000 lies inside the four-byte character.
    let payload = format!("{}💡tail", "a".repeat(993)).into_bytes();
    let (dir, records) = session(CaptureSpec::full(), &[(1, payload.clone())]).await;
    assert_eq!(
        records.len(),
        2,
        "handshake and completed message must persist"
    );
    let body = std::fs::read(records[1]["response"]["body_ref"]["path"].as_str().unwrap()).unwrap();
    assert_eq!(body, [b"data: ".as_slice(), &payload, b"\n\n"].concat());
    assert!(dir.path().exists());
}

#[tokio::test]
async fn default_profile_writes_the_journal_and_reduced_presets_do_not() {
    for spec in [CaptureSpec::default(), CaptureSpec::full()] {
        assert!(spec.ws_raw && spec.http_raw);
        let (dir, _) = session(spec, &[(1, br#"{"token":"fixture-secret"}"#.to_vec())]).await;
        let journals = walkdir::WalkDir::new(dir.path())
            .into_iter()
            .map(Result::unwrap)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".ws.jsonl"))
            .count();
        assert_eq!(journals, 1, "the normal profile must journal raw messages");
    }
    for spec in [
        CaptureSpec::redacted(),
        CaptureSpec::shape(),
        CaptureSpec::minimal(),
    ] {
        assert!(!spec.ws_raw);
        let (dir, records) = session(spec, &[(1, br#"{"token":"fixture-secret"}"#.to_vec())]).await;
        for entry in walkdir::WalkDir::new(dir.path())
            .into_iter()
            .map(Result::unwrap)
        {
            let name = entry.file_name().to_string_lossy();
            assert!(!name.ends_with(".ws.jsonl") && !name.ends_with(".ws-payload"));
        }
        if spec.body {
            let body: Value = serde_json::from_slice(
                &std::fs::read(records[1]["request"]["body_ref"]["path"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
            assert_ne!(body["token"], "fixture-secret");
        }
    }
}

#[test]
fn raw_opt_in_round_trips_without_changing_legacy_configuration() {
    for input in [
        "ws-raw",
        "full,ws-raw",
        "shape,ws-raw",
        "minimal,ws-raw",
        "transport,ws-raw",
    ] {
        let spec: CaptureSpec = input.parse().unwrap();
        assert!(spec.ws_raw);
        assert_eq!(spec.to_string().parse::<CaptureSpec>().unwrap(), spec);
        assert_eq!(
            serde_json::from_value::<CaptureSpec>(serde_json::to_value(spec).unwrap()).unwrap(),
            spec
        );
    }
    let mut legacy = serde_json::to_value(CaptureSpec::redacted()).unwrap();
    legacy.as_object_mut().unwrap().remove("ws_raw");
    legacy.as_object_mut().unwrap().remove("http_raw");
    assert_eq!(
        serde_json::from_value::<CaptureSpec>(legacy).unwrap(),
        CaptureSpec::redacted()
    );
}

#[tokio::test]
async fn raw_capture_preserves_bytes_opcode_direction_and_session_sequence() {
    let messages = vec![
        (2, vec![0xff, 0, 0xfe, 13, 10]),
        (1, b"same".to_vec()),
        (2, b"same".to_vec()),
        (
            1,
            b" {\"token\":\"fixture-secret\", \"x\":1, \"x\":2}\r\n".to_vec(),
        ),
        (9, b"ping".to_vec()),
        (10, b"pong".to_vec()),
    ];
    let spec: CaptureSpec = "full,ws-raw".parse().expect("explicit raw opt-in");
    let (dir, records) = session(spec, &messages).await;
    let session_id = records[0]["exchange_id"].as_str().unwrap();
    let journal = dir
        .path()
        .join("sidecars")
        .join(format!("{session_id}.ws.jsonl"));
    let entries: Vec<Value> = std::fs::read_to_string(&journal)
        .expect("raw journal")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        entries.len(),
        15,
        "six messages plus close in both directions, then session end"
    );
    assert_eq!(entries[14]["reason"], "close-handshake");
    for (i, (opcode, payload)) in messages
        .iter()
        .chain(std::iter::once(&(8, vec![3, 232])))
        .enumerate()
    {
        for (offset, direction) in [(0, "client"), (1, "server")] {
            let entry = &entries[i * 2 + offset];
            assert_eq!(entry["schema_version"], "snoop.ws-message.v1");
            assert_eq!(entry["session_id"], session_id);
            assert_eq!(entry["sequence"], i * 2 + offset);
            assert_eq!(entry["direction"], direction);
            assert_eq!(entry["opcode"], *opcode);
            assert!(entry["offset_us"].is_u64());
            assert!(entry["timestamp"].is_string());
            let raw = std::fs::read(entry["payload"]["path"].as_str().unwrap()).unwrap();
            assert_eq!(&raw, payload);
            assert_eq!(entry["payload"]["digest"]["len"], payload.len());
        }
    }
    assert!(
        records[0]["transport_flags"]
            .as_array()
            .unwrap()
            .contains(&Value::from("websocket-raw"))
    );
    for adjacent in entries.windows(2) {
        assert!(
            adjacent[0]["offset_us"].as_u64().unwrap()
                <= adjacent[1]["offset_us"].as_u64().unwrap()
        );
    }
    let derived: Value = serde_json::from_slice(
        &std::fs::read(records[4]["request"]["body_ref"]["path"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_ne!(
        derived["token"], "fixture-secret",
        "raw opt-in must not disable derived-view redaction"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(journal).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
