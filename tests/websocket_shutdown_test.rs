//! Stopping the daemon must not lose the last WebSocket turn.
//!
//! Regression: a WS turn record is written when the next client message
//! arrives or the socket ends. `snoop stop` (SIGTERM) ended the process with the
//! session still open, so the final turn of every live session was never written.

use snoop::websocket::{Message, MessageAssembler};
#[path = "support/port.rs"]
mod port;
use std::path::Path;
use std::process::Command;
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

fn snoop(home: &Path, port: u16, logs: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(args)
        .env("HOME", home)
        .env("SNOOP_PORT", port.to_string())
        .env("LOG_DIR", logs)
        .output()
        .unwrap()
}

fn ws_records(logs: &Path) -> Vec<serde_json::Value> {
    walkdir::WalkDir::new(logs)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| {
            e.path().extension().is_some_and(|x| x == "jsonl")
                && e.file_name().to_string_lossy().starts_with("capture_")
        })
        .flat_map(|e| {
            std::fs::read_to_string(e.path())
                .unwrap()
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .collect::<Vec<_>>()
        })
        .filter(|r| r["request"]["method"] == "WS")
        .collect()
}

#[tokio::test]
async fn stopping_the_daemon_writes_the_open_turn_of_a_live_session() {
    let home = tempfile::tempdir().unwrap();
    let logs = home.path().join("logs");
    let (port, _reservation) = port::reserve();
    assert!(snoop(home.path(), port, &logs, &["start"]).status.success());

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await.unwrap();
        head(&mut socket).await;
        socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
        message(&mut socket).await;
        socket
            .write_all(&frame(
                br#"{"type":"response.completed","response":{"id":"r1"}}"#,
                false,
            ))
            .await
            .unwrap();
        // Hold the session open, as a client between turns does.
        let mut rest = Vec::new();
        let _ = socket.read_to_end(&mut rest).await;
    });

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(format!("GET /http://127.0.0.1:{upstream_port}/v1/responses HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Snoop-Channel: fixture\r\n\r\n").as_bytes()).await.unwrap();
    head(&mut client).await;
    client
        .write_all(&frame(br#"{"type":"response.create"}"#, true))
        .await
        .unwrap();
    message(&mut client).await;
    assert!(
        ws_records(&logs).is_empty(),
        "the turn is still open before the stop"
    );

    let stop = tokio::task::spawn_blocking({
        let (home, logs) = (home.path().to_path_buf(), logs.clone());
        move || snoop(&home, port, &logs, &["stop"])
    });
    let out = tokio::time::timeout(Duration::from_secs(15), stop)
        .await
        .unwrap()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let records = ws_records(&logs);
    assert_eq!(records.len(), 1, "the open turn is written on shutdown");
    let flags: Vec<&str> = records[0]["transport_flags"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f.as_str())
        .collect();
    assert!(flags.contains(&"websocket-daemon-shutdown"), "{flags:?}");
    assert!(
        flags.contains(&"stream-truncated-by-capture-stop"),
        "{flags:?}"
    );
    assert_eq!(records[0]["response"]["sse_events_count"], 1);

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
}
