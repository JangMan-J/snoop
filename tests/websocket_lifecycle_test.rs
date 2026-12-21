//! Public proxy regression tests for session termination and capture bounds.
use serde_json::Value;
use snoop::{capture_spec::CaptureSpec, proxy::ProxyServer};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Session {
    dir: tempfile::TempDir,
    client: TcpStream,
    server: TcpStream,
}

async fn head(sock: &mut TcpStream) {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(sock.read_u8().await.unwrap());
    }
}

impl Session {
    async fn new(spec: &str) -> Self {
        Self::with_leftover(spec, &[]).await
    }

    async fn with_leftover(spec: &str, leftover: &[u8]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = Arc::new(
            ProxyServer::try_new_with_pool_and_listener(
                listener,
                dir.path().to_str().unwrap(),
                spec.parse::<CaptureSpec>().unwrap(),
                0,
            )
            .unwrap(),
        );
        let (listener, pool) = proxy.bind().await.unwrap();
        tokio::spawn(proxy.run_with_listeners(listener, pool));
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = upstream.local_addr().unwrap().port();
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut request = format!("GET /http://127.0.0.1:{target}/generic HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Snoop-Channel: lifecycle-test\r\n\r\n").into_bytes();
        request.extend_from_slice(leftover);
        client.write_all(&request).await.unwrap();
        let (mut server, _) = upstream.accept().await.unwrap();
        head(&mut server).await;
        server.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), head(&mut client))
            .await
            .unwrap();
        Self {
            dir,
            client,
            server,
        }
    }

    fn records(&self) -> Vec<Value> {
        walkdir::WalkDir::new(self.dir.path())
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
                    .map(|line| serde_json::from_str::<Value>(line).unwrap())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn journal(&self) -> Vec<Value> {
        let path = std::fs::read_dir(self.dir.path().join("sidecars"))
            .unwrap()
            .map(Result::unwrap)
            .find(|e| e.file_name().to_string_lossy().ends_with(".ws.jsonl"))
            .unwrap()
            .path();
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

async fn expect_bytes(sock: &mut TcpStream, expected: &[u8]) {
    let mut received = vec![0; expected.len()];
    tokio::time::timeout(Duration::from_secs(3), sock.read_exact(&mut received))
        .await
        .expect("relay stalled")
        .expect("relay lost bytes");
    assert_eq!(received, expected);
}

async fn eof(sock: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(4), sock.read_to_end(&mut bytes))
        .await
        .expect("session did not terminate")
        .unwrap();
    bytes
}

#[tokio::test]
async fn server_close_waits_for_and_relays_the_clients_reply() {
    let mut s = Session::new("full,ws-raw").await;
    let close = [0x88, 2, 3, 232];
    s.server.write_all(&close).await.unwrap();
    expect_bytes(&mut s.client, &close).await;
    let reply = [0x88, 0x82, 0, 0, 0, 0, 3, 232];
    s.client.write_all(&reply).await.unwrap();
    expect_bytes(&mut s.server, &reply).await;
    eof(&mut s.client).await;
    let journal = s.journal();
    assert_eq!(journal.len(), 3);
    assert_eq!(journal[0]["direction"], "server");
    assert_eq!(journal[1]["direction"], "client");
    assert_eq!(journal[2]["schema_version"], "snoop.ws-session-end.v1");
    assert_eq!(journal[2]["reason"], "close-handshake");
    assert_eq!(journal[2]["client_close"], true);
    assert_eq!(journal[2]["server_close"], true);
}

#[tokio::test]
async fn huge_declared_frame_is_rejected_before_waiting_for_its_payload() {
    let mut s = Session::new("full,ws-raw").await;
    let mut header = vec![0x82, 0xff];
    header.extend_from_slice(&(1u64 << 40).to_be_bytes());
    header.extend_from_slice(&[0; 4]);
    s.client.write_all(&header).await.unwrap();
    eof(&mut s.client).await;
    let journal = s.journal();
    assert_eq!(journal.last().unwrap()["reason"], "message-limit");
    assert_eq!(journal[0]["schema_version"], "snoop.ws-incomplete.v1");
    let tail = std::fs::read(journal[0]["frame_tail"]["path"].as_str().unwrap()).unwrap();
    assert_eq!(tail, header);
    let records = s.records();
    let flags = records.last().unwrap()["transport_flags"]
        .as_array()
        .unwrap();
    assert!(flags.contains(&Value::from("stream-truncated-by-capture-limit")));
}

#[tokio::test]
async fn derived_turn_has_an_event_count_bound_even_for_empty_messages() {
    let mut s = Session::new("full").await;
    s.server.write_all(&[0x81, 0].repeat(4097)).await.unwrap();
    eof(&mut s.client).await;
    let records = s.records();
    let last = records.last().unwrap();
    assert_eq!(last["response"]["sse_events_count"], 4096);
    assert!(
        last["transport_flags"]
            .as_array()
            .unwrap()
            .contains(&Value::from("websocket-turn-limit"))
    );
    assert!(
        last["transport_flags"]
            .as_array()
            .unwrap()
            .contains(&Value::from("stream-truncated-by-capture-limit"))
    );
}

#[tokio::test]
async fn unanswered_close_has_a_timeout_not_a_clean_session_end() {
    let mut s = Session::new("full,ws-raw").await;
    let close = [0x88, 2, 3, 232];
    s.server.write_all(&close).await.unwrap();
    expect_bytes(&mut s.client, &close).await;
    eof(&mut s.client).await;
    let journal = s.journal();
    assert_eq!(journal.last().unwrap()["reason"], "close-timeout");
    assert_eq!(journal.last().unwrap()["client_close"], false);
}

#[tokio::test]
async fn close_pipelined_with_the_upgrade_uses_the_same_handshake_path() {
    let client_close = [0x88, 0x82, 0, 0, 0, 0, 3, 232];
    let mut s = Session::with_leftover("full,ws-raw", &client_close).await;
    expect_bytes(&mut s.server, &client_close).await;
    let server_close = [0x88, 2, 3, 232];
    s.server.write_all(&server_close).await.unwrap();
    expect_bytes(&mut s.client, &server_close).await;
    eof(&mut s.client).await;
    assert_eq!(s.journal().last().unwrap()["reason"], "close-handshake");
}

#[tokio::test]
async fn abrupt_server_eof_retains_the_open_turn_and_marks_it_truncated() {
    let mut s = Session::new("full,ws-raw").await;
    let request = [0x81, 0x81, 0, 0, 0, 0, b'x'];
    s.client.write_all(&request).await.unwrap();
    expect_bytes(&mut s.server, &request).await;
    let response = [0x81, 1, b'y'];
    s.server.write_all(&response).await.unwrap();
    expect_bytes(&mut s.client, &response).await;
    s.server.shutdown().await.unwrap();
    eof(&mut s.client).await;
    assert_eq!(s.journal().last().unwrap()["reason"], "server-eof");
    let records = s.records();
    let last = records.last().unwrap();
    assert_eq!(last["response"]["sse_events_count"], 1);
    let body = std::fs::read(last["response"]["body_ref"]["path"].as_str().unwrap()).unwrap();
    assert_eq!(body, b"data: y\n\n");
    assert!(
        last["transport_flags"]
            .as_array()
            .unwrap()
            .contains(&Value::from("stream-truncated-by-transport-error"))
    );
}

#[tokio::test]
async fn raw_storage_failure_still_finalizes_the_session_and_derived_record() {
    let mut s = Session::new("full,ws-raw").await;
    let sidecars = s.dir.path().join("sidecars");
    let preserved = s.dir.path().join("preserved-sidecars");
    // Keep the open journal handle valid but make new payload writes fail.
    std::fs::rename(&sidecars, &preserved).unwrap();
    std::fs::write(&sidecars, b"not a directory").unwrap();
    s.client
        .write_all(&[0x81, 0x81, 0, 0, 0, 0, b'x'])
        .await
        .unwrap();
    eof(&mut s.client).await;
    let records = s.records();
    assert!(
        records.last().unwrap()["transport_flags"]
            .as_array()
            .unwrap()
            .contains(&Value::from("websocket-journal-error"))
    );
    let journal_path = std::fs::read_dir(preserved)
        .unwrap()
        .map(Result::unwrap)
        .find(|e| e.file_name().to_string_lossy().ends_with(".ws.jsonl"))
        .unwrap()
        .path();
    let entry: Value =
        serde_json::from_str(std::fs::read_to_string(journal_path).unwrap().trim()).unwrap();
    assert_eq!(entry["reason"], "journal-error");
}

#[tokio::test]
async fn fragmented_message_limit_counts_the_already_assembled_prefix() {
    let mut s = Session::new("full,ws-raw").await;
    let size = 9 * 1024 * 1024;
    let mut fragment = vec![0x02, 0xff]; // binary, FIN=false, client mask
    fragment.extend_from_slice(&(size as u64).to_be_bytes());
    fragment.extend_from_slice(&[0; 4]);
    fragment.resize(fragment.len() + size, b'x');
    let (sent, ()) = tokio::join!(
        s.client.write_all(&fragment),
        expect_bytes(&mut s.server, &fragment)
    );
    sent.unwrap();
    let mut continuation = vec![0x80, 0xff];
    continuation.extend_from_slice(&(size as u64).to_be_bytes());
    continuation.extend_from_slice(&[0; 4]);
    s.client.write_all(&continuation).await.unwrap();
    eof(&mut s.client).await;
    let journal = s.journal();
    assert_eq!(journal.last().unwrap()["reason"], "message-limit");
    assert_eq!(journal[0]["payload_prefix"]["digest"]["len"], size);
    let tail = std::fs::read(journal[0]["frame_tail"]["path"].as_str().unwrap()).unwrap();
    assert_eq!(tail, continuation);
}

#[tokio::test]
async fn derived_turn_has_a_byte_bound_before_the_event_count_bound() {
    let mut s = Session::new("shape").await;
    let size = 1024 * 1024;
    let mut message = vec![0x81, 127];
    message.extend_from_slice(&(size as u64).to_be_bytes());
    message.resize(message.len() + size, b'a');
    let ((), _) = tokio::join!(
        async {
            for _ in 0..40 {
                if s.server.write_all(&message).await.is_err() {
                    break;
                }
            }
        },
        eof(&mut s.client)
    );
    let records = s.records();
    let last = records.last().unwrap();
    assert_eq!(last["response"]["sse_events_count"], 31);
    assert_eq!(last["response"]["bytes_len"], 31 * (size + 8));
    assert!(
        last["transport_flags"]
            .as_array()
            .unwrap()
            .contains(&Value::from("websocket-turn-limit"))
    );
}

#[tokio::test]
async fn interrupted_fragments_preserve_decoded_prefix_and_exact_frame_tail() {
    for from_client in [true, false] {
        let mut s = Session::new("full,ws-raw").await;
        let first = if from_client {
            vec![0x02, 0x83, 1, 2, 3, 4, b'a' ^ 1, b'b' ^ 2, b'c' ^ 3]
        } else {
            vec![0x02, 3, b'a', b'b', b'c']
        };
        // Final continuation declares five bytes but only two arrive.
        let tail = if from_client {
            vec![0x80, 0x85, 1, 2, 3, 4, 0xff ^ 1, 2]
        } else {
            vec![0x80, 5, 0xff, 0]
        };
        let wire = [first, tail.clone()].concat();
        if from_client {
            s.client.write_all(&wire).await.unwrap();
            expect_bytes(&mut s.server, &wire).await;
            s.client.shutdown().await.unwrap();
        } else {
            s.server.write_all(&wire).await.unwrap();
            expect_bytes(&mut s.client, &wire).await;
            s.server.shutdown().await.unwrap();
        }
        eof(&mut s.client).await;
        eof(&mut s.server).await;
        let journal = s.journal();
        assert_eq!(journal.len(), 2, "incomplete evidence and terminal status");
        let incomplete = &journal[0];
        assert_eq!(incomplete["schema_version"], "snoop.ws-incomplete.v1");
        assert_eq!(
            incomplete["direction"],
            if from_client { "client" } else { "server" }
        );
        assert_eq!(incomplete["opcode"], 2);
        let prefix = std::fs::read(incomplete["payload_prefix"]["path"].as_str().unwrap()).unwrap();
        let observed_tail =
            std::fs::read(incomplete["frame_tail"]["path"].as_str().unwrap()).unwrap();
        assert_eq!(prefix, b"abc");
        assert_eq!(observed_tail, tail);

        // Exercise the exporter on real interrupted frame evidence, not a
        // hand-written interchange row. Both payload pieces must survive.
        let capture = walkdir::WalkDir::new(s.dir.path())
            .into_iter()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry.file_name().to_string_lossy().starts_with("capture_")
                    && entry.path().extension().is_some_and(|ext| ext == "jsonl")
            })
            .max_by_key(|entry| entry.metadata().map(|metadata| metadata.len()).unwrap_or(0))
            .unwrap();
        let out = s.dir.path().join("export/export.ndjson");
        snoop::contract_export::export_capture(capture.path(), &out).unwrap();
        let rows: Vec<Value> = std::fs::read_to_string(&out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let message = rows.iter().find(|row| row["kind"] == "ws_message").unwrap();
        assert_eq!(message["schema_version"], "snoop.contract.v3");
        assert_eq!(message["completeness"], "truncated");
        assert_eq!(message["journal_schema"], "snoop.ws-incomplete.v1");
        assert!(message.get("incomplete").is_none());
        for (field, expected) in [
            ("raw_artifact_id", &prefix),
            ("frame_tail_artifact_id", &tail),
        ] {
            let artifact = rows
                .iter()
                .find(|row| row["kind"] == "artifact" && row["artifact_id"] == message[field])
                .unwrap();
            let actual = std::fs::read(
                out.parent()
                    .unwrap()
                    .join(artifact["path"].as_str().unwrap()),
            )
            .unwrap();
            assert_eq!(&actual, expected);
        }
        assert_eq!(
            journal[1]["reason"],
            if from_client {
                "client-eof"
            } else {
                "server-eof"
            }
        );
    }
}
