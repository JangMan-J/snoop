//! Socket-to-export acceptance checks for read-time Responses WS lane pairing.
//! All provider messages here are synthetic and export as mock-serialization.
use serde_json::{Value, json};
use snoop::capture_spec::CaptureSpec;
use snoop::contract_export::{EvidenceClass, ExportOptions, export_capture_with};
use snoop::proxy::ProxyServer;
use snoop::websocket::{Message, MessageAssembler};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[path = "support/contract_import.rs"]
mod contract_import;

fn frame(opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mask = if masked { 0x80 } else { 0 };
    let mut bytes = vec![0x80 | opcode];
    if payload.len() < 126 {
        bytes.push(mask | payload.len() as u8);
    } else {
        bytes.push(mask | 126);
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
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

async fn receive(socket: &mut TcpStream, assembler: &mut MessageAssembler, count: usize) {
    let mut seen = 0;
    let mut bytes = [0; 4096];
    while seen < count {
        let n = socket.read(&mut bytes).await.unwrap();
        assert_ne!(n, 0);
        seen += assembler
            .push(&bytes[..n])
            .iter()
            .filter(|m| matches!(m, Message::Text(_)))
            .count();
    }
    assert_eq!(seen, count);
}

async fn capture(dir: &Path, requests: &[Value], responses: &[Value]) -> PathBuf {
    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut spec = CaptureSpec::full();
        spec.ws_raw = true;
        let proxy = Arc::new(ProxyServer::try_new_with_pool_and_listener(
            listener, dir.to_str().unwrap(), spec, 0,
        ).unwrap());
        let (listener, pool) = proxy.bind().await.unwrap();
        let task = tokio::spawn(proxy.run_with_listeners(listener, pool));
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let sent = responses.to_vec();
        let count = requests.len();
        let server = tokio::spawn(async move {
            let (mut socket, _) = upstream.accept().await.unwrap();
            head(&mut socket).await;
            socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
            let mut assembler = MessageAssembler::default();
            receive(&mut socket, &mut assembler, count).await;
            for event in sent {
                socket.write_all(&frame(1, &serde_json::to_vec(&event).unwrap(), false)).await.unwrap();
            }
            let mut bytes = [0; 4096];
            loop {
                let n = socket.read(&mut bytes).await.unwrap();
                assert_ne!(n, 0);
                for message in assembler.push(&bytes[..n]) {
                    if let Message::Close(payload) = message {
                        socket.write_all(&frame(8, &payload, false)).await.unwrap();
                        return;
                    }
                }
            }
        });
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(format!("GET /http://127.0.0.1:{up_port}/v1/responses HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Snoop-Channel: fixture\r\n\r\n").as_bytes()).await.unwrap();
        head(&mut client).await;
        for request in requests {
            client.write_all(&frame(1, &serde_json::to_vec(request).unwrap(), true)).await.unwrap();
        }
        receive(&mut client, &mut MessageAssembler::default(), responses.len()).await;
        client.write_all(&frame(8, &[3, 232], true)).await.unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        server.await.unwrap();
        let path = loop {
            let path = walkdir::WalkDir::new(dir).into_iter().filter_map(Result::ok).find(|e| {
                e.file_name().to_string_lossy().starts_with("capture_")
                    && e.path().extension().is_some_and(|x| x == "jsonl")
                    && std::fs::read_to_string(e.path()).unwrap().lines().count() == requests.len() + 1
            });
            if let Some(path) = path { break path.path().to_path_buf(); }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        task.abort();
        let _ = task.await;
        path
    }).await.expect("bounded reconstruction fixture")
}

fn request(lane: Option<&str>) -> Value {
    let mut value = json!({"type":"response.create", "model":"fixture", "input":"fixture"});
    if let Some(lane) = lane {
        value["stream_id"] = lane.into();
    }
    value
}

fn event(lane: Option<&str>, kind: &str, id: &str) -> Value {
    let mut value = json!({"type":kind});
    if let Some(lane) = lane {
        value["stream_id"] = lane.into();
    }
    if kind == "response.output_text.delta" {
        // Responses deltas have an item ID, not a response ID.
        value["item_id"] = format!("item_{id}").into();
        value["delta"] = format!("text_{id}").into();
    } else {
        value["response"] = json!({"id":id, "model":format!("model_{id}")});
    }
    value
}

fn export(capture: &Path, path: &Path) -> Vec<Value> {
    export_capture_with(
        capture,
        path,
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap();
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn turns(rows: &[Value]) -> Vec<&Value> {
    rows.iter()
        .filter(|row| row["kind"] == "exchange" && row["transport"] == "ws-turn")
        .collect()
}

fn artifact(rows: &[Value], output: &Path, id: &Value) -> Vec<u8> {
    let row = rows
        .iter()
        .find(|row| row["kind"] == "artifact" && row["artifact_id"] == *id)
        .unwrap();
    std::fs::read(output.parent().unwrap().join(row["path"].as_str().unwrap())).unwrap()
}

#[tokio::test]
async fn named_default_and_queued_lanes_export_only_their_own_events() {
    let dir = tempfile::tempdir().unwrap();
    let requests = vec![
        request(Some("a")),
        request(Some("b")),
        request(None),
        request(Some("a")),
    ];
    let responses = vec![
        event(Some("a"), "response.created", "a1"),
        event(Some("b"), "response.created", "b"),
        event(None, "response.created", "default"),
        event(Some("a"), "response.output_text.delta", "a1"),
        event(Some("b"), "response.output_text.delta", "b"),
        event(Some("b"), "response.completed", "b"),
        event(None, "response.output_text.delta", "default"),
        event(Some("a"), "response.completed", "a1"),
        event(Some("a"), "response.created", "a2"),
        event(Some("a"), "response.output_text.delta", "a2"),
        event(None, "response.incomplete", "default"),
        event(Some("a"), "response.failed", "a2"),
    ];
    let capture = capture(dir.path(), &requests, &responses).await;
    let original = std::fs::read(&capture).unwrap();
    let output = dir.path().join("export/rows.ndjson");
    let rows = export(&capture, &output);
    let recovered = turns(&rows);
    assert_eq!(
        recovered.len(),
        4,
        "all four protocol-proven turns recovered"
    );
    let groups: [&[usize]; 4] = [&[0, 3, 7], &[1, 4, 5], &[2, 6, 10], &[8, 9, 11]];
    for (i, turn) in recovered.iter().enumerate() {
        assert_eq!(turn["ws_turn_attribution"], "protocol-id");
        assert_eq!(turn["derivation_version"], "snoop.ws-responses-lanes.v1");
        assert_eq!(turn["ws_correlation"]["client_sequence"], i);
        assert_eq!(
            turn["ws_correlation"]["stream_id"],
            requests[i].get("stream_id").cloned().unwrap_or(Value::Null)
        );
        assert_eq!(
            artifact(&rows, &output, &turn["request_artifact_id"]),
            serde_json::to_vec(&requests[i]).unwrap()
        );
        assert_eq!(turn["response_evidence"], "complete");
        let events: Vec<_> = rows
            .iter()
            .filter(|row| {
                row["kind"] == "stream_event" && row["exchange_id"] == turn["exchange_id"]
            })
            .collect();
        assert_eq!(events.len(), groups[i].len());
        for (row, index) in events.iter().zip(groups[i]) {
            assert_eq!(row["ws_sequence"], index + requests.len());
            assert_eq!(row["derivation_version"], "snoop.ws-responses-lanes.v1");
            assert_eq!(
                artifact(&rows, &output, &row["raw_artifact_id"]),
                serde_json::to_vec(&responses[*index]).unwrap()
            );
        }
        let terminal_index = *groups[i].last().unwrap();
        assert_eq!(
            turn["terminal"]["semantic"],
            responses[terminal_index]["type"]
        );
        assert_eq!(turn["terminal"]["event_index"], 2);
        assert_eq!(turn["terminal"]["transport_outcome"], "clean-eof");
        let expected_model = &responses[terminal_index]["response"]["model"];
        assert!(
            turn["reported_models"]
                .as_array()
                .unwrap()
                .iter()
                .all(|model| model["model"] == *expected_model)
        );
        let sequences: Vec<Value> = groups[i]
            .iter()
            .map(|index| json!(index + requests.len()))
            .collect();
        assert_eq!(turn["ws_correlation"]["server_sequences"], json!(sequences));
    }
    let raw: Vec<_> = rows
        .iter()
        .filter(|row| row["kind"] == "ws_message")
        .collect();
    assert_eq!(raw.len(), requests.len() + responses.len() + 2);
    for (row, payload) in raw
        .iter()
        .take(requests.len() + responses.len())
        .zip(requests.iter().chain(&responses))
    {
        assert_eq!(
            artifact(&rows, &output, &row["raw_artifact_id"]),
            serde_json::to_vec(payload).unwrap()
        );
    }
    assert_eq!(
        std::fs::read(&capture).unwrap(),
        original,
        "read-time derivation must not rewrite capture"
    );
    assert_eq!(
        export(&capture, &dir.path().join("second/rows.ndjson")),
        rows,
        "deterministic re-export"
    );
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("fixtures/contract-v3/schema.sql"))
        .unwrap();
    contract_import::import(&mut db, output.parent().unwrap(), &rows).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM exchanges WHERE transport='ws-turn'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        4
    );
    // A bounding range includes other lanes. It cannot replace exact membership.
    let mut tampered = rows.clone();
    let target = tampered
        .iter_mut()
        .find(|row| row["kind"] == "exchange" && row["exchange_id"] == recovered[0]["exchange_id"])
        .unwrap();
    target["ws_correlation"]["server_sequences"][1] = json!(8);
    let mut invalid_db = rusqlite::Connection::open_in_memory().unwrap();
    invalid_db
        .execute_batch(include_str!("fixtures/contract-v3/schema.sql"))
        .unwrap();
    assert!(contract_import::import(&mut invalid_db, output.parent().unwrap(), &tampered).is_err());
}

#[tokio::test]
async fn ambiguous_lane_and_unfinished_lane_do_not_hide_a_proven_lane() {
    let dir = tempfile::tempdir().unwrap();
    let requests = vec![
        request(Some("a")),
        request(Some("b")),
        request(Some("unfinished")),
    ];
    let responses = vec![
        event(Some("a"), "response.created", "a"),
        event(Some("b"), "response.created", "b"),
        event(Some("a"), "response.created", "contradiction"),
        event(Some("a"), "response.completed", "a"),
        event(Some("b"), "response.completed", "b"),
        event(Some("unfinished"), "response.created", "unfinished"),
    ];
    let capture = capture(dir.path(), &requests, &responses).await;
    let rows = export(&capture, &dir.path().join("export/rows.ndjson"));
    let recovered = turns(&rows);
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0]["ws_correlation"]["stream_id"], "b");
    assert_eq!(
        rows.iter()
            .filter(|row| row["kind"] == "ws_message")
            .count(),
        requests.len() + responses.len() + 2
    );
    let handshake = rows
        .iter()
        .find(|row| row["kind"] == "exchange" && row["transport"] == "ws")
        .unwrap();
    assert_eq!(handshake["ws_turn_attribution"], "ambiguous");
}

#[tokio::test]
async fn incomplete_or_inconsistent_journals_cannot_promote_protocol_pairs() {
    let dir = tempfile::tempdir().unwrap();
    let requests = vec![request(Some("a")), request(Some("b"))];
    let responses = vec![
        event(Some("a"), "response.created", "a"),
        event(Some("b"), "response.created", "b"),
        event(Some("a"), "response.completed", "a"),
        event(Some("b"), "response.completed", "b"),
    ];
    let capture = capture(dir.path(), &requests, &responses).await;
    let first: Value = serde_json::from_str(
        std::fs::read_to_string(&capture)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let journal = first["ws"]["journal_path"].as_str().unwrap();
    let original = std::fs::read_to_string(journal).unwrap();
    let entries: Vec<Value> = original
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for variant in 0..9 {
        let mut damaged = entries.clone();
        match variant {
            0 => damaged[1]["sequence"] = json!(99),
            1 => damaged[1]["session_id"] = json!("another-session"),
            2 => {
                damaged.pop();
            }
            3 => damaged.push(damaged.last().unwrap().clone()),
            4 => damaged[2]["opcode"] = json!(2),
            5 => damaged[2]["direction"] = json!("unknown"),
            6 => damaged.last_mut().unwrap()["reason"] = json!("journal-error"),
            7 => {
                damaged[2]["schema_version"] = json!("snoop.ws-incomplete.v1");
                damaged[2]["payload_prefix"] = damaged[2]["payload"].clone();
                damaged[2].as_object_mut().unwrap().remove("payload");
            }
            8 => damaged[2] = json!("not a journal entry"),
            _ => unreachable!(),
        }
        let mut text = damaged
            .iter()
            .map(|entry| serde_json::to_string(entry).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        text.push('\n');
        std::fs::write(journal, text).unwrap();
        let rows = export(
            &capture,
            &dir.path().join(format!("damaged-{variant}/rows.ndjson")),
        );
        assert!(
            turns(&rows).is_empty(),
            "damaged journal variant {variant} must remain raw-only"
        );
    }
    std::fs::write(journal, &original).unwrap();
    let output = dir.path().join("restored/rows.ndjson");
    let rows = export(&capture, &output);
    assert_eq!(turns(&rows).len(), 2);
    assert_eq!(std::fs::read_to_string(journal).unwrap(), original);
}

#[tokio::test]
async fn missing_payload_or_conflicting_response_ids_never_fall_back_to_positional_pairs() {
    for corrupt_payload in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let requests = vec![request(Some("a")), request(Some("b"))];
        let responses = vec![
            event(Some("a"), "response.created", "shared"),
            event(Some("a"), "response.completed", "shared"),
            event(
                Some("b"),
                "response.created",
                if corrupt_payload { "b" } else { "shared" },
            ),
            event(
                Some("b"),
                "response.completed",
                if corrupt_payload { "b" } else { "shared" },
            ),
        ];
        let capture = capture(dir.path(), &requests, &responses).await;
        if corrupt_payload {
            let first: Value = serde_json::from_str(
                std::fs::read_to_string(&capture)
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap(),
            )
            .unwrap();
            let journal = first["ws"]["journal_path"].as_str().unwrap();
            let entries: Vec<Value> = std::fs::read_to_string(journal)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let payload = entries[2]["payload"]["path"].as_str().unwrap();
            std::fs::write(payload, b"damaged test evidence").unwrap();
            let error = export_capture_with(
                &capture,
                &dir.path().join("corrupt/rows.ndjson"),
                ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
            )
            .unwrap_err();
            assert!(error.to_string().contains("does not match the record"));
            std::fs::remove_file(payload).unwrap();
        }
        let rows = export(&capture, &dir.path().join("export/rows.ndjson"));
        assert!(turns(&rows).is_empty());
    }
}
