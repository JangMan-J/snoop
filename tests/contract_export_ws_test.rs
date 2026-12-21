//! P5-ws: WebSocket sessions, messages and derived turns reach the export.
//!
//! The bytes come from a real relayed session through the proxy, not a
//! hand-written capture, and the linkage between a derived turn and the raw
//! messages it was assembled from is the one the journal recorded. Nothing is
//! matched by payload equality: a session repeats identical frames routinely.

use rusqlite::Connection;
use serde_json::Value;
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

const SCHEMA: &str = include_str!("fixtures/contract-v3/schema.sql");

fn frame(opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mut bytes = vec![0x80 | opcode];
    let bit = if masked { 0x80 } else { 0 };
    if payload.len() < 126 {
        bytes.push(bit | payload.len() as u8);
    } else {
        bytes.push(bit | 126);
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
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

/// Relay two Responses-shaped turns through the proxy against a local
/// fixture upstream, then return the capture file the daemon wrote.
async fn captured_session(dir: &Path) -> PathBuf {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut spec = CaptureSpec::full();
    spec.ws_raw = true;
    let proxy = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(listener, dir.to_str().unwrap(), spec, 0)
            .unwrap(),
    );
    let (listener, pool) = proxy.bind().await.unwrap();
    tokio::spawn(proxy.run_with_listeners(listener, pool));

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    // One client message, two server messages: a created event and a
    // completed event, so a turn covers more than a single frame.
    let server_task = tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        head(&mut sock).await;
        sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
        let mut assembler = MessageAssembler::default();
        let mut buf = [0; 4096];
        let mut turn = 0;
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            for message in assembler.push(&buf[..n]) {
                match message {
                    Message::Text(_) => {
                        turn += 1;
                        let created = format!(
                            r#"{{"type":"response.created","response":{{"id":"resp_{turn}","model":"snoop-callback","status":"in_progress"}}}}"#
                        );
                        let completed = format!(
                            r#"{{"type":"response.completed","response":{{"id":"resp_{turn}","model":"snoop-callback","status":"completed","output":[]}}}}"#
                        );
                        for payload in [created, completed] {
                            sock.write_all(&frame(1, payload.as_bytes(), false))
                                .await
                                .unwrap();
                        }
                    }
                    Message::Close(payload) => {
                        sock.write_all(&frame(8, &payload, false)).await.unwrap();
                        sock.shutdown().await.unwrap();
                        return;
                    }
                    _ => {}
                }
            }
        }
    });

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client
        .write_all(
            format!(
                "GET /http://127.0.0.1:{upstream_port}/v1/responses HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Snoop-Channel: fixture\r\nX-Snoop-Probe-Id: fixture:ws-turn-1\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), head(&mut client))
        .await
        .unwrap();

    let mut client_assembler = MessageAssembler::default();
    for turn in 1..=2u8 {
        // Deliberately unsorted keys and irregular spacing. A re-serialized
        // view of this body would come back sorted and compact, so any row
        // that claims to reference the raw frame has to survive this.
        let request = format!(
            "{{ \"type\":\"response.create\",  \"model\" : \"snoop-callback\", \"input\":\"turn {turn}\" }}"
        );
        client
            .write_all(&frame(1, request.as_bytes(), true))
            .await
            .unwrap();
        // Two server frames answer each client message (may coalesce into one TCP read).
        let mut got = 0usize;
        while got < 2 {
            let mut chunk = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "unexpected EOF waiting for WS turn {turn} frames");
            got += client_assembler
                .push(&chunk[..n])
                .iter()
                .filter(|m| matches!(m, Message::Text(_)))
                .count();
        }
    }
    client.write_all(&frame(8, &[3, 232], true)).await.unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut rest)).await;
    let _ = server_task.await;

    // The relay writes the final turn record as the session ends.
    for _ in 0..50 {
        if let Some(path) = capture_path(dir) {
            let text = std::fs::read_to_string(&path).unwrap();
            if text.lines().count() >= 4 {
                return path;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    capture_path(dir).expect("a capture file")
}

/// Channels get their own capture file and the daemon creates them eagerly,
/// so pick the one that actually holds this session's records.
fn capture_path(dir: &Path) -> Option<PathBuf> {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_name().to_string_lossy().starts_with("capture_")
                && entry.path().extension().is_some_and(|ext| ext == "jsonl")
        })
        .map(|entry| entry.path().to_path_buf())
        .max_by_key(|path| std::fs::metadata(path).map(|m| m.len()).unwrap_or(0))
        .filter(|path| std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) > 0)
}

fn rows(export: &Path) -> Vec<Value> {
    std::fs::read_to_string(export)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn of_kind<'a>(rows: &'a [Value], kind: &str) -> Vec<&'a Value> {
    rows.iter().filter(|row| row["kind"] == kind).collect()
}

fn database() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    db
}

fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |row| row.get(0)).unwrap()
}

struct Exported {
    _dir: tempfile::TempDir,
    rows: Vec<Value>,
    bundle_root: PathBuf,
}

async fn export_ws_session() -> Exported {
    let dir = tempfile::tempdir().unwrap();
    let capture = captured_session(dir.path()).await;
    let export = dir.path().join("bundle/export.ndjson");
    // Fixture traffic, marked on the wire and exported as such.
    let summary = export_capture_with(
        &capture,
        &export,
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap();
    assert!(
        summary.exchanges >= 3,
        "expected the handshake and both turns, got {summary:?}"
    );
    Exported {
        rows: rows(&export),
        bundle_root: dir.path().join("bundle"),
        _dir: dir,
    }
}

#[tokio::test]
async fn a_turn_request_references_the_recorded_frame_not_a_reserialization() {
    let exported = export_ws_session().await;
    let rows = &exported.rows;

    let artifacts: std::collections::BTreeMap<&str, PathBuf> = of_kind(rows, "artifact")
        .into_iter()
        .map(|artifact| {
            (
                artifact["artifact_id"].as_str().unwrap(),
                exported
                    .bundle_root
                    .join(artifact["path"].as_str().unwrap()),
            )
        })
        .collect();

    let client_messages: Vec<&Value> = of_kind(rows, "ws_message")
        .into_iter()
        .filter(|message| message["direction"] == "client" && message["opcode"] == 1)
        .collect();
    assert_eq!(client_messages.len(), 2);

    let turns: Vec<&Value> = of_kind(rows, "exchange")
        .into_iter()
        .filter(|row| row["transport"] == "ws-turn")
        .collect();
    assert_eq!(turns.len(), 2);

    for (turn, client) in turns.iter().zip(&client_messages) {
        let artifact_id = turn["request_artifact_id"]
            .as_str()
            .expect("a request artifact");
        assert_eq!(
            artifact_id,
            client["raw_artifact_id"].as_str().unwrap(),
            "the turn must reference the client frame the journal recorded"
        );
        assert_eq!(
            turn["message_range"][0].as_u64().unwrap(),
            client["sequence"].as_u64().unwrap()
        );

        let bytes = std::fs::read(&artifacts[artifact_id]).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        // Byte-exact: the spacing the client sent survives, and the key order
        // is the wire's, not serde's.
        assert!(
            text.starts_with("{ \"type\":\"response.create\",  \"model\" : \"snoop-callback\""),
            "request artifact is not the raw frame: {text}"
        );
        assert!(
            !text.starts_with(r#"{"input":"#),
            "request artifact is a re-serialized, key-sorted view: {text}"
        );
        // The parsed view is still exported for pointer walking.
        let paths: Vec<&Value> = of_kind(rows, "request_path")
            .into_iter()
            .filter(|path| path["exchange_id"] == turn["exchange_id"])
            .collect();
        assert!(
            paths.iter().any(|path| path["path"] == "/model"),
            "request pointers must still be enumerated"
        );
    }
}

#[tokio::test]
async fn raw_messages_and_derived_turns_both_reach_the_export() {
    let exported = export_ws_session().await;
    let rows = &exported.rows;

    let handshake = of_kind(rows, "exchange")
        .into_iter()
        .find(|row| row["transport"] == "ws")
        .expect("a ws handshake exchange");
    let messages = of_kind(rows, "ws_message");
    assert!(
        messages.len() >= 7,
        "two client messages, four server messages and a close, got {}",
        messages.len()
    );

    // Every message belongs to the handshake exchange and keeps its own
    // sequence, direction and opcode from the journal.
    for message in &messages {
        assert_eq!(message["exchange_id"], handshake["exchange_id"]);
        assert!(message["sequence"].is_u64());
        assert!(matches!(
            message["direction"].as_str(),
            Some("client") | Some("server")
        ));
        assert!(message["opcode"].is_u64());
        assert!(message["raw_artifact_id"].is_string());
    }
    let sequences: Vec<u64> = messages
        .iter()
        .map(|m| m["sequence"].as_u64().unwrap())
        .collect();
    let mut sorted = sequences.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), sequences.len(), "sequences must be unique");

    // The session's close reason survives, independent of the turn records.
    assert!(
        handshake["ws_end"]["reason"].is_string(),
        "the handshake must carry the session end: {handshake}"
    );
    assert!(handshake["ws_journal_artifact_id"].is_string());

    let turns: Vec<&Value> = of_kind(rows, "exchange")
        .into_iter()
        .filter(|row| row["transport"] == "ws-turn")
        .collect();
    assert_eq!(turns.len(), 2, "one derived turn per client message");
    assert_eq!(handshake["ws_turn_attribution"], "positional");
    for turn in &turns {
        assert_eq!(turn["ws_turn_attribution"], "positional");
        assert_eq!(turn["session_id"], handshake["exchange_id"]);
        let range = turn["message_range"].as_array().expect("a message range");
        assert_eq!(range.len(), 2);
        assert!(range[0].as_u64().unwrap() <= range[1].as_u64().unwrap());
        // The derived body is declared as derived, never as raw frames.
        assert_eq!(turn["derivation_version"], "snoop.ws-turn.v1");
    }
}

#[tokio::test]
async fn every_turn_event_points_at_the_server_message_it_came_from() {
    let exported = export_ws_session().await;
    let rows = &exported.rows;
    // v3: the contract's exact field set per kind lives in one place
    // (`contract_import::required_fields`), which the reference importer
    // itself enforces on every import. Checking the live exporter's rows
    // against that same list, rather than a pinned v2-shaped fixture,
    // catches unintended field drift without depending on a stale schema.
    for kind in ["ws_message", "stream_event", "exchange"] {
        let mut expected: Vec<String> = contract_import::required_fields(kind)
            .unwrap()
            .iter()
            .map(|s| s.to_string())
            .collect();
        expected.sort();
        for actual in of_kind(rows, kind) {
            let mut keys: Vec<String> = actual.as_object().unwrap().keys().cloned().collect();
            keys.sort();
            assert_eq!(keys, expected, "export/contract field drift: {kind}");
            assert_eq!(actual["schema_version"], "snoop.contract.v3");
        }
    }

    let by_sequence: std::collections::BTreeMap<u64, &Value> = of_kind(rows, "ws_message")
        .into_iter()
        .map(|m| (m["sequence"].as_u64().unwrap(), m))
        .collect();

    let turns: Vec<&Value> = of_kind(rows, "exchange")
        .into_iter()
        .filter(|row| row["transport"] == "ws-turn")
        .collect();

    for turn in turns {
        let range = turn["message_range"].as_array().unwrap();
        let (first, last) = (range[0].as_u64().unwrap(), range[1].as_u64().unwrap());
        let events: Vec<&Value> = of_kind(rows, "stream_event")
            .into_iter()
            .filter(|event| event["exchange_id"] == turn["exchange_id"])
            .collect();
        assert_eq!(events.len(), 2, "two server messages per turn");
        for event in events {
            let sequence = event["ws_sequence"].as_u64().expect("a journal sequence");
            assert!(
                (first..=last).contains(&sequence),
                "event {sequence} outside the turn's range {first}..={last}"
            );
            let message = by_sequence.get(&sequence).expect("a journaled message");
            assert_eq!(message["direction"], "server");
            // The event references the raw payload, not a slice of the
            // reframed body; the reframing is recorded separately.
            assert_eq!(event["raw_artifact_id"], message["raw_artifact_id"]);
            let artifact = of_kind(rows, "artifact")
                .into_iter()
                .find(|a| a["artifact_id"] == message["raw_artifact_id"])
                .unwrap();
            assert_eq!(event["byte_start"], 0);
            assert_eq!(event["byte_end"], artifact["bytes_len"]);
            assert!(event["dispatched"].is_null());
            assert_eq!(message["schema_version"], "snoop.contract.v3");
            assert_eq!(message["completeness"], "complete");
            assert!(message.get("incomplete").is_none());
            assert_eq!(message["journal_schema"], "snoop.ws-message.v1");
            assert!(message["frame_tail_artifact_id"].is_null());
            assert!(message.get("timestamp").is_some());
            assert!(event["derived_from_artifact_id"].is_string());
            assert!(
                matches!(
                    event["data_type"].as_str(),
                    Some("response.created") | Some("response.completed")
                ),
                "the event type must survive: {event}"
            );
        }
    }
}

/// v3 applicability precedence: both timing rows are `not-applicable` for
/// every ws/ws-turn exchange, unconditionally, and a `ws-turn`'s four
/// boundary rows are `not-applicable` because it inherits its handshake's —
/// regardless of what the (separately implemented) recorder states.
#[tokio::test]
async fn ws_and_ws_turn_timing_and_ws_turn_boundaries_are_always_not_applicable() {
    let exported = export_ws_session().await;
    let rows = &exported.rows;

    let ws_exchange_ids: Vec<String> = of_kind(rows, "exchange")
        .into_iter()
        .filter(|row| row["transport"] == "ws" || row["transport"] == "ws-turn")
        .map(|row| row["exchange_id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        !ws_exchange_ids.is_empty(),
        "a ws session must produce ws exchanges"
    );

    for timing in of_kind(rows, "exchange_timing") {
        if ws_exchange_ids.contains(&timing["exchange_id"].as_str().unwrap().to_string()) {
            assert_eq!(
                timing["state"], "not-applicable",
                "ws/ws-turn timing must be not-applicable: {timing}"
            );
            assert!(timing["timing_artifact_id"].is_null());
            assert!(timing["timed_entity"].is_null());
        }
    }

    let turn_ids: Vec<String> = of_kind(rows, "exchange")
        .into_iter()
        .filter(|row| row["transport"] == "ws-turn")
        .map(|row| row["exchange_id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        !turn_ids.is_empty(),
        "the session must derive at least one turn"
    );
    for boundary in of_kind(rows, "exchange_boundary") {
        if turn_ids.contains(&boundary["exchange_id"].as_str().unwrap().to_string()) {
            assert_eq!(
                boundary["state"], "not-applicable",
                "a ws-turn boundary must be not-applicable: {boundary}"
            );
            assert!(boundary["observation_point"].is_null());
            assert!(boundary["headers"].is_null());
            assert_eq!(boundary["transformations_state"], "not-applicable");
        }
    }
}

#[tokio::test]
async fn the_ws_bundle_imports_into_the_reference_schema() {
    let exported = export_ws_session().await;
    let mut db = database();
    contract_import::import(&mut db, &exported.bundle_root, &exported.rows).unwrap();

    // The importer already enforces ws_sequence, turn ranges and server
    // direction; reaching this point means those held.
    assert_eq!(
        count(&db, "SELECT count(*) FROM exchanges WHERE transport = 'ws'"),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM exchanges WHERE transport = 'ws-turn'"
        ),
        2
    );
    assert!(count(&db, "SELECT count(*) FROM ws_messages") >= 7);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM stream_events WHERE json_extract(record, '$.ws_sequence') IS NOT NULL"
        ),
        4
    );
    // Fixture bytes stay out of the live views.
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM exchanges WHERE evidence_class = 'live-observation'"
        ),
        0
    );
    assert_eq!(count(&db, "SELECT count(*) FROM live_response_facts"), 0);
}
