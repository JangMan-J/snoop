//! Capture manifest v2 export gaps, closed against proxy-captured bytes:
//!
//! * R1.2 / MC3: a content-encoded request exports every pointer.
//! * R2.3 / MC4: a content-encoded stream exports its events and pointers.
//! * MC5: each stream event says whether it is the terminator.
//! * R1.3 / R2.5: ordered headers with repeats survive to the export row.
//! * MC1: `raw_query` is verbatim and empty query components keep positions.
//! * model join key / MC2: long body models and decoded-body model sources.
//! * R3.1 / MC6: a run manifest pinned to a channel reaches exported rows,
//!   and only traffic on that channel's port carries it.
//!
//! Every exchange starts at a local upstream, passes through the snoop proxy,
//! is exported, and is imported by the shared reference importer, which
//! enforces the interchange invariants.

use rusqlite::Connection;
use serde_json::{Value, json};
use snoop::capture_spec::CaptureSpec;
use snoop::proxy::ProxyServer;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use walkdir::WalkDir;

#[path = "support/contract_import.rs"]
mod contract_import;

const SCHEMA: &str = include_str!("fixtures/contract-v3/schema.sql");

// ---------------------------------------------------------------------------
// Wire harness
// ---------------------------------------------------------------------------

/// One-shot upstream that answers any request with `response` verbatim.
async fn upstream(response: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 65536];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
        }
    });
    port
}

fn http_response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let mut wire = head.into_bytes();
    wire.extend_from_slice(body);
    wire
}

async fn start_proxy(log_dir: &Path, pool: usize) -> u16 {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();
    let listener = TcpListener::from_std(std_listener).unwrap();
    let mut spec = CaptureSpec::full();
    spec.http_raw = true;
    let proxy = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            listener,
            log_dir.to_str().unwrap(),
            spec,
            pool,
        )
        .unwrap(),
    );
    let (listener, pool) = proxy.bind().await.unwrap();
    tokio::spawn(async move {
        let _ = proxy.run_with_listeners(listener, pool).await;
    });
    port
}

/// Raw HTTP/1.1 exchange through the proxy's plain `/http://host/path` form.
async fn send(
    proxy_port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    let mut head = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{proxy_port}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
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

fn line_count(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .map(|text| text.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

/// Every capture file under `dir`, once together they hold `expected` records.
async fn capture_files(dir: &Path, expected: usize) -> Vec<PathBuf> {
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
    loop {
        let files: Vec<PathBuf> = WalkDir::new(dir)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy();
                entry.file_type().is_file()
                    && name.starts_with("capture_")
                    && name.ends_with(".jsonl")
            })
            .map(|entry| entry.path().to_path_buf())
            .collect();
        if files.iter().map(|f| line_count(f)).sum::<usize>() >= expected {
            return files;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{expected} capture records never appeared under {}",
            dir.display()
        );
        tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;
    }
}

/// Export one capture and import it through the shared reference importer.
fn export_and_import(capture: &Path, out_dir: &Path) -> Vec<Value> {
    let export = out_dir.join("export.ndjson");
    let summary = snoop::contract_export::export_capture(capture, &export).unwrap();
    assert!(summary.skipped.is_empty(), "skips: {:?}", summary.skipped);
    let rows: Vec<Value> = std::fs::read_to_string(&export)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    contract_import::import(&mut db, out_dir, &rows).expect("reference import");
    rows
}

fn exchange<'a>(rows: &'a [Value], probe: &str) -> &'a Value {
    rows.iter()
        .find(|r| r["kind"] == "exchange" && r["probe_id"] == probe)
        .unwrap_or_else(|| panic!("no exchange for probe {probe}"))
}

fn of_kind<'a>(rows: &'a [Value], kind: &str, exchange: &Value) -> Vec<&'a Value> {
    rows.iter()
        .filter(|r| r["kind"] == kind && r["exchange_id"] == exchange["exchange_id"])
        .collect()
}

fn artifact(rows: &[Value], root: &Path, id: &Value) -> Vec<u8> {
    let record = rows
        .iter()
        .find(|r| r["kind"] == "artifact" && r["artifact_id"] == *id)
        .unwrap_or_else(|| panic!("artifact {id} not in the bundle"));
    std::fs::read(root.join(record["path"].as_str().unwrap())).unwrap()
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn brotli(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
        writer.write_all(bytes).unwrap();
    }
    out
}

fn ungzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_end(&mut out)
        .unwrap();
    out
}

// ---------------------------------------------------------------------------
// Encoded bodies, headers, query, terminator, models
// ---------------------------------------------------------------------------

#[tokio::test]
async fn encoded_exchanges_export_complete_paths_events_headers_and_models() {
    let temp = tempfile::tempdir().unwrap();
    let log_dir = temp.path().join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();

    // 1. gzip SSE with a 70-byte model, duplicate response headers.
    let long_model = "m".repeat(70);
    let stream = format!(
        "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"model\":\"{long_model}\"}}}}\n\nevent: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    );
    let sse_upstream = upstream(http_response(
        "200 OK",
        &[
            ("Content-Type", "text/event-stream"),
            ("Content-Encoding", "gzip"),
            ("openai-model", "header-model"),
            ("x-request-id", "req-a"),
            ("x-request-id", "req-b"),
            ("x-ratelimit-remaining-tokens", "1999"),
            ("retry-after", "7"),
        ],
        &gzip(stream.as_bytes()),
    ))
    .await;

    // 2. zstd request body, plain JSON 200.
    let zstd_upstream = upstream(http_response(
        "200 OK",
        &[("Content-Type", "application/json")],
        br#"{"id":"r","model":"gpt-5-2026-01-01","usage":{"input_tokens":1}}"#,
    ))
    .await;

    // 3. br request body, gzip JSON 400 with a rejection message.
    let rejection = br#"{"error":{"type":"invalid_request_error","message":"top_p must be <= 1"}}"#;
    let rejected_upstream = upstream(http_response(
        "400 Bad Request",
        &[
            ("Content-Type", "application/json"),
            ("Content-Encoding", "gzip"),
        ],
        &gzip(rejection),
    ))
    .await;

    // 4. Plain SSE without any terminator.
    let open_upstream = upstream(http_response(
        "200 OK",
        &[("Content-Type", "text/event-stream")],
        b"data: {\"type\":\"message_delta\"}\n\n",
    ))
    .await;

    // 5. A body that claims gzip and is not.
    let broken_upstream = upstream(http_response(
        "200 OK",
        &[
            ("Content-Type", "application/json"),
            ("Content-Encoding", "gzip"),
        ],
        b"this is not gzip",
    ))
    .await;

    let proxy = start_proxy(&log_dir, 0).await;

    let tool_request = br#"{"model":"claude-x","stream":true,"tools":[{"type":"function","function":{"name":"w","parameters":{"type":"object","properties":{"city":{"type":"string"}},"additionalProperties":false}}}]}"#;
    send(
        proxy,
        "POST",
        &format!("/http://127.0.0.1:{sse_upstream}/v1/messages?beta=tools&a=1&&empty="),
        &[
            ("Content-Type", "application/json"),
            ("anthropic-beta", "prompt-caching-2024-07-31"),
            ("anthropic-beta", "tools-2024-04-04"),
            ("x-session-affinity", "affinity-1"),
            ("originator", "codex_cli_rs"),
            ("chatgpt-account-id", "acct-1"),
            ("openai-beta", "responses=v1"),
            ("x-stainless-lang", "js"),
            ("X-Api-Key", "sk-ant-api03-sentinel"),
            ("X-Snoop-Probe-Id", "gzip-sse"),
        ],
        tool_request,
    )
    .await;

    let zstd_body = br#"{"model":"gpt-5","tools":[{"type":"function","parameters":{"properties":{"q":{"type":"string"}}}}]}"#;
    send(
        proxy,
        "POST",
        &format!("/http://127.0.0.1:{zstd_upstream}/v1/responses"),
        &[
            ("Content-Type", "application/json"),
            ("Content-Encoding", "zstd"),
            ("X-Snoop-Probe-Id", "zstd-request"),
        ],
        &zstd::encode_all(&zstd_body[..], 0).unwrap(),
    )
    .await;

    send(
        proxy,
        "POST",
        &format!("/http://127.0.0.1:{rejected_upstream}/v1/messages"),
        &[
            ("Content-Type", "application/json"),
            ("Content-Encoding", "br"),
            ("X-Snoop-Probe-Id", "br-request-gzip-400"),
        ],
        &brotli(br#"{"model":"claude-x","top_p":5}"#),
    )
    .await;

    send(
        proxy,
        "POST",
        &format!("/http://127.0.0.1:{open_upstream}/v1/messages"),
        &[
            ("Content-Type", "application/json"),
            ("X-Snoop-Probe-Id", "no-terminator"),
        ],
        br#"{"model":"claude-x"}"#,
    )
    .await;

    send(
        proxy,
        "POST",
        &format!("/http://127.0.0.1:{broken_upstream}/v1/messages"),
        &[
            ("Content-Type", "application/json"),
            ("X-Snoop-Probe-Id", "undecodable"),
        ],
        br#"{"model":"claude-x"}"#,
    )
    .await;

    let captures = capture_files(&log_dir, 5).await;
    assert_eq!(captures.len(), 1, "one default channel file: {captures:?}");
    let out = temp.path().join("bundle");
    let rows = export_and_import(&captures[0], &out);

    // ---- 1. gzip SSE ------------------------------------------------------
    let sse = exchange(&rows, "gzip-sse");
    let decoding = &sse["response_decoding"];
    assert_eq!(decoding["state"], "decoded");
    assert_eq!(decoding["content_encoding"], "gzip");
    assert_eq!(decoding["derivation_version"], "http-content-decoding.v1");
    assert_eq!(decoding["source_artifact_id"], sse["response_artifact_id"]);
    // The raw artifact stays the wire bytes; the decoded one is its gunzip.
    let raw = artifact(&rows, &out, &sse["response_artifact_id"]);
    let decoded = artifact(&rows, &out, &decoding["artifact_id"]);
    assert_eq!(ungzip(&raw), decoded);
    assert_eq!(decoded, stream.as_bytes());

    let events = of_kind(&rows, "stream_event", sse);
    assert_eq!(events.len(), 2, "both gzip SSE events export");
    assert_eq!(events[0]["data_type"], "message_start");
    assert_eq!(events[1]["wire_event"], "message_stop");
    for event in &events {
        assert_eq!(event["raw_artifact_id"], decoding["artifact_id"]);
        let (start, end) = (
            event["byte_start"].as_u64().unwrap() as usize,
            event["byte_end"].as_u64().unwrap() as usize,
        );
        assert!(
            end <= decoded.len() && start < end,
            "span addresses decoded bytes"
        );
    }
    let flags: Vec<&Value> = events.iter().map(|e| &e["terminator"]).collect();
    assert_eq!(flags, [&json!(false), &json!(true)]);
    assert_eq!(sse["terminal"]["event_index"], 1);
    assert_eq!(sse["terminal"]["semantic"], "message_stop");

    let response_paths: Vec<(i64, &str)> = of_kind(&rows, "response_path", sse)
        .iter()
        .map(|p| {
            (
                p["event_index"].as_i64().unwrap(),
                p["path"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(
        response_paths.contains(&(0, "/message/model")),
        "{response_paths:?}"
    );
    assert!(response_paths.contains(&(1, "/type")), "{response_paths:?}");

    assert_eq!(
        sse["reported_models"],
        json!([
            {"model": "header-model", "source": "openai-model", "pointer": null, "event_index": -1},
            {"model": long_model, "source": "body", "pointer": "/message/model", "event_index": 0}
        ])
    );

    // MC1: verbatim query and positional pairs, empty component included.
    assert_eq!(sse["raw_query"], "beta=tools&a=1&&empty=");
    assert_eq!(
        sse["query"],
        json!([["beta", "tools"], ["a", "1"], ["", null], ["empty", ""]])
    );

    // v3: live proxy captures carry recorder boundaries. Credentials stay
    // out of the projection (checked below over the whole export text).
    let boundaries = of_kind(&rows, "exchange_boundary", sse);
    assert_eq!(boundaries.len(), 4);
    for boundary in &boundaries {
        // Live proxy captures observe every boundary through the
        // upstream tap (forwarded at the socket head).
        assert_eq!(boundary["state"], "observed", "{boundary}");
    }

    let export_text = std::fs::read_to_string(out.join("export.ndjson")).unwrap();
    assert!(
        !export_text.contains("sk-ant-api03-sentinel"),
        "secret leaked"
    );
    assert!(!export_text.contains("sha256:"), "redaction hash leaked");

    // A flat capture line must agree with the exchange's upstream port.
    let mut mutated = rows.clone();
    mutated
        .iter_mut()
        .find(|r| r["kind"] == "exchange")
        .unwrap()["target_port"] = 1.into();
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    let error = contract_import::import(&mut db, &out, &mutated)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("capture_line target_port mismatch"),
        "{error}"
    );

    // ---- 2. zstd request --------------------------------------------------
    let zstd = exchange(&rows, "zstd-request");
    assert_eq!(zstd["request_decoding"]["state"], "decoded");
    assert_eq!(zstd["request_decoding"]["content_encoding"], "zstd");
    assert_eq!(
        artifact(&rows, &out, &zstd["request_decoding"]["artifact_id"]),
        zstd_body
    );
    assert_eq!(
        zstd["requested_model_source"],
        json!({"source": "body", "pointer": "/model"})
    );
    let request_paths: Vec<&str> = of_kind(&rows, "request_path", zstd)
        .iter()
        .map(|p| p["path"].as_str().unwrap())
        .collect();
    assert!(
        request_paths.contains(&"/tools/0/parameters/properties/q/type"),
        "{request_paths:?}"
    );
    assert_eq!(zstd["response_decoding"], Value::Null, "identity response");

    // ---- 3. br request, gzip 400 ------------------------------------------
    let rejected = exchange(&rows, "br-request-gzip-400");
    assert_eq!(rejected["request_decoding"]["content_encoding"], "br");
    let rejected_paths = of_kind(&rows, "request_path", rejected);
    let top_p = rejected_paths
        .iter()
        .find(|p| p["path"] == "/top_p")
        .expect("br request exports /top_p");
    assert_eq!(top_p["verdict"], "rejected");
    assert_eq!(top_p["error_message"], "top_p must be <= 1");
    let body_paths = of_kind(&rows, "response_path", rejected);
    assert!(!body_paths.is_empty());
    for path in body_paths {
        assert_eq!(path["event_index"], -1);
        assert_eq!(
            path["raw_artifact_id"],
            rejected["response_decoding"]["artifact_id"]
        );
    }

    // ---- 4. no terminator -------------------------------------------------
    let open = exchange(&rows, "no-terminator");
    let open_events = of_kind(&rows, "stream_event", open);
    assert_eq!(open_events.len(), 1);
    assert_eq!(open_events[0]["terminator"], false);
    assert_eq!(open["terminal"]["semantic"], Value::Null);

    // ---- 5. undecodable ---------------------------------------------------
    let broken = exchange(&rows, "undecodable");
    assert_eq!(
        broken["response_decoding"],
        json!({
            "content_encoding": "gzip",
            "source_artifact_id": broken["response_artifact_id"],
            "artifact_id": null,
            "derivation_version": null,
            "state": "undecodable",
        })
    );
    assert!(of_kind(&rows, "response_path", broken).is_empty());
    assert_eq!(
        artifact(&rows, &out, &broken["response_artifact_id"]),
        b"this is not gzip",
        "raw evidence survives a failed decode"
    );
}

// ---------------------------------------------------------------------------
// Run provenance
// ---------------------------------------------------------------------------

async fn control(proxy: u16, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let body = serde_json::to_vec(body).unwrap();
    let response = send(
        proxy,
        method,
        path,
        &[("Content-Type", "application/json")],
        &body,
    )
    .await;
    let text = String::from_utf8(response).unwrap();
    let status = text[9..12].parse().unwrap();
    let json = text.split("\r\n\r\n").nth(1).unwrap_or("null");
    (status, serde_json::from_str(json).unwrap())
}

fn manifest(run_id: &str) -> Value {
    json!({
        "capture_schema": "snoop.v2",
        "capture_id": "cap_test",
        "run_id": run_id,
        "started_at": "2026-09-23T00:00:00Z",
        "harness_name": "pi",
        "harness_version": "0.70.1",
        "executable_path": "/opt/pi/bin/pi",
        "args": ["-p", "hello"],
        "cwd": "/work",
        "environment_snapshot": {},
        "extensions": [],
        "libraries": {"@earendil-works/pi-ai": "2.7.0"},
        "redaction_policy": "hash_secrets_v1",
        "snoop_version": "0.0.0-launcher",
    })
}

#[tokio::test]
async fn a_pinned_run_manifest_reaches_only_its_own_port() {
    let temp = tempfile::tempdir().unwrap();
    let log_dir = temp.path().join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();
    let proxy = start_proxy(&log_dir, 2).await;

    // Malformed manifests are refused, not dropped.
    let (status, _) = control(
        proxy,
        "POST",
        "/__snoop/channels",
        &json!({"channel": "bad", "manifest": {"harness_name": 7}}),
    )
    .await;
    assert_eq!(status, 400);

    let (status, allocation) = control(
        proxy,
        "POST",
        "/__snoop/channels",
        &json!({"channel": "run_pinned", "manifest": manifest("run_pinned")}),
    )
    .await;
    assert_eq!(status, 200, "{allocation}");
    assert_eq!(allocation["provenance"], true);
    let run_port = allocation["port"].as_u64().unwrap() as u16;
    assert_ne!(run_port, proxy);

    // Re-allocating the channel cannot re-attribute it.
    let (status, _) = control(
        proxy,
        "POST",
        "/__snoop/channels",
        &json!({"channel": "run_pinned", "manifest": manifest("run_other")}),
    )
    .await;
    assert_eq!(status, 409);

    let reply = || {
        http_response(
            "200 OK",
            &[("Content-Type", "application/json")],
            br#"{"model":"gpt-5"}"#,
        )
    };
    let pinned_up = upstream(reply()).await;
    let untagged_up = upstream(reply()).await;
    let spoof_up = upstream(reply()).await;
    let body = br#"{"model":"gpt-5"}"#;
    let headers = |probe: &'static str| {
        [
            ("Content-Type", "application/json"),
            ("X-Snoop-Probe-Id", probe),
        ]
    };
    send(
        run_port,
        "POST",
        &format!("/http://127.0.0.1:{pinned_up}/v1/responses"),
        &headers("pinned"),
        body,
    )
    .await;
    send(
        proxy,
        "POST",
        &format!("/http://127.0.0.1:{untagged_up}/v1/responses"),
        &headers("untagged"),
        body,
    )
    .await;
    // Naming the run's channel from another port does not borrow its identity.
    send(
        proxy,
        "POST",
        &format!("/http://127.0.0.1:{spoof_up}/v1/responses"),
        &[
            ("Content-Type", "application/json"),
            ("X-Snoop-Probe-Id", "spoof"),
            ("X-Snoop-Channel", "run_pinned"),
        ],
        body,
    )
    .await;

    let captures = capture_files(&log_dir, 3).await;
    let mut rows = Vec::new();
    for (index, capture) in captures.iter().enumerate() {
        rows.extend(export_and_import(
            capture,
            &temp.path().join(format!("bundle{index}")),
        ));
    }

    let pinned = exchange(&rows, "pinned");
    assert_eq!(pinned["channel"], "run_pinned");
    let provenance = &pinned["provenance"];
    assert_eq!(provenance["harness_name"], "pi");
    assert_eq!(provenance["harness_version"], "0.70.1");
    assert_eq!(provenance["executable_path"], "/opt/pi/bin/pi");
    assert_eq!(
        provenance["libraries"],
        json!({"@earendil-works/pi-ai": "2.7.0"})
    );
    assert_eq!(provenance["run_id"], "run_pinned");
    assert_eq!(provenance["discovery"]["source"], "run-manifest");
    assert_eq!(provenance["discovery"]["unavailable"], json!([]));
    // The recording daemon's version, not the launcher's.
    assert_eq!(provenance["snoop_version"], env!("CARGO_PKG_VERSION"));

    for probe in ["untagged", "spoof"] {
        let provenance = &exchange(&rows, probe)["provenance"];
        assert_eq!(provenance["discovery"]["source"], "capture-record+recorder");
        assert_eq!(provenance["harness_version"], Value::Null, "{probe}");
        assert_eq!(provenance["libraries"], Value::Null, "{probe}");
        assert!(
            provenance["discovery"]["unavailable"]
                .as_array()
                .unwrap()
                .contains(&json!("harness_version")),
            "{probe}"
        );
    }
}

/// The three library-discovery states survive the daemon hop distinctly.
#[tokio::test]
async fn library_discovery_states_survive_the_control_api() {
    let temp = tempfile::tempdir().unwrap();
    let log_dir = temp.path().join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();
    let proxy = start_proxy(&log_dir, 2).await;

    let mut not_run = manifest("run_absent");
    not_run.as_object_mut().unwrap().remove("libraries");
    let mut found_nothing = manifest("run_null");
    found_nothing["libraries"] = Value::Null;
    found_nothing["harness_version"] = Value::Null;

    let mut expected = Vec::new();
    for (channel, manifest, libraries, unavailable) in [
        ("run_absent", not_run, Value::Null, json!(["libraries"])),
        (
            "run_null",
            found_nothing,
            json!({}),
            json!(["harness_version"]),
        ),
    ] {
        let (status, allocation) = control(
            proxy,
            "POST",
            "/__snoop/channels",
            &json!({"channel": channel, "manifest": manifest}),
        )
        .await;
        assert_eq!(status, 200, "{allocation}");
        let port = allocation["port"].as_u64().unwrap() as u16;
        let up = upstream(http_response(
            "200 OK",
            &[("Content-Type", "application/json")],
            b"{}",
        ))
        .await;
        send(
            port,
            "POST",
            &format!("/http://127.0.0.1:{up}/v1/responses"),
            &[
                ("Content-Type", "application/json"),
                ("X-Snoop-Probe-Id", channel),
            ],
            b"{}",
        )
        .await;
        expected.push((channel, libraries, unavailable));
    }

    let captures = capture_files(&log_dir, 2).await;
    let mut rows = Vec::new();
    for (index, capture) in captures.iter().enumerate() {
        rows.extend(export_and_import(
            capture,
            &temp.path().join(format!("bundle{index}")),
        ));
    }
    for (channel, libraries, unavailable) in expected {
        let provenance = &exchange(&rows, channel)["provenance"];
        assert_eq!(provenance["libraries"], libraries, "{channel}");
        assert_eq!(
            provenance["discovery"]["unavailable"], unavailable,
            "{channel}"
        );
    }
}

/// The capture artifact covers the complete-line prefix only: a trailing
/// partial JSONL line stays outside the exported prefix, the export still
/// succeeds, and the reference importer accepts the bundle.
#[tokio::test]
async fn export_covers_the_complete_line_prefix_and_excludes_a_trailing_partial() {
    let temp = tempfile::tempdir().unwrap();
    let log_dir = temp.path().join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();
    let proxy = start_proxy(&log_dir, 0).await;
    let up = upstream(http_response(
        "200 OK",
        &[("Content-Type", "application/json")],
        b"{}",
    ))
    .await;
    send(
        proxy,
        "POST",
        &format!("/http://127.0.0.1:{up}/v1/responses"),
        &[("Content-Type", "application/json")],
        b"{}",
    )
    .await;
    let capture = capture_files(&log_dir, 1).await.pop().unwrap();

    // Wait for the record, then append a partial JSON line the writer has
    // not finished.
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
    loop {
        let text = std::fs::read_to_string(&capture).unwrap();
        if text.contains("exchange_id") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "record never appeared"
        );
        tokio::time::sleep(tokio::time::Duration::from_millis(25)).await;
    }
    {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&capture)
            .unwrap();
        std::io::Write::write_all(&mut file, b"{").unwrap();
    }

    let out_dir = temp.path().join("bundle");
    let summary =
        snoop::contract_export::export_capture(&capture, &out_dir.join("export.ndjson")).unwrap();
    assert!(summary.skipped.is_empty(), "skips: {:?}", summary.skipped);
    assert_eq!(summary.exchanges, 1);

    // The capture artifact holds the prefix, not the appended partial byte.
    let rows: Vec<Value> = std::fs::read_to_string(out_dir.join("export.ndjson"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let capture_row = rows
        .iter()
        .find(|row| row["kind"] == "artifact" && row["media_type"] == "application/x-ndjson")
        .unwrap();
    let bytes = std::fs::read(out_dir.join(capture_row["path"].as_str().unwrap())).unwrap();
    assert_eq!(bytes.last(), Some(&b'\n'));
    assert_eq!(std::str::from_utf8(&bytes).unwrap().lines().count(), 1);
    assert!(!String::from_utf8(bytes).unwrap().ends_with("{"));

    // The full prefix must satisfy the reference importer's digest and
    // identity checks.
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    contract_import::import(&mut db, &out_dir, &rows).expect("reference import");
}

/// Production-shaped nested mutations must reject with zero stored rows;
/// the synthetic fixture's whole-record capture-line comparison must not be
/// the mechanism that catches them.
#[tokio::test]
async fn nested_mutations_reject_on_production_shaped_captures() {
    let temp = tempfile::tempdir().unwrap();
    let log_dir = temp.path().join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();
    let proxy = start_proxy(&log_dir, 0).await;
    let up = upstream(http_response(
        "200 OK",
        &[("Content-Type", "application/json")],
        br#"{"model":"m"}"#,
    ))
    .await;
    send(
        proxy,
        "POST",
        &format!("/http://127.0.0.1:{up}/v1/responses"),
        &[("Content-Type", "application/json")],
        b"{}",
    )
    .await;
    let capture = capture_files(&log_dir, 1).await.pop().unwrap();
    let out_dir = temp.path().join("bundle");
    export_and_import(&capture, &out_dir);
    let good: Vec<Value> = std::fs::read_to_string(out_dir.join("export.ndjson"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();

    let mut attempts = Vec::new();
    for name in [
        "terminal_missing_semantic",
        "terminal_unknown_field",
        "duration_resolution_missing",
        "terminal_transport_outcome_unknown_value",
    ] {
        let mut rows = good.clone();
        let record = rows
            .iter_mut()
            .find(|row| row["kind"] == "exchange")
            .unwrap();
        match name {
            "terminal_missing_semantic" => {
                record["terminal"]
                    .as_object_mut()
                    .unwrap()
                    .remove("semantic")
                    .unwrap();
            }
            "terminal_unknown_field" => {
                record["terminal"]["review_unknown_field"] = json!("sentinel");
            }
            "duration_resolution_missing" => {
                record
                    .as_object_mut()
                    .unwrap()
                    .remove("duration_resolution")
                    .unwrap();
            }
            "terminal_transport_outcome_unknown_value" => {
                record["terminal"]["transport_outcome"] = json!("review-invented");
            }
            _ => unreachable!(),
        }
        attempts.push((name, rows));
    }

    for (name, rows) in attempts {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let result = contract_import::import(&mut db, &out_dir, &rows);
        let stored: i64 = db
            .query_row("SELECT count(*) FROM exchanges", [], |row| row.get(0))
            .unwrap();
        let error = result.expect_err("mutation must reject").to_string();
        assert_eq!(stored, 0, "{name} stored rows before failing");
        eprintln!("rejected {name}: {error}");
    }
}

/// The empty-read rule follows the read path, not the exported transport: an
/// SSE body without a content-type is relayed through the buffered path,
/// records zero-length reads, and still exports `transport: sse`.
#[tokio::test]
async fn inferred_sse_exports_sse_transport_with_recorded_empty_reads() {
    let temp = tempfile::tempdir().unwrap();
    let body = b"data: {\"type\":\"x\"}\n\ndata: [DONE]\n\n";
    let upstream_port = upstream(http_response("200 OK", &[], body)).await;
    let proxy_port = start_proxy(temp.path(), 0).await;
    let _ = send(
        proxy_port,
        "POST",
        &format!("/http://127.0.0.1:{upstream_port}/v1/stream"),
        &[
            ("Content-Type", "application/json"),
            ("X-Snoop-Probe-Id", "inferred-sse"),
        ],
        b"{}",
    )
    .await;
    let files = capture_files(temp.path(), 1).await;
    let line = std::fs::read_to_string(&files[0]).unwrap();
    assert!(line.contains("sse-inferred-absent-content-type"), "{line}");
    let out = tempfile::tempdir().unwrap();
    let rows = export_and_import(&files[0], out.path());
    let exchange = exchange(&rows, "inferred-sse");
    assert_eq!(exchange["transport"], "sse");
    let timing = rows
        .iter()
        .find(|r| {
            r["kind"] == "exchange_timing"
                && r["exchange_id"] == exchange["exchange_id"]
                && r["side"] == "response"
        })
        .unwrap();
    assert_eq!(timing["state"], "complete");
    assert_eq!(timing["empty_reads"], "recorded");
}
