//! Send real stdio traffic through the recorder, exporter and v3 reference importer.
use rusqlite::Connection;
use serde_json::Value;
use snoop::contract_export::{EvidenceClass, ExportOptions, export_capture_with};
use snoop::log_streamer::find_latest_jsonl_log;
use std::io::Write;
use std::process::{Command, Stdio};

#[path = "support/contract_import.rs"]
mod contract_import;

fn check_stdio_import(command: &[&str], input: &[u8], path: &str) {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args([
            "capture",
            "--transport",
            "stdio",
            "--targets",
            "full",
            "--log-dir",
        ])
        .arg(dir.path())
        .args(["--channel", "demo", "--"])
        .args(command)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    assert!(child.wait().unwrap().success());

    let capture = find_latest_jsonl_log(dir.path().to_str().unwrap()).unwrap();
    let root = dir.path().join("bundle");
    let export = root.join("export.ndjson");
    export_capture_with(
        &capture,
        &export,
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap();
    let rows: Vec<Value> = std::fs::read_to_string(export)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("fixtures/contract-v3/schema.sql"))
        .unwrap();
    contract_import::import(&mut db, &root, &rows).unwrap();
    let record: String = db
        .query_row("SELECT record FROM exchanges", [], |row| row.get(0))
        .unwrap();
    let exchange: Value = serde_json::from_str(&record).unwrap();
    assert_eq!(exchange["method"], "STDIO");
    assert_eq!(exchange["raw_path"], path);
    assert_eq!(exchange.get("target_port"), Some(&Value::Null));
    assert_eq!(exchange["duration_basis"], "stdio-request-to-response");
}

#[test]
fn stdio_rpc_imports_without_a_network_port() {
    check_stdio_import(
        &["python3", "tests/support/mcp_server.py"],
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n",
        "/ping",
    );
}

#[test]
fn raw_stdio_imports_with_chunk_timing() {
    check_stdio_import(&["cat"], b"offline echo\n", "/stdio");
}
