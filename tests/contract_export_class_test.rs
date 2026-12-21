//! P5-class: the exported evidence class is an explicit, bundle-uniform export
//! choice, not an inference from the upstream address.
//!
//! A local fixture standing in for a provider must not produce rows that a
//! consumer's `live_*` views accept. The class is therefore selected when the
//! bundle is written: editing rows afterwards leaves the bundle attributing
//! itself to a class its run never declared. Loopback stays neutral on purpose:
//! `tests/contract_export_wire_test.rs` exports a genuine loopback upstream as
//! a live observation, and a real provider can be served locally.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use snoop::contract_export::{
    EVIDENCE_CLASS, EvidenceClass, ExportOptions, export_capture, export_capture_with,
};
use snoop::models::{
    BodyRef, CaptureRecord, ContentDigest, EvidenceState, RequestLogRecord, ResponseLogRecord,
};
use std::fs;
use std::path::{Path, PathBuf};

const MOCK: &str = "mock-serialization";

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Write one body sidecar beside the capture and reference it the way the
/// daemon does, so the exporter reads real bytes and verifies a real digest.
fn sidecar(dir: &Path, name: &str, bytes: &[u8]) -> BodyRef {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    BodyRef {
        path: path.to_string_lossy().into_owned(),
        digest: ContentDigest {
            len: bytes.len(),
            sha256: hex_sha256(bytes),
        },
    }
}

/// One http exchange with both raw wire entities present, so the capture
/// produces every row kind the exporter stamps a class onto except the
/// streamed ones. Only the raw HTTP entity is an authorized body source.
fn http_record(dir: &Path, exchange_id: &str, channel: &str, probe_id: Option<&str>) -> Value {
    let request_bytes = br#"{"model":"snoop-callback","input":"Synthetic probe."}"#;
    let response_bytes = br#"{"id":"resp_1","model":"snoop-callback","output":[]}"#;
    let record = CaptureRecord {
        evidence: Default::default(),
        exchange_id: exchange_id.to_string(),
        timestamp: "2026-09-21T00:00:00Z".to_string(),
        duration_ms: 3,
        request: RequestLogRecord {
            method: "POST".to_string(),
            target_url: "http://127.0.0.1:18420/v1/responses".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: Some(18420),
            path: "/v1/responses".to_string(),
            raw_path: "/v1/responses".to_string(),
            headers: [("content-type".to_string(), "application/json".to_string())]
                .into_iter()
                .collect(),
            http_raw_body_ref: Some(sidecar(
                dir,
                &format!("{exchange_id}-request.json"),
                request_bytes,
            )),
            http_raw_evidence: EvidenceState::Complete,
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: [("content-type".to_string(), "application/json".to_string())]
                .into_iter()
                .collect(),
            bytes_len: response_bytes.len(),
            http_raw_body_ref: Some(sidecar(
                dir,
                &format!("{exchange_id}-response.json"),
                response_bytes,
            )),
            http_raw_evidence: EvidenceState::Complete,
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: channel.to_string(),
        probe_id: probe_id.map(str::to_string),
        transport_flags: vec![],
    };
    serde_json::to_value(record).unwrap()
}

fn write_capture(dir: &Path, records: &[Value]) -> PathBuf {
    let capture = dir.join("capture_test.jsonl");
    let mut text = String::new();
    for record in records {
        text.push_str(&serde_json::to_string(record).unwrap());
        text.push('\n');
    }
    fs::write(&capture, text).unwrap();
    capture
}

fn rows(export: &Path) -> Vec<Value> {
    fs::read_to_string(export)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn classes(rows: &[Value]) -> Vec<String> {
    let mut seen: Vec<String> = rows
        .iter()
        .map(|row| row["evidence_class"].as_str().unwrap().to_string())
        .collect();
    seen.sort();
    seen.dedup();
    seen
}

fn kinds(rows: &[Value]) -> Vec<String> {
    let mut seen: Vec<String> = rows
        .iter()
        .map(|row| row["kind"].as_str().unwrap().to_string())
        .collect();
    seen.sort();
    seen.dedup();
    seen
}

#[test]
fn the_default_export_is_still_a_live_observation() {
    let dir = tempfile::tempdir().unwrap();
    let capture = write_capture(dir.path(), &[http_record(dir.path(), "ex-1", "", None)]);
    let export = dir.path().join("out/export.ndjson");

    let summary = export_capture(&capture, &export).unwrap();
    assert_eq!(summary.exchanges, 1);

    let rows = rows(&export);
    assert_eq!(classes(&rows), vec![EVIDENCE_CLASS.to_string()]);
    // The default path is the one every existing caller and test uses.
    assert_eq!(EVIDENCE_CLASS, "live-observation");
}

#[test]
fn the_mock_class_reaches_every_row_kind_in_the_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let capture = write_capture(
        dir.path(),
        &[http_record(dir.path(), "ex-1", "probe", None)],
    );
    let export = dir.path().join("out/export.ndjson");

    export_capture_with(
        &capture,
        &export,
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap();

    let rows = rows(&export);
    // Bundle-uniform: one class across artifacts, the exchange and its paths.
    assert_eq!(classes(&rows), vec![MOCK.to_string()]);
    assert!(
        kinds(&rows).contains(&"artifact".to_string())
            && kinds(&rows).contains(&"exchange".to_string())
            && kinds(&rows).contains(&"request_path".to_string())
            && kinds(&rows).contains(&"response_path".to_string()),
        "expected the class on artifact, exchange and both path kinds, saw {:?}",
        kinds(&rows)
    );
    assert!(
        !rows
            .iter()
            .any(|row| row["evidence_class"] == json!(EVIDENCE_CLASS)),
        "a mock bundle must not carry a single live-observation row"
    );
}

#[test]
fn a_fixture_probe_id_cannot_be_exported_as_live() {
    let dir = tempfile::tempdir().unwrap();
    let capture = write_capture(
        dir.path(),
        &[
            http_record(dir.path(), "ex-1", "", None),
            http_record(dir.path(), "ex-2", "", Some("fixture:text-turn-1")),
        ],
    );
    let export = dir.path().join("out/export.ndjson");

    let err = export_capture(&capture, &export).unwrap_err().to_string();
    assert!(
        err.contains("line 2") && err.contains("fixture:text-turn-1") && err.contains(MOCK),
        "the refusal must name the line, the marker and the right class: {err}"
    );
    // Nothing is written, so there is no mislabeled bundle to retract.
    assert!(!export.exists(), "a refused export must not write records");
    assert!(
        !dir.path().join("out/bytes").exists(),
        "a refused export must not write artifacts"
    );
}

#[test]
fn a_fixture_channel_cannot_be_exported_as_live_but_exports_as_mock() {
    let dir = tempfile::tempdir().unwrap();
    let capture = write_capture(
        dir.path(),
        &[http_record(dir.path(), "ex-1", "Fixture", None)],
    );
    let live = dir.path().join("live/export.ndjson");
    let mock = dir.path().join("mock/export.ndjson");

    let err = export_capture(&capture, &live).unwrap_err().to_string();
    assert!(
        err.contains("line 1") && err.contains("channel"),
        "channel marker must be refused by name: {err}"
    );

    export_capture_with(
        &capture,
        &mock,
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap();
    assert_eq!(classes(&rows(&mock)), vec![MOCK.to_string()]);
}

#[test]
fn unmarked_loopback_traffic_stays_live_by_default() {
    // The wire test's guarantee in miniature: the class follows the operator's
    // declaration, never the address. A fixture must be marked or exported
    // explicitly; loopback alone proves nothing about who answered.
    let dir = tempfile::tempdir().unwrap();
    let capture = write_capture(
        dir.path(),
        &[http_record(dir.path(), "ex-1", "default", None)],
    );
    let export = dir.path().join("out/export.ndjson");

    export_capture(&capture, &export).unwrap();
    assert_eq!(classes(&rows(&export)), vec![EVIDENCE_CLASS.to_string()]);
}

#[test]
fn only_the_two_declared_classes_parse() {
    assert_eq!(
        EvidenceClass::parse("live-observation").unwrap(),
        EvidenceClass::LiveObservation
    );
    assert_eq!(
        EvidenceClass::parse(" mock-serialization ").unwrap(),
        EvidenceClass::MockSerialization
    );
    assert_eq!(EvidenceClass::default(), EvidenceClass::LiveObservation);
    for bogus in ["", "live", "mock", "fixture", "Live-Observation"] {
        let err = EvidenceClass::parse(bogus).unwrap_err().to_string();
        assert!(
            err.contains("unknown evidence class") && err.contains(MOCK),
            "{bogus:?} must be refused with the accepted spellings: {err}"
        );
    }
}

#[test]
fn the_cli_documents_the_flag_and_refuses_an_invalid_class() {
    let dir = tempfile::tempdir().unwrap();
    let capture = write_capture(dir.path(), &[http_record(dir.path(), "ex-1", "", None)]);

    let help = std::process::Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(["db", "export-contract", "--help"])
        .output()
        .unwrap();
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_text.contains("--evidence-class")
            && help_text.contains(MOCK)
            && help_text.contains(EVIDENCE_CLASS),
        "help must name the flag and both classes: {help_text}"
    );

    let bad = std::process::Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args([
            "db",
            "export-contract",
            "--capture",
            capture.to_str().unwrap(),
            "--out",
            dir.path().join("bad/export.ndjson").to_str().unwrap(),
            "--evidence-class",
            "fixture",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "an unknown class must fail the run");
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("unknown evidence class"),
        "the failure must say why: {}",
        String::from_utf8_lossy(&bad.stderr)
    );
    assert!(
        !dir.path().join("bad").exists(),
        "a refused class must not write a bundle"
    );
}
