//! P5-provenance: the recorder says what it is; it never speaks for the client.
//!
//! Manifest R3.2 wants the capturing snoop's version in the exported evidence.
//! R3.1 wants harness identity, which only a harness-launching command can
//! discover. These tests hold the line between them: a direct probe the daemon
//! serves carries a recorder and no harness facts, and no reader substitutes
//! its own version for a recorder that was never written.

// The sink-side stamp is covered by a unit test in `src/capture_sink.rs`,
// because `CaptureSink::new` is crate-private. These tests own the export
// side: what a reader may and may not conclude from a captured record.
use serde_json::Value;
use sha2::{Digest, Sha256};
use snoop::contract_export::{EvidenceClass, ExportOptions, export_capture_with};
use snoop::models::{
    BodyRef, CaptureRecord, ContentDigest, RecorderInfo, RequestLogRecord, ResponseLogRecord,
    RunManifest,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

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

/// One http exchange, shaped like the callback probe: a real request and
/// response body so the exporter produces a full exchange row.
fn record(dir: &Path, exchange_id: &str) -> CaptureRecord {
    let request_bytes = br#"{"model":"snoop-callback","input":"Synthetic probe."}"#;
    let response_bytes = br#"{"id":"resp_1","model":"snoop-callback","output":[]}"#;
    CaptureRecord {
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
            // What the wire presented as. Behind CPA this is the proxy, not
            // the client that actually sent the turn.
            harness: "codex".to_string(),
            headers: [("content-type".to_string(), "application/json".to_string())]
                .into_iter()
                .collect(),
            body_ref: Some(sidecar(
                dir,
                &format!("{exchange_id}-request.json"),
                request_bytes,
            )),
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: [("content-type".to_string(), "application/json".to_string())]
                .into_iter()
                .collect(),
            bytes_len: response_bytes.len(),
            body_ref: Some(sidecar(
                dir,
                &format!("{exchange_id}-response.json"),
                response_bytes,
            )),
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: Some("fixture:text-turn-1".to_string()),
        transport_flags: vec![],
    }
}

fn write_capture(dir: &Path, records: &[CaptureRecord]) -> PathBuf {
    let capture = dir.join("capture_test.jsonl");
    let mut text = String::new();
    for record in records {
        text.push_str(&serde_json::to_string(record).unwrap());
        text.push('\n');
    }
    fs::write(&capture, text).unwrap();
    capture
}

/// Export and return the single exchange row's provenance block.
fn exported_provenance(dir: &Path, records: &[CaptureRecord]) -> Value {
    let capture = write_capture(dir, records);
    let export = dir.join("out/export.ndjson");
    // These records are fixture-marked, so the class guard requires the
    // fixture class; provenance is orthogonal to it.
    export_capture_with(
        &capture,
        &export,
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap();
    fs::read_to_string(&export)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|row| row["kind"] == "exchange")
        .expect("one exchange row")["provenance"]
        .clone()
}

fn unavailable(provenance: &Value) -> Vec<String> {
    provenance["discovery"]["unavailable"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn the_recorder_version_reaches_the_export_without_harness_claims() {
    let dir = tempfile::tempdir().unwrap();
    let mut record = record(dir.path(), "ex-1");
    record.recorder = Some(RecorderInfo {
        snoop_version: "0.11.0".to_string(),
        capture_schema: "snoop.v2".to_string(),
        redaction_policy: "hash_secrets_v1".to_string(),
    });

    let provenance = exported_provenance(dir.path(), &[record]);

    assert_eq!(provenance["snoop_version"], "0.11.0");
    assert_eq!(provenance["discovery"]["source"], "capture-record+recorder");
    assert!(!unavailable(&provenance).contains(&"snoop_version".to_string()));
    // R3.1 stays open and says so: nothing here discovered a harness.
    assert!(provenance["harness_version"].is_null());
    assert!(provenance["executable_path"].is_null());
    assert!(provenance["libraries"].is_null());
    for field in ["harness_version", "executable_path", "libraries"] {
        assert!(
            unavailable(&provenance).contains(&field.to_string()),
            "{field} must still be declared unavailable: {provenance}"
        );
    }
    // The wire label is reported as-is, not corrected and not versioned.
    assert_eq!(provenance["harness_name"], "codex");
}

#[test]
fn a_recorder_version_unlike_the_exporters_own_survives_verbatim() {
    let dir = tempfile::tempdir().unwrap();
    let mut record = record(dir.path(), "ex-1");
    record.recorder = Some(RecorderInfo {
        snoop_version: "0.0.0-recorded-by-another-build".to_string(),
        capture_schema: "snoop.v2".to_string(),
        redaction_policy: "hash_secrets_v1".to_string(),
    });

    let provenance = exported_provenance(dir.path(), &[record]);

    assert_eq!(
        provenance["snoop_version"], "0.0.0-recorded-by-another-build",
        "the exporter must report who recorded the bytes, not what is exporting them"
    );
    assert_ne!(provenance["snoop_version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn a_record_without_a_recorder_keeps_a_null_version() {
    let dir = tempfile::tempdir().unwrap();
    let provenance = exported_provenance(dir.path(), &[record(dir.path(), "ex-1")]);

    assert!(
        provenance["snoop_version"].is_null(),
        "an older capture has no recorder, and the exporter must not backfill its own version"
    );
    assert_eq!(provenance["discovery"]["source"], "capture-record");
    assert!(unavailable(&provenance).contains(&"snoop_version".to_string()));
    // Defaults for the two policy fields stay the documented v2 constants.
    assert_eq!(provenance["capture_schema"], "snoop.v2");
    assert_eq!(provenance["redaction_policy"], "hash_secrets_v1");
}

#[test]
fn a_full_run_manifest_still_wins_over_the_recorder() {
    let dir = tempfile::tempdir().unwrap();
    let mut record = record(dir.path(), "ex-1");
    record.recorder = Some(RecorderInfo {
        snoop_version: "0.0.0-recorder".to_string(),
        capture_schema: "snoop.v2".to_string(),
        redaction_policy: "hash_secrets_v1".to_string(),
    });
    record.provenance = Some(RunManifest {
        capture_schema: "snoop.v2".to_string(),
        capture_id: "cap_1".to_string(),
        run_id: "run_1".to_string(),
        started_at: "2026-09-21T00:00:00Z".to_string(),
        harness_name: "pi".to_string(),
        harness_version: Some("0.85.1".to_string()),
        executable_path: "/usr/bin/pi".to_string(),
        args: vec![],
        cwd: "/tmp".to_string(),
        environment_snapshot: BTreeMap::new(),
        extensions: vec![],
        libraries: None,
        redaction_policy: "hash_secrets_v1".to_string(),
        snoop_version: "0.11.0-manifest".to_string(),
        harness_config: Some(serde_json::json!({"binary_sha256": "ab"})),
        capture_spec: Some("full".to_string()),
    });

    let provenance = exported_provenance(dir.path(), &[record]);

    // harness_config and capture_spec stay on the capture record. The
    // reference importer validates this object with an exact key set.
    let keys: Vec<&str> = provenance
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "capture_schema",
            "carve_version",
            "discovery",
            "executable_path",
            "harness_name",
            "harness_version",
            "libraries",
            "redaction_policy",
            "run_id",
            "snoop_version",
            "timing_version"
        ]
    );

    // The harness-launching command knew more about the harness; its manifest
    // is the record of harness identity.
    assert_eq!(provenance["harness_name"], "pi");
    assert_eq!(provenance["harness_version"], "0.85.1");
    assert_eq!(provenance["discovery"]["source"], "run-manifest");
    // The manifest's version is the launching CLI's. The recorder is the snoop
    // that captured the bytes, which is what R3.2 asks for.
    assert_eq!(provenance["snoop_version"], "0.0.0-recorder");
}
