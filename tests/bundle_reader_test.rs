//! Work 4 — bundle reader core: synthetic `snoop.contract.v3` bundles
//! exercised against `snoop::bundle::BundleArchive` and
//! `snoop::store::CaptureArchive::from_bundle`/`open`.
//!
//! These bundles are hand-built, not produced by the (still-v2) exporter.
//! `Bundle` is the one helper: swap its call sites for real exporter output
//! once Works 2/3 land without changing the assertions below.
//!
//! Frozen contract: docs/behavior-evidence-v3.md plus
//! docs/contract-export-v3.md.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use snoop::bundle::{BodySource, BundleArchive, Limitation, Side};
use snoop::store::CaptureArchive;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const SCHEMA_VERSION: &str = "snoop.contract.v3";
const EVIDENCE_CLASS: &str = "mock-serialization";

/// Minimal writer for a synthetic bundle directory: `export.ndjson` plus
/// `bytes/<artifact_id>.*` sidecars, built line by line.
struct Bundle {
    dir: PathBuf,
    lines: Vec<Value>,
}

impl Bundle {
    fn new(dir: &Path) -> Self {
        std::fs::create_dir_all(dir.join("bytes")).unwrap();
        Bundle {
            dir: dir.to_path_buf(),
            lines: Vec::new(),
        }
    }

    /// Write real bytes to `bytes/<sha256>.txt` and emit a correct
    /// `artifact` row. Returns the artifact id.
    fn artifact(&mut self, bytes: &[u8], media_type: &str) -> String {
        let id = format!("{:x}", Sha256::digest(bytes));
        let rel = format!("bytes/{id}.txt");
        std::fs::write(self.dir.join(&rel), bytes).unwrap();
        self.lines.push(json!({
            "schema_version": SCHEMA_VERSION,
            "evidence_class": EVIDENCE_CLASS,
            "kind": "artifact",
            "artifact_id": id,
            "path": rel,
            "bytes_len": bytes.len(),
            "media_type": media_type,
        }));
        id
    }

    /// Emit a deliberately wrong `artifact` row: real bytes on disk, but a
    /// caller-supplied (wrong) id/path/length in the export line.
    fn artifact_row(&mut self, artifact_id: &str, path: &str, bytes_len: u64, media_type: &str) {
        self.lines.push(json!({
            "schema_version": SCHEMA_VERSION,
            "evidence_class": EVIDENCE_CLASS,
            "kind": "artifact",
            "artifact_id": artifact_id,
            "path": path,
            "bytes_len": bytes_len,
            "media_type": media_type,
        }));
    }

    fn push(&mut self, row: Value) {
        self.lines.push(row);
    }

    fn write(&self) {
        let mut out = String::new();
        for line in &self.lines {
            out.push_str(&serde_json::to_string(line).unwrap());
            out.push('\n');
        }
        std::fs::write(self.dir.join("export.ndjson"), out).unwrap();
    }
}

fn boundary_not_applicable(exchange_id: &str, name: &str) -> Value {
    json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_boundary",
        "exchange_id": exchange_id, "boundary": name, "state": "not-applicable",
        "observation_point": null, "http_version": null, "http_version_source": null, "status": null,
        "order": "unavailable", "name_case": "unavailable", "duplicates": "unavailable",
        "head_artifact_id": null, "header_count": null, "headers": null,
        "transformations": [], "transformations_state": "not-applicable", "omissions": [],
    })
}

fn timing_not_applicable(exchange_id: &str, side: &str) -> Value {
    json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_timing",
        "exchange_id": exchange_id, "side": side, "state": "not-applicable",
        "timing_artifact_id": null, "reads": null, "bytes_total": null, "last_read_offset_us": null,
        "empty_reads": null, "entity_artifact_id": null, "event_mapping": null, "event_mapping_reason": null,
    })
}

fn base_exchange(exchange_id: &str, transport: &str) -> Value {
    json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange",
        "exchange_id": exchange_id,
        "observed_at": "2026-09-27T00:00:00Z",
        "capture_artifact_id": null, "capture_line": null,
        "target_host": "api.fixture.test", "target_port": 443,
        "method": "POST", "raw_path": "/v1/messages", "raw_query": null,
        "requested_model": "test-model-1", "reported_models": [],
        "transport": transport,
        "status": 200, "response_origin": "upstream",
        "request_artifact_id": null, "response_artifact_id": null,
        "request_evidence": "unknown", "response_evidence": "unknown",
        "request_decoding": null, "response_decoding": null,
        "request_interpretation": "unavailable", "response_interpretation": "unavailable",
        "channel": null, "probe_id": null,
        "provenance": {
            "snoop_version": "0.0.0-test",
            "capture_schema": "snoop.v3",
            "redaction_policy": "hash_secrets_v1",
        },
        "duration_basis": "pipeline-start-to-record", "duration_us": 12_345, "duration_resolution": "microsecond",
        "derivation_version": null,
        "omissions": [],
    })
}

/// A complete, boring HTTP JSON exchange: every boundary `observed`,
/// response timing `complete`, no content encoding. Used as the "complete
/// path" baseline that several tests share.
fn complete_http_exchange(bundle: &mut Bundle, exchange_id: &str) {
    let req_body = br#"{"model":"test-model-1","messages":[{"role":"user","content":"hi"}]}"#;
    let resp_body =
        br#"{"id":"resp_1","model":"test-model-1","content":[{"type":"text","text":"hello"}]}"#;
    let req_id = bundle.artifact(req_body, "application/json");
    let resp_id = bundle.artifact(resp_body, "application/json");
    let timing_json = json!({
        "version": 1, "granularity": "transport-read",
        "chunks": [{"offset_us": 0, "len": resp_body.len()}],
        "exchange_id": exchange_id,
    });
    let timing_bytes = serde_json::to_vec(&timing_json).unwrap();
    let timing_id = bundle.artifact(&timing_bytes, "application/x-snoop-timing+json");
    let received_head = bundle.artifact(b"POST /v1/messages HTTP/1.1\r\n\r\n", "message/http-head");
    let relayed_head = bundle.artifact(b"HTTP/1.1 200 OK\r\n\r\n", "message/http-head");

    let mut ex = base_exchange(exchange_id, "http");
    ex["request_artifact_id"] = json!(req_id);
    ex["response_artifact_id"] = json!(resp_id);
    ex["request_evidence"] = json!("complete");
    ex["response_evidence"] = json!("complete");
    ex["request_interpretation"] = json!("json");
    ex["response_interpretation"] = json!("json");
    bundle.push(ex);

    bundle.push(timing_not_applicable(exchange_id, "request"));
    bundle.push(json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_timing",
        "exchange_id": exchange_id, "side": "response", "state": "complete",
        "timing_artifact_id": timing_id, "reads": 1, "bytes_total": resp_body.len(),
        "last_read_offset_us": 0, "empty_reads": "recorded", "entity_artifact_id": resp_id,
        "event_mapping": null, "event_mapping_reason": null,
    }));

    bundle.push(json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_boundary",
        "exchange_id": exchange_id, "boundary": "received-request", "state": "observed",
        "observation_point": "client-socket-head", "http_version": "HTTP/1.1", "http_version_source": "request-line",
        "status": null, "order": "wire-order", "name_case": "wire-case", "duplicates": "preserved",
        "head_artifact_id": received_head, "header_count": 2,
        "headers": [["content-type", "application/json"], ["user-agent", "claude-cli/1.0"]],
        "transformations": [], "transformations_state": "not-applicable", "omissions": [],
    }));
    bundle.push(json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_boundary",
        "exchange_id": exchange_id, "boundary": "forwarded-request", "state": "observed",
        "observation_point": "upstream-socket-head", "http_version": "HTTP/1.1", "http_version_source": "request-line",
        "status": null, "order": "wire-order", "name_case": "wire-case", "duplicates": "preserved",
        "head_artifact_id": received_head, "header_count": 2,
        "headers": [["content-type", "application/json"], ["accept", "*/*"]],
        "transformations": [{"code": "library-added", "header_name": "accept"}],
        "transformations_state": "complete", "omissions": [],
    }));
    bundle.push(json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_boundary",
        "exchange_id": exchange_id, "boundary": "upstream-response", "state": "observed",
        "observation_point": "client-library-headermap", "http_version": "HTTP/1.1", "http_version_source": "negotiated-response",
        "status": 200, "order": "library-map-order", "name_case": "library-lowercased", "duplicates": "preserved",
        "head_artifact_id": relayed_head, "header_count": 1,
        "headers": [["content-type", "application/json"]],
        "transformations": [], "transformations_state": "not-applicable", "omissions": [],
    }));
    bundle.push(json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_boundary",
        "exchange_id": exchange_id, "boundary": "relayed-response", "state": "observed",
        "observation_point": "client-socket-head", "http_version": "HTTP/1.1", "http_version_source": "written-by-snoop",
        "status": 200, "order": "wire-order", "name_case": "wire-case", "duplicates": "preserved",
        "head_artifact_id": relayed_head, "header_count": 1,
        "headers": [["content-type", "application/json"]],
        "transformations": [], "transformations_state": "complete", "omissions": [],
    }));
}

// ---------------------------------------------------------------------------
// Digest / length / path-escape rejection
// ---------------------------------------------------------------------------

#[test]
fn open_rejects_digest_mismatch() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    let real_id = bundle.artifact(b"hello world", "text/plain");
    // Corrupt the on-disk bytes after the correct row was recorded.
    std::fs::write(
        tmp.path().join(format!("bytes/{real_id}.txt")),
        b"tampered!!!",
    )
    .unwrap();
    bundle.write();

    let err = format!("{:?}", BundleArchive::open(tmp.path()).unwrap_err());
    assert!(err.contains("digest mismatch"), "unexpected error: {err}");
}

#[test]
fn open_rejects_length_mismatch() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    let bytes = b"hello world";
    let id = format!("{:x}", Sha256::digest(bytes));
    std::fs::write(tmp.path().join(format!("bytes/{id}.txt")), bytes).unwrap();
    // Claim a length that does not match the real file.
    bundle.artifact_row(&id, &format!("bytes/{id}.txt"), 999, "text/plain");
    bundle.write();

    let err = format!("{:?}", BundleArchive::open(tmp.path()).unwrap_err());
    assert!(err.contains("length mismatch"), "unexpected error: {err}");
}

#[test]
fn open_rejects_absolute_artifact_path() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    let bytes = b"secret";
    let outside = tmp.path().parent().unwrap().join("outside-abs.txt");
    std::fs::write(&outside, bytes).unwrap();
    let id = format!("{:x}", Sha256::digest(bytes));
    bundle.artifact_row(
        &id,
        outside.to_str().unwrap(),
        bytes.len() as u64,
        "text/plain",
    );
    bundle.write();

    let err = format!("{:?}", BundleArchive::open(tmp.path()).unwrap_err());
    assert!(
        err.contains("plain relative path") || err.contains("escapes"),
        "unexpected error: {err}"
    );
    std::fs::remove_file(&outside).ok();
}

#[test]
fn open_rejects_parent_traversal_artifact_path() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    let bytes = b"secret";
    let outside = tmp.path().parent().unwrap().join("outside-rel.txt");
    std::fs::write(&outside, bytes).unwrap();
    let id = format!("{:x}", Sha256::digest(bytes));
    bundle.artifact_row(&id, "../outside-rel.txt", bytes.len() as u64, "text/plain");
    bundle.write();

    let err = format!("{:?}", BundleArchive::open(tmp.path()).unwrap_err());
    assert!(
        err.contains("plain relative path") || err.contains("escapes"),
        "unexpected error: {err}"
    );
    std::fs::remove_file(&outside).ok();
}

#[cfg(unix)]
#[test]
fn open_rejects_symlink_escape() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    let bytes = b"secret via symlink";
    let outside = tmp
        .path()
        .parent()
        .unwrap()
        .join("outside-symlink-target.txt");
    std::fs::write(&outside, bytes).unwrap();
    let link = tmp.path().join("bytes/escape.txt");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let id = format!("{:x}", Sha256::digest(bytes));
    bundle.artifact_row(&id, "bytes/escape.txt", bytes.len() as u64, "text/plain");
    bundle.write();

    let err = format!("{:?}", BundleArchive::open(tmp.path()).unwrap_err());
    assert!(
        err.contains("escapes bundle directory"),
        "unexpected error: {err}"
    );
    std::fs::remove_file(&outside).ok();
}

// ---------------------------------------------------------------------------
// v2 rejection
// ---------------------------------------------------------------------------

#[test]
fn open_rejects_v2_bundle() {
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("bytes")).unwrap();
    let line = json!({
        "schema_version": "snoop.contract.v2",
        "evidence_class": "mock-serialization",
        "kind": "exchange",
        "exchange_id": "v2-exchange",
    });
    std::fs::write(tmp.path().join("export.ndjson"), format!("{line}\n")).unwrap();

    let err = BundleArchive::open(tmp.path()).unwrap_err().to_string();
    assert!(err.contains("snoop.contract.v3"), "unexpected error: {err}");
    assert!(
        err.contains("v2") || err.contains("unsupported"),
        "unexpected error: {err}"
    );
}

// ---------------------------------------------------------------------------
// Body source selection: Raw / Decoded / DerivedWsSse
// ---------------------------------------------------------------------------

#[test]
fn body_source_selects_raw_for_identity_encoding() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    complete_http_exchange(&mut bundle, "ex-raw");
    bundle.write();

    let archive = BundleArchive::open(tmp.path()).unwrap();
    let req = archive.body_source("ex-raw", Side::Request).unwrap();
    let resp = archive.body_source("ex-raw", Side::Response).unwrap();
    assert!(
        matches!(req, BodySource::Raw { .. }),
        "expected Raw request body, got {req:?}"
    );
    assert!(
        matches!(resp, BodySource::Raw { .. }),
        "expected Raw response body, got {resp:?}"
    );
    assert_eq!(
        resp.bytes().unwrap(),
        &br#"{"id":"resp_1","model":"test-model-1","content":[{"type":"text","text":"hello"}]}"#[..]
    );
}

#[test]
fn body_source_selects_decoded_view_over_raw_encoded_bytes() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    let raw_encoded = b"\x1f\x8b\x00\x00fake-gzip-bytes-not-real-gzip";
    let decoded_sse = b"event: message\ndata: {\"type\":\"content_block_delta\"}\n\n";
    let raw_id = bundle.artifact(raw_encoded, "application/octet-stream");
    let decoded_id = bundle.artifact(decoded_sse, "text/event-stream");

    let mut ex = base_exchange("ex-decoded", "sse");
    ex["request_artifact_id"] = Value::Null;
    ex["request_evidence"] = json!("no-entity");
    ex["request_interpretation"] = json!("no-body");
    ex["response_artifact_id"] = json!(raw_id);
    ex["response_evidence"] = json!("complete");
    ex["response_interpretation"] = json!("stream");
    ex["response_decoding"] = json!({
        "content_encoding": "gzip",
        "source_artifact_id": raw_id,
        "artifact_id": decoded_id,
        "derivation_version": "http-content-decoding.v1",
        "state": "decoded",
    });
    bundle.push(ex);
    bundle.push(timing_not_applicable("ex-decoded", "request"));
    bundle.push(json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_timing",
        "exchange_id": "ex-decoded", "side": "response", "state": "complete",
        "timing_artifact_id": null, "reads": 1, "bytes_total": raw_encoded.len(),
        "last_read_offset_us": 0, "empty_reads": "dropped", "entity_artifact_id": null,
        "event_mapping": "unavailable", "event_mapping_reason": "content-encoded",
    }));
    for name in [
        "received-request",
        "forwarded-request",
        "upstream-response",
        "relayed-response",
    ] {
        bundle.push(boundary_not_applicable("ex-decoded", name));
    }
    bundle.write();

    let archive = BundleArchive::open(tmp.path()).unwrap();
    let resp = archive.body_source("ex-decoded", Side::Response).unwrap();
    match &resp {
        BodySource::Decoded {
            artifact_id,
            source_artifact_id,
            derivation_version,
            bytes,
        } => {
            assert_eq!(artifact_id, &decoded_id);
            assert_eq!(source_artifact_id, &raw_id);
            assert_eq!(derivation_version, "http-content-decoding.v1");
            assert_eq!(bytes, decoded_sse);
        }
        other => panic!("expected Decoded, got {other:?}"),
    }
    // The raw encoded bytes are still independently resolvable...
    assert_eq!(archive.artifact_bytes(&raw_id).unwrap(), &raw_encoded[..]);
    // ...but the selected view never returns them: Decoded carries only the
    // decoded artifact, never a fallback to the raw encoded bytes.
    assert_ne!(resp.bytes().unwrap(), &raw_encoded[..]);
}

#[test]
fn body_source_selects_derived_ws_sse_for_ws_turn_response_always() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    let client_frame = br#"{"type":"response.create"}"#;
    let derived_sse = b"event: message\ndata: {\"type\":\"response.completed\"}\n\n";
    let req_id = bundle.artifact(client_frame, "application/json");
    let resp_id = bundle.artifact(derived_sse, "text/event-stream");

    let mut ex = base_exchange("ex-ws-turn", "ws-turn");
    ex["request_artifact_id"] = json!(req_id);
    ex["request_evidence"] = json!("complete");
    ex["request_interpretation"] = json!("json");
    ex["response_artifact_id"] = json!(resp_id);
    ex["response_evidence"] = json!("complete");
    ex["response_interpretation"] = json!("stream");
    // No decoding object at all: the ws-turn rule must not depend on it.
    ex["response_decoding"] = Value::Null;
    ex["derivation_version"] = json!("snoop.ws-responses-lanes.v1");
    bundle.push(ex);
    for side in ["request", "response"] {
        bundle.push(timing_not_applicable("ex-ws-turn", side));
    }
    for name in [
        "received-request",
        "forwarded-request",
        "upstream-response",
        "relayed-response",
    ] {
        bundle.push(boundary_not_applicable("ex-ws-turn", name));
    }
    bundle.write();

    let archive = BundleArchive::open(tmp.path()).unwrap();
    let resp = archive.body_source("ex-ws-turn", Side::Response).unwrap();
    match &resp {
        BodySource::DerivedWsSse {
            artifact_id,
            derivation_version,
            bytes,
        } => {
            assert_eq!(artifact_id, &resp_id);
            assert_eq!(derivation_version, "snoop.ws-responses-lanes.v1");
            assert_eq!(bytes, derived_sse);
        }
        other => panic!("expected DerivedWsSse, got {other:?}"),
    }
    // The request side of the same turn is the recorded client frame: Raw,
    // never derived.
    let req = archive.body_source("ex-ws-turn", Side::Request).unwrap();
    assert!(
        matches!(req, BodySource::Raw { .. }),
        "expected Raw request body, got {req:?}"
    );
}

// ---------------------------------------------------------------------------
// Unavailable states: limitations, never substitutions
// ---------------------------------------------------------------------------

#[test]
fn unavailable_body_yields_limitation_not_substitution() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    let mut ex = base_exchange("ex-unavailable", "http");
    ex["request_artifact_id"] = Value::Null;
    ex["request_evidence"] = json!("capture-disabled");
    ex["request_interpretation"] = json!("unavailable");
    ex["response_artifact_id"] = Value::Null;
    ex["response_evidence"] = json!("capture-disabled");
    ex["response_interpretation"] = json!("unavailable");
    bundle.push(ex);
    bundle.push(timing_not_applicable("ex-unavailable", "request"));
    bundle.push(json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_timing",
        "exchange_id": "ex-unavailable", "side": "response", "state": "capture-disabled",
        "timing_artifact_id": null, "reads": null, "bytes_total": null, "last_read_offset_us": null,
        "empty_reads": null, "entity_artifact_id": null, "event_mapping": null, "event_mapping_reason": null,
    }));
    for name in [
        "received-request",
        "forwarded-request",
        "upstream-response",
        "relayed-response",
    ] {
        bundle.push(boundary_not_applicable("ex-unavailable", name));
    }
    bundle.write();

    let archive = BundleArchive::open(tmp.path()).unwrap();
    let req = archive
        .body_source("ex-unavailable", Side::Request)
        .unwrap();
    let resp = archive
        .body_source("ex-unavailable", Side::Response)
        .unwrap();
    assert!(matches!(req, BodySource::Unavailable { .. }));
    assert!(matches!(resp, BodySource::Unavailable { .. }));
    assert_eq!(req.bytes(), None);
    assert_eq!(resp.bytes(), None);

    let limitations = archive.limitations("ex-unavailable").unwrap();
    assert!(
        limitations.contains(&Limitation::BodyUnavailable {
            side: "request".to_string(),
            state: "capture-disabled".to_string(),
            interpretation: "unavailable".to_string(),
        }),
        "limitations: {limitations:?}"
    );
    assert!(
        limitations.contains(&Limitation::BodyUnavailable {
            side: "response".to_string(),
            state: "capture-disabled".to_string(),
            interpretation: "unavailable".to_string(),
        }),
        "limitations: {limitations:?}"
    );
    assert!(
        limitations.contains(&Limitation::TimingUnavailable {
            side: "response".to_string(),
            state: "capture-disabled".to_string(),
        }),
        "limitations: {limitations:?}"
    );

    // The bridged CaptureRecord must not fabricate a body: no raw_body_json,
    // no carving, on either side.
    let (record, record_limitations) =
        snoop::bundle::build_capture_record(&archive, "ex-unavailable").unwrap();
    assert!(record.request.raw_body_json.is_none());
    assert!(record.request.carving.is_none());
    assert!(record.response.raw_body_json.is_none());
    assert!(record.response.carving.is_none());
    assert_eq!(record_limitations, limitations);
}

#[test]
fn undecodable_response_stays_unavailable_even_though_raw_bytes_resolve() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    let raw_bytes = b"not-actually-valid-gzip";
    let raw_id = bundle.artifact(raw_bytes, "application/octet-stream");

    let mut ex = base_exchange("ex-undecodable", "http");
    ex["request_artifact_id"] = Value::Null;
    ex["request_evidence"] = json!("no-entity");
    ex["request_interpretation"] = json!("no-body");
    ex["response_artifact_id"] = json!(raw_id);
    ex["response_evidence"] = json!("complete");
    ex["response_interpretation"] = json!("undecodable");
    ex["response_decoding"] = json!({
        "content_encoding": "gzip",
        "source_artifact_id": raw_id,
        "artifact_id": null,
        "derivation_version": null,
        "state": "undecodable",
    });
    bundle.push(ex);
    for side in ["request", "response"] {
        bundle.push(timing_not_applicable("ex-undecodable", side));
    }
    for name in [
        "received-request",
        "forwarded-request",
        "upstream-response",
        "relayed-response",
    ] {
        bundle.push(boundary_not_applicable("ex-undecodable", name));
    }
    bundle.write();

    let archive = BundleArchive::open(tmp.path()).unwrap();
    // The raw artifact itself is present and verifiable...
    assert_eq!(archive.artifact_bytes(&raw_id).unwrap(), &raw_bytes[..]);
    // ...but the selected response view is Unavailable: undecodable means no
    // selected view, and the reader must not fall back to the raw bytes.
    let resp = archive
        .body_source("ex-undecodable", Side::Response)
        .unwrap();
    assert!(
        matches!(resp, BodySource::Unavailable { .. }),
        "expected Unavailable, got {resp:?}"
    );
    assert_eq!(resp.bytes(), None);
}

#[test]
fn forwarded_request_reconstructed_and_http2_unavailable_are_named_limitations() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());

    // Exchange 1: forwarded-request reconstructed (no connector tap).
    let mut ex1 = base_exchange("ex-reconstructed", "http");
    ex1["request_artifact_id"] = Value::Null;
    ex1["request_evidence"] = json!("no-entity");
    ex1["request_interpretation"] = json!("no-body");
    ex1["response_artifact_id"] = Value::Null;
    ex1["response_evidence"] = json!("no-entity");
    ex1["response_interpretation"] = json!("no-body");
    bundle.push(ex1);
    for side in ["request", "response"] {
        bundle.push(timing_not_applicable("ex-reconstructed", side));
    }
    bundle.push(boundary_not_applicable(
        "ex-reconstructed",
        "received-request",
    ));
    bundle.push(json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_boundary",
        "exchange_id": "ex-reconstructed", "boundary": "forwarded-request", "state": "reconstructed",
        "observation_point": "snoop-to-client-library", "http_version": null, "http_version_source": null,
        "status": null, "order": "occurrence-list-order", "name_case": "unavailable", "duplicates": "preserved",
        "head_artifact_id": null, "header_count": 1, "headers": [["content-type", "application/json"]],
        "transformations": [], "transformations_state": "partial", "omissions": [],
    }));
    bundle.push(boundary_not_applicable(
        "ex-reconstructed",
        "upstream-response",
    ));
    bundle.push(boundary_not_applicable(
        "ex-reconstructed",
        "relayed-response",
    ));

    // Exchange 2: forwarded-request unavailable, upstream negotiated HTTP/2.
    let mut ex2 = base_exchange("ex-http2", "http");
    ex2["request_artifact_id"] = Value::Null;
    ex2["request_evidence"] = json!("no-entity");
    ex2["request_interpretation"] = json!("no-body");
    ex2["response_artifact_id"] = Value::Null;
    ex2["response_evidence"] = json!("no-entity");
    ex2["response_interpretation"] = json!("no-body");
    bundle.push(ex2);
    for side in ["request", "response"] {
        bundle.push(timing_not_applicable("ex-http2", side));
    }
    bundle.push(boundary_not_applicable("ex-http2", "received-request"));
    bundle.push(json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_boundary",
        "exchange_id": "ex-http2", "boundary": "forwarded-request", "state": "unavailable",
        "observation_point": null, "http_version": null, "http_version_source": null, "status": null,
        "order": "unavailable", "name_case": "unavailable", "duplicates": "unavailable",
        "head_artifact_id": null, "header_count": null, "headers": null,
        "transformations": [], "transformations_state": "partial", "omissions": [],
    }));
    bundle.push(json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_boundary",
        "exchange_id": "ex-http2", "boundary": "upstream-response", "state": "observed",
        "observation_point": "client-library-headermap", "http_version": "HTTP/2", "http_version_source": "negotiated-response",
        "status": 200, "order": "library-map-order", "name_case": "library-lowercased", "duplicates": "preserved",
        "head_artifact_id": null, "header_count": 1, "headers": [["content-type", "application/json"]],
        "transformations": [], "transformations_state": "not-applicable", "omissions": [],
    }));
    bundle.push(boundary_not_applicable("ex-http2", "relayed-response"));
    bundle.write();

    let archive = BundleArchive::open(tmp.path()).unwrap();

    let reconstructed = archive.limitations("ex-reconstructed").unwrap();
    assert!(
        reconstructed.contains(&Limitation::ForwardedRequestReconstructed),
        "{reconstructed:?}"
    );
    assert!(
        reconstructed.contains(&Limitation::BoundaryNameCaseUnavailable {
            boundary: "forwarded-request".to_string(),
            name_case: "unavailable".to_string(),
        }),
        "{reconstructed:?}"
    );

    let http2 = archive.limitations("ex-http2").unwrap();
    assert!(
        http2.contains(&Limitation::ForwardedRequestHttp2Unavailable),
        "{http2:?}"
    );
    assert!(
        !http2.iter().any(|l| matches!(l, Limitation::BoundaryUnavailable { boundary, .. } if boundary == "forwarded-request")),
        "HTTP/2-unavailable should be reported by its named variant, not the generic one: {http2:?}"
    );
}

#[test]
fn boundary_omission_is_reported_as_a_limitation() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    let mut ex = base_exchange("ex-omission", "http");
    ex["request_artifact_id"] = Value::Null;
    ex["request_evidence"] = json!("no-entity");
    ex["request_interpretation"] = json!("no-body");
    ex["response_artifact_id"] = Value::Null;
    ex["response_evidence"] = json!("no-entity");
    ex["response_interpretation"] = json!("no-body");
    bundle.push(ex);
    for side in ["request", "response"] {
        bundle.push(timing_not_applicable("ex-omission", side));
    }
    bundle.push(json!({
        "schema_version": SCHEMA_VERSION, "evidence_class": EVIDENCE_CLASS, "kind": "exchange_boundary",
        "exchange_id": "ex-omission", "boundary": "received-request", "state": "observed",
        "observation_point": "client-socket-head", "http_version": "HTTP/1.1", "http_version_source": "request-line",
        "status": null, "order": "wire-order", "name_case": "wire-case", "duplicates": "preserved",
        "head_artifact_id": null, "header_count": 1,
        "headers": [["authorization", null]],
        "transformations": [], "transformations_state": "not-applicable",
        "omissions": [{"pointer": "/headers/0/1", "reason": "unsafe-value"}],
    }));
    for name in ["forwarded-request", "upstream-response", "relayed-response"] {
        bundle.push(boundary_not_applicable("ex-omission", name));
    }
    bundle.write();

    let archive = BundleArchive::open(tmp.path()).unwrap();
    let limitations = archive.limitations("ex-omission").unwrap();
    assert!(
        limitations.contains(&Limitation::Omission {
            pointer: "/headers/0/1".to_string(),
            reason: "unsafe-value".to_string(),
        }),
        "{limitations:?}"
    );

    let (record, _) = snoop::bundle::build_capture_record(&archive, "ex-omission").unwrap();
    // The null-value header must not appear as a fabricated empty string.
    assert!(!record.request.headers.contains_key("authorization"));
}

// ---------------------------------------------------------------------------
// Bridge: CaptureArchive::from_bundle / open auto-detection
// ---------------------------------------------------------------------------

#[test]
fn from_bundle_records_carry_no_recorder_view_fields() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    complete_http_exchange(&mut bundle, "ex-bridge");
    bundle.write();

    let archive = CaptureArchive::from_bundle(tmp.path()).unwrap();
    assert_eq!(archive.report.parsed_count, 1);
    assert_eq!(
        archive.report.skipped_count, 0,
        "{:?}",
        archive.report.skipped_reasons
    );
    let record = &archive.records[0];
    assert_eq!(record.exchange_id, "ex-bridge");
    assert!(record.request.body_ref.is_none());
    assert!(record.request.http_raw_body_ref.is_none());
    assert!(record.response.body_ref.is_none());
    assert!(record.response.http_raw_body_ref.is_none());
    assert!(record.response.timing_ref.is_none());

    // Authorized-source content did make it through: the JSON body parsed
    // from the raw artifact, carved, with headers from the boundary rows.
    assert!(record.request.raw_body_json.is_some());
    assert!(record.request.carving.is_some());
    assert!(record.response.raw_body_json.is_some());
    assert_eq!(
        record
            .request
            .headers
            .get("content-type")
            .map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        record
            .response
            .headers
            .get("content-type")
            .map(String::as_str),
        Some("application/json")
    );

    // v3 evidence made it into the recorder-interface field, not just a
    // side channel.
    assert_eq!(record.evidence.duration_us, Some(12_345));
    assert_eq!(
        record.evidence.response_timing,
        snoop::models::EvidenceState::Complete
    );
    assert!(record.evidence.boundaries.is_some());
}

#[test]
fn open_auto_detects_bundle_directory() {
    let tmp = TempDir::new().unwrap();
    let mut bundle = Bundle::new(tmp.path());
    complete_http_exchange(&mut bundle, "ex-autodetect");
    bundle.write();

    let via_open = CaptureArchive::open(tmp.path()).unwrap();
    let via_from_bundle = CaptureArchive::from_bundle(tmp.path()).unwrap();
    assert_eq!(via_open.records.len(), 1);
    assert_eq!(
        via_open.records[0].exchange_id,
        via_from_bundle.records[0].exchange_id
    );
    assert_eq!(
        via_open.report.parsed_count,
        via_from_bundle.report.parsed_count
    );
}

#[test]
fn bundle_alone_in_a_fresh_tempdir_works() {
    let tmp = TempDir::new().unwrap();
    // Nothing else in this directory: no capture jsonl, no manifest.
    let mut bundle = Bundle::new(tmp.path());
    complete_http_exchange(&mut bundle, "ex-solo");
    bundle.write();

    let entries: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(entries.iter().any(|n| n == "export.ndjson"));
    assert!(entries.iter().any(|n| n == "bytes"));

    let archive = CaptureArchive::open(tmp.path()).unwrap();
    assert_eq!(archive.records.len(), 1);
    assert_eq!(archive.records[0].exchange_id, "ex-solo");
}
