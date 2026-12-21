//! Exported body artifacts and derived rows require source evidence.
//! The requested model source must match the observed value.
//!
//! Each record carries only recorder views (`body_ref`, inline
//! `raw_body_json`), never the raw HTTP entity, which is how a capture with
//! `http_raw` off looks. Before the revision the exporter turned those views
//! into artifacts and path rows, and labelled a surviving body model `path`.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use snoop::contract_export::export_capture;
use snoop::models::{
    BodyRef, CaptureRecord, ContentDigest, EvidenceState, RequestLogRecord, ResponseLogRecord,
};
use snoop::reported_model::ReportedModel;
use std::fs;
use std::path::Path;

fn sidecar(dir: &Path, name: &str, bytes: &[u8]) -> BodyRef {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    BodyRef {
        path: path.to_string_lossy().into_owned(),
        digest: ContentDigest {
            len: bytes.len(),
            sha256: format!("{:x}", Sha256::digest(bytes)),
        },
    }
}

/// One http exchange whose bodies exist only as recorder views.
fn recorder_view_record(dir: &Path, id: &str, raw_path: &str, model: &str) -> Value {
    let request = serde_json::to_vec(&json!({"model": model, "input": "x"})).unwrap();
    let record = CaptureRecord {
        evidence: Default::default(),
        exchange_id: id.to_string(),
        timestamp: "2026-09-27T00:00:00Z".to_string(),
        duration_ms: 1,
        request: RequestLogRecord {
            method: "POST".to_string(),
            target_host: "api.fixture.test".to_string(),
            target_port: Some(443),
            path: raw_path.to_string(),
            raw_path: raw_path.to_string(),
            model: model.to_string(),
            headers: [("content-type".to_string(), "application/json".to_string())]
                .into_iter()
                .collect(),
            body_ref: Some(sidecar(dir, &format!("{id}-request.json"), &request)),
            raw_body_json: Some(json!({"model": model})),
            http_raw_evidence: EvidenceState::CaptureDisabled,
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: [("content-type".to_string(), "application/json".to_string())]
                .into_iter()
                .collect(),
            body_ref: Some(sidecar(
                dir,
                &format!("{id}-response.json"),
                br#"{"ok":true}"#,
            )),
            raw_body_json: Some(json!({"ok": true})),
            http_raw_evidence: EvidenceState::CaptureDisabled,
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: vec![],
    };
    serde_json::to_value(record).unwrap()
}

fn export(dir: &Path, records: &[Value]) -> Vec<Value> {
    let capture = dir.join("capture_test.jsonl");
    let text: String = records.iter().map(|r| format!("{r}\n")).collect();
    fs::write(&capture, text).unwrap();
    let out = dir.join("out/export.ndjson");
    export_capture(&capture, &out).unwrap();
    fs::read_to_string(out)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn recorder_views_are_not_body_sources_and_models_need_an_observed_match() {
    let dir = tempfile::tempdir().unwrap();
    let rows = export(
        dir.path(),
        &[
            // The model survives capture, but no body view is exported and
            // the path names no model: the source is unknown, not `path`.
            recorder_view_record(dir.path(), "ex-body-model", "/v1/responses", "m-1"),
            // The path really names the model: `path` is an observed match.
            recorder_view_record(
                dir.path(),
                "ex-path-model",
                "/v1beta/models/m-2:generateContent",
                "m-2",
            ),
        ],
    );
    let exchange = |id: &str| {
        rows.iter()
            .find(|r| r["kind"] == "exchange" && r["exchange_id"] == id)
            .unwrap()
    };
    for id in ["ex-body-model", "ex-path-model"] {
        let ex = exchange(id);
        assert_eq!(ex["request_artifact_id"], Value::Null, "{id}");
        assert_eq!(ex["response_artifact_id"], Value::Null, "{id}");
        assert_eq!(ex["request_interpretation"], "unavailable", "{id}");
        assert_eq!(ex["response_interpretation"], "unavailable", "{id}");
    }
    assert!(
        !rows
            .iter()
            .any(|r| matches!(r["kind"].as_str(), Some("request_path" | "response_path"))),
        "no path row may derive from a recorder view"
    );
    // Only the capture itself is an artifact.
    assert_eq!(rows.iter().filter(|r| r["kind"] == "artifact").count(), 1);
    assert_eq!(exchange("ex-body-model")["requested_model"], "m-1");
    assert_eq!(
        exchange("ex-body-model")["requested_model_source"],
        Value::Null
    );
    assert_eq!(
        exchange("ex-path-model")["requested_model_source"],
        json!({"source": "path", "pointer": null})
    );
}

#[test]
fn without_a_response_view_only_header_model_observations_survive() {
    let dir = tempfile::tempdir().unwrap();
    let mut record = recorder_view_record(dir.path(), "ex-reported", "/v1/responses", "m-1");
    // The recorder saw a body model; the exported bundle has no view for it.
    record["response"]["reported_models"] = serde_json::to_value(vec![ReportedModel {
        model: "body-model".into(),
        source: "body".into(),
        pointer: Some("/model".into()),
        event_index: -1,
    }])
    .unwrap();
    record["response"]["headers"]["openai-model"] = "header-model".into();
    let rows = export(dir.path(), &[record]);
    let exchange = rows.iter().find(|r| r["kind"] == "exchange").unwrap();
    assert_eq!(exchange["response_interpretation"], "unavailable");
    assert_eq!(
        exchange["reported_models"],
        json!([{"model": "header-model", "source": "openai-model", "pointer": null, "event_index": -1}])
    );
}
