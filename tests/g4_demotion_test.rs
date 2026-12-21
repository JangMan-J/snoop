//! G4 gate: the capture path runs on carvings; payload aliases are demoted.
//!
//! Proves the end-to-end claims of ADR 0009 at the record level: capture-spec
//! shape derivation prefers the carving (closing the cloudcode blindness in
//! the *stored* record, not just in a view helper), and legacy flat records
//! re-parsed from disk gain carvings + derived params without the registry.

use snoop::capture_spec::CaptureSpec;
use snoop::carver::carve_json;
use snoop::models::CaptureRecord;
use snoop::record_parser::parse_legacy_flat_record;

fn record_with_request(request: snoop::models::RequestLogRecord) -> CaptureRecord {
    CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2026-08-16T21:00:00Z".to_string(),
        duration_ms: 0,
        request,
        response: snoop::models::ResponseLogRecord::default(),
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: Vec::new(),
    }
}

fn cloudcode_body() -> serde_json::Value {
    serde_json::json!({
        "project": "synthetic-project",
        "model": "gemini-3.6-flash-low",
        "request": {
            "contents": [
                {"role": "user", "parts": [{"text": "hi"}]},
                {"role": "model", "parts": [{"text": "hello"}]}
            ],
            "generationConfig": {"maxOutputTokens": 65536}
        },
        "requestType": "agent"
    })
}

#[test]
fn g4_capture_spec_derives_body_shape_from_carving() {
    let body = cloudcode_body();
    let mut record = record_with_request(snoop::models::RequestLogRecord {
        raw_body_json: Some(body.clone()),
        carving: Some(carve_json(&body)),
        ..Default::default()
    });
    CaptureSpec::shape().apply(&mut record);
    let shape = record.request.body_shape.expect("body_shape derived");
    assert_eq!(
        shape.messages.len(),
        2,
        "cloudcode messages visible in stored shape"
    );
    assert_eq!(shape.messages[0].role, "user");
}

#[test]
fn g4_legacy_records_without_carving_still_get_shapes() {
    let body = cloudcode_body();
    let mut record = record_with_request(snoop::models::RequestLogRecord {
        raw_body_json: Some(body),
        carving: None, // snoop.v1-era record
        ..Default::default()
    });
    CaptureSpec::shape().apply(&mut record);
    assert!(
        record.request.body_shape.is_some(),
        "legacy fallback path retained"
    );
}

#[test]
fn g4_reparsed_flat_records_gain_carvings_and_derived_params() {
    let flat = serde_json::json!({
        "timestamp": "2026-08-16T21:00:00Z",
        "request": {
            "method": "POST",
            "target_url": "https://cloudcode-pa.googleapis.com/v1internal:streamGenerateContent",
            "target_host": "cloudcode-pa.googleapis.com",
            "path": "/v1internal:streamGenerateContent",
            "headers": {"user-agent": "antigravity/1.15.8 linux/amd64"},
            "body": cloudcode_body()
        },
        "response": {"status": 200}
    });
    let record = parse_legacy_flat_record(&flat).expect("parse flat record");
    assert!(
        record.request.carving.is_some(),
        "carving populated on re-parse"
    );
    let known = &record.request.known_params;
    assert_eq!(known.model.as_deref(), Some("gemini-3.6-flash-low"));
    assert_eq!(known.max_tokens, Some(65536));
    assert_eq!(known.messages_count, 2);
}

#[test]
fn g4_records_roundtrip_with_carvings() {
    let body = cloudcode_body();
    let record = record_with_request(snoop::models::RequestLogRecord {
        raw_body_json: Some(body.clone()),
        carving: Some(carve_json(&body)),
        ..Default::default()
    });
    let json = serde_json::to_string(&record).expect("serialize");
    let back: CaptureRecord = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(record, back, "carving-bearing records round-trip");

    // And v1-era records (no carving key at all) still deserialize.
    let mut v1 = serde_json::to_value(&record).unwrap();
    v1["request"].as_object_mut().unwrap().remove("carving");
    let legacy: CaptureRecord = serde_json::from_value(v1).expect("v1 record deserializes");
    assert!(legacy.request.carving.is_none());
}
