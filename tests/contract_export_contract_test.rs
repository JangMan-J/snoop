//! Export synthetic exchanges and verify the independent consumer projection.
//! Frozen contract: `docs/behavior-evidence-v3.md`.

use rusqlite::Connection;
use serde_json::{Value, json};
use snoop::contract_export::{EvidenceClass, ExportOptions, export_capture_with};
use snoop::models::{Boundary, BoundaryState, EmptyReads, ObservationPoint, TransformationsState};
use std::collections::BTreeMap;
use std::path::Path;
#[path = "support/contract_import.rs"]
mod contract_import;
use contract_import::{TABLES, artifact_bytes, import, required_fields};

#[path = "support/synthetic_bundle.rs"]
mod synthetic_bundle;
use synthetic_bundle::*;
const SCHEMA: &str = include_str!("fixtures/contract-v3/schema.sql");

fn records() -> Vec<Value> {
    std::fs::read_to_string(root().join("export.ndjson"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// API classification declared for the generated bundle, from its wire facts:
/// the six POST /v1/responses exchanges carry /model + /input (openai-responses);
/// the GET /api/v1/models exchange is a listing, not a model request (null).
fn seed_exchange_api(db: &Connection) {
    let basis =
        json!({"path_pattern": "/responses(\\?|$)", "pointers": ["/model", "/input"]}).to_string();
    let listing = json!({"reason": "no model-request path"}).to_string();
    let mut stmt = db
        .prepare("INSERT INTO exchange_api VALUES (?, ?, ?, ?)")
        .unwrap();
    for n in [1, 2, 3, 4, 5, 7] {
        stmt.execute(rusqlite::params![
            format!("019a0000-0000-7000-8000-00000000000{n}"),
            "openai-responses",
            "v1/responses",
            basis,
        ])
        .unwrap();
    }
    stmt.execute(rusqlite::params![
        "019a0000-0000-7000-8000-000000000006",
        Option::<String>::None,
        "api/v1/models",
        listing,
    ])
    .unwrap();
}

fn database() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    db
}

#[test]
fn exchange_api_covers_every_fixture_exchange() {
    let db = loaded();
    let mut stmt = db
        .prepare("SELECT exchange_id, api, endpoint FROM exchange_api ORDER BY exchange_id")
        .unwrap();
    let rows: Vec<(String, Option<String>, String)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows.len(), 7, "one api row per fixture exchange");
    for (id, api, endpoint) in &rows {
        if id.ends_with("0006") {
            assert_eq!(
                (api, endpoint.as_str()),
                (&None, "api/v1/models"),
                "the listing has no api"
            );
        } else {
            assert_eq!(
                (api.as_deref(), endpoint.as_str()),
                (Some("openai-responses"), "v1/responses"),
                "POST /v1/responses with /model + /input is openai-responses"
            );
        }
    }
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM request_facts WHERE api = 'openai-responses'"
        ),
        count(
            &db,
            "SELECT count(*) FROM request_facts WHERE endpoint = 'v1/responses'"
        ),
        "request_facts carries the declared api"
    );
}

fn loaded() -> Connection {
    let mut db = database();
    import(&mut db, &root(), &records()).unwrap();
    // Exchanges exist now, so the declared classification can reference them.
    seed_exchange_api(&db);
    db
}

fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn total(db: &Connection) -> i64 {
    TABLES
        .iter()
        .map(|table| count(db, &format!("SELECT count(*) FROM {table}")))
        .sum()
}

fn of_kind<'a>(rows: &'a [Value], kind: &str) -> Vec<&'a Value> {
    rows.iter().filter(|r| r["kind"] == kind).collect()
}

fn exchange<'a>(rows: &'a [Value], id: &str) -> &'a Value {
    of_kind(rows, "exchange")
        .into_iter()
        .find(|r| r["exchange_id"] == id)
        .unwrap_or_else(|| panic!("exchange {id} not exported"))
}

#[test]
fn the_fixture_imports_cleanly_and_every_field_set_matches_the_contract() {
    let rows = records();
    let db = loaded();
    assert_eq!(
        count(&db, "SELECT count(*) FROM pragma_foreign_key_check"),
        0
    );
    assert_eq!(count(&db, "SELECT count(*) FROM exchanges"), 7);

    for kind in [
        "artifact",
        "exchange",
        "exchange_timing",
        "exchange_boundary",
        "model_catalog",
    ] {
        let mut expected: Vec<String> = required_fields(kind)
            .unwrap()
            .iter()
            .map(|s| s.to_string())
            .collect();
        expected.sort();
        for row in of_kind(&rows, kind) {
            let mut keys: Vec<String> = row.as_object().unwrap().keys().cloned().collect();
            keys.sort();
            assert_eq!(keys, expected, "{kind} field drift: {row}");
            assert_eq!(row["schema_version"], "snoop.contract.v3");
        }
    }
}

#[test]
fn every_exchange_has_exactly_two_timing_rows_and_four_boundary_rows() {
    let rows = records();
    for id in [E1, E2, E3, E4, E5, E6, E7] {
        let timing = of_kind(&rows, "exchange_timing")
            .into_iter()
            .filter(|r| r["exchange_id"] == id)
            .count();
        assert_eq!(timing, 2, "exchange {id} must have exactly two timing rows");
        let boundary = of_kind(&rows, "exchange_boundary")
            .into_iter()
            .filter(|r| r["exchange_id"] == id)
            .count();
        assert_eq!(
            boundary, 4,
            "exchange {id} must have exactly four boundary rows"
        );
        let sides: std::collections::BTreeSet<_> = of_kind(&rows, "exchange_timing")
            .into_iter()
            .filter(|r| r["exchange_id"] == id)
            .map(|r| r["side"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            sides,
            ["request", "response"]
                .into_iter()
                .map(String::from)
                .collect(),
            "exchange {id} timing sides"
        );
        let names: std::collections::BTreeSet<_> = of_kind(&rows, "exchange_boundary")
            .into_iter()
            .filter(|r| r["exchange_id"] == id)
            .map(|r| r["boundary"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "received-request",
                "forwarded-request",
                "upstream-response",
                "relayed-response"
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            "exchange {id} boundary names"
        );
    }
}

#[test]
fn e1_request_timing_is_not_recorded_and_response_timing_matches_the_sidecar() {
    let rows = records();
    let timing = of_kind(&rows, "exchange_timing");
    let request = timing
        .iter()
        .find(|r| r["exchange_id"] == E1 && r["side"] == "request")
        .unwrap();
    assert_eq!(request["state"], "not-recorded");
    assert!(request["timing_artifact_id"].is_null());

    let response = timing
        .iter()
        .find(|r| r["exchange_id"] == E1 && r["side"] == "response")
        .unwrap();
    assert_eq!(response["state"], "complete");
    assert!(response["timing_artifact_id"].is_string());
    assert_eq!(response["reads"], 1);
    assert_eq!(response["empty_reads"], "recorded");
    assert_eq!(response["event_mapping"], Value::Null, "http, not sse");

    let exchange = exchange(&rows, E1);
    assert_eq!(exchange["duration_us"], 42_500);
    assert_eq!(exchange["duration_resolution"], "microsecond");
    assert_eq!(exchange["duration_basis"], "pipeline-start-to-record");
}

#[test]
fn e1_boundary_redaction_marks_non_utf8_values_and_unsafe_names() {
    let rows = records();
    let received = of_kind(&rows, "exchange_boundary")
        .into_iter()
        .find(|r| r["exchange_id"] == E1 && r["boundary"] == "received-request")
        .unwrap();
    assert_eq!(received["state"], "observed");
    assert_eq!(received["header_count"], 4);
    let headers = received["headers"].as_array().unwrap();
    // ["host", "..."], ["content-type", "..."], [null, null] (non-utf8),
    // [null, "fine"] (unsafe name).
    assert_eq!(headers[2][0], json!("x-custom-bin"));
    assert_eq!(headers[2][1], Value::Null, "non-utf8 value must be null");
    assert_eq!(headers[3][0], Value::Null, "unsafe name must be null");
    assert_eq!(headers[3][1], json!("fine"));
    let omissions = received["omissions"].as_array().unwrap();
    assert!(omissions.contains(&json!({"pointer": "/headers/2/1", "reason": "non-utf8-value"})));
    assert!(omissions.contains(&json!({"pointer": "/headers/3/0", "reason": "unsafe-name"})));

    let forwarded = of_kind(&rows, "exchange_boundary")
        .into_iter()
        .find(|r| r["exchange_id"] == E1 && r["boundary"] == "forwarded-request")
        .unwrap();
    assert_eq!(forwarded["state"], "reconstructed");
    assert_eq!(forwarded["transformations_state"], "partial");
    let transformations = forwarded["transformations"].as_array().unwrap();
    assert_eq!(transformations.len(), 2);
    assert_eq!(transformations[0]["code"], "removed-host");
    assert_eq!(transformations[0]["header_name"], "host");
    assert_eq!(transformations[1]["code"], "body-dechunked");
    assert!(transformations[1]["header_name"].is_null());
}

#[test]
fn e2_arrival_read_index_lands_in_the_read_that_completed_the_event_not_its_own_index() {
    let rows = records();
    let events = of_kind(&rows, "stream_event")
        .into_iter()
        .filter(|r| r["exchange_id"] == E2)
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 2);
    let event0 = events.iter().find(|e| e["event_index"] == 0).unwrap();
    assert_eq!(
        event0["arrival_read_index"], 1,
        "event 0's bytes complete only in the second transport read"
    );
    let event1 = events.iter().find(|e| e["event_index"] == 1).unwrap();
    assert_eq!(
        event1["arrival_read_index"], 2,
        "event 1 completes in the third read"
    );

    let response_timing = of_kind(&rows, "exchange_timing")
        .into_iter()
        .find(|r| r["exchange_id"] == E2 && r["side"] == "response")
        .unwrap();
    assert_eq!(response_timing["event_mapping"], "identity");

    let forwarded = of_kind(&rows, "exchange_boundary")
        .into_iter()
        .find(|r| r["exchange_id"] == E2 && r["boundary"] == "forwarded-request")
        .unwrap();
    assert_eq!(forwarded["state"], "unavailable");
    assert!(forwarded["headers"].is_null());
    assert_eq!(forwarded["transformations_state"], "partial");

    let upstream = of_kind(&rows, "exchange_boundary")
        .into_iter()
        .find(|r| r["exchange_id"] == E2 && r["boundary"] == "upstream-response")
        .unwrap();
    assert_eq!(upstream["state"], "persistence-failed");
    assert!(upstream["head_artifact_id"].is_null());
    assert!(upstream["headers"].is_array(), "redacted evidence survives");
}

#[test]
fn e3_gzip_sse_falls_back_to_unavailable_content_encoded_and_unknown_boundaries() {
    let rows = records();
    let response_timing = of_kind(&rows, "exchange_timing")
        .into_iter()
        .find(|r| r["exchange_id"] == E3 && r["side"] == "response")
        .unwrap();
    assert_eq!(response_timing["state"], "complete");
    assert_eq!(response_timing["event_mapping"], "unavailable");
    assert_eq!(response_timing["event_mapping_reason"], "content-encoded");

    for boundary in of_kind(&rows, "exchange_boundary")
        .into_iter()
        .filter(|r| r["exchange_id"] == E3)
    {
        assert_eq!(boundary["state"], "unknown", "{boundary}");
    }
}

#[test]
fn e4_legacy_evidence_falls_back_to_millisecond_duration_and_unknown_everywhere() {
    let rows = records();
    let exchange = exchange(&rows, E4);
    assert_eq!(exchange["duration_us"], 7_000);
    assert_eq!(exchange["duration_resolution"], "millisecond");
    assert_eq!(exchange["duration_basis"], "unknown");

    let response_timing = of_kind(&rows, "exchange_timing")
        .into_iter()
        .find(|r| r["exchange_id"] == E4 && r["side"] == "response")
        .unwrap();
    assert_eq!(response_timing["state"], "unknown");
    assert!(response_timing["timed_entity"].is_null());

    for boundary in of_kind(&rows, "exchange_boundary")
        .into_iter()
        .filter(|r| r["exchange_id"] == E4)
    {
        assert_eq!(boundary["state"], "unknown");
        assert!(boundary["observation_point"].is_null());
    }
}

#[test]
fn e5_capture_disabled_response_and_no_entity_request_are_distinct_states() {
    let rows = records();
    let exchange = exchange(&rows, E5);
    assert_eq!(exchange["request_evidence"], "no-entity");
    assert_eq!(exchange["response_evidence"], "capture-disabled");
    assert!(exchange["request_artifact_id"].is_null());
    assert!(exchange["response_artifact_id"].is_null());

    let response_timing = of_kind(&rows, "exchange_timing")
        .into_iter()
        .find(|r| r["exchange_id"] == E5 && r["side"] == "response")
        .unwrap();
    assert_eq!(response_timing["state"], "capture-disabled");
    assert!(response_timing["empty_reads"].is_null());
    assert!(response_timing["timed_entity"].is_null());

    let relayed = of_kind(&rows, "exchange_boundary")
        .into_iter()
        .find(|r| r["exchange_id"] == E5 && r["boundary"] == "relayed-response")
        .unwrap();
    assert_eq!(relayed["state"], "capture-disabled");
    assert!(relayed["head_artifact_id"].is_null());
    assert!(relayed["headers"].is_array());
}

#[test]
fn request_and_response_paths_recover_the_exact_structure_of_e1() {
    let rows = records();
    let artifacts: BTreeMap<_, _> = rows
        .iter()
        .filter(|r| r["kind"] == "artifact")
        .map(|r| (r["artifact_id"].as_str().unwrap(), r))
        .collect();
    let exchange = exchange(&rows, E1);
    let body: Value = serde_json::from_slice(
        &artifact_bytes(
            &root(),
            artifacts[exchange["request_artifact_id"].as_str().unwrap()],
        )
        .unwrap(),
    )
    .unwrap();
    let mut expected = std::collections::BTreeSet::new();
    fn walk(value: &Value, pointer: String, out: &mut std::collections::BTreeSet<String>) {
        out.insert(pointer.clone());
        if let Value::Object(object) = value {
            for (key, value) in object {
                walk(value, format!("{pointer}/{key}"), out);
            }
        }
    }
    walk(&body, String::new(), &mut expected);
    let actual: std::collections::BTreeSet<_> = of_kind(&rows, "request_path")
        .into_iter()
        .filter(|r| r["exchange_id"] == E1)
        .map(|r| r["path"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn the_bundle_is_self_contained_once_the_original_capture_directory_is_gone() {
    // The generated bundle directory never holds the original synthetic
    // capture.jsonl outside the exported `capture_artifact_id` bytes -- only
    // `export.ndjson`, `schema.sql` and `bytes/`. Copying just those into a
    // fresh directory and importing from there proves the bundle references
    // nothing else on disk.
    let copy = tempfile::tempdir().unwrap();
    for entry in ["export.ndjson", "bytes"] {
        let from = root().join(entry);
        let to = copy.path().join(entry);
        if from.is_dir() {
            copy_dir(&from, &to);
        } else {
            std::fs::copy(&from, &to).unwrap();
        }
    }
    let rows: Vec<Value> = std::fs::read_to_string(copy.path().join("export.ndjson"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let mut db = database();
    import(&mut db, copy.path(), &rows).unwrap();
    assert_eq!(count(&db, "SELECT count(*) FROM exchanges"), 7);
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

// ---------------------------------------------------------------------------
// Mutations. Every one must roll back the whole import, not just skip a row.

fn import_error(rows: &[Value]) -> String {
    let mut db = database();
    let error = import(&mut db, &root(), rows).unwrap_err().to_string();
    assert_eq!(total(&db), 0, "partial import after {error}");
    error
}

#[test]
fn http_exchanges_still_require_a_network_port() {
    let mut rows = records();
    let exchange = rows
        .iter_mut()
        .find(|r| r["kind"] == "exchange" && r["exchange_id"] == E1)
        .unwrap();
    exchange["target_port"] = Value::Null;
    let error = import_error(&rows);
    assert!(error.contains("missing integer: target_port"), "{error}");
}

#[test]
fn a_donor_swapped_received_request_head_artifact_and_projection_is_rejected() {
    let mut rows = records();
    let (a, b) = rows
        .iter()
        .position(|r| {
            r["kind"] == "exchange_boundary"
                && r["exchange_id"] == E1
                && r["boundary"] == "received-request"
        })
        .zip(rows.iter().position(|r| {
            r["kind"] == "exchange_boundary"
                && r["exchange_id"] == E5
                && r["boundary"] == "received-request"
        }))
        .unwrap();
    let donor = rows[b].clone();
    let victim = rows[a].as_object_mut().unwrap();
    victim["head_artifact_id"] = donor["head_artifact_id"].clone();
    victim["headers"] = donor["headers"].clone();
    victim["header_count"] = donor["header_count"].clone();
    let error = import_error(&rows);
    assert!(
        error.contains("head_artifact_id") || error.contains("headers"),
        "{error}"
    );
}

#[test]
fn a_donor_swapped_timing_artifact_is_rejected() {
    let mut rows = records();
    let (a, b) = rows
        .iter()
        .position(|r| {
            r["kind"] == "exchange_timing" && r["exchange_id"] == E1 && r["side"] == "response"
        })
        .zip(rows.iter().position(|r| {
            r["kind"] == "exchange_timing" && r["exchange_id"] == E2 && r["side"] == "response"
        }))
        .unwrap();
    let donor_id = rows[b]["timing_artifact_id"].clone();
    rows[a].as_object_mut().unwrap()["timing_artifact_id"] = donor_id;
    let error = import_error(&rows);
    assert!(error.contains("timing_artifact_id"), "{error}");
}

#[test]
fn a_duration_us_changed_by_a_valid_unit_is_rejected() {
    let mut rows = records();
    let exchange = rows
        .iter_mut()
        .find(|r| r["kind"] == "exchange" && r["exchange_id"] == E1)
        .unwrap();
    let current = exchange["duration_us"].as_i64().unwrap();
    exchange["duration_us"] = json!(current + 1_000);
    let error = import_error(&rows);
    assert!(error.contains("duration_us"), "{error}");
}

#[test]
fn a_donor_swapped_occurrence_artifact_between_forwarded_and_upstream_is_rejected() {
    let mut rows = records();
    let (a, b) = rows
        .iter()
        .position(|r| {
            r["kind"] == "exchange_boundary"
                && r["exchange_id"] == E1
                && r["boundary"] == "upstream-response"
        })
        .zip(rows.iter().position(|r| {
            r["kind"] == "exchange_boundary"
                && r["exchange_id"] == E5
                && r["boundary"] == "upstream-response"
        }))
        .unwrap();
    let donor = rows[b].clone();
    let victim = rows[a].as_object_mut().unwrap();
    victim["head_artifact_id"] = donor["head_artifact_id"].clone();
    victim["headers"] = donor["headers"].clone();
    victim["header_count"] = donor["header_count"].clone();
    let error = import_error(&rows);
    assert!(
        error.contains("head_artifact_id") || error.contains("headers"),
        "{error}"
    );
}

#[test]
fn missing_a_required_exchange_timing_or_boundary_row_is_rejected() {
    for kind in ["exchange_timing", "exchange_boundary"] {
        let rows = records();
        let mut without_one: Vec<Value> = rows.clone();
        let index = without_one
            .iter()
            .position(|r| r["kind"] == kind && r["exchange_id"] == E1)
            .unwrap();
        without_one.remove(index);
        let error = import_error(&without_one);
        assert!(error.contains(E1) || error.contains(kind), "{error}");
    }
}

#[test]
fn an_unknown_schema_version_is_rejected() {
    let mut rows = records();
    rows[0].as_object_mut().unwrap()["schema_version"] = json!("snoop.contract.v99");
    let error = import_error(&rows);
    assert!(error.to_lowercase().contains("schema version"), "{error}");
}

#[test]
fn reimport_is_idempotent_and_a_conflicting_repeat_rolls_back() {
    let db_records = records();
    let mut db = loaded();
    // Repeating the exact same bundle must not fail or duplicate rows.
    import(&mut db, &root(), &db_records).unwrap();
    assert_eq!(count(&db, "SELECT count(*) FROM exchanges"), 7);

    // A conflicting repeat -- same exchange_id, different observed_at --
    // must fail and roll back rather than silently overwrite.
    let mut conflicting = db_records.clone();
    let exchange = conflicting
        .iter_mut()
        .find(|r| r["kind"] == "exchange" && r["exchange_id"] == E1)
        .unwrap();
    exchange["observed_at"] = json!("2099-01-01T00:00:00.000Z");
    let before = count(&db, "SELECT count(*) FROM exchanges");
    assert!(import(&mut db, &root(), &conflicting).is_err());
    assert_eq!(
        count(&db, "SELECT count(*) FROM exchanges"),
        before,
        "a failed reimport must not partially apply"
    );
}

// ---------------------------------------------------------------------------
// Both checkers reject rows outside the boundary state and nullability
// matrix. The exporter also refuses capture evidence that breaks it.

fn boundary_row_index(rows: &[Value], exchange: &str, boundary: &str) -> usize {
    rows.iter()
        .position(|r| {
            r["kind"] == "exchange_boundary"
                && r["exchange_id"] == exchange
                && r["boundary"] == boundary
        })
        .unwrap()
}

#[test]
fn header_count_without_a_head_artifact_is_rejected() {
    // E2 upstream-response is persistence-failed with a surviving projection.
    for (exchange, boundary) in [(E2, "upstream-response"), (E5, "relayed-response")] {
        let mut rows = records();
        let index = boundary_row_index(&rows, exchange, boundary);
        assert!(rows[index]["head_artifact_id"].is_null());
        assert!(
            rows[index]["header_count"].is_null(),
            "generated bundle is contract-conformant"
        );
        let len = rows[index]["headers"].as_array().unwrap().len();
        rows[index]["header_count"] = json!(len);
        let error = import_error(&rows);
        assert!(error.contains("header_count"), "{boundary}: {error}");
    }
}

#[test]
fn relayed_capture_disabled_must_keep_complete_transformations() {
    let mut rows = records();
    let index = boundary_row_index(&rows, E5, "relayed-response");
    assert_eq!(rows[index]["state"], "capture-disabled");
    assert_eq!(rows[index]["transformations_state"], "complete");
    rows[index]["transformations_state"] = json!("not-applicable");
    let error = import_error(&rows);
    assert!(error.contains("transformations_state"), "{error}");
}

#[test]
fn the_exporter_refuses_a_capture_line_that_breaks_the_matrix() {
    let source = tempfile::tempdir().unwrap();
    let mut records = synthetic_records(source.path());
    let e5 = records.iter_mut().find(|r| r.exchange_id == E5).unwrap();
    e5.evidence
        .boundaries
        .as_mut()
        .unwrap()
        .relayed_response
        .transformations_state = TransformationsState::NotApplicable;
    let capture = write_capture(source.path(), &records);
    let out = tempfile::tempdir().unwrap();
    let error = export_capture_with(
        &capture,
        &out.path().join("export.ndjson"),
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("transformations_state"),
        "{error:#}"
    );
}

#[test]
fn an_empty_read_policy_not_matching_the_capture_line_is_rejected() {
    let mut rows = records();
    let index = rows
        .iter()
        .position(|r| {
            r["kind"] == "exchange_timing" && r["exchange_id"] == E2 && r["side"] == "response"
        })
        .unwrap();
    // E2 is a streamed SSE response: the recorder drops empty reads.
    assert_eq!(rows[index]["empty_reads"], "dropped");
    rows[index]["empty_reads"] = json!("recorded");
    let error = import_error(&rows);
    assert!(error.contains("empty-read policy"), "{error}");
}

#[test]
fn the_exporter_refuses_a_streamed_sse_line_that_records_empty_reads() {
    let source = tempfile::tempdir().unwrap();
    let mut records = synthetic_records(source.path());
    let e2 = records.iter_mut().find(|r| r.exchange_id == E2).unwrap();
    e2.evidence.response_timing_empty_reads = Some(EmptyReads::Recorded);
    let capture = write_capture(source.path(), &records);
    let out = tempfile::tempdir().unwrap();
    let error = export_capture_with(
        &capture,
        &out.path().join("export.ndjson"),
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("empty-read policy"),
        "{error:#}"
    );
}

#[test]
fn a_late_shifted_arrival_read_index_is_rejected() {
    // Event 0 of E2 arrives in read 1; read 2 is a legal index, so shifting
    // to it is well-formed but not the first read reaching byte_end.
    let mut rows = records();
    let index = rows
        .iter()
        .position(|r| {
            r["kind"] == "stream_event" && r["exchange_id"] == E2 && r["event_index"] == 0
        })
        .unwrap();
    assert_eq!(rows[index]["arrival_read_index"], 1);
    rows[index]["arrival_read_index"] = json!(2);
    let error = import_error(&rows);
    assert!(error.contains("arrival_read_index"), "{error}");
}

#[test]
fn a_missing_entity_artifact_id_is_rejected_when_the_entity_exists() {
    let mut rows = records();
    let index = rows
        .iter()
        .position(|r| {
            r["kind"] == "exchange_timing" && r["exchange_id"] == E1 && r["side"] == "response"
        })
        .unwrap();
    assert!(rows[index]["entity_artifact_id"].is_string());
    rows[index]["entity_artifact_id"] = Value::Null;
    let error = import_error(&rows);
    assert!(error.contains("entity_artifact_id"), "{error}");
}

/// Export E1 with the given forwarded row, then import the bundle. Err is
/// whichever side refused.
fn export_and_import_forwarded(
    forwarded: Boundary,
) -> Result<(tempfile::TempDir, Vec<Value>), String> {
    let source = tempfile::tempdir().unwrap();
    let mut records = synthetic_records(source.path());
    let e1 = records.iter_mut().find(|r| r.exchange_id == E1).unwrap();
    e1.evidence.boundaries.as_mut().unwrap().forwarded_request = forwarded;
    let capture = write_capture(source.path(), &records);
    let out = tempfile::tempdir().unwrap();
    export_capture_with(
        &capture,
        &out.path().join("export.ndjson"),
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .map_err(|e| format!("export: {e:#}"))?;
    let rows: Vec<Value> = std::fs::read_to_string(out.path().join("export.ndjson"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let mut db = database();
    import(&mut db, out.path(), &rows).map_err(|e| format!("import: {e:#}"))?;
    Ok((out, rows))
}

#[test]
fn unpersisted_forwarded_rows_follow_their_observation_point() {
    use BoundaryState::{CaptureDisabled, PersistenceFailed};
    use ObservationPoint::{SnoopToClientLibrary, UpstreamSocketHead};
    use TransformationsState::{Complete, Partial};
    for state in [PersistenceFailed, CaptureDisabled] {
        // Accepted: the list's provenance decides.
        export_and_import_forwarded(forwarded_row(UpstreamSocketHead, state, Complete, true))
            .unwrap_or_else(|e| panic!("tap {state:?} complete: {e}"));
        export_and_import_forwarded(forwarded_row(SnoopToClientLibrary, state, Partial, false))
            .unwrap_or_else(|e| panic!("pre-library {state:?} partial: {e}"));
        // Refused: the wrong state for the point, either way round.
        let e =
            export_and_import_forwarded(forwarded_row(UpstreamSocketHead, state, Partial, true))
                .unwrap_err();
        assert!(e.contains("transformations_state"), "tap partial: {e}");
        let e = export_and_import_forwarded(forwarded_row(
            SnoopToClientLibrary,
            state,
            Complete,
            false,
        ))
        .unwrap_err();
        assert!(
            e.contains("transformations_state"),
            "pre-library complete: {e}"
        );
        // Refused: library changes claimed without a tap observation.
        let e =
            export_and_import_forwarded(forwarded_row(SnoopToClientLibrary, state, Partial, true))
                .unwrap_err();
        assert!(
            e.contains("upstream-socket-head"),
            "pre-library library-added: {e}"
        );
    }
}

#[test]
fn the_importer_independently_rejects_a_flipped_forwarded_state() {
    let (out, rows) = export_and_import_forwarded(forwarded_row(
        ObservationPoint::UpstreamSocketHead,
        BoundaryState::PersistenceFailed,
        TransformationsState::Complete,
        true,
    ))
    .unwrap();
    let mut mutated = rows.clone();
    let index = mutated
        .iter()
        .position(|r| {
            r["kind"] == "exchange_boundary"
                && r["exchange_id"] == E1
                && r["boundary"] == "forwarded-request"
        })
        .unwrap();
    mutated[index]["transformations_state"] = json!("partial");
    let mut db = database();
    let error = import(&mut db, out.path(), &mutated)
        .unwrap_err()
        .to_string();
    assert!(error.contains("transformations_state"), "{error}");
}

#[test]
fn the_generated_bundle_carries_both_unpersisted_forwarded_cases() {
    let rows = records();
    let row = |id: &str| {
        rows.iter()
            .find(|r| {
                r["kind"] == "exchange_boundary"
                    && r["exchange_id"] == id
                    && r["boundary"] == "forwarded-request"
            })
            .unwrap()
            .clone()
    };
    let e7 = row(E7);
    assert_eq!(
        (
            &e7["state"],
            &e7["observation_point"],
            &e7["transformations_state"]
        ),
        (
            &json!("persistence-failed"),
            &json!("upstream-socket-head"),
            &json!("complete")
        )
    );
    assert!(e7["head_artifact_id"].is_null());
    let e5 = row(E5);
    assert_eq!(
        (
            &e5["state"],
            &e5["observation_point"],
            &e5["transformations_state"]
        ),
        (
            &json!("capture-disabled"),
            &json!("snoop-to-client-library"),
            &json!("partial")
        )
    );
}
