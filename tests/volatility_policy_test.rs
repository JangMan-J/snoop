//! Volatility view → DiffPolicy wiring: learned volatile paths mask
//! record-level diff noise, replacing hand-maintained pointer lists for
//! body fields.
//!
//! Also covers volatility across archived captures:
//! `diff --semantic` learns volatility from the union corpus of both capture
//! archives before diffing, with graceful degradation when carvings are
//! absent (legacy snoop.v1 records).
//!
//! And the T2 gap-2 projection: record-level fields derived from the body
//! (body_ref/timing_ref digests, body_preview, bytes_len, body_shape,
//! unknown_params) are suppressed only when the raw_body_json surface is
//! present on both records of the pair and every body delta was masked as
//! learned-volatile; they stay visible whenever they are the only witness
//! (legacy records) or the body carries real drift.

use snoop::carver::carve_json;
use snoop::semantic_diff::MatchMode;
use snoop::semantic_diff::engine::DiffEngine;
use snoop::semantic_diff::primitives::DiffPolicy;
use snoop::store::{ArchiveReadReport, CaptureArchive};
use snoop::views::volatility::{Stability, analyze, apply_to_policy};

fn body(i: u64) -> serde_json::Value {
    churn_body(i, "gemini-3.6-flash-low")
}

fn record(i: u64) -> snoop::models::CaptureRecord {
    snoop::models::CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2001-09-09T01:46:40Z".to_string(),
        duration_ms: 0,
        request: snoop::models::RequestLogRecord {
            raw_body_json: Some(body(i)),
            ..Default::default()
        },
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

#[test]
fn learned_volatility_extends_policy_and_masks_diff_noise() {
    // Learn from a group of six comparable exchanges.
    let bodies: Vec<_> = (0..6).map(body).collect();
    let carvings: Vec<_> = bodies.iter().map(carve_json).collect();
    let view = analyze(carvings.iter());
    assert_eq!(view.stability_of("/requestId"), Some(Stability::Volatile));

    // Extend a policy: learned body paths are namespaced under the record's
    // raw body pointer on both request and response sides.
    let mut policy = DiffPolicy::default();
    let before = policy.volatile_pointers.len();
    apply_to_policy(&view, &mut policy);
    assert!(policy.volatile_pointers.len() > before);
    assert!(
        policy
            .volatile_pointers
            .contains("/request/raw_body_json/requestId"),
        "learned volatile path lands in the policy namespace"
    );
    assert!(
        !policy
            .volatile_pointers
            .contains("/request/raw_body_json/model"),
        "stable paths are not masked"
    );

    // Two records differing only in learned-volatile fields diff clean.
    let deltas = DiffEngine::diff_records(&record(1), &record(2), &policy, "");
    assert!(
        deltas.is_empty(),
        "volatile-only differences must be masked, got: {deltas:?}"
    );

    // A genuine change still surfaces under the same policy.
    let mut changed = record(1);
    changed.request.raw_body_json.as_mut().unwrap()["model"] =
        serde_json::json!("gemini-3.7-flash-tiered");
    let deltas = DiffEngine::diff_records(&record(1), &changed, &policy, "");
    assert!(
        deltas.iter().any(|d| d.pointer.contains("model")),
        "real drift must survive the mask, got: {deltas:?}"
    );
}

// ---------------------------------------------------------------------------
// T2: volatility over archived corpora
// ---------------------------------------------------------------------------

const ARCHIVE_PATH: &str = "/v1internal:generateContent";
const ARCHIVE_HOST: &str = "cloudcode-pa.googleapis.com";

/// Body of one archived exchange: `requestId`/`sessionId` churn every
/// exchange, `model` is the (potentially drifting) real field.
fn churn_body(i: u64, model: &str) -> serde_json::Value {
    serde_json::json!({
        "model": model,
        "request": {
            "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
            "generationConfig": {"maxOutputTokens": 65536},
            "sessionId": format!("019a0000-0000-7000-8000-{i:012x}"),
        },
        "requestId": format!("antigravity-{}-abcd{i:08x}", 1_000_000_000_000 + i)
    })
}

/// One archived exchange with a churning request and response body.
/// `with_carving = false` yields a legacy snoop.v1-shaped record.
fn archived_record(
    i: u64,
    body_model: &str,
    path: &str,
    with_carving: bool,
) -> snoop::models::CaptureRecord {
    let body = churn_body(i, body_model);
    let response_body = serde_json::json!({
        "responseId": format!("resp-0000-0000-0000-0000-{:04x}", i),
        "usageMetadata": {"totalTokenCount": 42},
    });
    snoop::models::CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2001-09-09T01:46:40Z".to_string(),
        duration_ms: 0,
        request: snoop::models::RequestLogRecord {
            method: "POST".to_string(),
            target_url: format!("https://{ARCHIVE_HOST}{path}"),
            target_host: ARCHIVE_HOST.to_string(),
            path: path.to_string(),
            headers: Default::default(),
            harness: "antigravity".to_string(),
            // Record-level model stays constant so the only `model` delta in
            // diff output is the body-level drift under raw_body_json.
            model: "k3".to_string(),
            known_params: Default::default(),
            unknown_params: Default::default(),
            raw_body_json: Some(body.clone()),
            body_ref: None,
            body_shape: None,
            carving: with_carving.then(|| carve_json(&body)),
            ..Default::default()
        },
        response: snoop::models::ResponseLogRecord {
            carving: with_carving.then(|| carve_json(&response_body)),
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: Vec::new(),
    }
}

fn write_archive(
    dir: &std::path::Path,
    name: &str,
    records: &[snoop::models::CaptureRecord],
) -> std::path::PathBuf {
    let path = dir.join(name);
    let mut lines = String::new();
    for rec in records {
        lines.push_str(&serde_json::to_string(rec).unwrap());
        lines.push('\n');
    }
    std::fs::write(&path, lines).unwrap();
    path
}

fn in_memory_archive(records: Vec<snoop::models::CaptureRecord>) -> CaptureArchive {
    CaptureArchive {
        path: "memory.jsonl".to_string(),
        report: ArchiveReadReport {
            total_lines: records.len(),
            parsed_count: records.len(),
            skipped_count: 0,
            skipped_reasons: Vec::new(),
        },
        records,
    }
}

#[test]
fn archive_corpus_volatility_masks_churn_and_spares_drift() {
    // Two 3-exchange archives: requestId/sessionId/responseId churn on every
    // exchange, model drifts between corpora. Learned volatility must mask
    // the churn without manual policy entries while the drift survives.
    let tmp = tempfile::tempdir().unwrap();
    let left = write_archive(
        tmp.path(),
        "left.jsonl",
        &(0..3)
            .map(|i| archived_record(i, "gemini-3.6-flash-low", ARCHIVE_PATH, true))
            .collect::<Vec<_>>(),
    );
    let right = write_archive(
        tmp.path(),
        "right.jsonl",
        &(3..6)
            .map(|i| archived_record(i, "gemini-3.7-flash-tiered", ARCHIVE_PATH, true))
            .collect::<Vec<_>>(),
    );

    let report = DiffEngine::diff_archives_semantic(
        &left,
        &right,
        &DiffPolicy::default(),
        MatchMode::Positional,
    )
    .unwrap();

    let pointers: Vec<&str> = report.deltas.iter().map(|d| d.pointer.as_str()).collect();
    assert!(
        pointers
            .iter()
            .any(|p| p.contains("request/raw_body_json/model")),
        "real body drift must survive learned masking, got: {pointers:?}"
    );
    for churn in ["requestId", "sessionId", "responseId"] {
        assert!(
            pointers.iter().all(|p| !p.contains(churn)),
            "learned-volatile {churn} must be masked, got: {pointers:?}"
        );
    }
}

#[test]
fn archive_without_carvings_keeps_current_behavior() {
    // Legacy snoop.v1-shaped records (no carvings): nothing can be learned,
    // so churn surfaces exactly as before — graceful degradation.
    let tmp = tempfile::tempdir().unwrap();
    let left = write_archive(
        tmp.path(),
        "left.jsonl",
        &(0..3)
            .map(|i| archived_record(i, "gemini-3.6-flash-low", ARCHIVE_PATH, false))
            .collect::<Vec<_>>(),
    );
    let right = write_archive(
        tmp.path(),
        "right.jsonl",
        &(3..6)
            .map(|i| archived_record(i, "gemini-3.7-flash-tiered", ARCHIVE_PATH, false))
            .collect::<Vec<_>>(),
    );

    let report = DiffEngine::diff_archives_semantic(
        &left,
        &right,
        &DiffPolicy::default(),
        MatchMode::Positional,
    )
    .unwrap();

    let pointers: Vec<&str> = report.deltas.iter().map(|d| d.pointer.as_str()).collect();
    assert!(
        pointers.iter().any(|p| p.contains("requestId")),
        "without carvings nothing is learned; churn must surface as before, got: {pointers:?}"
    );
    assert!(
        pointers
            .iter()
            .any(|p| p.contains("request/raw_body_json/model")),
        "drift still surfaces, got: {pointers:?}"
    );
}

#[test]
fn single_exchange_corpus_does_not_mask_drift() {
    // 1-vs-1 archives: every differing field trivially has one distinct
    // value per observation, which is not churn evidence. The observation
    // floor keeps genuine drift (and unlearned churn) visible.
    let tmp = tempfile::tempdir().unwrap();
    let left = write_archive(
        tmp.path(),
        "left.jsonl",
        &[archived_record(
            0,
            "gemini-3.6-flash-low",
            ARCHIVE_PATH,
            true,
        )],
    );
    let right = write_archive(
        tmp.path(),
        "right.jsonl",
        &[archived_record(
            1,
            "gemini-3.7-flash-tiered",
            ARCHIVE_PATH,
            true,
        )],
    );

    let report = DiffEngine::diff_archives_semantic(
        &left,
        &right,
        &DiffPolicy::default(),
        MatchMode::Positional,
    )
    .unwrap();

    let pointers: Vec<&str> = report.deltas.iter().map(|d| d.pointer.as_str()).collect();
    assert!(
        pointers.iter().any(|p| p.contains("requestId")),
        "a single observation per side is not churn evidence, got: {pointers:?}"
    );
    assert!(
        pointers
            .iter()
            .any(|p| p.contains("request/raw_body_json/model")),
        "drift must survive the observation floor, got: {pointers:?}"
    );
}

/// Give a record a `clientNonce` body field churning per exchange — used to
/// prove a small exchange-shape group stays below the observation floor.
fn with_client_nonce(
    mut rec: snoop::models::CaptureRecord,
    i: u64,
) -> snoop::models::CaptureRecord {
    let body = rec.request.raw_body_json.as_mut().unwrap();
    body["clientNonce"] = serde_json::json!(format!("nonce-{:04x}", i));
    rec.request.carving = Some(carve_json(body));
    rec
}

#[test]
fn learn_archive_volatility_groups_sides_and_exchange_shapes() {
    // Grouping contract: (harness, target_host, path) from the request side,
    // requests and responses as separate groups, records from both archives
    // sharing groups. A 2-carving group stays below the observation floor and
    // learns nothing.
    let left = in_memory_archive(vec![
        archived_record(0, "gemini-3.6-flash-low", ARCHIVE_PATH, true),
        archived_record(1, "gemini-3.6-flash-low", ARCHIVE_PATH, true),
    ]);
    let right = in_memory_archive(vec![
        archived_record(2, "gemini-3.6-flash-low", ARCHIVE_PATH, true),
        with_client_nonce(
            archived_record(3, "gemini-3.6-flash-low", "/v1beta:other", true),
            3,
        ),
        with_client_nonce(
            archived_record(4, "gemini-3.6-flash-low", "/v1beta:other", true),
            4,
        ),
    ]);

    let mut policy = DiffPolicy::default();
    DiffEngine::learn_archive_volatility(&left, &right, &mut policy);

    assert!(
        policy
            .volatile_pointers
            .contains("/request/raw_body_json/requestId"),
        "request-side churn learned from the union of both archives"
    );
    assert!(
        policy
            .volatile_pointers
            .contains("/request/raw_body_json/request/sessionId"),
        "nested churning fields are learned at their carved paths"
    );
    assert!(
        policy
            .volatile_pointers
            .contains("/response/raw_body_json/responseId"),
        "response carvings form their own group under the same request key"
    );
    assert!(
        !policy
            .volatile_pointers
            .contains("/request/raw_body_json/model"),
        "stable paths are never masked"
    );
    assert!(
        !policy
            .volatile_pointers
            .iter()
            .any(|p| p.contains("clientNonce")),
        "the /v1beta:other group has only 2 observations: below the floor"
    );
}

#[test]
fn learn_archive_volatility_does_not_merge_channels_that_share_a_wire_label() {
    // 2 observations per channel, same wire harness / host / path.
    // requestId churns every exchange. Union would be 4 observations (above
    // the floor) and would mask; split stays below the floor and must not.
    let labeled = |i: u64, channel: &str| {
        let mut rec = archived_record(i, "gemini-3.6-flash-low", ARCHIVE_PATH, true);
        rec.request.harness = "claude-code".to_string();
        rec.channel = channel.to_string();
        rec
    };
    let left = in_memory_archive(vec![labeled(0, "pi"), labeled(1, "pi")]);
    let right = in_memory_archive(vec![labeled(2, "claude"), labeled(3, "claude")]);

    let mut split = DiffPolicy::default();
    DiffEngine::learn_archive_volatility(&left, &right, &mut split);
    assert!(
        !split
            .volatile_pointers
            .contains("/request/raw_body_json/requestId"),
        "channel-split groups are size 2, below the floor; got: {:?}",
        split.volatile_pointers
    );

    let unlabeled = |i: u64| {
        let mut rec = archived_record(i, "gemini-3.6-flash-low", ARCHIVE_PATH, true);
        rec.request.harness = "claude-code".to_string();
        rec
    };
    let left_u = in_memory_archive(vec![unlabeled(0), unlabeled(1)]);
    let right_u = in_memory_archive(vec![unlabeled(2), unlabeled(3)]);
    let mut merged = DiffPolicy::default();
    DiffEngine::learn_archive_volatility(&left_u, &right_u, &mut merged);
    assert!(
        merged
            .volatile_pointers
            .contains("/request/raw_body_json/requestId"),
        "empty channel falls back to wire harness; 4 observations mask requestId"
    );
}

// ---------------------------------------------------------------------------
// T2.1: response raw_body_json diff surface — response-side masks operative
// ---------------------------------------------------------------------------

/// Response body with a churning `responseId` and a stable-shaped
/// `candidates` array whose `finishReason` may drift between corpora.
fn resp_body(i: u64, finish_reason: &str) -> serde_json::Value {
    serde_json::json!({
        "responseId": format!("resp-0000-0000-0000-0000-{:04x}", i),
        "candidates": [{"finishReason": finish_reason, "index": 0}],
        "usageMetadata": {"totalTokenCount": 42},
    })
}

fn response_surface_record(i: u64, finish_reason: &str) -> snoop::models::CaptureRecord {
    let body = churn_body(i, "gemini-3.6-flash-low");
    let response_body = resp_body(i, finish_reason);
    snoop::models::CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2001-09-09T01:46:40Z".to_string(),
        duration_ms: 0,
        request: snoop::models::RequestLogRecord {
            method: "POST".to_string(),
            target_url: format!("https://{ARCHIVE_HOST}{ARCHIVE_PATH}"),
            target_host: ARCHIVE_HOST.to_string(),
            path: ARCHIVE_PATH.to_string(),
            headers: Default::default(),
            harness: "antigravity".to_string(),
            model: "k3".to_string(),
            known_params: Default::default(),
            unknown_params: Default::default(),
            raw_body_json: Some(body.clone()),
            body_ref: None,
            body_shape: None,
            carving: Some(carve_json(&body)),
            ..Default::default()
        },
        response: snoop::models::ResponseLogRecord {
            raw_body_json: Some(response_body.clone()),
            carving: Some(carve_json(&response_body)),
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: Vec::new(),
    }
}

#[test]
fn response_body_surface_masks_churn_and_spares_drift() {
    // The response-side counterpart of the request e2e: with
    // response.raw_body_json present, learned volatility masks churning
    // response fields (responseId) while real response drift (finishReason)
    // survives — no manual policy entries.
    let tmp = tempfile::tempdir().unwrap();
    let left = write_archive(
        tmp.path(),
        "left.jsonl",
        &(0..3)
            .map(|i| response_surface_record(i, "STOP"))
            .collect::<Vec<_>>(),
    );
    let right = write_archive(
        tmp.path(),
        "right.jsonl",
        &(3..6)
            .map(|i| response_surface_record(i, "MAX_TOKENS"))
            .collect::<Vec<_>>(),
    );

    let report = DiffEngine::diff_archives_semantic(
        &left,
        &right,
        &DiffPolicy::default(),
        MatchMode::Positional,
    )
    .unwrap();

    let pointers: Vec<&str> = report.deltas.iter().map(|d| d.pointer.as_str()).collect();
    assert!(
        pointers
            .iter()
            .any(|p| p.contains("response/raw_body_json/candidates/0/finishReason")),
        "response drift must survive learned masking, got: {pointers:?}"
    );
    assert!(
        pointers
            .iter()
            .all(|p| !p.contains("response/raw_body_json/responseId")),
        "learned-volatile responseId must be masked, got: {pointers:?}"
    );
}

#[test]
fn response_records_roundtrip_with_and_without_raw_body_json() {
    // Additive field: carving-bearing v2 records with the response surface
    // round-trip, and legacy records lacking the key deserialize to None.
    let rec = response_surface_record(0, "STOP");
    let serialized = serde_json::to_string(&rec).unwrap();
    let back: snoop::models::CaptureRecord = serde_json::from_str(&serialized).unwrap();
    assert_eq!(rec, back, "response raw_body_json round-trips");

    let mut legacy = serde_json::to_value(&rec).unwrap();
    legacy["response"]
        .as_object_mut()
        .unwrap()
        .remove("raw_body_json");
    let old: snoop::models::CaptureRecord = serde_json::from_value(legacy).unwrap();
    assert!(old.response.raw_body_json.is_none());
}

// ---------------------------------------------------------------------------
// T2 gap-2: derived-surface projection (body_ref/timing_ref/body_preview/
// bytes_len/body_shape/unknown_params suppressed only when the body surface
// is present and fully masked as learned-volatile)
// ---------------------------------------------------------------------------

fn surface_digest(body: &serde_json::Value) -> snoop::models::ContentDigest {
    snoop::models::content_digest_of_str(&serde_json::to_string(body).unwrap())
}

/// One archived exchange carrying the full body-derived surface: request and
/// response raw_body_json with body_ref, timing_ref, body_preview, bytes_len,
/// body_shape, and unknown_params — all digest/keyed off the (churning)
/// bodies. `with_carving = false` yields the legacy only-witness shape (no
/// carvings, no raw_body_json — see `legacy_surface_record` below).
fn full_surface_record(
    i: u64,
    body_model: &str,
    path: &str,
    with_carving: bool,
) -> snoop::models::CaptureRecord {
    let body = churn_body(i, body_model);
    let response_body = serde_json::json!({
        "responseId": format!("resp-0000-0000-0000-0000-{:04x}", i),
        "usageMetadata": {"totalTokenCount": 42},
    });
    let req_digest = surface_digest(&body);
    let resp_digest = surface_digest(&response_body);
    snoop::models::CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2001-09-09T01:46:40Z".to_string(),
        duration_ms: 0,
        request: snoop::models::RequestLogRecord {
            method: "POST".to_string(),
            target_url: format!("https://{ARCHIVE_HOST}{path}"),
            target_host: ARCHIVE_HOST.to_string(),
            path: path.to_string(),
            headers: Default::default(),
            harness: "antigravity".to_string(),
            model: "k3".to_string(),
            known_params: Default::default(),
            unknown_params: snoop::views::legacy::derive_unknown_params(&body),
            raw_body_json: Some(body.clone()),
            body_ref: Some(snoop::models::BodyRef {
                path: format!("sidecar-{}.json", req_digest.sha256),
                digest: req_digest.clone(),
            }),
            body_shape: Some(snoop::models::BodyShape {
                top_level_keys: body
                    .as_object()
                    .map(|o| o.keys().cloned().collect())
                    .unwrap_or_default(),
                system: None,
                messages: Vec::new(),
                tools: Vec::new(),
                body_digest: req_digest,
            }),
            carving: with_carving.then(|| carve_json(&body)),
            ..Default::default()
        },
        response: snoop::models::ResponseLogRecord {
            status: 200,
            headers: Default::default(),
            body_preview: format!("preview-{:04x}", i),
            bytes_len: 100 + i as usize,
            body_ref: Some(snoop::models::BodyRef {
                path: format!("resp-sidecar-{}.json", resp_digest.sha256),
                digest: resp_digest.clone(),
            }),
            timing_ref: Some(snoop::models::BodyRef {
                path: format!("timing-{}.json", resp_digest.sha256),
                digest: snoop::models::content_digest_of_str(&format!("timing-{:04x}", i)),
            }),
            raw_body_json: Some(response_body.clone()),
            carving: with_carving.then(|| carve_json(&response_body)),
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: Vec::new(),
    }
}

/// Legacy snoop.v1-shaped record: no carvings and no raw_body_json, so the
/// body-derived fields are the ONLY body evidence. Bodies (and therefore
/// digests) still churn per exchange index.
fn legacy_surface_record(i: u64, body_model: &str, path: &str) -> snoop::models::CaptureRecord {
    let mut rec = full_surface_record(i, body_model, path, false);
    rec.request.raw_body_json = None;
    rec.request.carving = None;
    rec.response.raw_body_json = None;
    rec.response.carving = None;
    rec
}

#[test]
fn archive_churn_only_masks_derived_surfaces() {
    // The live-gap reproduction: two 3-exchange carving-bearing archives
    // whose bodies differ ONLY in learned-volatile churn (requestId,
    // sessionId, responseId). Control first proves the derived deltas really
    // exist pre-suppression; the semantic diff must then be clean.
    let left = in_memory_archive(
        (0..3)
            .map(|i| full_surface_record(i, "gemini-3.6-flash-low", ARCHIVE_PATH, true))
            .collect(),
    );
    let right = in_memory_archive(
        (3..6)
            .map(|i| full_surface_record(i, "gemini-3.6-flash-low", ARCHIVE_PATH, true))
            .collect(),
    );

    // Control: policy learns the churn; diff_records alone (no post-filter)
    // still emits body_ref/body_shape/unknown_params deltas for one pair.
    let mut policy = DiffPolicy::default();
    DiffEngine::learn_archive_volatility(&left, &right, &mut policy);
    let pair_deltas = DiffEngine::diff_records(
        &left.records[0],
        &right.records[0],
        &policy,
        "/matched_pair/0",
    );
    assert!(
        pair_deltas.iter().any(|d| d.pointer.contains("body_ref")),
        "control: body_ref deltas must exist before the projection filter, got: {pair_deltas:?}"
    );
    assert!(
        pair_deltas.iter().any(|d| d.pointer.contains("body_shape")),
        "control: body_shape deltas must exist before the projection filter"
    );
    assert!(
        pair_deltas
            .iter()
            .any(|d| d.pointer.contains("unknown_params")),
        "control: unknown_params deltas must exist before the projection filter"
    );

    // The semantic diff suppresses all derived-surface noise.
    let tmp = tempfile::tempdir().unwrap();
    let left_path = write_archive(tmp.path(), "left.jsonl", &left.records);
    let right_path = write_archive(tmp.path(), "right.jsonl", &right.records);
    let report = DiffEngine::diff_archives_semantic(
        &left_path,
        &right_path,
        &DiffPolicy::default(),
        MatchMode::Positional,
    )
    .unwrap();
    assert!(
        report.deltas.is_empty(),
        "churn-only corpus must diff clean end-to-end, got: {:?}",
        report
            .deltas
            .iter()
            .map(|d| d.pointer.as_str())
            .collect::<Vec<_>>()
    );
}

#[test]
fn real_body_drift_keeps_derived_surfaces_and_stays_visible() {
    // Request bodies carry real drift (model differs between corpora) while
    // the response side stays churn-only. The request side must surface the
    // drift AND keep its derived fields (a real body delta means the digests
    // are not churn noise); the churn-only response side must stay clean.
    let left = in_memory_archive(
        (0..3)
            .map(|i| full_surface_record(i, "gemini-3.6-flash-low", ARCHIVE_PATH, true))
            .collect(),
    );
    let right = in_memory_archive(
        (3..6)
            .map(|i| full_surface_record(i, "gemini-3.7-flash-tiered", ARCHIVE_PATH, true))
            .collect(),
    );

    let tmp = tempfile::tempdir().unwrap();
    let left_path = write_archive(tmp.path(), "left.jsonl", &left.records);
    let right_path = write_archive(tmp.path(), "right.jsonl", &right.records);
    let report = DiffEngine::diff_archives_semantic(
        &left_path,
        &right_path,
        &DiffPolicy::default(),
        MatchMode::Positional,
    )
    .unwrap();

    let pointers: Vec<&str> = report.deltas.iter().map(|d| d.pointer.as_str()).collect();
    assert!(
        pointers
            .iter()
            .any(|p| p.contains("request/raw_body_json/model")),
        "real body drift must stay visible, got: {pointers:?}"
    );
    assert!(
        pointers.iter().any(|p| p.contains("request/body_ref")),
        "derived surfaces stay visible when real body drift exists, got: {pointers:?}"
    );
    // The churn-only response side is fully masked: no derived noise.
    for field in [
        "response/body_ref",
        "response/timing_ref",
        "response/body_preview",
        "response/bytes_len",
    ] {
        assert!(
            pointers.iter().all(|p| !p.contains(field)),
            "churn-only response side must be clean of {field}, got: {pointers:?}"
        );
    }
}

#[test]
fn derived_surfaces_are_the_only_witness_for_legacy_records() {
    // Legacy carving-less records: no carvings, no raw_body_json — the
    // body_ref/body_shape/unknown_params/body_preview/bytes_len fields are
    // the ONLY body evidence and must surface (never suppress the only
    // witness), even though their digests churn per exchange.
    let left = in_memory_archive(
        (0..3)
            .map(|i| legacy_surface_record(i, "gemini-3.6-flash-low", ARCHIVE_PATH))
            .collect(),
    );
    let right = in_memory_archive(
        (3..6)
            .map(|i| legacy_surface_record(i, "gemini-3.6-flash-low", ARCHIVE_PATH))
            .collect(),
    );

    let tmp = tempfile::tempdir().unwrap();
    let left_path = write_archive(tmp.path(), "left.jsonl", &left.records);
    let right_path = write_archive(tmp.path(), "right.jsonl", &right.records);
    let report = DiffEngine::diff_archives_semantic(
        &left_path,
        &right_path,
        &DiffPolicy::default(),
        MatchMode::Positional,
    )
    .unwrap();

    let pointers: Vec<&str> = report.deltas.iter().map(|d| d.pointer.as_str()).collect();
    assert!(
        pointers
            .iter()
            .any(|p| p.contains("request/body_ref/digest/sha256")),
        "legacy body_ref digest is the only witness and must surface, got: {pointers:?}"
    );
    assert!(
        pointers
            .iter()
            .any(|p| p.contains("request/unknown_params/requestId")),
        "legacy unknown_params residue must surface (only witness), got: {pointers:?}"
    );
    assert!(
        pointers.iter().any(|p| p.contains("response/body_preview")),
        "legacy response body_preview must surface, got: {pointers:?}"
    );
}

#[test]
fn derived_surfaces_surface_when_body_not_learned_volatile() {
    // Mixed: raw_body_json present but the body is NOT learned volatile
    // (single pair — the observation floor of 3 is unmet). No unconditional
    // masking: body deltas exist, so derived fields must surface too.
    let left = in_memory_archive(vec![full_surface_record(
        0,
        "gemini-3.6-flash-low",
        ARCHIVE_PATH,
        true,
    )]);
    let right = in_memory_archive(vec![full_surface_record(
        1,
        "gemini-3.7-flash-tiered",
        ARCHIVE_PATH,
        true,
    )]);

    let tmp = tempfile::tempdir().unwrap();
    let left_path = write_archive(tmp.path(), "left.jsonl", &left.records);
    let right_path = write_archive(tmp.path(), "right.jsonl", &right.records);
    let report = DiffEngine::diff_archives_semantic(
        &left_path,
        &right_path,
        &DiffPolicy::default(),
        MatchMode::Positional,
    )
    .unwrap();

    let pointers: Vec<&str> = report.deltas.iter().map(|d| d.pointer.as_str()).collect();
    assert!(
        pointers
            .iter()
            .any(|p| p.contains("request/raw_body_json/requestId")),
        "unlearned churn must surface, got: {pointers:?}"
    );
    assert!(
        pointers.iter().any(|p| p.contains("request/body_ref")),
        "derived fields must surface when the body is not learned volatile, got: {pointers:?}"
    );
}
