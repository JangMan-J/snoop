//! Shared reference importer for the provisional `snoop.contract.v3` interchange.
//! For fixture validation, not production imports.
//!
//! Frozen contract: `docs/behavior-evidence-v3.md`.
//! Spec: `docs/contract-export-v3.md`.

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use rusqlite::{Connection, OptionalExtension, params_from_iter, types::Value as SqlValue};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use snoop::redact::{is_secret_key, is_secret_value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

// v3 reuses the HTTP row layout for stdio. Its duration basis is distinct
// and is checked against the original capture line.
const STDIO_DURATION: &str = "stdio-request-to-response";

pub const TABLES: &[&str] = &[
    "capture_artifacts",
    "exchanges",
    "exchange_timing",
    "exchange_boundary",
    "request_observed",
    "response_observed",
    "stream_events",
    "ws_messages",
    "model_catalog_observed",
];

/// Only these fixed identifiers can enter SQL. Key columns precede reference columns.
pub fn table(kind: &str) -> Result<(&'static str, usize, &'static [&'static str])> {
    Ok(match kind {
        "artifact" => ("capture_artifacts", 1, &["artifact_id"]),
        "exchange" => (
            "exchanges",
            1,
            &[
                "exchange_id",
                "capture_artifact_id",
                "request_artifact_id",
                "response_artifact_id",
                "session_id",
            ],
        ),
        "exchange_timing" => (
            "exchange_timing",
            2,
            &[
                "exchange_id",
                "side",
                "timing_artifact_id",
                "entity_artifact_id",
            ],
        ),
        "exchange_boundary" => (
            "exchange_boundary",
            2,
            &["exchange_id", "boundary", "head_artifact_id"],
        ),
        "request_path" => ("request_observed", 2, &["exchange_id", "path"]),
        "response_path" => (
            "response_observed",
            3,
            &["exchange_id", "event_index", "path", "raw_artifact_id"],
        ),
        "stream_event" => (
            "stream_events",
            2,
            &["exchange_id", "event_index", "raw_artifact_id"],
        ),
        "ws_message" => (
            "ws_messages",
            2,
            &["exchange_id", "sequence", "raw_artifact_id"],
        ),
        "model_catalog" => (
            "model_catalog_observed",
            3,
            &["exchange_id", "model", "field", "raw_artifact_id"],
        ),
        _ => bail!("unknown record kind: {kind}"),
    })
}

pub fn text<'a>(record: &'a Value, field: &str) -> Result<&'a str> {
    record
        .get(field)
        .and_then(Value::as_str)
        .with_context(|| format!("missing string: {field}"))
}

pub fn artifact_bytes(root: &Path, artifact: &Value) -> Result<Vec<u8>> {
    let path = Path::new(text(artifact, "path")?);
    ensure!(
        !path.as_os_str().is_empty()
            && path.components().all(|c| matches!(c, Component::Normal(_))),
        "unsafe artifact path"
    );
    let root = root.canonicalize()?;
    let resolved = root.join(path).canonicalize()?;
    ensure!(
        resolved.starts_with(&root),
        "artifact escaped evidence root"
    );
    let bytes = std::fs::read(resolved)?;
    ensure!(
        artifact["bytes_len"].as_u64() == Some(bytes.len() as u64),
        "artifact length mismatch"
    );
    ensure!(
        text(artifact, "artifact_id")? == format!("{:x}", Sha256::digest(&bytes)),
        "artifact digest mismatch"
    );
    Ok(bytes)
}

pub fn required_fields(kind: &str) -> Result<&'static [&'static str]> {
    Ok(match kind {
        "artifact" => &[
            "schema_version",
            "evidence_class",
            "kind",
            "artifact_id",
            "path",
            "bytes_len",
            "media_type",
        ],
        "exchange" => &[
            "schema_version",
            "evidence_class",
            "kind",
            "exchange_id",
            "observed_at",
            "capture_artifact_id",
            "capture_line",
            "target_host",
            "target_port",
            "method",
            "raw_path",
            "raw_query",
            "query",
            "duration_us",
            "duration_resolution",
            "duration_basis",
            "requested_model",
            "requested_model_source",
            "reported_models",
            "transport",
            "status",
            "response_origin",
            "request_artifact_id",
            "response_artifact_id",
            "request_evidence",
            "response_evidence",
            "request_decoding",
            "response_decoding",
            "request_interpretation",
            "response_interpretation",
            "ws_end",
            "ws_journal_artifact_id",
            "terminal",
            "channel",
            "probe_id",
            "provenance",
            "session_id",
            "message_range",
            "ws_turn_attribution",
            "ws_correlation",
            "derivation_version",
            "omissions",
        ],
        "exchange_timing" => &[
            "schema_version",
            "evidence_class",
            "kind",
            "exchange_id",
            "side",
            "state",
            "timing_artifact_id",
            "timed_entity",
            "clock_origin",
            "granularity",
            "version",
            "reads",
            "bytes_total",
            "last_read_offset_us",
            "empty_reads",
            "entity_artifact_id",
            "event_mapping",
            "event_mapping_reason",
            "event_mapping_derivation",
        ],
        "exchange_boundary" => &[
            "schema_version",
            "evidence_class",
            "kind",
            "exchange_id",
            "boundary",
            "state",
            "observation_point",
            "http_version",
            "http_version_source",
            "status",
            "order",
            "name_case",
            "duplicates",
            "head_artifact_id",
            "header_count",
            "headers",
            "transformations",
            "transformations_state",
            "omissions",
        ],
        "request_path" => &[
            "schema_version",
            "evidence_class",
            "kind",
            "exchange_id",
            "path",
            "json_type",
            "verdict",
            "verdict_reason",
            "attribution",
            "error_code",
            "error_message",
            "error_pointer",
        ],
        "response_path" => &[
            "schema_version",
            "evidence_class",
            "kind",
            "exchange_id",
            "event_index",
            "path",
            "json_type",
            "raw_artifact_id",
        ],
        "stream_event" => &[
            "schema_version",
            "evidence_class",
            "kind",
            "exchange_id",
            "event_index",
            "wire_event",
            "data_type",
            "parse_state",
            "framing_complete",
            "dispatched",
            "raw_artifact_id",
            "byte_start",
            "byte_end",
            "derived_from_artifact_id",
            "derivation_version",
            "ws_sequence",
            "terminator",
            "arrival_read_index",
        ],
        "ws_message" => &[
            "schema_version",
            "evidence_class",
            "kind",
            "exchange_id",
            "sequence",
            "direction",
            "opcode",
            "timestamp",
            "offset_us",
            "raw_artifact_id",
            "completeness",
            "frame_tail_artifact_id",
            "journal_schema",
        ],
        "model_catalog" => &[
            "schema_version",
            "evidence_class",
            "kind",
            "exchange_id",
            "model",
            "field",
            "value",
            "origin",
            "raw_artifact_id",
        ],
        _ => bail!("unknown record kind: {kind}"),
    })
}

fn object(record: &Value) -> Result<&Map<String, Value>> {
    record.as_object().context("record is not an object")
}

fn require_exact_fields(record: &Value, kind: &str) -> Result<()> {
    let object = object(record)?;
    let required: BTreeSet<_> = required_fields(kind)?.iter().copied().collect();
    for field in &required {
        ensure!(object.contains_key(*field), "missing field: {kind}.{field}");
    }
    for field in object.keys() {
        ensure!(
            required.contains(field.as_str()),
            "unknown field: {kind}.{field}"
        );
    }
    Ok(())
}

/// A closed fixed-shape object: every listed member present, no others.
fn exact_object(value: &Value, field: &str, members: &[&str]) -> Result<()> {
    let object = value
        .as_object()
        .with_context(|| format!("invalid {field}"))?;
    for member in members {
        ensure!(object.contains_key(*member), "missing {field}.{member}");
    }
    for key in object.keys() {
        ensure!(members.contains(&key.as_str()), "unknown {field}.{key}");
    }
    Ok(())
}

/// One `[name, value]` header or query pair. A null name is an unsafe-name
/// omission; the caller checks that its omission marker exists.
fn pair(value: &Value, field: &str) -> Result<()> {
    let items = value
        .as_array()
        .with_context(|| format!("invalid {field}"))?;
    ensure!(items.len() == 2, "invalid {field}");
    ensure!(
        items[0].is_string() || items[0].is_null(),
        "invalid {field} name"
    );
    ensure!(
        items[1].is_string() || items[1].is_null(),
        "invalid {field} value"
    );
    Ok(())
}

/// An exact RFC 6901 JSON Pointer: empty, or `/`-prefixed tokens in which
/// `~` appears only as `~0` or `~1`.
fn json_pointer(value: &str, field: &str) -> Result<()> {
    ensure!(
        value.is_empty() || value.starts_with('/'),
        "invalid {field}: not a JSON Pointer"
    );
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '~' {
            ensure!(
                matches!(chars.next(), Some('0' | '1')),
                "invalid {field}: bad ~ escape"
            );
        }
    }
    Ok(())
}

fn optional_text(record: &Value, field: &str) -> Result<()> {
    ensure!(
        record[field].is_null() || record[field].is_string(),
        "invalid optional string: {field}"
    );
    Ok(())
}

fn integer(record: &Value, field: &str) -> Result<i64> {
    record[field]
        .as_i64()
        .with_context(|| format!("missing integer: {field}"))
}

fn optional_integer(record: &Value, field: &str) -> Result<()> {
    ensure!(
        record[field].is_null() || record[field].as_i64().is_some(),
        "invalid optional integer: {field}"
    );
    Ok(())
}

fn bool_field(record: &Value, field: &str) -> Result<()> {
    ensure!(record[field].is_boolean(), "missing boolean: {field}");
    Ok(())
}

fn validate_provenance(record: &Value) -> Result<()> {
    let provenance = record["provenance"]
        .as_object()
        .context("missing provenance object")?;
    let required: BTreeSet<_> = [
        "harness_name",
        "harness_version",
        "executable_path",
        "libraries",
        "snoop_version",
        "capture_schema",
        "carve_version",
        "redaction_policy",
        "timing_version",
        "discovery",
    ]
    .into_iter()
    .collect();
    for field in &required {
        ensure!(
            provenance.contains_key(*field),
            "missing provenance.{field}"
        );
    }
    // Run-manifest exports carry run_id; every other discovery source
    // must not.
    let mut allowed = required.clone();
    let source = provenance
        .get("discovery")
        .and_then(|discovery| discovery.get("source"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if source == "run-manifest" {
        allowed.insert("run_id");
        ensure!(
            provenance.get("run_id").and_then(Value::as_str).is_some(),
            "run-manifest provenance requires a string run_id"
        );
    }
    for field in provenance.keys() {
        ensure!(
            allowed.contains(field.as_str()),
            "unknown provenance.{field}"
        );
    }
    for field in [
        "harness_name",
        "capture_schema",
        "carve_version",
        "redaction_policy",
    ] {
        ensure!(
            provenance[field].is_string(),
            "provenance.{field} is not a string"
        );
    }
    for field in ["harness_version", "snoop_version"] {
        ensure!(
            provenance[field].is_null() || provenance[field].is_string(),
            "provenance.{field} is not a string or null"
        );
    }
    ensure!(
        provenance["executable_path"].is_null() || provenance["executable_path"].is_string(),
        "invalid provenance.executable_path"
    );
    // `null` means discovery did not run; `{}` means it verified an empty
    // result. Both are recorded objects, never arrays.
    ensure!(
        provenance["libraries"].is_null() || provenance["libraries"].is_object(),
        "invalid provenance.libraries"
    );
    ensure!(
        provenance["timing_version"].as_i64().is_some(),
        "invalid provenance.timing_version"
    );
    let discovery = provenance["discovery"]
        .as_object()
        .context("missing provenance.discovery object")?;
    let discovery_required: BTreeSet<_> = ["source", "unavailable"].into_iter().collect();
    for field in &discovery_required {
        ensure!(
            discovery.contains_key(*field),
            "missing provenance.discovery.{field}"
        );
    }
    for field in discovery.keys() {
        ensure!(
            discovery_required.contains(field.as_str()),
            "unknown provenance.discovery.{field}"
        );
    }
    ensure!(
        matches!(
            discovery["source"].as_str(),
            Some(
                "run-manifest" | "capture-record+recorder" | "capture-record" | "synthetic-fixture"
            )
        ),
        "invalid discovery.source"
    );
    let unavailable = discovery["unavailable"]
        .as_array()
        .context("invalid discovery.unavailable")?;
    let mut seen = BTreeSet::new();
    for item in unavailable {
        let field = item
            .as_str()
            .context("invalid discovery.unavailable item")?;
        ensure!(
            matches!(
                field,
                "executable_path" | "libraries" | "harness_version" | "snoop_version"
            ),
            "unknown discovery.unavailable field"
        );
        ensure!(seen.insert(field), "duplicate discovery.unavailable field");
    }
    for field in [
        "executable_path",
        "libraries",
        "harness_version",
        "snoop_version",
    ] {
        let listed = unavailable.iter().any(|v| v.as_str() == Some(field));
        ensure!(
            listed == provenance[field].is_null(),
            "provenance unavailable mismatch: {field}"
        );
    }
    Ok(())
}

/// Closed transformation codes (contract v3, `exchange_boundary.transformations`).
/// Unnamed codes never carry `header_name`; every other code is named.
fn transformation_is_named(code: &str) -> bool {
    !matches!(
        code,
        "body-dechunked" | "reason-phrase-replaced" | "http-version-changed" | "status-synthesized"
    )
}

const TRANSFORMATION_CODES: &[&str] = &[
    "removed-proxy-control",
    "removed-host",
    "removed-accept-encoding",
    "removed-content-length",
    "removed-transfer-encoding",
    "removed-ws-extensions",
    "body-dechunked",
    "library-added",
    "name-lowercased",
    "removed-connection",
    "removed-keep-alive",
    "non-utf8-value-dropped",
    "added-connection-close",
    "added-transfer-encoding-chunked",
    "added-content-length",
    "reason-phrase-replaced",
    "http-version-changed",
    "status-synthesized",
];

/// `exchange_timing` row shape: state x nullability matrix, closed lists,
/// nonnegative integers. Cross-record rules (exactly two rows per exchange,
/// event mapping rule F, rule G) are checked in `validate_references`, which
/// has the sibling rows and artifacts available.
fn validate_exchange_timing_shape(record: &Value) -> Result<()> {
    ensure!(
        matches!(text(record, "side")?, "request" | "response"),
        "invalid exchange_timing.side"
    );
    let state = text(record, "state")?;
    ensure!(
        matches!(
            state,
            "complete"
                | "interrupted"
                | "capture-disabled"
                | "persistence-failed"
                | "no-entity"
                | "not-recorded"
                | "not-applicable"
                | "unknown"
        ),
        "invalid exchange_timing.state"
    );
    let timed = matches!(state, "complete" | "interrupted" | "persistence-failed");
    let timed_range = matches!(state, "complete" | "interrupted");
    optional_text(record, "timing_artifact_id")?;
    ensure!(
        record["timing_artifact_id"].is_null() != timed_range,
        "exchange_timing.timing_artifact_id nullness disagrees with state {state}"
    );
    // entity_artifact_id also requires the raw entity artifact to exist
    // (frozen contract): with the entity capture-disabled or failed it is
    // null even for complete timing. The cross check binds it to the
    // exchange's response_artifact_id.
    optional_text(record, "entity_artifact_id")?;
    ensure!(
        record["entity_artifact_id"].is_null() || timed_range,
        "exchange_timing.entity_artifact_id set for state {state}"
    );
    ensure!(
        (record["timed_entity"] == json!("http-response-entity")) == timed,
        "invalid exchange_timing.timed_entity for state {state}"
    );
    ensure!(
        (record["clock_origin"] == json!("pipeline-start")) == timed,
        "invalid exchange_timing.clock_origin for state {state}"
    );
    ensure!(
        (record["granularity"] == json!("transport-read")) == timed,
        "invalid exchange_timing.granularity for state {state}"
    );
    ensure!(
        (record["version"] == json!(1)) == timed,
        "invalid exchange_timing.version for state {state}"
    );
    match record["empty_reads"].as_str() {
        Some("recorded" | "dropped") => ensure!(timed, "empty_reads set for state {state}"),
        None => ensure!(
            record["empty_reads"].is_null() && !timed,
            "empty_reads missing for state {state}"
        ),
        _ => bail!("invalid exchange_timing.empty_reads"),
    }
    for field in ["reads", "bytes_total"] {
        if timed_range {
            ensure!(
                record[field].as_i64().is_some_and(|v| v >= 0),
                "invalid exchange_timing.{field}"
            );
        } else {
            ensure!(
                record[field].is_null(),
                "exchange_timing.{field} set for state {state}"
            );
        }
    }
    if timed_range {
        let reads = record["reads"].as_i64().unwrap();
        if reads == 0 {
            ensure!(
                record["last_read_offset_us"].is_null(),
                "last_read_offset_us must be null when reads is 0"
            );
        } else {
            ensure!(
                record["last_read_offset_us"]
                    .as_i64()
                    .is_some_and(|v| v >= 0),
                "invalid exchange_timing.last_read_offset_us"
            );
        }
    } else {
        ensure!(
            record["last_read_offset_us"].is_null(),
            "last_read_offset_us set for state {state}"
        );
    }
    match record["event_mapping"].as_str() {
        None => ensure!(
            record["event_mapping"].is_null()
                && record["event_mapping_reason"].is_null()
                && record["event_mapping_derivation"].is_null(),
            "invalid null exchange_timing.event_mapping trio"
        ),
        Some("identity") => ensure!(
            record["event_mapping_reason"].is_null()
                && record["event_mapping_derivation"] == json!("timing-identity-span.v1"),
            "invalid exchange_timing.event_mapping identity fields"
        ),
        Some("unavailable") => ensure!(
            matches!(
                record["event_mapping_reason"].as_str(),
                Some("content-encoded" | "timing-unavailable" | "entity-unavailable")
            ) && record["event_mapping_derivation"].is_null(),
            "invalid exchange_timing.event_mapping unavailable fields"
        ),
        _ => bail!("invalid exchange_timing.event_mapping"),
    }
    Ok(())
}

/// `exchange_boundary` row shape: state x nullability matrix, closed lists,
/// safe-projection and transformation omission bookkeeping. Cross-record
/// rules (exactly four rows per exchange, mandatory source binding against
/// the capture line) are checked in `validate_references`.
fn validate_exchange_boundary_shape(record: &Value) -> Result<()> {
    ensure!(
        matches!(
            text(record, "boundary")?,
            "received-request" | "forwarded-request" | "upstream-response" | "relayed-response"
        ),
        "invalid exchange_boundary.boundary"
    );
    ensure!(
        matches!(
            text(record, "state")?,
            "observed"
                | "reconstructed"
                | "unavailable"
                | "not-applicable"
                | "capture-disabled"
                | "persistence-failed"
                | "unknown"
        ),
        "invalid exchange_boundary.state"
    );
    match record["observation_point"].as_str() {
        None => ensure!(
            record["observation_point"].is_null(),
            "invalid observation_point"
        ),
        Some(point) => ensure!(
            matches!(
                point,
                "client-socket-head"
                    | "upstream-socket-head"
                    | "snoop-to-client-library"
                    | "client-library-headermap"
            ),
            "invalid observation_point"
        ),
    }
    optional_text(record, "http_version")?;
    if let Some(version) = record["http_version"].as_str() {
        ensure!(
            matches!(version, "HTTP/1.0" | "HTTP/1.1" | "HTTP/2"),
            "invalid http_version"
        );
    }
    ensure!(
        matches!(
            text(record, "order")?,
            "wire-order" | "library-map-order" | "occurrence-list-order" | "unavailable"
        ),
        "invalid order"
    );
    ensure!(
        matches!(
            text(record, "name_case")?,
            "wire-case" | "library-lowercased" | "unavailable"
        ),
        "invalid name_case"
    );
    ensure!(
        matches!(text(record, "duplicates")?, "preserved" | "unavailable"),
        "invalid duplicates"
    );
    match record["http_version_source"].as_str() {
        None => ensure!(
            record["http_version_source"].is_null() && record["http_version"].is_null(),
            "http_version_source nullness disagrees with http_version"
        ),
        Some(source) => ensure!(
            matches!(
                source,
                "request-line" | "status-line" | "negotiated-response" | "written-by-snoop"
            ) && record["http_version"].is_string(),
            "invalid http_version_source"
        ),
    }
    optional_integer(record, "status")?;
    optional_text(record, "head_artifact_id")?;

    let headers = match &record["headers"] {
        Value::Null => None,
        Value::Array(pairs) => {
            for (index, item) in pairs.iter().enumerate() {
                pair(item, &format!("headers[{index}]"))?;
            }
            Some(pairs)
        }
        _ => bail!("invalid exchange_boundary.headers"),
    };
    let _ = headers;
    ensure!(
        record["header_count"].is_null() || record["header_count"].as_u64().is_some(),
        "invalid header_count"
    );
    // Independent copy of the frozen state x nullability matrix; the
    // exporter carries its own, so neither checker validates the other.
    check_boundary_matrix(record)?;

    let transformations = record["transformations"]
        .as_array()
        .context("invalid transformations")?;
    for (index, t) in transformations.iter().enumerate() {
        let field = format!("transformations[{index}]");
        exact_object(t, &field, &["code", "header_name"])?;
        let code = text(t, "code")?;
        ensure!(TRANSFORMATION_CODES.contains(&code), "unknown {field}.code");
        if transformation_is_named(code) {
            ensure!(
                t["header_name"].is_null() || t["header_name"].is_string(),
                "invalid {field}.header_name"
            );
        } else {
            ensure!(
                t["header_name"].is_null(),
                "unnamed {field} carries a header_name"
            );
        }
    }
    ensure!(
        matches!(
            text(record, "transformations_state")?,
            "complete" | "partial" | "not-applicable"
        ),
        "invalid transformations_state"
    );
    if record["transformations_state"] == "not-applicable" {
        ensure!(
            transformations.is_empty(),
            "not-applicable transformations_state with rows"
        );
    }

    let omissions = record["omissions"]
        .as_array()
        .context("invalid omissions")?;
    for (index, omission) in omissions.iter().enumerate() {
        let field = format!("omissions[{index}]");
        exact_object(omission, &field, &["pointer", "reason"])?;
        json_pointer(text(omission, "pointer")?, &format!("{field}.pointer"))?;
        ensure!(
            matches!(
                omission["reason"].as_str(),
                Some("unsafe-name" | "unsafe-value" | "non-utf8-value")
            ),
            "invalid {field}.reason"
        );
    }
    // Every null header name/value has exactly one omission, and no omission
    // points at a non-null slot.
    let mut expected: BTreeSet<String> = BTreeSet::new();
    if let Some(pairs) = headers {
        for (index, item) in pairs.iter().enumerate() {
            if item[0].is_null() {
                expected.insert(format!("/headers/{index}/0"));
            }
            if item[1].is_null() {
                expected.insert(format!("/headers/{index}/1"));
            }
        }
    }
    for (index, t) in transformations.iter().enumerate() {
        if transformation_is_named(text(t, "code")?) && t["header_name"].is_null() {
            expected.insert(format!("/transformations/{index}/header_name"));
        }
    }
    let pointed: BTreeSet<String> = omissions
        .iter()
        .map(|o| o["pointer"].as_str().unwrap_or_default().to_string())
        .collect();
    ensure!(
        expected == pointed,
        "exchange_boundary omissions disagree with null slots: expected {expected:?}, got {pointed:?}"
    );
    Ok(())
}

fn validate_shape(record: &Value) -> Result<()> {
    ensure!(
        text(record, "schema_version")? == "snoop.contract.v3",
        "unknown schema version"
    );
    let class = text(record, "evidence_class")?;
    ensure!(
        matches!(class, "live-observation" | "mock-serialization"),
        "unknown evidence class"
    );
    let kind = text(record, "kind")?;
    table(kind)?;
    require_exact_fields(record, kind)?;
    match kind {
        "artifact" => {
            text(record, "artifact_id")?;
            text(record, "path")?;
            ensure!(integer(record, "bytes_len")? >= 0, "negative bytes_len");
            text(record, "media_type")?;
        }
        "exchange" => {
            let id = uuid::Uuid::parse_str(text(record, "exchange_id")?)?;
            ensure!(id.get_version_num() == 7, "exchange ID is not UUID v7");
            text(record, "observed_at")?;
            text(record, "capture_artifact_id")?;
            ensure!(integer(record, "capture_line")? > 0, "invalid capture_line");
            text(record, "target_host")?;
            let method = text(record, "method")?;
            text(record, "raw_path")?;
            optional_text(record, "raw_query")?;
            // `query` is null (capture unavailable) or an array of
            // `[name, value]` pairs; a null value is a real omission.
            if let Some(pairs) = record["query"].as_array() {
                for (index, item) in pairs.iter().enumerate() {
                    pair(item, &format!("query[{index}]"))?;
                }
            } else {
                ensure!(record["query"].is_null(), "invalid query");
            }
            // v3: header evidence moved to `exchange_boundary.headers`; the
            // duration is a monotonic recorder observation, never a
            // semantic-completion claim (independent of
            // `exchange_timing.last_read_offset_us`).
            ensure!(
                record["duration_us"].is_null()
                    || record["duration_us"].as_i64().is_some_and(|v| v >= 0),
                "invalid duration_us"
            );
            ensure!(
                record["duration_us"].is_null() == record["duration_resolution"].is_null(),
                "duration_resolution nullness disagrees with duration_us"
            );
            if let Some(resolution) = record["duration_resolution"].as_str() {
                ensure!(
                    matches!(resolution, "microsecond" | "millisecond"),
                    "invalid duration_resolution"
                );
            }
            match text(record, "duration_basis")? {
                STDIO_DURATION => ensure!(
                    method == "STDIO"
                        && record["transport"] == "http"
                        && record["target_port"].is_null(),
                    "stdio requires method STDIO, HTTP row layout and a null target_port"
                ),
                "pipeline-start-to-record"
                | "ws-handshake-start-to-record"
                | "ws-turn-open-to-last-server-message"
                | "unknown" => ensure!(integer(record, "target_port")? > 0, "invalid target_port"),
                _ => bail!("invalid duration_basis"),
            }
            optional_text(record, "requested_model")?;
            if let Some(source) = record["requested_model_source"].as_object() {
                ensure!(
                    source.keys().all(|key| key == "source" || key == "pointer"),
                    "unknown requested_model_source field"
                );
                // A body source names any JSON Pointer into the request view;
                // a path source has no pointer.
                match (
                    record["requested_model_source"]["source"].as_str(),
                    &record["requested_model_source"]["pointer"],
                ) {
                    (Some("body"), Value::String(pointer)) => {
                        json_pointer(pointer, "requested_model_source.pointer")?
                    }
                    (Some("path"), Value::Null) => {}
                    _ => bail!("invalid requested_model_source"),
                }
                ensure!(
                    record["requested_model"].is_string(),
                    "requested_model_source without requested_model"
                );
            } else {
                ensure!(
                    record["requested_model_source"].is_null(),
                    "invalid requested_model_source"
                );
            }
            ensure!(
                record["reported_models"].is_array(),
                "invalid reported_models"
            );
            for (index, observation) in record["reported_models"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
            {
                let field = format!("reported_models[{index}]");
                exact_object(
                    observation,
                    &field,
                    &["model", "source", "pointer", "event_index"],
                )?;
                text(observation, "model")?;
                text(observation, "source")?;
                ensure!(
                    observation["pointer"].is_null() || observation["pointer"].is_string(),
                    "invalid {field}.pointer"
                );
                if let Some(pointer) = observation["pointer"].as_str() {
                    json_pointer(pointer, &format!("{field}.pointer"))?;
                }
                ensure!(
                    observation["event_index"].as_i64().is_some(),
                    "invalid {field}.event_index"
                );
            }
            ensure!(
                matches!(
                    text(record, "transport")?,
                    "http" | "sse" | "ws" | "ws-turn"
                ),
                "invalid transport"
            );
            optional_integer(record, "status")?;
            ensure!(
                matches!(text(record, "response_origin")?, "upstream" | "snoop"),
                "invalid response_origin"
            );
            for field in [
                "request_artifact_id",
                "response_artifact_id",
                "session_id",
                "derivation_version",
                "channel",
                "probe_id",
                "ws_journal_artifact_id",
                "ws_turn_attribution",
            ] {
                optional_text(record, field)?;
            }
            text(record, "request_evidence")?;
            text(record, "response_evidence")?;
            for field in ["request_interpretation", "response_interpretation"] {
                ensure!(
                    matches!(
                        record[field].as_str(),
                        Some(
                            "json"
                                | "invalid-json"
                                | "unsupported"
                                | "undecodable"
                                | "no-body"
                                | "unavailable"
                                | "stream"
                        )
                    ),
                    "invalid {field}"
                );
            }
            ensure!(
                record["request_interpretation"] != "stream",
                "request_interpretation cannot be stream"
            );
            for side in ["request_decoding", "response_decoding"] {
                if record[side].is_null() {
                    continue;
                }
                exact_object(
                    &record[side],
                    side,
                    &[
                        "content_encoding",
                        "source_artifact_id",
                        "artifact_id",
                        "derivation_version",
                        "state",
                    ],
                )?;
                text(&record[side], "content_encoding")?;
                text(&record[side], "source_artifact_id")?;
                ensure!(
                    matches!(
                        &record[side]["state"].as_str(),
                        Some("decoded" | "undecodable")
                    ),
                    "invalid {side}.state"
                );
                if record[side]["state"] == "decoded" {
                    text(&record[side], "artifact_id")?;
                    text(&record[side], "derivation_version")?;
                } else {
                    ensure!(
                        record[side]["artifact_id"].is_null(),
                        "invalid {side}.artifact_id"
                    );
                    ensure!(
                        record[side]["derivation_version"].is_null(),
                        "invalid {side}.derivation_version"
                    );
                }
            }
            exact_object(
                &record["terminal"],
                "terminal",
                &["semantic", "event_index", "transport_outcome"],
            )?;
            ensure!(
                record["terminal"]["semantic"].is_null()
                    || record["terminal"]["semantic"].is_string(),
                "invalid terminal.semantic"
            );
            ensure!(
                record["terminal"]["event_index"].is_null()
                    || record["terminal"]["event_index"].as_i64().is_some(),
                "invalid terminal.event_index"
            );
            ensure!(
                matches!(
                    record["terminal"]["transport_outcome"].as_str(),
                    Some(
                        "clean-eof"
                            | "upstream-failure"
                            | "downstream-failure"
                            | "persistence-failure"
                            | "unknown"
                    )
                ),
                "invalid terminal.transport_outcome"
            );
            if record["ws_end"].is_null() {
                // No session end was observed.
            } else {
                exact_object(
                    &record["ws_end"],
                    "ws_end",
                    &["reason", "client_close", "server_close", "timestamp"],
                )?;
                ensure!(
                    record["ws_end"]["reason"].is_null() || record["ws_end"]["reason"].is_string(),
                    "invalid ws_end.reason"
                );
                ensure!(
                    record["ws_end"]["client_close"].is_null()
                        || record["ws_end"]["client_close"].is_boolean(),
                    "invalid ws_end.client_close"
                );
                ensure!(
                    record["ws_end"]["server_close"].is_null()
                        || record["ws_end"]["server_close"].is_boolean(),
                    "invalid ws_end.server_close"
                );
                ensure!(
                    record["ws_end"]["timestamp"].is_null()
                        || record["ws_end"]["timestamp"].is_string(),
                    "invalid ws_end.timestamp"
                );
            }
            if record["message_range"].is_null() {
                // Not a derived turn.
            } else {
                let range = record["message_range"]
                    .as_array()
                    .context("invalid message_range")?;
                ensure!(range.len() == 2, "invalid message_range");
                ensure!(
                    range.iter().all(|v| v.as_u64().is_some()),
                    "invalid message_range"
                );
            }
            if record["ws_correlation"].is_null() {
                // Not a protocol-reconstructed turn.
            } else {
                exact_object(
                    &record["ws_correlation"],
                    "ws_correlation",
                    &[
                        "protocol",
                        "basis",
                        "stream_id",
                        "response_id",
                        "client_sequence",
                        "server_sequences",
                    ],
                )?;
                ensure!(
                    record["ws_correlation"]["protocol"] == "openai-responses",
                    "invalid ws_correlation.protocol"
                );
                ensure!(
                    record["ws_correlation"]["basis"] == "stream-id-fifo",
                    "invalid ws_correlation.basis"
                );
                ensure!(
                    record["ws_correlation"]["stream_id"].is_null()
                        || record["ws_correlation"]["stream_id"].is_string(),
                    "invalid ws_correlation.stream_id"
                );
                ensure!(
                    record["ws_correlation"]["response_id"].is_string(),
                    "invalid ws_correlation.response_id"
                );
                ensure!(
                    record["ws_correlation"]["client_sequence"]
                        .as_u64()
                        .is_some(),
                    "invalid ws_correlation.client_sequence"
                );
                let sequences = record["ws_correlation"]["server_sequences"]
                    .as_array()
                    .context("invalid ws_correlation.server_sequences")?;
                ensure!(
                    sequences.iter().all(|v| v.as_u64().is_some()),
                    "invalid ws_correlation.server_sequences"
                );
            }
            ensure!(record["omissions"].is_array(), "invalid omissions");
            for (index, omission) in record["omissions"].as_array().unwrap().iter().enumerate() {
                let field = format!("omissions[{index}]");
                exact_object(omission, &field, &["pointer", "reason"])?;
                json_pointer(text(omission, "pointer")?, &format!("{field}.pointer"))?;
                ensure!(
                    matches!(
                        omission["reason"].as_str(),
                        Some("unsafe-value" | "unsafe-name" | "unavailable")
                    ),
                    "invalid {field}.reason"
                );
            }
            // A null query name is legal only beside an `unsafe-name`
            // omission addressing that name slot. (Header name omissions
            // moved to `exchange_boundary.omissions` in v3.)
            let omissions = record["omissions"].as_array().unwrap();
            let mut name_slots: Vec<String> = Vec::new();
            for (index, item) in record["query"].as_array().into_iter().flatten().enumerate() {
                if item[0].is_null() {
                    name_slots.push(format!("/query/{index}/0"));
                }
            }
            for slot in name_slots {
                ensure!(
                    omissions
                        .iter()
                        .any(|o| o["pointer"] == slot.as_str() && o["reason"] == "unsafe-name"),
                    "null name without unsafe-name omission at {slot}"
                );
            }
            validate_provenance(record)?;
        }
        "exchange_timing" => {
            validate_exchange_timing_shape(record)?;
        }
        "exchange_boundary" => {
            validate_exchange_boundary_shape(record)?;
        }
        "request_path" => {
            text(record, "exchange_id")?;
            json_pointer(text(record, "path")?, "path")?;
            text(record, "json_type")?;
            optional_text(record, "verdict")?;
            ensure!(
                record["verdict"] != "honored",
                "honored verdict is not part of v3"
            );
            optional_text(record, "verdict_reason")?;
            text(record, "attribution")?;
            optional_text(record, "error_code")?;
            optional_text(record, "error_message")?;
            optional_text(record, "error_pointer")?;
            if let Some(pointer) = record["error_pointer"].as_str() {
                json_pointer(pointer, "error_pointer")?;
            }
            ensure!(
                record.get("effect_proof").is_none(),
                "effect_proof is not part of v3"
            );
        }
        "response_path" => {
            text(record, "exchange_id")?;
            integer(record, "event_index")?;
            json_pointer(text(record, "path")?, "path")?;
            text(record, "json_type")?;
            text(record, "raw_artifact_id")?;
        }
        "stream_event" => {
            text(record, "exchange_id")?;
            ensure!(integer(record, "event_index")? >= 0, "invalid event_index");
            optional_text(record, "wire_event")?;
            optional_text(record, "data_type")?;
            text(record, "parse_state")?;
            bool_field(record, "framing_complete")?;
            ensure!(
                record["dispatched"].is_null() || record["dispatched"].is_boolean(),
                "invalid dispatched"
            );
            text(record, "raw_artifact_id")?;
            optional_integer(record, "byte_start")?;
            optional_integer(record, "byte_end")?;
            optional_text(record, "derived_from_artifact_id")?;
            text(record, "derivation_version")?;
            optional_integer(record, "ws_sequence")?;
            bool_field(record, "terminator")?;
        }
        "ws_message" => {
            text(record, "exchange_id")?;
            ensure!(integer(record, "sequence")? >= 0, "invalid sequence");
            ensure!(
                matches!(text(record, "direction")?, "client" | "server"),
                "invalid direction"
            );
            ensure!(integer(record, "opcode")? >= 0, "invalid opcode");
            optional_text(record, "timestamp")?;
            optional_integer(record, "offset_us")?;
            text(record, "raw_artifact_id")?;
            ensure!(
                matches!(text(record, "completeness")?, "complete" | "truncated"),
                "invalid WS completeness"
            );
            optional_text(record, "frame_tail_artifact_id")?;
            let schema = text(record, "journal_schema")?;
            ensure!(
                match text(record, "completeness")? {
                    "complete" =>
                        schema == "snoop.ws-message.v1"
                            && record["frame_tail_artifact_id"].is_null(),
                    "truncated" => schema == "snoop.ws-incomplete.v1",
                    _ => false,
                },
                "inconsistent WS completeness metadata"
            );
        }
        "model_catalog" => {
            text(record, "exchange_id")?;
            text(record, "model")?;
            text(record, "field")?;
            text(record, "origin")?;
            text(record, "raw_artifact_id")?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn exchange_exists(db: &Connection, exchange_id: &str) -> Result<bool> {
    let found: Option<String> = db
        .query_row(
            "SELECT exchange_id FROM exchanges WHERE exchange_id = ?1",
            [exchange_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

/// Load an exchange imported by an earlier batch.
fn stored_exchange(db: &Connection, exchange_id: &str) -> Result<Option<Value>> {
    let record: Option<String> = db
        .query_row(
            "SELECT record FROM exchanges WHERE exchange_id = ?1",
            [exchange_id],
            |row| row.get(0),
        )
        .optional()?;
    record
        .map(|record| serde_json::from_str(&record).context("stored exchange is not JSON"))
        .transpose()
}

// ---------------------------------------------------------------------------
// v3 boundary/timing cross-checks (independent re-derivation, not a trust of
// the exporter's convenience output).
// ---------------------------------------------------------------------------

const CREDENTIAL_HEADER_NAMES: &[&str] = &["cookie", "set-cookie"];

fn is_tchar_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// The same "no secret appears through a key" policy the exporter applies:
/// a name is unsafe when its own text is secret-shaped, or it holds a byte
/// outside RFC 9110 `tchar`.
fn header_name_is_unsafe(name: &str) -> bool {
    is_secret_value(name) || !name.bytes().all(is_tchar_byte)
}

/// Rebuild one `[name, value]` safe-projection pair from raw name text and
/// value bytes, exactly as the contract's safe-projection rules require.
fn project_one_header(name: &str, value_bytes: &[u8]) -> Value {
    let name_json = if header_name_is_unsafe(name) {
        Value::Null
    } else {
        json!(name.to_ascii_lowercase())
    };
    let value_json = match std::str::from_utf8(value_bytes) {
        Err(_) => Value::Null,
        Ok(text) => {
            let trimmed = text.trim_matches([' ', '\t']);
            let lower = name.to_ascii_lowercase();
            if is_secret_key(&lower)
                || CREDENTIAL_HEADER_NAMES.contains(&lower.as_str())
                || is_secret_value(trimmed)
                || trimmed.contains("sha256:")
            {
                Value::Null
            } else {
                json!(trimmed)
            }
        }
    };
    json!([name_json, value_json])
}

/// Split `message/http-head` bytes into physical field lines on CRLF or bare
/// LF, dropping the start line and stopping at the empty line that ends the
/// head (one occurrence per physical field line).
fn split_head_lines(bytes: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    for i in 0..bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            lines.push(&bytes[start..end]);
            start = i + 1;
        }
    }
    if start < bytes.len() {
        lines.push(&bytes[start..]);
    }
    lines
}

fn parse_http_head_occurrences(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let lines = split_head_lines(bytes);
    ensure!(!lines.is_empty(), "empty head artifact");
    let mut out = Vec::new();
    for line in lines.into_iter().skip(1) {
        if line.is_empty() {
            break;
        }
        let position = line
            .iter()
            .position(|&b| b == b':')
            .context("head field line without a colon")?;
        let name = std::str::from_utf8(&line[..position])
            .context("head field name is not UTF-8")?
            .to_string();
        out.push((name, line[position + 1..].to_vec()));
    }
    Ok(out)
}

/// One `exchange_timing` row against its exchange: applicability, rule G
/// (recomputed from the timing artifact's own bytes, never trusted from the
/// row), and rule F (event mapping).
fn validate_exchange_timing_cross(
    root: &Path,
    row: &Value,
    exchange: &Value,
    artifacts: &BTreeMap<&str, &Value>,
) -> Result<()> {
    let transport = text(exchange, "transport")?;
    let side = text(row, "side")?;
    let state = text(row, "state")?;
    let is_ws = matches!(transport, "ws" | "ws-turn");
    if side == "request" {
        let expected = if is_ws {
            "not-applicable"
        } else {
            "not-recorded"
        };
        ensure!(
            state == expected,
            "exchange_timing request state {state} disagrees with transport {transport} (expected {expected})"
        );
        return Ok(());
    }
    if is_ws {
        ensure!(
            state == "not-applicable",
            "ws/ws-turn response timing must be not-applicable"
        );
        return Ok(());
    }
    let response_evidence = text(exchange, "response_evidence")?;
    if !matches!(state, "complete" | "interrupted") {
        for field in [
            "timing_artifact_id",
            "reads",
            "bytes_total",
            "last_read_offset_us",
            "entity_artifact_id",
        ] {
            ensure!(
                row[field].is_null(),
                "exchange_timing.{field} must be null for state {state}"
            );
        }
    } else {
        let allowed = if state == "complete" {
            matches!(
                response_evidence,
                "complete" | "capture-disabled" | "persistence-failed"
            )
        } else {
            matches!(
                response_evidence,
                "interrupted" | "capture-disabled" | "persistence-failed"
            )
        };
        ensure!(
            allowed,
            "rule G: timing state {state} is incompatible with response_evidence {response_evidence}"
        );
        let artifact_id = text(row, "timing_artifact_id")?;
        let artifact = artifacts
            .get(artifact_id)
            .context("missing exchange_timing artifact")?;
        ensure!(
            artifact["media_type"] == "application/x-snoop-timing+json",
            "timing artifact has the wrong media type"
        );
        let bytes = artifact_bytes(root, artifact)?;
        let timing: Value =
            serde_json::from_slice(&bytes).context("timing artifact is not valid JSON")?;
        ensure!(timing["version"] == 1, "invalid timing.version");
        let granularity = text(&timing, "granularity")?;
        let valid_granularity = if exchange["duration_basis"] == STDIO_DURATION {
            matches!(granularity, "stdio-message" | "stdio-chunk")
        } else {
            granularity == "transport-read"
        };
        ensure!(valid_granularity, "invalid timing.granularity");
        ensure!(
            timing["exchange_id"] == exchange["exchange_id"],
            "timing artifact exchange_id mismatch"
        );
        let chunks = timing["chunks"]
            .as_array()
            .context("invalid timing.chunks")?;
        let mut cumulative: i64 = 0;
        let mut previous_offset: i64 = -1;
        for (index, chunk) in chunks.iter().enumerate() {
            let offset = chunk["offset_us"]
                .as_i64()
                .with_context(|| format!("invalid chunks[{index}].offset_us"))?;
            let len = chunk["len"]
                .as_i64()
                .with_context(|| format!("invalid chunks[{index}].len"))?;
            ensure!(offset >= 0, "negative offset_us at chunks[{index}]");
            ensure!(len >= 0, "negative len at chunks[{index}]");
            ensure!(
                offset >= previous_offset,
                "chunk offsets are not nondecreasing at chunks[{index}]"
            );
            previous_offset = offset;
            cumulative += len;
        }
        ensure!(
            chunks.len() as i64 == row["reads"].as_i64().context("invalid reads")?,
            "reads disagrees with the timing artifact's chunk count"
        );
        ensure!(
            cumulative == row["bytes_total"].as_i64().context("invalid bytes_total")?,
            "bytes_total disagrees with the timing artifact's chunk sum"
        );
        let expected_last = chunks
            .last()
            .map(|c| c["offset_us"].clone())
            .unwrap_or(Value::Null);
        ensure!(
            row["last_read_offset_us"] == expected_last,
            "last_read_offset_us disagrees with the final chunk's offset"
        );
        ensure!(
            row["entity_artifact_id"] == exchange["response_artifact_id"],
            "exchange_timing.entity_artifact_id must equal the exchange's raw response_artifact_id"
        );
        if let Some(entity_id) = row["entity_artifact_id"].as_str() {
            let entity = artifacts
                .get(entity_id)
                .context("missing timing entity artifact")?;
            let entity_len = entity["bytes_len"]
                .as_i64()
                .context("invalid entity bytes_len")?;
            ensure!(
                cumulative == entity_len,
                "rule G: bytes_total disagrees with the entity artifact's length"
            );
        }
    }
    let is_sse = transport == "sse";
    match row["event_mapping"].as_str() {
        None => ensure!(!is_sse, "sse response timing must carry event_mapping"),
        Some(mapping) => {
            ensure!(is_sse, "event_mapping is only for sse response timing");
            let content_encoded = !exchange["response_decoding"].is_null();
            let entity_present = row["entity_artifact_id"].is_string();
            let (expected_mapping, expected_reason) =
                if !matches!(state, "complete" | "interrupted") {
                    ("unavailable", Some("timing-unavailable"))
                } else if content_encoded {
                    ("unavailable", Some("content-encoded"))
                } else if !entity_present {
                    ("unavailable", Some("entity-unavailable"))
                } else {
                    ("identity", None)
                };
            ensure!(
                mapping == expected_mapping,
                "event_mapping disagrees with rule F (expected {expected_mapping})"
            );
            if let Some(reason) = expected_reason {
                ensure!(
                    row["event_mapping_reason"] == reason,
                    "event_mapping_reason disagrees with rule F"
                );
            }
        }
    }
    Ok(())
}

/// One `exchange_boundary` row against its exchange: applicability, and the
/// safe projection rebuilt from the artifact's own bytes when one exists.
fn validate_exchange_boundary_cross(
    root: &Path,
    row: &Value,
    exchange: &Value,
    artifacts: &BTreeMap<&str, &Value>,
) -> Result<()> {
    let transport = text(exchange, "transport")?;
    let state = text(row, "state")?;
    if transport == "ws-turn" {
        ensure!(
            state == "not-applicable",
            "ws-turn exchange_boundary rows must be not-applicable"
        );
        return Ok(());
    }
    let Some(head_artifact_id) = row["head_artifact_id"].as_str() else {
        return Ok(());
    };
    let artifact = artifacts
        .get(head_artifact_id)
        .context("missing exchange_boundary head artifact")?;
    let observation_point = row["observation_point"]
        .as_str()
        .context("head_artifact_id without observation_point")?;
    let expected_media = match observation_point {
        "client-socket-head" | "upstream-socket-head" => "message/http-head",
        "snoop-to-client-library" | "client-library-headermap" => {
            "application/x-snoop-header-occurrences+json"
        }
        other => bail!("unknown observation_point {other}"),
    };
    ensure!(
        artifact["media_type"] == expected_media,
        "boundary artifact media type disagrees with observation_point"
    );
    let bytes = artifact_bytes(root, artifact)?;
    let occurrences = if expected_media == "message/http-head" {
        parse_http_head_occurrences(&bytes)?
    } else {
        let doc: Value =
            serde_json::from_slice(&bytes).context("occurrence artifact is not valid JSON")?;
        ensure!(
            doc["schema"] == "snoop.header-occurrences.v1",
            "invalid occurrence artifact schema"
        );
        ensure!(
            doc["exchange_id"] == exchange["exchange_id"],
            "occurrence artifact exchange_id mismatch"
        );
        ensure!(
            doc["boundary"] == row["boundary"],
            "occurrence artifact boundary mismatch"
        );
        ensure!(
            doc["observation_point"] == observation_point,
            "occurrence artifact observation_point mismatch"
        );
        // "http_version and status are null for forwarded-request, and set
        // for upstream-response" (frozen contract, protected artifact
        // formats): keyed on the observation point actually stamped in the
        // artifact, not the boundary name, which `client-library-headermap`
        // (upstream-response) never equals.
        if observation_point != "client-library-headermap" {
            ensure!(
                doc["http_version"].is_null() && doc["status"].is_null(),
                "forwarded-request occurrence artifact must carry null http_version/status"
            );
        }
        let mut out = Vec::new();
        for item in doc["occurrences"]
            .as_array()
            .context("invalid occurrences array")?
        {
            let name = item["name"]
                .as_str()
                .context("invalid occurrence name")?
                .to_string();
            let value_b64 = item["value_b64"]
                .as_str()
                .context("invalid occurrence value_b64")?;
            let value_bytes = base64::engine::general_purpose::STANDARD
                .decode(value_b64)
                .context("invalid occurrence value_b64 encoding")?;
            out.push((name, value_bytes));
        }
        out
    };
    let header_count = row["header_count"].as_i64();
    ensure!(
        header_count == Some(occurrences.len() as i64),
        "header_count disagrees with the artifact's occurrence count"
    );
    if let Some(headers) = row["headers"].as_array() {
        ensure!(
            headers.len() == occurrences.len(),
            "headers length disagrees with the artifact"
        );
        for (index, (name, value_bytes)) in occurrences.iter().enumerate() {
            let expected = project_one_header(name, value_bytes);
            ensure!(
                headers[index] == expected,
                "exchange_boundary.headers[{index}] is not derivable from the artifact"
            );
        }
    }
    Ok(())
}

fn validate_references(
    db: &Connection,
    root: &Path,
    records: &[Value],
    artifact_lengths: &BTreeMap<String, usize>,
) -> Result<()> {
    let artifacts: BTreeMap<&str, &Value> = records
        .iter()
        .filter(|r| r["kind"] == "artifact")
        .map(|r| Ok((text(r, "artifact_id")?, r)))
        .collect::<Result<_>>()?;
    let exchanges: BTreeMap<&str, &Value> = records
        .iter()
        .filter(|r| r["kind"] == "exchange")
        .map(|r| Ok((text(r, "exchange_id")?, r)))
        .collect::<Result<_>>()?;
    let ws_messages: BTreeMap<(&str, i64), &Value> = records
        .iter()
        .filter(|r| r["kind"] == "ws_message")
        .map(|r| Ok(((text(r, "exchange_id")?, integer(r, "sequence")?), r)))
        .collect::<Result<_>>()?;
    let mut exchange_timing: BTreeMap<(&str, &str), &Value> = BTreeMap::new();
    for r in records.iter().filter(|r| r["kind"] == "exchange_timing") {
        let key = (text(r, "exchange_id")?, text(r, "side")?);
        ensure!(
            exchange_timing.insert(key, r).is_none(),
            "duplicate exchange_timing row for {key:?}"
        );
    }
    let mut exchange_boundary: BTreeMap<(&str, &str), &Value> = BTreeMap::new();
    for r in records.iter().filter(|r| r["kind"] == "exchange_boundary") {
        let key = (text(r, "exchange_id")?, text(r, "boundary")?);
        ensure!(
            exchange_boundary.insert(key, r).is_none(),
            "duplicate exchange_boundary row for {key:?}"
        );
    }
    // Exactly two `exchange_timing` and four `exchange_boundary` rows per
    // exchange this batch introduces (not a partial batch of an existing one).
    for exchange_id in exchanges.keys() {
        for side in ["request", "response"] {
            ensure!(
                exchange_timing.contains_key(&(*exchange_id, side)),
                "exchange {exchange_id} is missing its {side} exchange_timing row"
            );
        }
        for boundary in [
            "received-request",
            "forwarded-request",
            "upstream-response",
            "relayed-response",
        ] {
            ensure!(
                exchange_boundary.contains_key(&(*exchange_id, boundary)),
                "exchange {exchange_id} is missing its {boundary} exchange_boundary row"
            );
        }
    }

    for record in records {
        match text(record, "kind")? {
            "exchange" => {
                for field in [
                    "capture_artifact_id",
                    "request_artifact_id",
                    "response_artifact_id",
                    "ws_journal_artifact_id",
                ] {
                    if let Some(id) = record[field].as_str() {
                        ensure!(artifacts.contains_key(id), "missing {field} artifact");
                    }
                }
                if let Some(session_id) = record["session_id"].as_str() {
                    ensure!(
                        exchanges.contains_key(session_id) || exchange_exists(db, session_id)?,
                        "missing session exchange"
                    );
                }
                let request_view = validate_interpretation(root, record, "request", &artifacts)?;
                validate_interpretation(root, record, "response", &artifacts)?;
                validate_model_source(record, request_view.as_ref())?;
                validate_capture_line(
                    root,
                    record,
                    records,
                    artifacts[text(record, "capture_artifact_id")?],
                )?;
            }
            "request_path" => {
                ensure!(
                    exchanges.contains_key(text(record, "exchange_id")?)
                        || exchange_exists(db, text(record, "exchange_id")?)?,
                    "missing request exchange"
                );
            }
            "response_path" | "model_catalog" => {
                ensure!(
                    exchanges.contains_key(text(record, "exchange_id")?)
                        || exchange_exists(db, text(record, "exchange_id")?)?,
                    "missing row exchange"
                );
                ensure!(
                    artifacts.contains_key(text(record, "raw_artifact_id")?),
                    "missing row artifact"
                );
            }
            "stream_event" => {
                let exchange_id = text(record, "exchange_id")?;
                let exchange = match exchanges.get(exchange_id) {
                    Some(exchange) => (*exchange).clone(),
                    None => stored_exchange(db, exchange_id)?.context("missing stream exchange")?,
                };
                let raw_id = text(record, "raw_artifact_id")?;
                ensure!(
                    artifacts.contains_key(raw_id),
                    "missing stream raw artifact"
                );
                if let Some(id) = record["derived_from_artifact_id"].as_str() {
                    ensure!(artifacts.contains_key(id), "missing derived artifact");
                }
                match (
                    text(&exchange, "transport")?,
                    record["ws_sequence"].as_i64(),
                ) {
                    ("ws-turn", Some(sequence)) => {
                        let session_id = text(&exchange, "session_id")?;
                        let message = ws_messages
                            .get(&(session_id, sequence))
                            .context("missing WS source message")?;
                        ensure!(
                            message["direction"] == "server",
                            "WS event source is not server"
                        );
                        ensure!(
                            message["raw_artifact_id"] == record["raw_artifact_id"],
                            "WS source raw artifact mismatch"
                        );
                        ensure!(
                            record["dispatched"].is_null(),
                            "WS event dispatched must be null"
                        );
                        ensure!(
                            record["byte_start"].as_i64() == Some(0),
                            "WS event byte_start must be 0"
                        );
                        if let Some(expected_len) = artifact_lengths.get(raw_id) {
                            ensure!(
                                record["byte_end"].as_i64() == Some(*expected_len as i64),
                                "WS event byte_end must equal payload length"
                            );
                        }
                        ensure!(
                            record["derived_from_artifact_id"].as_str()
                                == exchange["response_artifact_id"].as_str(),
                            "WS event derived artifact mismatch"
                        );
                    }
                    (_, Some(_)) => bail!("non-WS-turn event has ws_sequence"),
                    (_, None) => {
                        ensure!(
                            record["dispatched"].as_bool()
                                == Some(
                                    record["framing_complete"] == true
                                        && record["parse_state"] != "no-data"
                                ),
                            "SSE dispatched disagrees with framing and parse state"
                        );
                        ensure!(
                            record["byte_start"].as_i64().is_some_and(|v| v >= 0),
                            "invalid byte_start"
                        );
                        let start = record["byte_start"].as_i64().unwrap();
                        let end = record["byte_end"].as_i64().context("invalid byte_end")?;
                        ensure!(start <= end, "invalid stream span");
                        if let Some(expected_len) = artifact_lengths.get(raw_id) {
                            ensure!(end <= *expected_len as i64, "stream span exceeds artifact");
                        }
                        // `arrival_read_index`: non-null iff the response
                        // timing row mapped identity, and recomputed from the
                        // timing artifact's own chunks, never trusted as-is.
                        let response_timing = exchange_timing.get(&(exchange_id, "response"));
                        match response_timing {
                            Some(timing_row) if timing_row["event_mapping"] == "identity" => {
                                let timing_artifact_id = text(timing_row, "timing_artifact_id")?;
                                let timing_artifact = artifacts
                                    .get(timing_artifact_id)
                                    .context("missing timing artifact for arrival_read_index")?;
                                let timing_bytes = artifact_bytes(root, timing_artifact)?;
                                let timing: Value = serde_json::from_slice(&timing_bytes)
                                    .context("timing artifact is not valid JSON")?;
                                let chunks = timing["chunks"]
                                    .as_array()
                                    .context("invalid timing.chunks")?;
                                let mut cumulative: i64 = 0;
                                let mut expected: Option<i64> = None;
                                for (index, chunk) in chunks.iter().enumerate() {
                                    cumulative += chunk["len"].as_i64().unwrap_or(0);
                                    if cumulative >= end {
                                        expected = Some(index as i64);
                                        break;
                                    }
                                }
                                ensure!(
                                    record["arrival_read_index"].as_i64() == expected,
                                    "arrival_read_index disagrees with the timing artifact's chunks (expected {expected:?})"
                                );
                            }
                            _ => ensure!(
                                record["arrival_read_index"].is_null(),
                                "arrival_read_index must be null when event_mapping is not identity"
                            ),
                        }
                    }
                }
            }
            "ws_message" => {
                let exchange = match exchanges.get(text(record, "exchange_id")?) {
                    Some(exchange) => (*exchange).clone(),
                    None => stored_exchange(db, text(record, "exchange_id")?)?
                        .context("missing WS exchange")?,
                };
                ensure!(
                    text(&exchange, "transport")? == "ws",
                    "WS message has non-WS parent"
                );
                ensure!(
                    artifacts.contains_key(text(record, "raw_artifact_id")?),
                    "missing WS raw artifact"
                );
                if let Some(id) = record["frame_tail_artifact_id"].as_str() {
                    ensure!(artifacts.contains_key(id), "missing WS frame tail artifact");
                }
            }
            "exchange_timing" => {
                let exchange_id = text(record, "exchange_id")?;
                let exchange = match exchanges.get(exchange_id) {
                    Some(exchange) => (*exchange).clone(),
                    None => stored_exchange(db, exchange_id)?
                        .context("missing exchange_timing's exchange")?,
                };
                validate_exchange_timing_cross(root, record, &exchange, &artifacts)?;
            }
            "exchange_boundary" => {
                let exchange_id = text(record, "exchange_id")?;
                let exchange = match exchanges.get(exchange_id) {
                    Some(exchange) => (*exchange).clone(),
                    None => stored_exchange(db, exchange_id)?
                        .context("missing exchange_boundary's exchange")?,
                };
                validate_exchange_boundary_cross(root, record, &exchange, &artifacts)?;
            }
            "artifact" => {}
            _ => unreachable!(),
        }
    }
    Ok(())
}

/// Recompute one side's interpretation by the spec's branch order and require
/// the exported value. Reparses the selected view with the exporter's own
/// parser (`serde_json`), so the two cannot disagree on what is JSON.
/// Returns the parsed view when it is JSON, for the model-source check.
fn validate_interpretation(
    root: &Path,
    exchange: &Value,
    side: &str,
    artifacts: &BTreeMap<&str, &Value>,
) -> Result<Option<Value>> {
    let evidence = text(exchange, &format!("{side}_evidence"))?;
    let decoding = &exchange[format!("{side}_decoding")];
    let source = exchange[format!("{side}_artifact_id")].as_str();
    let stream =
        side == "response" && matches!(exchange["transport"].as_str(), Some("sse" | "ws-turn"));
    let mut parsed = None;
    let expected = if evidence == "no-entity" {
        "no-body"
    } else if source.is_none() {
        "unavailable"
    } else if decoding["state"] == "undecodable" {
        "undecodable"
    } else {
        let view_id = decoding["artifact_id"]
            .as_str()
            .or(source)
            .with_context(|| format!("missing {side} view"))?;
        let view = artifact_bytes(
            root,
            artifacts
                .get(view_id)
                .with_context(|| format!("missing {side} view artifact"))?,
        )?;
        if evidence == "complete" && view.is_empty() {
            "no-body"
        } else if stream {
            "stream"
        } else if let Ok(value) = serde_json::from_slice::<Value>(&view) {
            parsed = Some(value);
            "json"
        } else if declares_json_from_raw_artifact(artifacts, source) {
            "invalid-json"
        } else {
            "unsupported"
        }
    };
    ensure!(
        exchange[format!("{side}_interpretation")] == expected,
        "{side}_interpretation disagrees with evidence, decoding, or view (expected {expected})"
    );
    Ok(parsed)
}

/// Whether the raw entity artifact's own `media_type` names JSON, parameters
/// ignored. The exporter stamps that field from the record's raw header map
/// unconditionally (`header_of(..., "content-type")`), independent of v3
/// boundary evidence, so this is the exact ground truth the exporter used --
/// unlike a v3 boundary's `headers`, which is null on any legacy or
/// unavailable boundary and would silently disagree with a real capture.
fn declares_json_from_raw_artifact(
    artifacts: &BTreeMap<&str, &Value>,
    source: Option<&str>,
) -> bool {
    let Some(media) = source
        .and_then(|id| artifacts.get(id))
        .and_then(|a| a["media_type"].as_str())
    else {
        return false;
    };
    let media = media
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    media == "application/json" || media.ends_with("+json")
}

/// The requested model source must be an observed match: the request view's
/// value at the body pointer, or the name after the last `/models/` in
/// `raw_path`, up to the first character outside `[A-Za-z0-9._-]`.
fn validate_model_source(exchange: &Value, request_view: Option<&Value>) -> Result<()> {
    let source = &exchange["requested_model_source"];
    let model = exchange["requested_model"].as_str();
    match source["source"].as_str() {
        None => Ok(()),
        Some("body") => {
            let pointer = text(source, "pointer")?;
            ensure!(
                request_view
                    .and_then(|view| view.pointer(pointer))
                    .and_then(Value::as_str)
                    == model,
                "requested_model_source body pointer does not hold requested_model"
            );
            Ok(())
        }
        Some(_) => {
            let path = text(exchange, "raw_path")?;
            let from_path = path.rfind("/models/").map(|index| {
                path[index + "/models/".len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    .collect::<String>()
            });
            ensure!(
                from_path.as_deref().filter(|name| !name.is_empty()) == model,
                "requested_model_source path does not hold requested_model"
            );
            Ok(())
        }
    }
}

fn strip_version_class(value: &mut Value) {
    if let Some(object) = value.as_object_mut() {
        object.remove("schema_version");
        object.remove("evidence_class");
    }
}

fn strip_envelope(value: &mut Value) {
    strip_version_class(value);
    if let Some(object) = value.as_object_mut() {
        object.remove("capture_artifact_id");
        object.remove("capture_line");
    }
}

/// Mandatory source binding: every v3 claim is bound to its
/// source capture line, not just syntax and counts. Each `exchange_boundary`
/// artifact/projection and each `exchange_timing` artifact must come *only*
/// from that exact line's `evidence`, never from another exchange's -- a
/// donor swap between two well-formed exchanges must fail here even though
/// each swapped piece is internally self-consistent.
fn validate_v3_source_binding(exchange: &Value, records: &[Value], source: &Value) -> Result<()> {
    let exchange_id = text(exchange, "exchange_id")?;
    let evidence = &source["evidence"];

    let (expected_us, expected_resolution, expected_basis) = match (
        evidence["duration_us"].as_i64(),
        evidence["duration_basis"].as_str(),
    ) {
        (Some(us), Some(basis)) => (json!(us), json!("microsecond"), json!(basis)),
        _ => (
            json!(source["duration_ms"].as_i64().unwrap_or(0) * 1000),
            json!("millisecond"),
            json!("unknown"),
        ),
    };
    ensure!(
        exchange["duration_us"] == expected_us,
        "exchange {exchange_id}.duration_us disagrees with the capture line's evidence"
    );
    ensure!(
        exchange["duration_resolution"] == expected_resolution,
        "exchange {exchange_id}.duration_resolution disagrees with the capture line's evidence"
    );
    ensure!(
        exchange["duration_basis"] == expected_basis,
        "exchange {exchange_id}.duration_basis disagrees with the capture line's evidence"
    );

    let response_timing = records.iter().find(|r| {
        r["kind"] == "exchange_timing" && r["exchange_id"] == exchange_id && r["side"] == "response"
    });
    if let Some(row) = response_timing {
        // The timing state and empty-read policy are recorder facts: bind them
        // to the line (only the recorder knows which read path ran; an
        // inferred-SSE body takes the buffered path and records empty reads).
        if let Some(policy) = row["empty_reads"].as_str() {
            let flags = source["transport_flags"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let has = |f: &str| flags.iter().any(|v| v == f);
            let expected = if has("sse") && !has("sse-inferred-absent-content-type") {
                "dropped"
            } else {
                "recorded"
            };
            ensure!(
                policy == expected,
                "exchange {exchange_id}: wrong empty-read policy: {policy} where the capture line's read path requires {expected}"
            );
        }
        if row["state"] != "not-applicable" && evidence.is_object() {
            let line_state = evidence["response_timing"].as_str().unwrap_or("unknown");
            ensure!(
                row["state"] == line_state,
                "exchange {exchange_id} exchange_timing.state disagrees with the capture line's evidence.response_timing"
            );
            ensure!(
                row["empty_reads"] == evidence["response_timing_empty_reads"]
                    || (row["empty_reads"].is_null()
                        && evidence["response_timing_empty_reads"].is_null()),
                "exchange {exchange_id} exchange_timing.empty_reads disagrees with the capture line's evidence.response_timing_empty_reads"
            );
        }
        if let Some(id) = row["timing_artifact_id"].as_str() {
            let digest = source["response"]["timing_ref"]["digest"]["sha256"]
                .as_str()
                .with_context(|| {
                    format!("exchange {exchange_id}: timing_artifact_id set but the capture line has no response.timing_ref")
                })?;
            ensure!(
                id == digest,
                "exchange {exchange_id} exchange_timing.timing_artifact_id disagrees with the capture line's response.timing_ref digest"
            );
        }
        if let Some(id) = row["entity_artifact_id"].as_str() {
            let digest = source["response"]["http_raw_body_ref"]["digest"]["sha256"]
                .as_str()
                .with_context(|| {
                    format!("exchange {exchange_id}: entity_artifact_id set but the capture line has no response.http_raw_body_ref")
                })?;
            ensure!(
                id == digest,
                "exchange {exchange_id} exchange_timing.entity_artifact_id disagrees with the capture line's response.http_raw_body_ref digest"
            );
        }
    }

    if evidence["boundaries"].is_null() {
        return Ok(()); // Pre-v3 capture line: nothing further to bind.
    }
    for (boundary_name, source_field) in [
        ("received-request", "received_request"),
        ("forwarded-request", "forwarded_request"),
        ("upstream-response", "upstream_response"),
        ("relayed-response", "relayed_response"),
    ] {
        let row = records
            .iter()
            .find(|r| {
                r["kind"] == "exchange_boundary"
                    && r["exchange_id"] == exchange_id
                    && r["boundary"] == boundary_name
            })
            .with_context(|| format!("missing exchange_boundary {boundary_name} row"))?;
        validate_source_boundary_binding(
            row,
            &evidence["boundaries"][source_field],
            exchange_id,
            boundary_name,
        )?;
    }
    Ok(())
}

fn validate_source_boundary_binding(
    row: &Value,
    source_boundary: &Value,
    exchange_id: &str,
    name: &str,
) -> Result<()> {
    for field in [
        "state",
        "observation_point",
        "http_version",
        "http_version_source",
        "status",
        "order",
        "name_case",
        "duplicates",
    ] {
        ensure!(
            row[field] == source_boundary[field],
            "exchange {exchange_id} boundary {name}.{field} disagrees with the capture line"
        );
    }
    // Artifact identity: the exported `head_artifact_id` must equal *this*
    // boundary's recorded digest, not merely resolve to *some* artifact.
    match (
        row["head_artifact_id"].as_str(),
        source_boundary["artifact"].as_object(),
    ) {
        (Some(id), Some(reference)) => {
            let digest = reference["digest"]["sha256"]
                .as_str()
                .context("invalid boundary artifact digest")?;
            ensure!(
                id == digest,
                "exchange {exchange_id} boundary {name}.head_artifact_id disagrees with the capture line's recorded artifact digest"
            );
        }
        (None, None) => {}
        _ => bail!(
            "exchange {exchange_id} boundary {name}.head_artifact_id nullness disagrees with the capture line"
        ),
    }
    let source_transformations = source_boundary["transformations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let row_transformations = row["transformations"]
        .as_array()
        .context("invalid transformations")?;
    ensure!(
        row_transformations.len() == source_transformations.len(),
        "exchange {exchange_id} boundary {name}.transformations length disagrees with the capture line"
    );
    let omissions = row["omissions"].as_array().cloned().unwrap_or_default();
    for (index, (row_t, source_t)) in row_transformations
        .iter()
        .zip(&source_transformations)
        .enumerate()
    {
        ensure!(
            row_t["code"] == source_t["code"],
            "exchange {exchange_id} boundary {name} transformations[{index}].code disagrees with the capture line"
        );
        let omitted = omissions
            .iter()
            .any(|o| o["pointer"] == format!("/transformations/{index}/header_name"));
        if omitted {
            ensure!(
                row_t["header_name"].is_null(),
                "omitted transformations[{index}].header_name is not null"
            );
        } else {
            let expected_name = source_t["header_name"]
                .as_str()
                .map(str::to_ascii_lowercase);
            ensure!(
                row_t["header_name"].as_str().map(str::to_string) == expected_name,
                "exchange {exchange_id} boundary {name} transformations[{index}].header_name disagrees with the capture line"
            );
        }
    }
    // Headers: independently re-project the *capture line's own* redacted
    // headers and require an exact match. This defends against a donor swap
    // where a well-formed artifact and its projection are both moved from a
    // different exchange's boundary: the artifact-only check
    // (`validate_exchange_boundary_cross`) cannot see that, because the
    // swapped pair is internally self-consistent.
    let mut expected_omissions = Vec::new();
    let expected_headers = source_boundary["headers"]
        .as_array()
        .map(|list| project_source_boundary_headers(list, &mut expected_omissions));
    match (row["headers"].as_array(), &expected_headers) {
        (Some(got), Some(expected)) => ensure!(
            got == expected,
            "exchange {exchange_id} boundary {name}.headers disagree with the capture line's recorded headers"
        ),
        (None, None) => {}
        _ => bail!(
            "exchange {exchange_id} boundary {name}.headers nullness disagrees with the capture line"
        ),
    }
    for (index, t) in source_transformations.iter().enumerate() {
        let code = t["code"].as_str().unwrap_or_default();
        if transformation_is_named(code) {
            let name_text = t["header_name"].as_str().unwrap_or_default();
            if header_name_is_unsafe(name_text) {
                expected_omissions.push(json!({
                    "pointer": format!("/transformations/{index}/header_name"),
                    "reason": "unsafe-name",
                }));
            }
        }
    }
    let expected_set: BTreeSet<String> = expected_omissions.iter().map(|o| o.to_string()).collect();
    let got_set: BTreeSet<String> = row["omissions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|o| o.to_string())
        .collect();
    ensure!(
        expected_set == got_set,
        "exchange {exchange_id} boundary {name}.omissions disagree with the capture line's recorded headers"
    );
    Ok(())
}

/// Reproject one boundary's redacted header occurrences straight from the
/// capture line's own `RecordEvidence` JSON (`{name, value}` objects), using
/// the identical safe-projection rules the exporter applies to the same data.
fn project_source_boundary_headers(list: &[Value], omissions: &mut Vec<Value>) -> Vec<Value> {
    let mut out = Vec::with_capacity(list.len());
    for (index, header) in list.iter().enumerate() {
        let name = header["name"].as_str().unwrap_or_default();
        let name_json = if header_name_is_unsafe(name) {
            omissions
                .push(json!({"pointer": format!("/headers/{index}/0"), "reason": "unsafe-name"}));
            Value::Null
        } else {
            json!(name.to_ascii_lowercase())
        };
        let value_json = match header["value"].as_str() {
            None => {
                omissions.push(
                    json!({"pointer": format!("/headers/{index}/1"), "reason": "non-utf8-value"}),
                );
                Value::Null
            }
            Some(raw) => {
                let trimmed = raw.trim_matches([' ', '\t']);
                let lower = name.to_ascii_lowercase();
                if is_secret_key(&lower)
                    || CREDENTIAL_HEADER_NAMES.contains(&lower.as_str())
                    || is_secret_value(trimmed)
                    || trimmed.contains("sha256:")
                {
                    omissions.push(
                        json!({"pointer": format!("/headers/{index}/1"), "reason": "unsafe-value"}),
                    );
                    Value::Null
                } else {
                    json!(trimmed)
                }
            }
        };
        out.push(json!([name_json, value_json]));
    }
    out
}

fn validate_capture_line(
    root: &Path,
    exchange: &Value,
    records: &[Value],
    capture_artifact: &Value,
) -> Result<()> {
    let capture = artifact_bytes(root, capture_artifact)?;
    let line_number = integer(exchange, "capture_line")? as usize;
    let line = std::str::from_utf8(&capture)?
        .lines()
        .nth(line_number - 1)
        .with_context(|| format!("capture_line {line_number} does not exist"))?;
    let source: Value = serde_json::from_str(line).context("capture_line is not JSON")?;
    // Production captures are flat CaptureRecord objects; synthetic fixtures
    // wrap the export row and its WS messages.
    let Some(source_exchange) = source.get("exchange") else {
        if exchange["duration_basis"] == STDIO_DURATION {
            ensure!(
                source["stdio"].is_object(),
                "capture_line lacks stdio metadata"
            );
        }
        for (found, expected, name) in [
            (
                &source["exchange_id"],
                &exchange["exchange_id"],
                "exchange_id",
            ),
            (
                &source["request"]["target_host"],
                &exchange["target_host"],
                "target_host",
            ),
            (
                &source["request"]["raw_path"],
                &exchange["raw_path"],
                "raw_path",
            ),
            (
                &source["request"]["target_port"],
                &exchange["target_port"],
                "target_port",
            ),
            (&source["request"]["method"], &exchange["method"], "method"),
            (
                &source["timestamp"],
                &exchange["observed_at"],
                "observed_at",
            ),
        ] {
            ensure!(found == expected, "capture_line {name} mismatch");
        }
        validate_v3_source_binding(exchange, records, &source)?;
        return Ok(());
    };
    let mut expected = exchange.clone();
    strip_envelope(&mut expected);
    let mut source_exchange = source_exchange.clone();
    strip_envelope(&mut source_exchange);
    ensure!(
        source_exchange == expected,
        "capture_line exchange mismatch"
    );
    ensure!(
        source_exchange["exchange_id"] == exchange["exchange_id"],
        "capture_line source exchange ID mismatch"
    );
    if exchange["transport"] == "ws" {
        let mut messages: Vec<Value> = records
            .iter()
            .filter(|r| r["kind"] == "ws_message" && r["exchange_id"] == exchange["exchange_id"])
            .cloned()
            .map(|mut message| {
                strip_version_class(&mut message);
                message
            })
            .collect();
        messages.sort_by_key(|m| m["sequence"].as_i64().unwrap_or_default());
        let mut source_messages = source
            .get("ws_messages")
            .and_then(Value::as_array)
            .context("capture_line has no ws_messages")?
            .clone();
        for message in &mut source_messages {
            strip_version_class(message);
        }
        source_messages.sort_by_key(|m| m["sequence"].as_i64().unwrap_or_default());
        ensure!(
            source_messages == messages,
            "capture_line WS journal mismatch"
        );
    }
    Ok(())
}

pub fn import(db: &mut Connection, root: &Path, records: &[Value]) -> Result<()> {
    let mut evidence_class = None;
    let mut artifact_lengths = BTreeMap::new();
    for record in records {
        validate_shape(record)?;
        let class = text(record, "evidence_class")?;
        ensure!(
            evidence_class.is_none_or(|prior| prior == class),
            "mixed evidence classes"
        );
        evidence_class = Some(class);
        if text(record, "kind")? == "artifact" {
            let bytes = artifact_bytes(root, record)?;
            artifact_lengths.insert(text(record, "artifact_id")?.to_owned(), bytes.len());
        }
    }
    validate_references(db, root, records, &artifact_lengths)?;

    let transaction = db.transaction()?;
    for record in records {
        let (table, keys, columns) = table(text(record, "kind")?)?;
        let values: Vec<SqlValue> = columns
            .iter()
            .map(|column| {
                match record
                    .get(column)
                    .with_context(|| format!("missing column: {column}"))?
                {
                    Value::Null => Ok(SqlValue::Null),
                    Value::String(value) => Ok(SqlValue::Text(value.clone())),
                    Value::Number(value) => {
                        Ok(SqlValue::Integer(value.as_i64().context("not an integer")?))
                    }
                    _ => bail!("invalid column: {column}"),
                }
            })
            .collect::<Result<_>>()?;
        let predicate = columns[..keys]
            .iter()
            .map(|column| format!("{column} = ?"))
            .collect::<Vec<_>>()
            .join(" AND ");
        let previous: Option<String> = transaction
            .query_row(
                &format!("SELECT record FROM {table} WHERE {predicate}"),
                params_from_iter(values[..keys].iter()),
                |row| row.get(0),
            )
            .optional()?;
        if let Some(previous) = previous {
            ensure!(
                serde_json::from_str::<Value>(&previous)? == *record,
                "conflicting {table} identity"
            );
            continue;
        }
        let mut values = values;
        values.push(SqlValue::Text(serde_json::to_string(record)?));
        transaction.execute(
            &format!(
                "INSERT INTO {table} ({}, record) VALUES ({})",
                columns.join(","),
                vec!["?"; values.len()].join(",")
            ),
            params_from_iter(values.iter()),
        )?;
    }
    for (reason, sql) in [
        (
            "request paths require request_interpretation json",
            "SELECT count(*) FROM request_observed r JOIN exchanges e USING(exchange_id) WHERE json_extract(e.record, '$.request_interpretation') IS NOT 'json'",
        ),
        (
            "response paths disagree with response_interpretation",
            "SELECT count(*) FROM response_observed r JOIN exchanges e USING(exchange_id) WHERE json_extract(e.record, '$.response_interpretation') IS NOT CASE WHEN e.transport IN ('sse','ws-turn') THEN 'stream' ELSE 'json' END",
        ),
        (
            "stream events require response_interpretation stream",
            "SELECT count(*) FROM stream_events s JOIN exchanges e USING(exchange_id) WHERE json_extract(e.record, '$.response_interpretation') IS NOT 'stream'",
        ),
        (
            "terminator flag disagrees with terminal.event_index",
            "SELECT count(*) FROM exchanges e WHERE (SELECT count(*) FROM stream_events s WHERE s.exchange_id=e.exchange_id AND json_extract(s.record, '$.terminator')=1) IS NOT (CASE WHEN json_extract(e.record, '$.terminal.event_index') IS NULL THEN 0 ELSE 1 END) OR (json_extract(e.record, '$.terminal.event_index') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM stream_events s WHERE s.exchange_id=e.exchange_id AND s.event_index=json_extract(e.record, '$.terminal.event_index') AND json_extract(s.record, '$.terminator')=1))",
        ),
        (
            "response transport or artifact mismatch",
            "SELECT count(*) FROM response_observed r JOIN exchanges e USING(exchange_id) LEFT JOIN stream_events s ON s.exchange_id=r.exchange_id AND s.event_index=r.event_index WHERE e.transport NOT IN ('http','sse','ws-turn') OR (e.transport='http' AND (r.event_index != -1 OR r.raw_artifact_id IS NOT coalesce(json_extract(e.record, '$.response_decoding.artifact_id'), e.response_artifact_id))) OR (e.transport IN ('sse','ws-turn') AND (r.event_index < 0 OR r.raw_artifact_id IS NOT s.raw_artifact_id))",
        ),
        (
            "stream source mismatch",
            "SELECT count(*) FROM stream_events s JOIN exchanges e USING(exchange_id) LEFT JOIN ws_messages m ON m.exchange_id=e.session_id AND m.sequence=json_extract(s.record, '$.ws_sequence') WHERE e.transport NOT IN ('sse','ws-turn') OR (e.transport='sse' AND (json_extract(s.record, '$.ws_sequence') IS NOT NULL OR s.raw_artifact_id IS NOT coalesce(json_extract(e.record, '$.response_decoding.artifact_id'), e.response_artifact_id))) OR (e.transport='ws-turn' AND (m.raw_artifact_id IS NOT s.raw_artifact_id OR json_extract(m.record, '$.direction') IS NOT 'server' OR m.sequence < json_extract(e.record, '$.message_range[0]') OR m.sequence > json_extract(e.record, '$.message_range[1]')))",
        ),
        (
            "invalid WS turn source range",
            "SELECT count(*) FROM exchanges t LEFT JOIN exchanges session ON session.exchange_id=t.session_id WHERE t.transport='ws-turn' AND (session.transport IS NOT 'ws' OR json_array_length(t.record, '$.message_range') IS NOT 2 OR json_extract(t.record, '$.message_range[0]') > json_extract(t.record, '$.message_range[1]') OR NOT EXISTS (SELECT 1 FROM ws_messages m WHERE m.exchange_id=t.session_id AND m.sequence=json_extract(t.record, '$.message_range[0]')) OR NOT EXISTS (SELECT 1 FROM ws_messages m WHERE m.exchange_id=t.session_id AND m.sequence=json_extract(t.record, '$.message_range[1]')))",
        ),
        (
            "protocol WS event is not the declared source sequence",
            "SELECT count(*) FROM stream_events s JOIN exchanges e USING(exchange_id) WHERE json_extract(e.record, '$.ws_turn_attribution')='protocol-id' AND (json_extract(e.record, '$.ws_correlation.server_sequences[' || s.event_index || ']') IS NOT json_extract(s.record, '$.ws_sequence') OR json_extract(s.record, '$.derivation_version') IS NOT json_extract(e.record, '$.derivation_version'))",
        ),
        (
            "invalid protocol WS correlation",
            "SELECT count(*) FROM exchanges e LEFT JOIN ws_messages m ON m.exchange_id=e.session_id AND m.sequence=json_extract(e.record, '$.ws_correlation.client_sequence') WHERE e.transport='ws-turn' AND json_extract(e.record, '$.ws_turn_attribution')='protocol-id' AND (json_extract(e.record, '$.ws_correlation.protocol') IS NOT 'openai-responses' OR json_extract(e.record, '$.ws_correlation.basis') IS NOT 'stream-id-fifo' OR json_extract(e.record, '$.derivation_version') IS NOT 'snoop.ws-responses-lanes.v1' OR json_type(e.record, '$.ws_correlation.response_id') IS NOT 'text' OR json_type(e.record, '$.ws_correlation.server_sequences') IS NOT 'array' OR json_array_length(e.record, '$.ws_correlation.server_sequences') IS NOT (SELECT count(*) FROM stream_events s WHERE s.exchange_id=e.exchange_id) OR json_extract(e.record, '$.ws_correlation.client_sequence') IS NOT json_extract(e.record, '$.message_range[0]') OR json_extract(m.record, '$.direction') IS NOT 'client' OR m.raw_artifact_id IS NOT e.request_artifact_id)",
        ),
        (
            "decoded view does not name its raw source or artifact",
            "SELECT count(*) FROM exchanges e, (SELECT 'request' AS side UNION ALL SELECT 'response') AS sides WHERE json_type(e.record, '$.' || side || '_decoding') = 'object' AND (json_extract(e.record, '$.' || side || '_decoding.source_artifact_id') IS NOT CASE side WHEN 'request' THEN e.request_artifact_id ELSE e.response_artifact_id END OR json_extract(e.record, '$.' || side || '_decoding.state') NOT IN ('decoded', 'undecodable') OR (json_extract(e.record, '$.' || side || '_decoding.state') = 'decoded' AND (json_type(e.record, '$.' || side || '_decoding.derivation_version') IS NOT 'text' OR NOT EXISTS (SELECT 1 FROM capture_artifacts a WHERE a.artifact_id = json_extract(e.record, '$.' || side || '_decoding.artifact_id')))) OR (json_extract(e.record, '$.' || side || '_decoding.state') = 'undecodable' AND json_extract(e.record, '$.' || side || '_decoding.artifact_id') IS NOT NULL))",
        ),
        (
            "WS message has non-WS parent",
            "SELECT count(*) FROM ws_messages m JOIN exchanges e USING(exchange_id) WHERE e.transport != 'ws'",
        ),
    ] {
        let violations: i64 = transaction.query_row(sql, [], |row| row.get(0))?;
        ensure!(violations == 0, "{reason}");
    }
    for table in &TABLES[2..] {
        let violations: i64 = transaction.query_row(
            &format!("SELECT count(*) FROM {table} r JOIN exchanges e USING(exchange_id) WHERE json_extract(r.record, '$.evidence_class') IS NOT e.evidence_class"), [], |row| row.get(0))?;
        ensure!(violations == 0, "cross-class exchange reference");
    }
    transaction.commit()?;
    Ok(())
}

/// Frozen v3 boundary state x nullability matrix
/// (docs/behavior-evidence-v3.md, "State and nullability
/// matrix" and "Rows by boundary"). Applied to one exported row.
fn check_boundary_matrix(row: &serde_json::Value) -> anyhow::Result<()> {
    use anyhow::{bail, ensure};
    let boundary = row["boundary"].as_str().unwrap_or_default();
    let state = row["state"].as_str().unwrap_or_default();
    let point = row["observation_point"].as_str();
    let has_head = !row["head_artifact_id"].is_null();
    let has_count = !row["header_count"].is_null();
    let headers = row["headers"].as_array();
    let has_version = !row["http_version"].is_null();
    let has_status = !row["status"].is_null();
    let ts = row["transformations_state"].as_str().unwrap_or_default();
    let response_side = matches!(boundary, "upstream-response" | "relayed-response");
    let ctx = |what: &str| format!("boundary {boundary} state {state}: {what}");

    ensure!(
        has_count == has_head,
        ctx("header_count is non-null iff head_artifact_id is")
    );
    if has_count {
        let pairs = headers.ok_or_else(|| anyhow::anyhow!(ctx("header_count without headers")))?;
        ensure!(
            row["header_count"].as_u64() == Some(pairs.len() as u64),
            ctx("header_count disagrees with headers length")
        );
    }
    if headers.is_none() {
        ensure!(
            row["order"] == "unavailable"
                && row["name_case"] == "unavailable"
                && row["duplicates"] == "unavailable",
            ctx("null headers require order/name_case/duplicates unavailable")
        );
    }
    if !response_side {
        ensure!(!has_status, ctx("request boundaries carry null status"));
    }
    match state {
        "observed" => {
            ensure!(
                point.is_some() && has_head && headers.is_some() && has_version,
                ctx("observed requires observation_point, head artifact, headers, http_version")
            );
            ensure!(
                has_status == response_side,
                ctx("observed status is non-null iff response boundary")
            );
        }
        "reconstructed" => {
            ensure!(
                boundary == "forwarded-request",
                ctx("only forwarded-request can be reconstructed")
            );
            ensure!(
                point == Some("snoop-to-client-library") && has_head && headers.is_some(),
                ctx("reconstructed requires snoop-to-client-library, head artifact, headers")
            );
            ensure!(
                !has_version && !has_status,
                ctx("reconstructed requires null http_version and status")
            );
        }
        "persistence-failed" | "capture-disabled" => {
            ensure!(point.is_some(), ctx("requires observation_point"));
            ensure!(
                !has_head,
                ctx("requires null head_artifact_id and header_count")
            );
        }
        "unavailable" | "not-applicable" | "unknown" => {
            ensure!(
                point.is_none() && !has_head && headers.is_none() && !has_version && !has_status,
                ctx("requires null observation_point, artifact, headers, http_version, status")
            );
        }
        other => bail!("invalid boundary state {other}"),
    }
    if let Some(point) = point {
        let allowed = match boundary {
            "received-request" | "relayed-response" => point == "client-socket-head",
            "forwarded-request" => match state {
                "reconstructed" => point == "snoop-to-client-library",
                "observed" => point == "upstream-socket-head",
                _ => matches!(point, "upstream-socket-head" | "snoop-to-client-library"),
            },
            "upstream-response" => point == "client-library-headermap",
            _ => false,
        };
        ensure!(
            allowed,
            ctx("observation_point not allowed for this boundary")
        );
    }
    let expected = match state {
        "not-applicable" | "unknown" => "not-applicable",
        "unavailable" | "reconstructed" if boundary == "forwarded-request" => "partial",
        "unavailable" => "not-applicable",
        // Even without a retained head, the observation point distinguishes
        // a complete list of transformations (tap) from a partial one
        // (before the client library).
        _ if boundary == "forwarded-request"
            && matches!(state, "persistence-failed" | "capture-disabled") =>
        {
            if point == Some("upstream-socket-head") {
                "complete"
            } else {
                "partial"
            }
        }
        _ => match boundary {
            "received-request" | "upstream-response" => "not-applicable",
            "relayed-response" => "complete",
            _ if state == "observed" => "complete",
            _ => "partial",
        },
    };
    // library-added / name-lowercased are observations of the tapped head:
    // never valid at the pre-library point or without a tap observation.
    if boundary == "forwarded-request"
        && point != Some("upstream-socket-head")
        && let Some(list) = row["transformations"].as_array()
    {
        ensure!(
            !list.iter().any(|t| matches!(
                t["code"].as_str(),
                Some("library-added" | "name-lowercased")
            )),
            ctx("library-added/name-lowercased require the upstream-socket-head observation point")
        );
    }
    ensure!(
        ts == expected,
        ctx(&format!(
            "transformations_state must be {expected}, got {ts}"
        ))
    );
    Ok(())
}
