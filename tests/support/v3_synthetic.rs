//! Helpers for constructing synthetic v3 `CaptureRecord`s with `RecordEvidence`
//! filled in by hand, so exporter/contract tests can drive `export_capture`
//! against every evidence and boundary state without depending on the
//! recorder (implemented separately, in parallel).
#![allow(dead_code)]

use serde_json::json;
use sha2::{Digest, Sha256};
use snoop::models::{
    BodyRef, Boundary, BoundaryHeader, BoundaryState, ContentDigest, Duplicates, HeaderOrder,
    HttpVersionSource, NameCase, ObservationPoint, Transformation, TransformationCode,
    TransformationsState,
};
use std::fs;
use std::path::Path;

pub fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Write one body sidecar beside the capture and reference it the way the
/// daemon does, so the exporter reads real bytes and verifies a real digest.
pub fn sidecar(dir: &Path, name: &str, bytes: &[u8]) -> BodyRef {
    fs::write(dir.join(name), bytes).unwrap();
    // Relative to the capture file's directory (the exporter resolves it
    // there), so the pinned fixture is reproducible and holds no temp path.
    BodyRef {
        path: name.to_string(),
        digest: ContentDigest {
            len: bytes.len(),
            sha256: hex_sha256(bytes),
        },
    }
}

/// The exact wire bytes of an HTTP head: start line, one `name: value` field
/// line per entry (raw bytes after the colon, so callers control OWS and
/// non-UTF-8 content directly), then the terminating empty line.
pub fn head_bytes(start_line: &str, entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(start_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in entries {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// `application/x-snoop-header-occurrences+json`: UTF-8 compact JSON per the
/// frozen contract's member list.
pub fn occurrence_bytes(
    exchange_id: &str,
    boundary: &str,
    observation_point: &str,
    http_version: Option<&str>,
    status: Option<u16>,
    entries: &[(&str, &[u8])],
) -> Vec<u8> {
    use base64::Engine;
    let occurrences: Vec<serde_json::Value> = entries
        .iter()
        .map(|(name, value)| {
            json!({
                "name": name,
                "value_b64": base64::engine::general_purpose::STANDARD.encode(value),
            })
        })
        .collect();
    let value = json!({
        "schema": "snoop.header-occurrences.v1",
        "exchange_id": exchange_id,
        "boundary": boundary,
        "observation_point": observation_point,
        "http_version": http_version,
        "status": status,
        "occurrences": occurrences,
    });
    serde_json::to_vec(&value).unwrap()
}

/// The redacted `BoundaryHeader` list a recorder would have stated for the
/// same raw entries: valid UTF-8 values decode; anything else is `None`
/// (non-UTF-8), matching what the exporter's projection expects to redact.
pub fn boundary_headers(entries: &[(&str, &[u8])]) -> Vec<BoundaryHeader> {
    entries
        .iter()
        .map(|(name, value)| BoundaryHeader {
            name: name.to_string(),
            value: std::str::from_utf8(value).ok().map(str::to_string),
        })
        .collect()
}

/// `received-request`: `observed` at `client-socket-head`, raw head bytes,
/// `http_version` from the request line, no transformations.
pub fn received_request_boundary(
    dir: &Path,
    exchange_id: &str,
    start_line: &str,
    http_version: &str,
    entries: &[(&str, &[u8])],
) -> Boundary {
    let bytes = head_bytes(start_line, entries);
    Boundary {
        state: BoundaryState::Observed,
        observation_point: Some(ObservationPoint::ClientSocketHead),
        http_version: Some(http_version.to_string()),
        http_version_source: Some(HttpVersionSource::RequestLine),
        status: None,
        order: HeaderOrder::WireOrder,
        name_case: NameCase::WireCase,
        duplicates: Duplicates::Preserved,
        artifact: Some(sidecar(
            dir,
            &format!("{exchange_id}-received-request.head"),
            &bytes,
        )),
        headers: Some(boundary_headers(entries)),
        transformations: Vec::new(),
        transformations_state: TransformationsState::NotApplicable,
    }
}

/// `forwarded-request` without a connector tap: `reconstructed` at
/// `snoop-to-client-library`, occurrence-list artifact, `partial`
/// transformations.
pub fn forwarded_request_boundary(
    dir: &Path,
    exchange_id: &str,
    entries: &[(&str, &[u8])],
    transformations: Vec<Transformation>,
) -> Boundary {
    let bytes = occurrence_bytes(
        exchange_id,
        "forwarded-request",
        "snoop-to-client-library",
        None,
        None,
        entries,
    );
    Boundary {
        state: BoundaryState::Reconstructed,
        observation_point: Some(ObservationPoint::SnoopToClientLibrary),
        http_version: None,
        http_version_source: None,
        status: None,
        order: HeaderOrder::OccurrenceListOrder,
        name_case: NameCase::Unavailable,
        duplicates: Duplicates::Preserved,
        artifact: Some(sidecar(
            dir,
            &format!("{exchange_id}-forwarded-request.occ.json"),
            &bytes,
        )),
        headers: Some(boundary_headers(entries)),
        transformations,
        transformations_state: TransformationsState::Partial,
    }
}

/// `upstream-response`: `observed` at `client-library-headermap`,
/// occurrence-list artifact, `http_version` from `Response::version()`.
pub fn upstream_response_boundary(
    dir: &Path,
    exchange_id: &str,
    http_version: &str,
    status: u16,
    entries: &[(&str, &[u8])],
) -> Boundary {
    let bytes = occurrence_bytes(
        exchange_id,
        "upstream-response",
        "client-library-headermap",
        Some(http_version),
        Some(status),
        entries,
    );
    Boundary {
        state: BoundaryState::Observed,
        observation_point: Some(ObservationPoint::ClientLibraryHeadermap),
        http_version: Some(http_version.to_string()),
        http_version_source: Some(HttpVersionSource::NegotiatedResponse),
        status: Some(status),
        order: HeaderOrder::LibraryMapOrder,
        name_case: NameCase::LibraryLowercased,
        duplicates: Duplicates::Preserved,
        artifact: Some(sidecar(
            dir,
            &format!("{exchange_id}-upstream-response.occ.json"),
            &bytes,
        )),
        headers: Some(boundary_headers(entries)),
        transformations: Vec::new(),
        transformations_state: TransformationsState::NotApplicable,
    }
}

/// `relayed-response`: `observed` at `client-socket-head`, the exact head
/// bytes snoop wrote, `http_version: HTTP/1.1` (`written-by-snoop`).
pub fn relayed_response_boundary(
    dir: &Path,
    exchange_id: &str,
    start_line: &str,
    status: u16,
    entries: &[(&str, &[u8])],
    transformations: Vec<Transformation>,
) -> Boundary {
    let bytes = head_bytes(start_line, entries);
    Boundary {
        state: BoundaryState::Observed,
        observation_point: Some(ObservationPoint::ClientSocketHead),
        http_version: Some("HTTP/1.1".to_string()),
        http_version_source: Some(HttpVersionSource::WrittenBySnoop),
        status: Some(status),
        order: HeaderOrder::WireOrder,
        name_case: NameCase::WireCase,
        duplicates: Duplicates::Preserved,
        artifact: Some(sidecar(
            dir,
            &format!("{exchange_id}-relayed-response.head"),
            &bytes,
        )),
        headers: Some(boundary_headers(entries)),
        transformations,
        transformations_state: TransformationsState::Complete,
    }
}

pub fn named_transformation(code: TransformationCode, header_name: &str) -> Transformation {
    Transformation {
        code,
        header_name: Some(header_name.to_string()),
    }
}

pub fn unnamed_transformation(code: TransformationCode) -> Transformation {
    Transformation {
        code,
        header_name: None,
    }
}

/// A per-chunk arrival-timing sidecar (`application/x-snoop-timing+json`):
/// `version`, `granularity`, `chunks`, and `exchange_id` (frozen contract \
/// "Protected artifact formats", `*.http.timing.json`).
///
/// Built as raw JSON rather than through `models::TimingLog`: that struct is
/// shared with the (separately implemented) recorder's several timing
/// granularities -- including `ws-message` and `synthesized`, which this
/// contract's `exchange_timing` rows never read -- and today has no
/// `exchange_id` field. Threading one through would mean editing
/// `pipeline.rs`/`websocket.rs` call sites this task does not own. The
/// reference importer (`contract_import.rs`) validates the wire bytes
/// directly, independent of that struct, so this stays exact without
/// depending on it.
pub fn timing_sidecar(
    dir: &Path,
    name: &str,
    exchange_id: &str,
    chunks: &[(u64, usize)],
) -> BodyRef {
    let value = json!({
        "version": 1,
        "granularity": "transport-read",
        "chunks": chunks
            .iter()
            .map(|(offset_us, len)| json!({"offset_us": offset_us, "len": len}))
            .collect::<Vec<_>>(),
        "exchange_id": exchange_id,
    });
    let bytes = serde_json::to_vec(&value).unwrap();
    sidecar(dir, name, &bytes)
}
