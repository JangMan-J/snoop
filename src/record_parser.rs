//! RecordParser — Deep module for normalizing raw JSON into CaptureRecords.
//!
//! Handles nested request envelopes, legacy flat schemas,
//! and sidecar body resolution. Pure parsing — no file I/O.

pub use crate::capture_sink::BODY_SIDECAR_DIR;
use crate::models::{CaptureRecord, RequestLogRecord, ResponseLogRecord};
use std::collections::BTreeMap;
use std::path::Path;

/// Resolve a BodyRef back into `raw_body_json` by inspecting local sidecars.
/// Mirrored for request and response halves: each resolves only when its own
/// `raw_body_json` is absent and only for bodies that parse as JSON (SSE and
/// other non-JSON bodies stay None — their lossless artifact is `body_ref`).
pub fn resolve_body_ref(rec: &mut CaptureRecord) {
    if let Some(ref br) = rec.request.body_ref {
        if rec.request.raw_body_json.is_none() {
            if let Some(val) = read_sidecar_json(br) {
                rec.request.raw_body_json = Some(val);
            }
        }
    }
    if let Some(ref br) = rec.response.body_ref {
        if rec.response.raw_body_json.is_none() {
            if let Some(val) = read_sidecar_json(br) {
                rec.response.raw_body_json = Some(val);
            }
        }
    }
}

/// Read-time normalization for every archive path: sidecar resolution plus
/// wire-identity relabel. `request.harness` is derived from the stored
/// headers (the raw data), so archives written under older fingerprint
/// rules pick up current labels on read. Left untouched when the capture
/// spec dropped the harness or no user-agent survived redaction.
pub fn normalize_on_read(rec: &mut CaptureRecord) {
    resolve_body_ref(rec);
    let has_identity_header = rec.request.headers.keys().any(|k| {
        k.eq_ignore_ascii_case("user-agent")
            || k.eq_ignore_ascii_case("x-cursor-host-app-name")
            || k.eq_ignore_ascii_case("x-pi-agent")
    });
    if has_identity_header && !rec.request.harness.is_empty() {
        rec.request.harness =
            crate::shape_extractor::detect_harness_from_headers(&rec.request.headers);
    }
}

fn read_sidecar_json(br: &crate::models::BodyRef) -> Option<serde_json::Value> {
    let content = std::fs::read_to_string(Path::new(&br.path)).ok()?;
    serde_json::from_str(&content).ok()
}

/// Backward compatibility parser for nested request envelopes, and legacy flat capture schemas.
pub fn parse_legacy_flat_record(val: &serde_json::Value) -> Option<CaptureRecord> {
    let obj = val.as_object()?;

    // Nested request object
    if let Some(req_val) = obj.get("request") {
        let request = if let Ok(req) = serde_json::from_value::<RequestLogRecord>(req_val.clone()) {
            req
        } else {
            let req_obj = req_val.as_object()?;
            let method = req_obj
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("POST")
                .to_string();
            let target_url = req_obj
                .get("target_url")
                .or_else(|| req_obj.get("url"))
                .and_then(|v| v.as_str())
                .unwrap_or("http://127.0.0.1/v1/messages")
                .to_string();
            let target_host = req_obj
                .get("target_host")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let path = req_obj
                .get("path")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    if let Ok(u) = url::Url::parse(&target_url) {
                        u.path().to_string()
                    } else {
                        "/".to_string()
                    }
                });
            let mut headers = BTreeMap::new();
            if let Some(h_obj) = req_obj.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in h_obj {
                    if let Some(s) = v.as_str() {
                        headers.insert(k.clone(), s.to_string());
                    }
                }
            }
            let raw_body_json = req_obj
                .get("body")
                .or_else(|| req_obj.get("raw_body_json"))
                .cloned();
            let harness = req_obj
                .get("harness")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown")
                .to_string();
            let raw_model = req_obj
                .get("model")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown")
                .to_string();
            let carving = raw_body_json.as_ref().map(crate::carver::carve_json);
            let known_params = carving
                .as_ref()
                .map(|c| crate::views::legacy::derive_known_params(c, ""))
                .unwrap_or_default();
            let unknown_params = raw_body_json
                .as_ref()
                .map(crate::views::legacy::derive_unknown_params)
                .unwrap_or_default();
            RequestLogRecord {
                method,
                target_url,
                target_host,
                path,
                headers,
                harness,
                model: raw_model,
                known_params,
                unknown_params,
                raw_body_json,
                body_ref: None,
                body_shape: None,
                carving,
                ..Default::default()
            }
        };

        let response = if let Some(resp_val) = obj.get("response") {
            serde_json::from_value::<ResponseLogRecord>(resp_val.clone()).unwrap_or_default()
        } else {
            ResponseLogRecord::default()
        };

        let timestamp = obj
            .get("timestamp")
            .and_then(|v| v.as_str())
            .unwrap_or("2026-01-01T00:00:00Z")
            .to_string();
        let duration_ms = obj.get("duration_ms").and_then(|v| v.as_u64()).unwrap_or(0);
        let provenance = obj
            .get("provenance")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        // Carried through like provenance: a record this parser reshapes keeps
        // whatever the recording snoop said about itself, and gains nothing.
        let recorder = obj
            .get("recorder")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        // WebSocket linkage is recorded evidence, not something a reshaping
        // parser could reconstruct; carry it through untouched.
        let ws = obj
            .get("ws")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let stdio = obj
            .get("stdio")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let transport_flags = obj
            .get("transport_flags")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let channel = obj
            .get("channel")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();

        return Some(CaptureRecord {
            evidence: Default::default(),
            exchange_id: obj
                .get("exchange_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            timestamp,
            duration_ms,
            request,
            response,
            provenance,
            recorder,
            ws,
            stdio,
            channel,
            probe_id: obj
                .get("probe_id")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            transport_flags,
        });
    }

    // Flat legacy record schema
    let method = obj.get("method")?.as_str()?.to_string();
    let target_url = obj
        .get("target_url")
        .or_else(|| obj.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let target_host = obj
        .get("target_host")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let path = obj
        .get("path")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            if let Ok(u) = url::Url::parse(&target_url) {
                u.path().to_string()
            } else {
                "/".to_string()
            }
        });

    let mut headers = BTreeMap::new();
    let h_val = obj.get("headers").or_else(|| obj.get("request_headers"));
    if let Some(h_obj) = h_val.and_then(|v| v.as_object()) {
        for (k, v) in h_obj {
            if let Some(s) = v.as_str() {
                headers.insert(k.clone(), s.to_string());
            }
        }
    }

    let harness = obj
        .get("harness")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown")
        .to_string();
    let model = obj
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown")
        .to_string();

    let known_params = obj
        .get("known_params")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let unknown_params: BTreeMap<String, serde_json::Value> = obj
        .get("unknown_params")
        .and_then(|v| v.as_object())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();

    let raw_body_json = obj
        .get("raw_body_json")
        .or_else(|| obj.get("request_body"))
        .or_else(|| obj.get("body"))
        .cloned();

    let status = obj
        .get("status")
        .or_else(|| obj.get("response_status"))
        .or_else(|| obj.get("http_status"))
        .and_then(|v| v.as_u64())
        .unwrap_or(200) as u16;

    let mut resp_headers = BTreeMap::new();
    if let Some(rh_obj) = obj.get("response_headers").and_then(|v| v.as_object()) {
        for (k, v) in rh_obj {
            if let Some(s) = v.as_str() {
                resp_headers.insert(k.clone(), s.to_string());
            }
        }
    }

    let body_preview = obj
        .get("body_preview")
        .or_else(|| obj.get("response_body_preview"))
        .or_else(|| obj.get("response_body"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let bytes_len = obj
        .get("bytes_len")
        .and_then(|v| v.as_u64())
        .unwrap_or(body_preview.len() as u64) as usize;
    let sse_events_count = obj
        .get("sse_events_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;

    let duration_ms = obj
        .get("duration_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| {
            obj.get("elapsed_seconds")
                .and_then(|v| v.as_f64())
                .map(|sec| (sec * 1000.0) as u64)
                .unwrap_or(0)
        });

    Some(CaptureRecord {
        evidence: Default::default(),
        exchange_id: obj
            .get("exchange_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        timestamp: obj
            .get("timestamp")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        duration_ms,
        request: RequestLogRecord {
            method,
            target_url,
            target_host,
            path,
            headers,
            harness,
            model,
            known_params,
            unknown_params,
            raw_body_json,
            body_ref: None,
            body_shape: None,
            carving: None,
            ..Default::default()
        },
        response: ResponseLogRecord {
            status,
            headers: resp_headers,
            body_preview,
            bytes_len,
            sse_events_count,
            sse_event_counts: BTreeMap::new(),
            body_ref: None,
            timing_ref: None,
            // Flat legacy captures carry the response body only as a preview
            // string, possibly truncated — presenting a partial parse as the
            // full body would mislabel (ADR 0009: non-labeling beats
            // mislabeling), so the diff surface stays unset on this path.
            raw_body_json: None,
            carving: None,
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        // Fidelity: preserve explicit flags; do not fabricate any when absent.
        transport_flags: obj
            .get("transport_flags")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_on_read_relabels_from_headers() {
        let mut rec = CaptureRecord {
            evidence: Default::default(),
            exchange_id: String::new(),
            timestamp: String::new(),
            duration_ms: 0,
            request: RequestLogRecord {
                headers: BTreeMap::from([("user-agent".into(), "claude-cli/2.1.75".into())]),
                harness: "Claude Code / pi".to_string(),
                ..Default::default()
            },
            response: ResponseLogRecord::default(),
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: String::new(),
            probe_id: None,
            transport_flags: vec![],
        };
        normalize_on_read(&mut rec);
        assert_eq!(rec.request.harness, "claude-code");

        // Capture spec dropped the harness: stays dropped.
        rec.request.harness.clear();
        normalize_on_read(&mut rec);
        assert_eq!(rec.request.harness, "");

        // No user-agent survived: stored label is the only evidence, keep it.
        rec.request.harness = "pi".to_string();
        rec.request.headers.clear();
        normalize_on_read(&mut rec);
        assert_eq!(rec.request.harness, "pi");
    }

    #[test]
    fn test_legacy_record_without_transport_flags_parses_empty() {
        // Fidelity: a reader must not fabricate a transport claim absent from
        // the artifact. A legacy flat record with no `transport_flags` field
        // must deserialize to an empty flags list, not `["reframed-by-snoop"]`.
        let val = serde_json::json!({ "method": "POST", "model": "claude-x" });
        let rec = parse_legacy_flat_record(&val).expect("flat record parses");
        assert!(
            rec.transport_flags.is_empty(),
            "got {:?}",
            rec.transport_flags
        );
    }

    #[test]
    fn test_nested_record_without_transport_flags_parses_empty() {
        let val = serde_json::json!({
            "request": { "method": "POST", "model": "claude-x" }
        });
        let rec = parse_legacy_flat_record(&val).expect("nested record parses");
        assert!(
            rec.transport_flags.is_empty(),
            "got {:?}",
            rec.transport_flags
        );
    }

    #[test]
    fn test_record_with_explicit_flags_preserved() {
        let val = serde_json::json!({
            "method": "POST",
            "model": "claude-x",
            "transport_flags": ["reframed-by-snoop", "synthesized-response"]
        });
        let rec = parse_legacy_flat_record(&val).expect("flat record parses");
        assert_eq!(
            rec.transport_flags,
            vec![
                "reframed-by-snoop".to_string(),
                "synthesized-response".to_string()
            ]
        );
    }
}
