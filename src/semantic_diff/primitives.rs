//! Core Diff primitives, deltas, and volatility policies.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DeltaKind {
    Added,
    Removed,
    Modified,
    /// Evidence unavailable on at least one side (a bundle limitation):
    /// the comparison is undecidable here, never a claim that the field
    /// is absent. Carries a machine-readable reason in
    /// [`FieldDelta::limitation`] and a structured entry in
    /// [`DiffReport::limitations`].
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FieldDelta {
    pub pointer: String,
    pub delta_kind: DeltaKind,
    pub left_value: Option<serde_json::Value>,
    pub right_value: Option<serde_json::Value>,
    /// Machine-readable unavailability reason; `Some` only alongside
    /// [`DeltaKind::Unknown`]. Names the bundle path, exchange id, and gap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limitation: Option<String>,
}

/// One bundle evidence gap attached to a comparison report. Names the input
/// (bundle path + exchange id) so the result is reproducible from retained
/// artifacts without access to the original capture directory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleLimitation {
    pub bundle_path: String,
    pub exchange_id: String,
    /// Kebab-case gap kind: `body-unavailable`, `timing-unavailable`,
    /// `boundary-unavailable`, `boundary-order-unavailable`,
    /// `boundary-name-case-unavailable`, `omission`,
    /// `forwarded-request-reconstructed`,
    /// `forwarded-request-http2-unavailable`.
    pub kind: String,
    /// Human detail, e.g. `response body unavailable
    /// (state=persistence-failed, interpretation=undecodable)`.
    pub detail: String,
}

impl BundleLimitation {
    /// Project a [`crate::bundle::Limitation`] onto the report vocabulary,
    /// tagging it with the bundle input it came from.
    pub fn from_bundle_limitation(
        bundle_path: &str,
        exchange_id: &str,
        limitation: &crate::bundle::Limitation,
    ) -> Self {
        use crate::bundle::Limitation as L;
        let (kind, detail) = match limitation {
            L::BodyUnavailable {
                side,
                state,
                interpretation,
            } => (
                "body-unavailable".to_string(),
                format!(
                    "{side} body unavailable (state={state}, interpretation={interpretation})"
                ),
            ),
            L::TimingUnavailable { side, state } => (
                "timing-unavailable".to_string(),
                format!("{side} timing unavailable (state={state})"),
            ),
            L::BoundaryUnavailable { boundary, state } => (
                "boundary-unavailable".to_string(),
                format!("{boundary} boundary {state}"),
            ),
            L::BoundaryOrderUnavailable { boundary, order } => (
                "boundary-order-unavailable".to_string(),
                format!("{boundary} header order {order}"),
            ),
            L::BoundaryNameCaseUnavailable { boundary, name_case } => (
                "boundary-name-case-unavailable".to_string(),
                format!("{boundary} header name_case {name_case}"),
            ),
            L::Omission { pointer, reason } => (
                "omission".to_string(),
                format!("{pointer}: {reason}"),
            ),
            L::ForwardedRequestReconstructed => (
                "forwarded-request-reconstructed".to_string(),
                "forwarded-request is a reconstructed occurrence list, not the actually forwarded head"
                    .to_string(),
            ),
            L::ForwardedRequestHttp2Unavailable => (
                "forwarded-request-http2-unavailable".to_string(),
                "forwarded-request unavailable (HTTP/2 negotiated, no connector-tap head)"
                    .to_string(),
            ),
        };
        BundleLimitation {
            bundle_path: bundle_path.to_string(),
            exchange_id: exchange_id.to_string(),
            kind,
            detail,
        }
    }

    /// True for gaps that leave body-derived record fields without wire
    /// evidence on `side` (`"request"` or `"response"`).
    pub fn is_body_gap(&self, side: &str) -> bool {
        self.kind == "body-unavailable" && self.detail.starts_with(side)
    }
}

/// True when `path` is a `snoop.contract.v3` bundle directory
/// (`export.ndjson` + `bytes/`).
pub fn is_bundle_path(path: &str) -> bool {
    crate::bundle::looks_like_bundle(std::path::Path::new(path))
}

/// Per-exchange limitations for `path` when it is a bundle directory,
/// keyed by exchange id. Empty for capture files (whose recorder views
/// stay comparable) and when the bundle cannot be opened (the archive
/// open ahead of this call already reports that failure).
pub fn bundle_limitations_for(
    path: &str,
) -> std::collections::BTreeMap<String, Vec<BundleLimitation>> {
    let mut out = std::collections::BTreeMap::new();
    if !is_bundle_path(path) {
        return out;
    }
    let Ok(bundle) = crate::bundle::BundleArchive::open(path) else {
        return out;
    };
    for id in bundle.exchange_ids() {
        if let Ok(lims) = bundle.limitations(id) {
            out.insert(
                id.clone(),
                lims.iter()
                    .map(|l| BundleLimitation::from_bundle_limitation(path, id, l))
                    .collect(),
            );
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub policy_name: String,
    pub left_path: String,
    pub right_path: String,
    pub deltas: Vec<FieldDelta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_report: Option<super::SemanticDiffReport>,
    /// Bundle evidence gaps consulted during this comparison. Empty for
    /// capture-file inputs. Each entry names its bundle path + exchange id.
    #[serde(default)]
    pub limitations: Vec<BundleLimitation>,
}

#[derive(Debug, Clone)]
pub struct DiffPolicy {
    pub name: String,
    pub normalize_header_case: bool,
    pub normalize_list_tokens: bool,
    pub ignore_volatile_fields: bool,
    pub volatile_pointers: HashSet<String>,
    /// Restore positional `header_evidence` comparison even when boundary
    /// quality says the order is not wire order. Default false: the
    /// historical positional behavior stays available but must be opted
    /// into, since positional comparison of `library-map-order` headers
    /// claims a wire order the observation never had.
    pub strict_header_evidence_order: bool,
}

impl Default for DiffPolicy {
    fn default() -> Self {
        const VOLATILE: &[&str] = &[
            "/timestamp",
            "/duration_ms",
            "/request/headers/date",
            "/request/headers/request-id",
            "/request/headers/x-request-id",
            "/request/headers/traceparent",
            "/request/headers/x-cloud-trace-context",
            "/response/headers/date",
            "/response/headers/request-id",
            "/response/headers/x-request-id",
            "/response/headers/cf-ray",
            "/response/headers/server-timing",
            "/response/headers/x-envoy-upstream-service-time",
            "/response/headers/x-cloudaicompanion-trace-id",
            // Snoop metadata: per-exchange identity, never comparable across
            // sides. Same category as /timestamp — churn by construction.
            "/exchange_id",
            "/channel",
            "/evidence/duration_us",
            "/stdio/session_id",
            "/stdio/journal_path",
        ];
        Self {
            name: "default".to_string(),
            normalize_header_case: true,
            normalize_list_tokens: true,
            ignore_volatile_fields: true,
            volatile_pointers: VOLATILE.iter().map(|&s| s.to_string()).collect(),
            strict_header_evidence_order: false,
        }
    }
}
