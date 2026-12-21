//! Parity audit — v0.1. Not wired into the gate. Harness identity is now
//! checked from out-of-band evidence (`CaptureRecord.channel` / provenance),
//! never from the wire label, which is reported separately as `presents_as`.

use crate::archive::CaptureArchive;
use crate::semantic_diff::bipartite::MatchMode;
use crate::semantic_diff::engine::DiffEngine;
use crate::semantic_diff::primitives::{DiffPolicy, FieldDelta};
use crate::semantic_diff::{BundleLimitation, is_bundle_path};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditVerdict {
    Incomplete,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DimensionStatus {
    /// At least one pair compared on this dimension, zero residual deltas.
    Match,
    /// At least one pair compared, at least one residual delta.
    Diff,
    /// No pair carried evidence for this dimension on either side.
    Insufficient,
}

/// One comparable surface (headers, body tools, identity…) with a verdict.
/// Computed over the residual (learned-mask) delta set, so churn does not
/// vote: a DIFF here is a repeatable harness difference or a real signal
/// gap, not a nonce. The global `verdict` stays INCOMPLETE while the v0
/// transport blockers stand; these per-dimension verdicts are the readable
/// scorecard.
#[derive(Debug, Serialize, Deserialize)]
pub struct DimensionVerdict {
    pub dimension: String,
    pub status: DimensionStatus,
    /// Matched pairs that carried evidence for this dimension.
    pub pairs: usize,
    /// Residual deltas in this dimension.
    pub deltas: usize,
}

/// Bucket a residual pointer into a dimension. Header sets roll up to two
/// segments (`request.headers` — one comparable surface); body subtrees to
/// three (`request.body.tools` — tools vs system vs thinking are separate
/// parity questions). Everything else takes the first two segments.
/// `/unmatched_left/3` and `/unmatched_right/3` stay whole — pairing could
/// not compare them at all.
fn dimension_of(pointer: &str) -> String {
    let stripped: Vec<&str> = pointer
        .split('/')
        .skip_while(|s| {
            s.is_empty() || *s == "matched_pair" || s.chars().all(|c| c.is_ascii_digit())
        })
        .collect();
    match stripped.as_slice() {
        ["unmatched_left", ..] => "unmatched_left".to_string(),
        ["unmatched_right", ..] => "unmatched_right".to_string(),
        ["request", "headers", ..] => "request.headers".to_string(),
        ["response", "headers", ..] => "response.headers".to_string(),
        ["request", "raw_body_json", field, ..] => format!("request.body.{field}"),
        ["response", "raw_body_json", field, ..] => format!("response.body.{field}"),
        ["request", "raw_body_json"] => "request.body".to_string(),
        ["response", "raw_body_json"] => "response.body".to_string(),
        [a, b, ..] => format!("{a}.{b}"),
        [a] => (*a).to_string(),
        [] => "(root)".to_string(),
    }
}

/// True when either side of a pair carries evidence for a `request.body.*`
/// or `response.body.*` dimension. All other dimensions (headers, metadata)
/// are always present on a captured record.
fn pair_has_body_evidence(pair: &crate::semantic_diff::RecordPair, response_side: bool) -> bool {
    let recs = [&pair.left_record, &pair.right_record];
    if response_side {
        recs.iter().any(|r| {
            r.response.raw_body_json.is_some()
                || r.response.body_ref.is_some()
                || r.response.carving.is_some()
        })
    } else {
        recs.iter().any(|r| {
            r.request.raw_body_json.is_some()
                || r.request.body_ref.is_some()
                || r.request.carving.is_some()
        })
    }
}

fn dimension_verdicts(
    residual: &[FieldDelta],
    pairs: &[crate::semantic_diff::RecordPair],
) -> Vec<DimensionVerdict> {
    use std::collections::BTreeSet;
    let mut deltas_per_dim: BTreeMap<String, usize> = BTreeMap::new();
    for d in residual {
        *deltas_per_dim.entry(dimension_of(&d.pointer)).or_default() += 1;
    }
    // Dimensions with zero deltas still report MATCH when compared.
    // Candidate set: dimensions any pair could evidence + metadata always
    // present. Body dimensions only when at least one pair has the body.
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    candidates.insert("request.headers".to_string());
    candidates.insert("request.path".to_string());
    candidates.insert("request.model".to_string());
    let req_body = pairs.iter().any(|p| pair_has_body_evidence(p, false));
    let resp_body = pairs.iter().any(|p| pair_has_body_evidence(p, true));
    // Body dimensions observed in residual deltas, plus the envelope when
    // bodies were compared at all.
    for dim in deltas_per_dim.keys() {
        candidates.insert(dim.clone());
    }
    if req_body {
        candidates.insert("request.body".to_string());
    }
    if resp_body {
        candidates.insert("response.body".to_string());
    }
    candidates.insert("response.headers".to_string());
    candidates.insert("unmatched_left".to_string());
    candidates.insert("unmatched_right".to_string());

    candidates
        .into_iter()
        .map(|dim| {
            let deltas = deltas_per_dim.get(&dim).copied().unwrap_or(0);
            let pairs = if dim == "unmatched_left" || dim == "unmatched_right" {
                0
            } else if dim.starts_with("request.body") {
                pairs
                    .iter()
                    .filter(|p| pair_has_body_evidence(p, false))
                    .count()
            } else if dim.starts_with("response.body") {
                pairs
                    .iter()
                    .filter(|p| pair_has_body_evidence(p, true))
                    .count()
            } else {
                pairs.len()
            };
            let status = if dim == "unmatched_left" || dim == "unmatched_right" {
                if deltas > 0 {
                    DimensionStatus::Diff
                } else {
                    DimensionStatus::Match
                }
            } else if pairs == 0 {
                DimensionStatus::Insufficient
            } else if deltas > 0 {
                DimensionStatus::Diff
            } else {
                DimensionStatus::Match
            };
            DimensionVerdict {
                dimension: dim,
                status,
                pairs,
                deltas,
            }
        })
        .collect()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ParityAuditReport {
    pub schema_version: String,
    pub pi_archive: String,
    pub first_party_archive: String,
    pub verdict: AuditVerdict,
    /// Strict policy: no normalization, no volatility masking.
    pub observed_differences: Vec<FieldDelta>,
    /// Default policy plus within-channel learned volatility. Cross-harness
    /// payload differences survive (grouping keys on channel); request-ids
    /// and timestamps that churn inside a channel do not.
    pub residual_differences: Vec<FieldDelta>,
    /// Readable scorecard over the residual set. The global `verdict` stays
    /// INCOMPLETE while the v0 transport blockers stand; these verdicts are
    /// what a consumer reads.
    pub dimensions: Vec<DimensionVerdict>,
    pub coverage: AuditCoverage,
    pub blockers: Vec<AuditBlocker>,
    /// Bundle evidence gaps consulted during this audit (Work 4). Empty
    /// for capture-file inputs. Each entry names its bundle path +
    /// exchange id.
    #[serde(default)]
    pub limitations: Vec<BundleLimitation>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct SideCoverage {
    pub records: usize,
    pub paired: usize,
    pub unmatched: usize,
    pub records_with_provenance: usize,
    pub request_body_evidence: usize,
    pub response_body_evidence: usize,
    /// Out-of-band identity per record: provenance harness, else channel.
    /// Records with neither are counted under `""`.
    pub identity: BTreeMap<String, usize>,
    /// What the wire claimed (`request.harness`). A third-party harness
    /// spoofing a first-party client shows up here as the first party —
    /// that gap against `identity` is a parity finding, not an error.
    pub presents_as: BTreeMap<String, usize>,
}

impl SideCoverage {
    fn tally(records: &[crate::models::CaptureRecord], paired: usize, unmatched: usize) -> Self {
        let mut cov = SideCoverage {
            records: records.len(),
            paired,
            unmatched,
            ..Default::default()
        };
        for r in records {
            if r.provenance.is_some() {
                cov.records_with_provenance += 1;
            }
            let id = r
                .provenance
                .as_ref()
                .map(|p| p.harness_name.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(r.channel.as_str());
            *cov.identity.entry(id.to_string()).or_default() += 1;
            *cov.presents_as
                .entry(r.request.harness.clone())
                .or_default() += 1;
            if r.request.raw_body_json.is_some()
                || r.request.body_ref.is_some()
                || r.request.carving.is_some()
            {
                cov.request_body_evidence += 1;
            }
            if r.response.raw_body_json.is_some()
                || r.response.body_ref.is_some()
                || r.response.carving.is_some()
            {
                cov.response_body_evidence += 1;
            }
        }
        cov
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditCoverage {
    pub pi: SideCoverage,
    pub first_party: SideCoverage,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BlockerStatus {
    Unobservable,
    Untested,
    Ambiguous,
    Unavailable,
}
use BlockerStatus::*;

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditBlocker {
    pub status: BlockerStatus,
    pub dimension: String,
    pub reason: String,
}

impl AuditBlocker {
    fn new(status: BlockerStatus, dimension: &str, reason: &str) -> Self {
        AuditBlocker {
            status,
            dimension: dimension.to_string(),
            reason: reason.to_string(),
        }
    }
}

const V0_BLOCKERS: &[(&str, BlockerStatus, &str)] = &[
    ("request.headers.order", Unobservable, "header order lost"),
    ("request.headers.case", Unobservable, "header case lost"),
    (
        "request.headers.duplicates",
        Unobservable,
        "header duplicates collapsed",
    ),
    (
        "transport.http_version",
        Unobservable,
        "HTTP version not captured",
    ),
    ("transport.tls", Unobservable, "TLS handshake state lost"),
    ("transport.alpn", Unobservable, "ALPN negotiation lost"),
    ("transport.ja3", Unobservable, "JA3 fingerprint lost"),
    (
        "transport.connection_reuse",
        Unobservable,
        "connection reuse not tracked",
    ),
    (
        "transport.connect",
        Unavailable,
        "CONNECT tunnels corrupted/unsupported",
    ),
    (
        "request.raw_bytes",
        Unobservable,
        "request raw-byte loss / JSON reserialization",
    ),
    (
        "proxy.forwarded_stripping",
        Unobservable,
        "forwarded transport/header stripping",
    ),
    ("response.reframing", Unobservable, "response reframing"),
    (
        "sequence.attribution",
        Unobservable,
        "missing scenario/turn boundaries and request sequence attribution",
    ),
    (
        "pairing.ambiguity",
        Ambiguous,
        "pairing ties/ambiguity not exposed",
    ),
    (
        "response.consumer_behavior",
        Unobservable,
        "response-consumer behavior not observed",
    ),
    (
        "inventory.mapping",
        Untested,
        "source/binary inventory mapping",
    ),
    ("scenario.mapping", Untested, "scenario mapping"),
    (
        "redaction.provenance",
        Untested,
        "redaction policy provenance missing",
    ),
];

/// Quality-derived transport blockers for one bundle side (Work 4).
/// Reads the actual boundary quality fields instead of the blanket V0
/// `Unobservable`s: an `observed` wire-order / wire-case / preserved
/// `received-request` is observable evidence; a `reconstructed` or
/// `unavailable` `forwarded-request` leaves the forwarded aspect
/// unobservable; an `upstream-response` `library-map-order` observation
/// never claims wire order. Aspects fully observed on the relevant
/// boundaries produce no blocker. Capture-path callers never reach this
/// function, so the V0 table stays unchanged for captures.
fn bundle_boundary_blockers(
    side: &str,
    records: &[crate::models::CaptureRecord],
) -> Vec<AuditBlocker> {
    use crate::models::{BoundaryState, Duplicates, HeaderOrder, NameCase};
    let mut out = Vec::new();
    if records.is_empty() {
        return out;
    }
    let mut received: Vec<&crate::models::Boundary> = Vec::new();
    let mut forwarded: Vec<&crate::models::Boundary> = Vec::new();
    let mut upstream: Vec<&crate::models::Boundary> = Vec::new();
    for r in records {
        if let Some(b) = r.evidence.boundaries.as_ref() {
            received.push(&b.received_request);
            forwarded.push(&b.forwarded_request);
            upstream.push(&b.upstream_response);
        }
    }
    if received.is_empty() {
        out.push(AuditBlocker::new(
            Unobservable,
            "request.headers.order",
            &format!("{side}: no boundary evidence on bundle records"),
        ));
        return out;
    }
    let recv_wire_order = received
        .iter()
        .any(|b| b.state == BoundaryState::Observed && b.order == HeaderOrder::WireOrder);
    let fwd_wire_order = forwarded
        .iter()
        .any(|b| b.state == BoundaryState::Observed && b.order == HeaderOrder::WireOrder);
    let fwd_state = forwarded
        .first()
        .map(|b| format!("{:?}", b.state))
        .unwrap_or_else(|| "missing".to_string());
    let recv_order = received
        .first()
        .map(|b| format!("{:?}/{:?}", b.order, b.state))
        .unwrap_or_default();
    if !(recv_wire_order && fwd_wire_order) {
        let reason = if recv_wire_order {
            format!(
                "{side}: received-request observed wire-order (observable); forwarded-request {fwd_state} (forwarded order unobservable)"
            )
        } else {
            format!(
                "{side}: received-request {recv_order}, forwarded-request {fwd_state} (order unobservable)"
            )
        };
        out.push(AuditBlocker::new(
            Unobservable,
            "request.headers.order",
            &reason,
        ));
    }
    let recv_wire_case = received
        .iter()
        .any(|b| b.state == BoundaryState::Observed && b.name_case == NameCase::WireCase);
    let fwd_wire_case = forwarded
        .iter()
        .any(|b| b.state == BoundaryState::Observed && b.name_case == NameCase::WireCase);
    if !(recv_wire_case && fwd_wire_case) {
        let reason = if recv_wire_case {
            format!(
                "{side}: received-request observed wire-case (observable); forwarded-request {fwd_state} (forwarded case unobservable)"
            )
        } else {
            format!("{side}: forwarded-request {fwd_state} (header case unobservable)")
        };
        out.push(AuditBlocker::new(
            Unobservable,
            "request.headers.case",
            &reason,
        ));
    }
    let recv_dup = received
        .iter()
        .any(|b| b.state == BoundaryState::Observed && b.duplicates == Duplicates::Preserved);
    let fwd_dup = forwarded
        .iter()
        .any(|b| b.state == BoundaryState::Observed && b.duplicates == Duplicates::Preserved);
    if !(recv_dup && fwd_dup) {
        let reason = if recv_dup {
            format!(
                "{side}: received-request observed duplicates-preserved (observable); forwarded-request {fwd_state} (forwarded duplicates unobservable)"
            )
        } else {
            format!("{side}: forwarded-request {fwd_state} (header duplicates unobservable)")
        };
        out.push(AuditBlocker::new(
            Unobservable,
            "request.headers.duplicates",
            &reason,
        ));
    }
    let recv_ver = received.iter().any(|b| b.http_version.is_some());
    let fwd_ver = forwarded.iter().any(|b| b.http_version.is_some());
    let up_ver = upstream.iter().any(|b| b.http_version.is_some());
    if !(recv_ver && fwd_ver && up_ver) {
        out.push(AuditBlocker::new(
            Unobservable,
            "transport.http_version",
            &format!(
                "{side}: received-request http_version {}, forwarded-request http_version {}, upstream-response http_version {} (absent sides unobservable)",
                if recv_ver { "observed" } else { "absent" },
                if fwd_ver { "observed" } else { "absent" },
                if up_ver { "observed" } else { "absent" },
            ),
        ));
    }
    out
}

/// Blocker for one side's harness identity, or `None` when every record
/// carries the same single out-of-band identity (channel or provenance).
fn identity_blocker(side: &str, cov: &SideCoverage) -> Option<AuditBlocker> {
    let unattributed = cov.identity.get("").copied().unwrap_or(0);
    let named: Vec<&str> = cov
        .identity
        .keys()
        .filter(|k| !k.is_empty())
        .map(String::as_str)
        .collect();
    if cov.records == 0 {
        return None; // archives.empty already covers this
    }
    if unattributed > 0 {
        return Some(AuditBlocker::new(
            Untested,
            "harness.identity",
            &format!(
                "{side}: {unattributed}/{} records without channel or provenance",
                cov.records
            ),
        ));
    }
    if named.len() > 1 {
        return Some(AuditBlocker::new(
            Ambiguous,
            "harness.identity",
            &format!("{side}: mixed identities {}", named.join(",")),
        ));
    }
    None
}

pub struct ParityAuditEngine;

impl ParityAuditEngine {
    pub fn audit_paths<P: AsRef<Path>>(
        pi_archive_path: P,
        first_party_archive_path: P,
    ) -> Result<ParityAuditReport> {
        Self::audit_paths_with_endpoint(pi_archive_path, first_party_archive_path, None)
    }

    /// Audit with an endpoint scope: only records whose `target_host + path`
    /// contains `endpoint` pair and tally. Drops telemetry/MCP/plugin noise
    /// (Codex CLI emits ~40 such records per run) before diffing. `None`
    /// keeps the historical whole-archive behavior.
    pub fn audit_paths_with_endpoint<P: AsRef<Path>>(
        pi_archive_path: P,
        first_party_archive_path: P,
        endpoint: Option<&str>,
    ) -> Result<ParityAuditReport> {
        let mut pi_archive = CaptureArchive::open(&pi_archive_path)?;
        let mut fp_archive = CaptureArchive::open(&first_party_archive_path)?;
        if let Some(ep) = endpoint {
            for archive in [&mut pi_archive, &mut fp_archive] {
                archive.records.retain(|r| {
                    format!("{}{}", r.request.target_host, r.request.path).contains(ep)
                });
            }
        }

        // Strict policy: disable all normalization and volatility masking.
        let policy = DiffPolicy {
            name: "strict-parity".to_string(),
            normalize_header_case: false,
            normalize_list_tokens: false,
            ignore_volatile_fields: false,
            volatile_pointers: std::collections::HashSet::new(),
            strict_header_evidence_order: false,
        };

        let diff_report =
            DiffEngine::diff_records_semantic(&pi_archive, &fp_archive, &policy, MatchMode::Auto)?;
        let residual_report = DiffEngine::diff_records_semantic(
            &pi_archive,
            &fp_archive,
            &DiffPolicy::default(),
            MatchMode::Auto,
        )?;

        let (matched, unmatched_pi, unmatched_fp) = match &diff_report.semantic_report {
            Some(sem) => (
                sem.total_matched,
                sem.unmatched_left.len(),
                sem.unmatched_right.len(),
            ),
            None => (0, 0, 0),
        };

        let pi_cov = SideCoverage::tally(&pi_archive.records, matched, unmatched_pi);
        let fp_cov = SideCoverage::tally(&fp_archive.records, matched, unmatched_fp);

        let mut blockers: Vec<AuditBlocker> = V0_BLOCKERS
            .iter()
            .map(|(dim, status, reason)| AuditBlocker::new(*status, dim, reason))
            .collect();

        if pi_cov.records == 0 || fp_cov.records == 0 {
            blockers.push(AuditBlocker::new(
                Untested,
                "archives.empty",
                "Empty archives",
            ));
        }
        if unmatched_pi > 0 || unmatched_fp > 0 {
            blockers.push(AuditBlocker::new(
                Ambiguous,
                "pairing.unmatched",
                "Unmatched records remaining",
            ));
        }
        blockers.extend(identity_blocker("pi", &pi_cov));
        blockers.extend(identity_blocker("first_party", &fp_cov));
        if pi_cov.records_with_provenance < pi_cov.records
            || fp_cov.records_with_provenance < fp_cov.records
        {
            blockers.push(AuditBlocker::new(
                Untested,
                "provenance.manifest",
                "Missing persisted run manifests",
            ));
        }
        if pi_cov.request_body_evidence < pi_cov.records
            || fp_cov.request_body_evidence < fp_cov.records
            || pi_cov.response_body_evidence < pi_cov.records
            || fp_cov.response_body_evidence < fp_cov.records
        {
            blockers.push(AuditBlocker::new(
                Untested,
                "body.evidence",
                "Missing request or response body evidence",
            ));
        }

        // Work 4: bundle inputs report header order/case/duplicates and
        // http_version from the actual boundary quality fields instead of
        // the blanket V0 `Unobservable`s. Capture-path tables are
        // unchanged: this replacement runs only when a side is a bundle.
        let pi_path_s = pi_archive_path.as_ref().to_string_lossy().to_string();
        let fp_path_s = first_party_archive_path
            .as_ref()
            .to_string_lossy()
            .to_string();
        let pi_is_bundle = is_bundle_path(&pi_path_s);
        let fp_is_bundle = is_bundle_path(&fp_path_s);
        if pi_is_bundle || fp_is_bundle {
            blockers.retain(|b| {
                !matches!(
                    b.dimension.as_str(),
                    "request.headers.order"
                        | "request.headers.case"
                        | "request.headers.duplicates"
                        | "transport.http_version"
                )
            });
            if pi_is_bundle {
                blockers.extend(bundle_boundary_blockers("pi", &pi_archive.records));
            }
            if fp_is_bundle {
                blockers.extend(bundle_boundary_blockers("first_party", &fp_archive.records));
            }
        }

        let dimensions = residual_report
            .semantic_report
            .as_ref()
            .map(|sem| dimension_verdicts(&residual_report.deltas, &sem.matched_pairs))
            .unwrap_or_default();

        // Work 4: surface every bundle evidence gap the underlying diffs
        // consulted. Each entry names its bundle path + exchange id so the
        // audit is reproducible from the bundles alone.
        let mut limitations: Vec<BundleLimitation> = diff_report.limitations.clone();
        for l in &residual_report.limitations {
            if !limitations.contains(l) {
                limitations.push(l.clone());
            }
        }

        Ok(ParityAuditReport {
            schema_version: "parity.audit.v0.2".to_string(),
            pi_archive: diff_report.left_path,
            first_party_archive: diff_report.right_path,
            verdict: AuditVerdict::Incomplete,
            observed_differences: diff_report.deltas,
            residual_differences: residual_report.deltas,
            dimensions,
            coverage: AuditCoverage {
                pi: pi_cov,
                first_party: fp_cov,
            },
            blockers,
            limitations,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CaptureRecord, RequestLogRecord, ResponseLogRecord};
    use crate::semantic_diff::primitives::DeltaKind;
    use std::fs::File;
    use std::io::Write;
    use tempfile::tempdir;

    fn mock_record(body_val: &str, auth_val: &str) -> CaptureRecord {
        let mut rec = CaptureRecord {
            evidence: Default::default(),
            exchange_id: "ex_mock".to_string(),
            timestamp: "2026-09-03T00:00:00Z".to_string(),
            duration_ms: 1,
            request: RequestLogRecord::default(),
            response: ResponseLogRecord::default(),
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: String::new(),
            probe_id: None,
            transport_flags: Vec::new(),
        };
        rec.request.method = "POST".to_string();
        rec.request.target_url = "http://api.anthropic.com".to_string();
        rec.request.target_host = "api.anthropic.com".to_string();
        rec.request
            .headers
            .insert("authorization".to_string(), auth_val.to_string());
        rec.request.raw_body_json = Some(serde_json::json!({"test": body_val}));
        rec.response.status = 200;
        rec.response.raw_body_json = Some(serde_json::json!({"status": "ok"}));
        rec
    }

    fn write_archive(path: &Path, recs: &[CaptureRecord]) {
        let mut f = File::create(path).unwrap();
        for r in recs {
            writeln!(f, "{}", serde_json::to_string(r).unwrap()).unwrap();
        }
    }

    #[test]
    fn test_identity_from_channel_clears_blocker_and_reports_presents_as() {
        let dir = tempdir().unwrap();
        let pi_path = dir.path().join("pi.jsonl");
        let fp_path = dir.path().join("fp.jsonl");

        // pi spoofing Claude Code on the wire, attributed to channel "pi".
        let mut pi = mock_record("a", "x");
        pi.channel = "pi".to_string();
        pi.request.harness = "claude-code".to_string();
        let mut fp = mock_record("a", "x");
        fp.channel = "claude".to_string();
        fp.request.harness = "claude-code".to_string();
        write_archive(&pi_path, &[pi.clone()]);
        write_archive(&fp_path, &[fp]);

        let report = ParityAuditEngine::audit_paths(&pi_path, &fp_path).unwrap();
        assert!(
            !report
                .blockers
                .iter()
                .any(|b| b.dimension == "harness.identity"),
            "identity blocker must clear when every record carries one channel"
        );
        assert_eq!(
            report.coverage.pi.identity,
            BTreeMap::from([("pi".into(), 1)])
        );
        assert_eq!(
            report.coverage.pi.presents_as,
            BTreeMap::from([("claude-code".into(), 1)])
        );
        assert_eq!(
            report.coverage.first_party.identity,
            BTreeMap::from([("claude".into(), 1)])
        );

        // Mixed channels on one side → AMBIGUOUS, not silently merged.
        let mut other = pi.clone();
        other.channel = "opencode".to_string();
        write_archive(&pi_path, &[pi, other]);
        let report = ParityAuditEngine::audit_paths(&pi_path, &fp_path).unwrap();
        let b = report
            .blockers
            .iter()
            .find(|b| b.dimension == "harness.identity")
            .expect("mixed identities must block");
        assert_eq!(b.status, Ambiguous);
        assert!(b.reason.contains("opencode") && b.reason.contains("pi"));
    }

    #[test]
    fn test_endpoint_scope_drops_off_endpoint_records_before_pairing() {
        let dir = tempdir().unwrap();
        let pi_path = dir.path().join("pi.jsonl");
        let fp_path = dir.path().join("fp.jsonl");

        let mut on_endpoint = mock_record("a", "x");
        on_endpoint.request.target_host = "chatgpt.com".to_string();
        on_endpoint.request.path = "/backend-api/codex/responses".to_string();
        let mut noise = mock_record("a", "x");
        noise.request.target_host = "chatgpt.com".to_string();
        noise.request.path = "/backend-api/codex/models".to_string();
        write_archive(&pi_path, &[on_endpoint.clone(), noise.clone()]);
        write_archive(&fp_path, &[on_endpoint, noise]);

        let full = ParityAuditEngine::audit_paths(&pi_path, &fp_path).unwrap();
        assert_eq!(full.coverage.pi.records, 2);

        let scoped = ParityAuditEngine::audit_paths_with_endpoint(
            &pi_path,
            &fp_path,
            Some("codex/responses"),
        )
        .unwrap();
        assert_eq!(scoped.coverage.pi.records, 1);
        assert_eq!(scoped.coverage.first_party.records, 1);
        assert_eq!(scoped.coverage.pi.paired, 1);
        assert_eq!(scoped.coverage.pi.unmatched, 0);
        assert!(
            !scoped
                .blockers
                .iter()
                .any(|b| b.dimension == "pairing.unmatched"),
            "scoped-out noise must not surface as unmatched"
        );
    }

    #[test]
    fn test_v0_audit_always_incomplete_with_full_assertions() {
        let dir = tempdir().unwrap();
        let pi_path = dir.path().join("pi.jsonl");
        let fp_path = dir.path().join("first-party.jsonl");

        let rec_pi = mock_record("a", "Bearer sk-redacted-1");
        let mut rec_fp = rec_pi.clone();
        rec_fp.request.raw_body_json = Some(serde_json::json!({"test": "b"}));
        rec_fp.request.headers.insert(
            "authorization".to_string(),
            "Bearer sk-redacted-2".to_string(),
        );

        let mut f_pi = File::create(&pi_path).unwrap();
        writeln!(f_pi, "{}", serde_json::to_string(&rec_pi).unwrap()).unwrap();
        let mut f_fp = File::create(&fp_path).unwrap();
        writeln!(f_fp, "{}", serde_json::to_string(&rec_fp).unwrap()).unwrap();

        let report = ParityAuditEngine::audit_paths(&pi_path, &fp_path).unwrap();

        assert_eq!(report.verdict, AuditVerdict::Incomplete);
        assert_eq!(report.schema_version, "parity.audit.v0.2");
        assert_eq!(report.pi_archive, pi_path.to_string_lossy());
        assert_eq!(report.first_party_archive, fp_path.to_string_lossy());

        // Serialized enum spellings
        assert_eq!(
            serde_json::to_value(&report.verdict).unwrap(),
            serde_json::json!("INCOMPLETE")
        );
        let blocker_json = serde_json::to_value(&report.blockers).unwrap();
        assert!(blocker_json.to_string().contains("\"UNOBSERVABLE\""));
        assert!(blocker_json.to_string().contains("\"UNTESTED\""));
        assert!(blocker_json.to_string().contains("\"UNAVAILABLE\""));
        assert!(blocker_json.to_string().contains("\"AMBIGUOUS\""));

        // Side-specific coverage
        assert_eq!(report.coverage.pi.records, 1);
        assert_eq!(report.coverage.pi.paired, 1);
        assert_eq!(report.coverage.pi.unmatched, 0);
        assert_eq!(report.coverage.pi.records_with_provenance, 0);
        assert_eq!(report.coverage.pi.request_body_evidence, 1);
        assert_eq!(report.coverage.pi.response_body_evidence, 1);
        assert_eq!(report.coverage.first_party.records, 1);
        assert_eq!(report.coverage.first_party.paired, 1);
        assert_eq!(report.coverage.first_party.unmatched, 0);
        assert_eq!(report.coverage.first_party.records_with_provenance, 0);
        assert_eq!(report.coverage.first_party.request_body_evidence, 1);
        assert_eq!(report.coverage.first_party.response_body_evidence, 1);
        assert!(
            report.residual_differences.len() <= report.observed_differences.len(),
            "learned-mask residual cannot exceed the strict delta set"
        );

        // Per-dimension scorecard over the residual set.
        let dim = |name: &str| {
            report
                .dimensions
                .iter()
                .find(|d| d.dimension == name)
                .unwrap_or_else(|| panic!("missing dimension: {name}"))
        };
        // Body differs -> DIFF with one pair of evidence.
        assert_eq!(dim("request.body.test").status, DimensionStatus::Diff);
        assert_eq!(dim("request.body.test").pairs, 1);
        assert_eq!(dim("request.body.test").deltas, 1);
        // Authorization header differs -> DIFF.
        assert_eq!(dim("request.headers").status, DimensionStatus::Diff);
        // No response-body evidence on either side -> INSUFFICIENT, and no
        // unmatched records -> the unmatched dimensions MATCH vacuously.
        assert!(
            report
                .dimensions
                .iter()
                .any(|d| d.dimension == "request.body")
        );
        assert_eq!(dim("unmatched_left").status, DimensionStatus::Match);
        assert_eq!(dim("unmatched_right").status, DimensionStatus::Match);
        // Serialized spellings.
        let dims_json = serde_json::to_value(&report.dimensions).unwrap();
        assert!(dims_json.to_string().contains("\"DIFF\""));

        // Exact FieldDelta assertions for both body and header
        let body_delta = report
            .observed_differences
            .iter()
            .find(|d| d.pointer.ends_with("/request/raw_body_json/test"))
            .expect("Body delta was missing");
        assert_eq!(body_delta.delta_kind, DeltaKind::Modified);
        assert_eq!(
            body_delta.left_value.as_ref().unwrap(),
            &serde_json::json!("a")
        );
        assert_eq!(
            body_delta.right_value.as_ref().unwrap(),
            &serde_json::json!("b")
        );

        let auth_delta = report
            .observed_differences
            .iter()
            .find(|d| d.pointer.ends_with("/request/headers/authorization"))
            .expect("Auth header delta was missing");
        assert_eq!(auth_delta.delta_kind, DeltaKind::Modified);
        assert_eq!(
            auth_delta.left_value.as_ref().unwrap(),
            &serde_json::json!("Bearer sk-redacted-1")
        );
        assert_eq!(
            auth_delta.right_value.as_ref().unwrap(),
            &serde_json::json!("Bearer sk-redacted-2")
        );

        // Mandatory blocker key set
        let blocker_dims: std::collections::HashSet<&str> = report
            .blockers
            .iter()
            .map(|b| b.dimension.as_str())
            .collect();
        for expected in [
            "request.headers.order",
            "request.headers.case",
            "request.headers.duplicates",
            "transport.http_version",
            "transport.tls",
            "transport.alpn",
            "transport.ja3",
            "transport.connection_reuse",
            "transport.connect",
            "request.raw_bytes",
            "proxy.forwarded_stripping",
            "response.reframing",
            "sequence.attribution",
            "pairing.ambiguity",
            "response.consumer_behavior",
            "inventory.mapping",
            "scenario.mapping",
            "harness.identity",
            "redaction.provenance",
            "provenance.manifest",
        ] {
            assert!(
                blocker_dims.contains(expected),
                "Missing required blocker: {expected}"
            );
        }
    }
}
