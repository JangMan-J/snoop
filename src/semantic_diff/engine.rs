//! Core recursive JSON tree comparison engine.

use super::bipartite::{BipartiteMatcher, MatchMode, is_comma_separated_equal};
use super::dimensional::DimensionalRollup;
use super::primitives::{
    BundleLimitation, DeltaKind, DiffPolicy, DiffReport, FieldDelta, bundle_limitations_for,
    is_bundle_path,
};
use crate::archive::CaptureArchive;
use crate::carver::Carving;
use crate::models::{CaptureRecord, ProviderRegistry};
use anyhow::Result;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// Minimum carvings per group before learned volatility may mask paths.
///
/// Below this floor "a different fingerprint on every observation" is
/// trivially true for *any* differing field: a 1-vs-1 archive diff would
/// mask every body delta as volatility. Churn needs repetition to count as
/// evidence, so smaller groups are skipped entirely.
pub const MIN_VOLATILITY_GROUP_OBSERVATIONS: usize = 3;

/// Carvings grouped by comparable-exchange shape
/// `(identity, target_host, path)` where identity is the out-of-band
/// channel when present, else the wire harness; request and response
/// carvings are held separately within each group.
type VolatilityGroups<'a> =
    BTreeMap<(String, String, String), (Vec<&'a Carving>, Vec<&'a Carving>)>;

/// Volatility grouping identity: channel (operator / peer process) beats
/// the wire's self-declaration. A third-party harness spoofing `claude-code`
/// must not share a group with first-party `claude-code` or their payload
/// differences get masked as churn. Correspondence pairing still keys on
/// the wire label — that is how the two sides meet.
fn comparable_identity(rec: &CaptureRecord) -> String {
    if rec.channel.is_empty() {
        rec.request.harness.clone()
    } else {
        rec.channel.clone()
    }
}

/// How two carving corpora are paired for corpus correspondence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PairMode {
    /// Group by `(harness, target_host, path)`, pair positionally within each
    /// group (same comparable-exchange contract as volatility learning).
    /// This is the historical `pair_corpora` behavior and stays the default.
    #[default]
    Group,
    /// Cross-dialect scenario-linking: pair by shared `TextBlob` digests.
    /// Two carvings pair when they share at least one identical digested
    /// text blob (e.g. the same system prompt sent through two dialects),
    /// weighted by the summed shared-blob length, matched greedily one-to-one
    /// with deterministic tie-breaks (weight desc, left index, right index).
    /// Requests pair with requests, responses with responses — never across
    /// request/response kinds.
    SharedBlob,
    /// Zip both archives in archive order: requests pair with requests and
    /// responses with responses up to the shorter side.
    Positional,
}

/// Stats describing how two archives were paired for corpus correspondence.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CorpusPairingStats {
    /// Number of `(harness, target_host, path)` groups shared or disjoint.
    pub groups: usize,
    /// Carving pairs handed to `views::correspondence::correspond`.
    pub pairs_formed: usize,
    /// Left-side carvings with no right-side partner in their group.
    pub unpaired_left: usize,
    /// Right-side carvings with no left-side partner in their group.
    pub unpaired_right: usize,
    /// `(harness, target_host, path)` exchange-shape keys present on both
    /// sides (any carving). Informative for all modes: zero shared groups is
    /// the condition that makes `Group` pairing unable to form pairs, which
    /// is when cross-dialect modes are needed.
    pub shared_groups: usize,
    /// The pairing mode used.
    #[serde(default)]
    pub mode: PairMode,
}

pub struct DiffEngine;

// ---------------------------------------------------------------------------
// Bundle-aware comparison (Work 4)
// ---------------------------------------------------------------------------

/// The evidence gap context for one side of one compared field: which
/// bundle input the missing side came from, that exchange's limitations,
/// and the exchange id so results name their inputs.
#[derive(Debug, Clone)]
pub struct BundleGap {
    pub bundle_path: String,
    pub exchange_id: String,
    pub limitations: Vec<BundleLimitation>,
}

/// Per-comparison bundle context: which inputs are v3 bundles and their
/// per-exchange limitations. Capture-file inputs contribute nothing, so
/// capture-vs-capture behavior below is byte-identical to before.
struct BundleCtx {
    left_path: String,
    right_path: String,
    left_is_bundle: bool,
    right_is_bundle: bool,
    left_lim: BTreeMap<String, Vec<BundleLimitation>>,
    right_lim: BTreeMap<String, Vec<BundleLimitation>>,
}

impl BundleCtx {
    fn for_paths(left_path: &str, right_path: &str) -> Self {
        BundleCtx {
            left_path: left_path.to_string(),
            right_path: right_path.to_string(),
            left_is_bundle: is_bundle_path(left_path),
            right_is_bundle: is_bundle_path(right_path),
            left_lim: bundle_limitations_for(left_path),
            right_lim: bundle_limitations_for(right_path),
        }
    }

    fn involved(&self) -> bool {
        self.left_is_bundle || self.right_is_bundle
    }

    fn gap(
        &self,
        bundle_path: &str,
        map: &BTreeMap<String, Vec<BundleLimitation>>,
        exchange_id: &str,
    ) -> BundleGap {
        BundleGap {
            bundle_path: bundle_path.to_string(),
            exchange_id: exchange_id.to_string(),
            limitations: map.get(exchange_id).cloned().unwrap_or_default(),
        }
    }
}

/// Strip the pairing prefix (`/exchange/{idx}` or `/matched_pair/{idx}`)
/// to the record-relative sub-pointer (`/response/raw_body_json/...`).
fn sub_pointer(pointer: &str) -> String {
    let parts: Vec<&str> = pointer.splitn(4, '/').collect();
    if parts.len() >= 4 {
        format!("/{}", parts[3])
    } else {
        pointer.to_string()
    }
}

/// Rewrite Added/Removed deltas — and Modified deltas where a side is
/// null or the bundle side's evidence is unavailable — that compare
/// against bundle-unavailable evidence into [`DeltaKind::Unknown`] entries
/// carrying a machine-readable reason, and collect every consulted bundle
/// limitation into `out` (deduplicated). `resolve` maps a delta pointer
/// plus a side selector to that side's [`BundleGap`], or `None` when the
/// side is not a bundle (or the pointer carries no field context) and the
/// delta must stay as-is.
///
/// The Modified arm matters because struct fields serialize as null when
/// absent: bundle-unavailable-vs-present compares as Modified(null,
/// value), not Added/Removed. A non-null Modified still converts when the
/// bundle side's body has no authorized source (or the field is a
/// recorder sidecar with no bundle equivalent): the unavailable side
/// makes the comparison undecidable even though both sides state a value
/// (e.g. `""` previews, `0` lengths). Fully evidenced non-null Modified
/// deltas — including header values and boundary state rows — stay.
fn apply_bundle_limitations(
    deltas: &mut [FieldDelta],
    ctx: &BundleCtx,
    resolve: &dyn Fn(&str, bool) -> Option<BundleGap>,
    out: &mut Vec<BundleLimitation>,
) {
    use std::collections::BTreeSet;
    let mut seen: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    let mut push_unique = |lim: BundleLimitation| {
        let key = (
            lim.bundle_path.clone(),
            lim.exchange_id.clone(),
            lim.kind.clone(),
            lim.detail.clone(),
        );
        if seen.insert(key) {
            out.push(lim);
        }
    };
    // Every consulted exchange limitation is surfaced so results name
    // their inputs and gaps even when no delta needed rewriting.
    for map in [&ctx.left_lim, &ctx.right_lim] {
        for lims in map.values().flatten() {
            push_unique(lims.clone());
        }
    }
    for d in deltas.iter_mut() {
        let sub = sub_pointer(&d.pointer);
        match d.delta_kind {
            DeltaKind::Added | DeltaKind::Removed => {
                let missing_left = d.delta_kind == DeltaKind::Added;
                let Some(gap) = resolve(&d.pointer, missing_left) else {
                    continue;
                };
                if let Some((covering, reason)) = limitation_covering(&gap, &sub, &gap.limitations)
                {
                    d.delta_kind = DeltaKind::Unknown;
                    d.limitation = Some(format!(
                        "bundle {} exchange {}: {}",
                        gap.bundle_path, gap.exchange_id, reason
                    ));
                    push_unique(covering);
                }
            }
            DeltaKind::Modified => {
                let l_missing = d.left_value.as_ref().is_none_or(|v| v.is_null());
                let r_missing = d.right_value.as_ref().is_none_or(|v| v.is_null());
                if l_missing && r_missing {
                    continue;
                }
                let null_involved = l_missing || r_missing;
                // Null side first (it selects its own side); when both
                // sides state values, consult each bundle side in turn.
                let sides: Vec<bool> = if null_involved {
                    vec![l_missing]
                } else {
                    vec![true, false]
                };
                for missing_left in sides {
                    let Some(gap) = resolve(&d.pointer, missing_left) else {
                        continue;
                    };
                    let Some((covering, reason)) =
                        limitation_covering(&gap, &sub, &gap.limitations)
                    else {
                        continue;
                    };
                    // Without a null side, only body gaps and structural
                    // sidecar gaps make the comparison undecidable:
                    // header values and boundary rows that both sides
                    // state stay comparable.
                    if !null_involved
                        && covering.kind != "body-unavailable"
                        && covering.kind != "no-bundle-equivalent"
                    {
                        continue;
                    }
                    d.delta_kind = DeltaKind::Unknown;
                    d.limitation = Some(format!(
                        "bundle {} exchange {}: {}",
                        gap.bundle_path, gap.exchange_id, reason
                    ));
                    push_unique(covering);
                    break;
                }
            }
            DeltaKind::Unknown => continue,
        }
    }
}

/// Observation order quality of one record boundary, if the record carries
/// v3 boundary evidence at all. Legacy records (`None`) keep the
/// historical positional comparison.
fn boundary_order(rec: &CaptureRecord, boundary: &str) -> Option<crate::models::HeaderOrder> {
    let boundaries = rec.evidence.boundaries.as_ref()?;
    let row = match boundary {
        "received-request" => &boundaries.received_request,
        "upstream-response" => &boundaries.upstream_response,
        _ => return None,
    };
    Some(row.order)
}

/// Sort one side's `header_evidence` array in place (by element bytes),
/// so positional comparison cannot claim an order the observation never
/// had.
fn sort_header_evidence(val: &mut serde_json::Value, side: &str) {
    if let Some(arr) = val
        .get_mut(side)
        .and_then(|s| s.get_mut("header_evidence"))
        .and_then(|h| h.as_array_mut())
    {
        arr.sort_by(|a, b| {
            serde_json::to_string(a)
                .unwrap_or_default()
                .cmp(&serde_json::to_string(b).unwrap_or_default())
        });
    }
}
/// Record-relative sub-pointers whose comparison is undecidable when the
/// missing side's body has no authorized bundle source.
const BODY_GAP_FIELDS: &[&str] = &[
    "raw_body_json",
    "known_params",
    "unknown_params",
    "body_preview",
    "bytes_len",
    "body_shape",
    "body_ref",
    "http_raw_body_ref",
    "timing_ref",
];

/// Recorder-sidecar fields with no bundle equivalent by contract
/// (`build_capture_record` always leaves them `None`): their absence on a
/// bundle side is structural, never field absence.
const NO_BUNDLE_EQUIVALENT: &[&str] = &["body_ref", "http_raw_body_ref", "timing_ref"];

/// Find the limitation covering an Added/Removed delta at `sub_ptr` when
/// the missing side comes from the bundle `gap`. Returns the covering
/// limitation plus the machine-readable reason. `None` means the delta
/// compares authorized evidence and stays as-is.
fn limitation_covering(
    gap: &BundleGap,
    sub_ptr: &str,
    lims: &[BundleLimitation],
) -> Option<(BundleLimitation, String)> {
    let mut parts = sub_ptr.split('/').filter(|s| !s.is_empty());
    let side = parts.next()?;
    // Record envelope: these recorder views have no bundle equivalent.
    if side == "provenance" || side == "ws" || side == "transport_flags" {
        let lim = BundleLimitation {
            bundle_path: gap.bundle_path.clone(),
            exchange_id: gap.exchange_id.clone(),
            kind: "no-bundle-equivalent".to_string(),
            detail: format!(
                "recorder field /{side} has no bundle equivalent; bundle records always leave it empty"
            ),
        };
        return Some((
            lim.clone(),
            format!("no bundle equivalent for /{side} (recorder view unavailable from bundle)"),
        ));
    }
    // Boundary subtrees: a bundle boundary gap leaves the comparison
    // undecidable. Modified state rows stay (both sides state something).
    if side == "evidence" {
        let rest = parts.next().unwrap_or("");
        if rest == "boundaries" {
            let covering = lims.iter().find(|l| {
                l.kind == "boundary-unavailable"
                    || l.kind == "forwarded-request-reconstructed"
                    || l.kind == "forwarded-request-http2-unavailable"
            })?;
            return Some((
                covering.clone(),
                format!("boundary evidence gap: {}", covering.detail),
            ));
        }
        return None;
    }
    if side != "request" && side != "response" {
        return None;
    }
    let field = parts.next().unwrap_or("");
    // Body-derived fields without an authorized body source: unknown, not
    // absent. Sidecar refs additionally never exist on bundle records.
    if BODY_GAP_FIELDS.contains(&field) {
        if NO_BUNDLE_EQUIVALENT.contains(&field) {
            let lim = BundleLimitation {
                bundle_path: gap.bundle_path.clone(),
                exchange_id: gap.exchange_id.clone(),
                kind: "no-bundle-equivalent".to_string(),
                detail: format!(
                    "recorder sidecar {side}/{field} has no bundle equivalent; bundles resolve bodies from artifacts, never sidecar paths"
                ),
            };
            return Some((
                lim.clone(),
                format!("recorder sidecar {side}/{field} unavailable from bundle"),
            ));
        }
        let covering = lims.iter().find(|l| l.is_body_gap(side))?;
        return Some((
            covering.clone(),
            format!("{side} body evidence unavailable: {}", covering.detail),
        ));
    }
    // Header projections: a null-by-omission or missing boundary
    // projection on the bundle side is redaction/unavailability, not
    // proof the peer sent (or did not send) the header.
    if field == "headers" || field == "header_evidence" {
        let header_boundary = if side == "request" {
            "received-request"
        } else {
            "upstream-response"
        };
        let covering = lims.iter().find(|l| {
            (l.kind == "boundary-unavailable" && l.detail.starts_with(header_boundary))
                || l.kind == "omission"
        })?;
        return Some((
            covering.clone(),
            format!("header evidence gap on {side}: {}", covering.detail),
        ));
    }
    None
}

impl DiffEngine {
    pub fn diff_archives<P: AsRef<Path>>(
        left_path: P,
        right_path: P,
        policy: &DiffPolicy,
    ) -> Result<DiffReport> {
        let left = CaptureArchive::open(&left_path)?;
        let right = CaptureArchive::open(&right_path)?;
        let left_path_s = left_path.as_ref().to_string_lossy().to_string();
        let right_path_s = right_path.as_ref().to_string_lossy().to_string();
        let ctx = BundleCtx::for_paths(&left_path_s, &right_path_s);

        let mut deltas = Vec::new();
        let max_len = left.records.len().max(right.records.len());

        for idx in 0..max_len {
            let left_rec = left.records.get(idx);
            let right_rec = right.records.get(idx);

            match (left_rec, right_rec) {
                (Some(l), Some(r)) => {
                    let mut rec_deltas =
                        Self::diff_records(l, r, policy, &format!("/exchange/{}", idx));
                    deltas.append(&mut rec_deltas);
                }
                (Some(l), None) => {
                    deltas.push(FieldDelta {
                        pointer: format!("/exchange/{}", idx),
                        delta_kind: DeltaKind::Removed,
                        left_value: serde_json::to_value(l).ok(),
                        right_value: None,
                        limitation: None,
                    });
                }
                (None, Some(r)) => {
                    deltas.push(FieldDelta {
                        pointer: format!("/exchange/{}", idx),
                        delta_kind: DeltaKind::Added,
                        left_value: None,
                        right_value: serde_json::to_value(r).ok(),
                        limitation: None,
                    });
                }
                (None, None) => {}
            }
        }

        let mut limitations = Vec::new();
        if ctx.involved() {
            // Positional pairing: pointer `/exchange/{idx}/...` resolves to
            // the idx-th record on the missing side.
            let resolve = |pointer: &str, missing_left: bool| -> Option<BundleGap> {
                let mut parts = pointer.split('/');
                let _empty = parts.next()?;
                let tag = parts.next()?;
                if tag != "exchange" {
                    return None;
                }
                let idx: usize = parts.next()?.parse().ok()?;
                // Whole-exchange presence: archive length difference,
                // not unavailable evidence. Keep the Added/Removed delta.
                parts.next()?;
                if missing_left {
                    if !ctx.left_is_bundle {
                        return None;
                    }
                    let rec = left.records.get(idx)?;
                    Some(ctx.gap(&ctx.left_path, &ctx.left_lim, &rec.exchange_id))
                } else {
                    if !ctx.right_is_bundle {
                        return None;
                    }
                    let rec = right.records.get(idx)?;
                    Some(ctx.gap(&ctx.right_path, &ctx.right_lim, &rec.exchange_id))
                }
            };
            apply_bundle_limitations(&mut deltas, &ctx, &resolve, &mut limitations);
        }

        Ok(DiffReport {
            policy_name: policy.name.clone(),
            left_path: left_path_s,
            right_path: right_path_s,
            deltas,
            semantic_report: None,
            limitations,
        })
    }

    pub fn diff_archives_semantic<P: AsRef<Path>>(
        left_path: P,
        right_path: P,
        policy: &DiffPolicy,
        match_mode: MatchMode,
    ) -> Result<DiffReport> {
        let left = CaptureArchive::open(&left_path)?;
        let right = CaptureArchive::open(&right_path)?;
        let mut report = Self::diff_records_semantic(&left, &right, policy, match_mode)?;
        report.left_path = left_path.as_ref().to_string_lossy().to_string();
        report.right_path = right_path.as_ref().to_string_lossy().to_string();
        Ok(report)
    }

    /// In-memory twin of [`Self::diff_archives_semantic`]: diff two already-
    /// opened archives. Callers pre-filter records (e.g. endpoint scoping)
    /// without round-tripping through temp files.
    pub fn diff_records_semantic(
        left: &CaptureArchive,
        right: &CaptureArchive,
        policy: &DiffPolicy,
        match_mode: MatchMode,
    ) -> Result<DiffReport> {
        let registry = ProviderRegistry::global();

        // Learn volatile body
        // paths from the union corpus of both archives before diffing, so
        // the corpus under diff is its own masking evidence. Records without
        // carvings contribute nothing; a corpus with none leaves the policy
        // exactly as passed in.
        let mut policy = policy.clone();
        Self::learn_archive_volatility(left, right, &mut policy);

        let matcher = BipartiteMatcher::default();
        let (mut pairs, unmatched_left, unmatched_right) =
            matcher.match_records(&left.records, &right.records, match_mode, registry);
        // Work 4: bundle inputs resolve bodies from artifacts, never
        // recorder sidecars. A bundle-sourced `None` on body_ref /
        // timing_ref / http_raw_body_ref is structural, not evidence that
        // the bytes were absent — so derived-surface suppression, which
        // reasons about recorder-view redundancy, must not run on
        // bundle-involved pairs. Capture-vs-capture behavior is unchanged.
        let ctx = BundleCtx::for_paths(&left.path, &right.path);
        let bundle_involved = ctx.involved();

        let mut deltas = Vec::new();
        let mut total_semantic_discrepancies = 0;

        for (pair_idx, pair) in pairs.iter_mut().enumerate() {
            let rollup =
                DimensionalRollup::compute(&pair.left_record, &pair.right_record, registry);
            if rollup.has_semantic_differences {
                total_semantic_discrepancies += 1;
            }
            pair.dimensional_rollup = Some(rollup);

            let prefix = format!("/matched_pair/{}", pair_idx);
            let mut pair_deltas =
                Self::diff_records(&pair.left_record, &pair.right_record, &policy, &prefix);
            // Gap #2 (live validation): a record-level field that is a pure
            // function of the body bytes (body_ref/timing_ref digests,
            // body_preview, bytes_len, body_shape digests, unknown_params
            // projections of body fields) is redundant evidence when the
            // raw_body_json surface is present and its body deltas are all
            // masked as learned-volatile — its delta is then churn noise.
            // Skipped for bundle-involved pairs (see above): a
            // bundle-sourced `None` recorder-view field is not evidence.
            if !bundle_involved {
                Self::suppress_derived_surface_noise(
                    &mut pair_deltas,
                    &pair.left_record,
                    &pair.right_record,
                    &prefix,
                    &policy,
                );
            }
            deltas.append(&mut pair_deltas);
        }

        for (idx, ul) in unmatched_left.iter().enumerate() {
            deltas.push(FieldDelta {
                pointer: format!("/unmatched_left/{}", idx),
                delta_kind: DeltaKind::Removed,
                left_value: serde_json::to_value(&ul.record).ok(),
                right_value: None,
                limitation: None,
            });
        }

        for (idx, ur) in unmatched_right.iter().enumerate() {
            deltas.push(FieldDelta {
                pointer: format!("/unmatched_right/{}", idx),
                delta_kind: DeltaKind::Added,
                left_value: None,
                right_value: serde_json::to_value(&ur.record).ok(),
                limitation: None,
            });
        }

        let total_left_records = left.records.len();
        let total_right_records = right.records.len();
        let total_matched = pairs.len();

        let mut limitations = Vec::new();
        if bundle_involved {
            // Semantic pairing: pointer `/matched_pair/{idx}/...` resolves
            // to the idx-th matched pair's record on the missing side.
            let resolve = |pointer: &str, missing_left: bool| -> Option<BundleGap> {
                let mut parts = pointer.split('/');
                let _empty = parts.next()?;
                let tag = parts.next()?;
                if tag != "matched_pair" {
                    return None;
                }
                let idx: usize = parts.next()?.parse().ok()?;
                // Pair-level presence only: deeper pointers resolve to a
                // paired record below.
                parts.next()?;
                let pair = pairs.get(idx)?;
                if missing_left {
                    if !ctx.left_is_bundle {
                        return None;
                    }
                    Some(ctx.gap(&ctx.left_path, &ctx.left_lim, &pair.left_record.exchange_id))
                } else {
                    if !ctx.right_is_bundle {
                        return None;
                    }
                    Some(ctx.gap(
                        &ctx.right_path,
                        &ctx.right_lim,
                        &pair.right_record.exchange_id,
                    ))
                }
            };
            apply_bundle_limitations(&mut deltas, &ctx, &resolve, &mut limitations);
        }

        let semantic_report = super::SemanticDiffReport {
            match_mode,
            matched_pairs: pairs,
            unmatched_left,
            unmatched_right,
            total_left_records,
            total_right_records,
            total_matched,
            total_semantic_discrepancies,
        };

        Ok(DiffReport {
            policy_name: policy.name.clone(),
            left_path: left.path.clone(),
            right_path: right.path.clone(),
            deltas,
            semantic_report: Some(semantic_report),
            limitations,
        })
    }

    /// Learn volatile body paths from the union corpus of two capture
    /// archives and extend `policy` in place.
    ///
    /// Grouping follows the volatility view's comparable-exchange contract
    /// (src/views/volatility.rs): carvings are grouped by
    /// `(identity, target_host, path)` (`comparable_identity`: channel, else
    /// wire harness), taken from the request side of each exchange; requests
    /// and responses form separate groups. Archives share a group only when
    /// identity matches, so a spoofing third-party harness does not merge
    /// with the first party it mimics. Only true churn (a distinct fingerprint
    /// on every observation, ≥ `MIN_VOLATILITY_GROUP_OBSERVATIONS`) masks a
    /// path. Records without carvings contribute nothing.
    pub fn learn_archive_volatility(
        left: &CaptureArchive,
        right: &CaptureArchive,
        policy: &mut DiffPolicy,
    ) {
        // (identity, target_host, path) -> (request carvings, response carvings)
        let mut groups: VolatilityGroups<'_> = BTreeMap::new();
        for rec in left.records.iter().chain(right.records.iter()) {
            let key = (
                comparable_identity(rec),
                rec.request.target_host.clone(),
                rec.request.path.clone(),
            );
            let entry = groups.entry(key).or_default();
            if let Some(carving) = rec.request.carving.as_ref() {
                entry.0.push(carving);
            }
            if let Some(carving) = rec.response.carving.as_ref() {
                entry.1.push(carving);
            }
        }

        for (requests, responses) in groups.into_values() {
            for group in [requests, responses] {
                if group.len() < MIN_VOLATILITY_GROUP_OBSERVATIONS {
                    continue;
                }
                let view = crate::views::volatility::analyze(group);
                crate::views::volatility::apply_to_policy(&view, policy);
            }
        }
    }

    /// Drop churn-noise deltas on record fields that are pure functions of
    /// the body bytes, for one matched pair (gap #2, live validation).
    ///
    /// When a pair side's `raw_body_json` surface is present on both records
    /// and every body delta under it was masked as learned-volatile (or the
    /// bodies are identical), any delta on a body-derived record field is
    /// redundant: the digest/preview/len/shape all re-express the same
    /// churning bytes. Suppressing them keeps the diff surface to the
    /// primary body tree plus genuinely independent record fields.
    ///
    /// Safety invariant (non-negotiable): suppression is gated on
    /// `raw_body_json` being present on BOTH records of the pair side. When
    /// the body surface is absent (legacy carving-less records, non-JSON
    /// bodies), `body_ref`/`body_preview`/`bytes_len`/`body_shape` are the
    /// ONLY body evidence and must keep surfacing — never mask the only
    /// witness. A side with a real (unmasked) body delta likewise keeps all
    /// its derived fields.
    ///
    /// `unknown_params` keys map 1:1 to unrecognized body root fields
    /// (see `views::legacy::derive_unknown_params`), so each key's delta is
    /// suppressed only when its corresponding body path was itself learned
    /// volatile — the per-key mapping, not a blanket drop.
    ///
    /// Pair-relative by design: a static policy mask cannot express "the
    /// body surface exists here and is fully masked" without over-masking
    /// the only-witness case, and the condition differs per pair.
    pub fn suppress_derived_surface_noise(
        deltas: &mut Vec<FieldDelta>,
        left: &CaptureRecord,
        right: &CaptureRecord,
        prefix: &str,
        policy: &DiffPolicy,
    ) {
        for side in ["request", "response"] {
            let (l_body, r_body) = match side {
                "request" => (&left.request.raw_body_json, &right.request.raw_body_json),
                _ => (&left.response.raw_body_json, &right.response.raw_body_json),
            };
            // Only-witness safety: if either record lacks the body surface,
            // derived fields are the only body evidence — never suppress.
            if l_body.is_none() || r_body.is_none() {
                continue;
            }

            // Body deltas all masked (or bodies identical)?
            let body_ptr = format!("{prefix}/{side}/raw_body_json");
            let body_prefix = format!("{body_ptr}/");
            let body_delta_exists = deltas
                .iter()
                .any(|d| d.pointer == body_ptr || d.pointer.starts_with(&body_prefix));
            if body_delta_exists {
                continue; // real drift: derived fields keep surfacing too
            }

            // Derived surfaces are pure functions of the body bytes.
            let derived_prefixes: Vec<String> = [
                "body_ref",
                "timing_ref",
                "body_preview",
                "bytes_len",
                "body_shape",
            ]
            .iter()
            .map(|f| format!("{prefix}/{side}/{f}"))
            .collect();
            deltas.retain(|d| {
                !derived_prefixes
                    .iter()
                    .any(|p| d.pointer == *p || d.pointer.starts_with(&format!("{p}/")))
            });

            // unknown_params per-key: key -> body root path mapping.
            let unk_prefix = format!("{prefix}/{side}/unknown_params");
            let body_volatile_prefix = format!("/{side}/raw_body_json/");
            let learned_volatile: Vec<&String> = policy
                .volatile_pointers
                .iter()
                .filter(|p| p.starts_with(&body_volatile_prefix))
                .collect();
            deltas.retain(|d| {
                if !d.pointer.starts_with(&format!("{unk_prefix}/")) {
                    return true;
                }
                let key_path = &d.pointer[unk_prefix.len() + 1..];
                let body_path = format!("/{side}/raw_body_json/{key_path}");
                !learned_volatile
                    .iter()
                    .any(|vp| body_path == **vp || body_path.starts_with(&format!("{vp}/")))
            });
        }
    }

    /// Pair carving corpora for corpus-level correspondence aggregation
    /// (plan T1). Equivalent to [`Self::pair_corpora_with_mode`] in
    /// [`PairMode::Group`] — the historical behavior, kept for callers that
    /// do not opt into cross-dialect pairing.
    pub fn pair_corpora(
        left: &CaptureArchive,
        right: &CaptureArchive,
    ) -> (Vec<(Carving, Carving)>, CorpusPairingStats) {
        Self::pair_corpora_with_mode(left, right, PairMode::Group)
    }

    /// Pair carving corpora for corpus-level correspondence aggregation
    /// (plan T1). Pairing is caller-supplied semantics selected by `mode`:
    ///
    /// * [`PairMode::Group`]: both archives' exchanges are grouped by
    ///   `(harness, target_host, path)` from the request side — the same
    ///   comparable-exchange contract as [`Self::learn_archive_volatility`].
    ///   Within a group, request carvings pair positionally (`left[i]` vs
    ///   `right[i]`) and response carvings pair positionally the same way —
    ///   each exchange contributes up to two carving pairs. Records without
    ///   carvings (legacy snoop.v1, non-JSON bodies) contribute nothing.
    ///   Mismatched group lengths pair up to `min(len)`; the remainder is
    ///   reported as unpaired. Group iteration is BTree-ordered and pairing
    ///   preserves archive order, so the pair sequence — and therefore the
    ///   aggregate report — is deterministic.
    ///
    /// * [`PairMode::SharedBlob`]: cross-dialect scenario-linking. Each
    ///   side's request carvings are matched against the other side's
    ///   request carvings (responses likewise against responses) by shared
    ///   `TextBlob` digests — the carving-level, hint-free evidence that
    ///   `views::correspondence` itself consumes. Weight is the summed
    ///   length of distinct shared blob digests; a pair needs weight > 0.
    ///   Matching is greedy one-to-one by (weight desc, left index asc,
    ///   right index asc) — deterministic on identical inputs. Carvings
    ///   with no shared blobs cannot pair.
    ///
    /// * [`PairMode::Positional`]: flatten each side's carvings in archive
    ///   order and zip requests-with-requests / responses-with-responses up
    ///   to the shorter side.
    pub fn pair_corpora_with_mode(
        left: &CaptureArchive,
        right: &CaptureArchive,
        mode: PairMode,
    ) -> (Vec<(Carving, Carving)>, CorpusPairingStats) {
        match mode {
            PairMode::Group => Self::pair_group_mode(left, right),
            PairMode::SharedBlob => Self::pair_shared_blob_mode(left, right),
            PairMode::Positional => Self::pair_positional_mode(left, right),
        }
    }

    fn pair_group_mode(
        left: &CaptureArchive,
        right: &CaptureArchive,
    ) -> (Vec<(Carving, Carving)>, CorpusPairingStats) {
        // (harness, target_host, path) -> (left, right), each side holding
        // (request carvings, response carvings) in archive order.
        type Side<'a> = (Vec<&'a Carving>, Vec<&'a Carving>);
        let mut groups: BTreeMap<(String, String, String), (Side<'_>, Side<'_>)> = BTreeMap::new();
        let mut left_keys: std::collections::BTreeSet<(String, String, String)> =
            std::collections::BTreeSet::new();
        let mut right_keys: std::collections::BTreeSet<(String, String, String)> =
            std::collections::BTreeSet::new();

        for rec in left.records.iter() {
            let key = (
                rec.request.harness.clone(),
                rec.request.target_host.clone(),
                rec.request.path.clone(),
            );
            let (left_side, _) = groups.entry(key.clone()).or_default();
            let mut has_carving = false;
            if let Some(c) = rec.request.carving.as_ref() {
                left_side.0.push(c);
                has_carving = true;
            }
            if let Some(c) = rec.response.carving.as_ref() {
                left_side.1.push(c);
                has_carving = true;
            }
            if has_carving {
                left_keys.insert(key);
            }
        }
        for rec in right.records.iter() {
            let key = (
                rec.request.harness.clone(),
                rec.request.target_host.clone(),
                rec.request.path.clone(),
            );
            let (_, right_side) = groups.entry(key.clone()).or_default();
            let mut has_carving = false;
            if let Some(c) = rec.request.carving.as_ref() {
                right_side.0.push(c);
                has_carving = true;
            }
            if let Some(c) = rec.response.carving.as_ref() {
                right_side.1.push(c);
                has_carving = true;
            }
            if has_carving {
                right_keys.insert(key);
            }
        }

        let groups_count = groups.len();
        let shared_groups = left_keys.intersection(&right_keys).count();
        let mut pairs: Vec<(Carving, Carving)> = Vec::new();
        let mut unpaired_left = 0usize;
        let mut unpaired_right = 0usize;
        for ((left_req, left_resp), (right_req, right_resp)) in groups.into_values() {
            unpaired_left += left_req.len().saturating_sub(right_req.len())
                + left_resp.len().saturating_sub(right_resp.len());
            unpaired_right += right_req.len().saturating_sub(left_req.len())
                + right_resp.len().saturating_sub(left_resp.len());
            for (l, r) in left_req.iter().zip(right_req.iter()) {
                pairs.push(((*l).clone(), (*r).clone()));
            }
            for (l, r) in left_resp.iter().zip(right_resp.iter()) {
                pairs.push(((*l).clone(), (*r).clone()));
            }
        }

        let stats = CorpusPairingStats {
            groups: groups_count,
            pairs_formed: pairs.len(),
            unpaired_left,
            unpaired_right,
            shared_groups,
            mode: PairMode::Group,
        };
        (pairs, stats)
    }

    fn pair_positional_mode(
        left: &CaptureArchive,
        right: &CaptureArchive,
    ) -> (Vec<(Carving, Carving)>, CorpusPairingStats) {
        let (left_req, left_resp) = flatten_sides(left);
        let (right_req, right_resp) = flatten_sides(right);
        let (pairs, unpaired_left, unpaired_right) = zip_sides(
            left_req.iter().copied(),
            right_req.iter().copied(),
            left_resp.iter().copied(),
            right_resp.iter().copied(),
        );
        let stats = CorpusPairingStats {
            groups: exchange_shapes(left).union(&exchange_shapes(right)).count(),
            pairs_formed: pairs.len(),
            unpaired_left,
            unpaired_right,
            shared_groups: exchange_shapes(left)
                .intersection(&exchange_shapes(right))
                .count(),
            mode: PairMode::Positional,
        };
        (pairs, stats)
    }

    fn pair_shared_blob_mode(
        left: &CaptureArchive,
        right: &CaptureArchive,
    ) -> (Vec<(Carving, Carving)>, CorpusPairingStats) {
        let (left_req, left_resp) = flatten_sides(left);
        let (right_req, right_resp) = flatten_sides(right);

        let (pairs, unpaired_left, unpaired_right) =
            greedy_shared_blob(left_req, right_req, left_resp, right_resp);

        let stats = CorpusPairingStats {
            groups: exchange_shapes(left).union(&exchange_shapes(right)).count(),
            pairs_formed: pairs.len(),
            unpaired_left,
            unpaired_right,
            shared_groups: exchange_shapes(left)
                .intersection(&exchange_shapes(right))
                .count(),
            mode: PairMode::SharedBlob,
        };
        (pairs, stats)
    }

    pub fn diff_records(
        left: &CaptureRecord,
        right: &CaptureRecord,
        policy: &DiffPolicy,
        prefix: &str,
    ) -> Vec<FieldDelta> {
        let mut l_val = serde_json::to_value(left).unwrap_or(serde_json::Value::Null);
        let mut r_val = serde_json::to_value(right).unwrap_or(serde_json::Value::Null);
        // ADR 0009 layering: carvings are derived, regenerable views of the
        // body bytes — their trees re-express `raw_body_json` (or opaque
        // digests for non-JSON bodies). Diffing them duplicates the primary
        // body diff and re-surfaces learned-masked churn under carving-
        // internal pointers, so record diffs compare primary data only.
        // Records without carvings are byte-identical before and after.
        for val in [&mut l_val, &mut r_val] {
            for side in ["request", "response"] {
                if let Some(obj) = val.get_mut(side).and_then(|s| s.as_object_mut()) {
                    obj.remove("carving");
                }
            }
        }
        // Work 4: header comparisons use boundary projections with their
        // order quality. A `header_evidence` array from a non-wire-order
        // observation (e.g. `library-map-order` upstream headers) must not
        // be compared positionally: that would claim a wire order the
        // observation never had. Sort both sides order-insensitively
        // instead; genuine set differences still surface as deltas.
        // Legacy records without boundary evidence keep the historical
        // positional comparison (unless `strict_header_evidence_order`).
        if !policy.strict_header_evidence_order {
            for (side, boundary) in [
                ("request", "received-request"),
                ("response", "upstream-response"),
            ] {
                use crate::models::HeaderOrder::WireOrder;
                let lq = boundary_order(left, boundary);
                let rq = boundary_order(right, boundary);
                let non_wire = matches!(lq, Some(o) if o != WireOrder)
                    || matches!(rq, Some(o) if o != WireOrder);
                if non_wire {
                    sort_header_evidence(&mut l_val, side);
                    sort_header_evidence(&mut r_val, side);
                }
            }
        }
        let mut deltas = Vec::new();
        Self::compare_values(&l_val, &r_val, prefix, policy, &mut deltas);
        deltas
    }

    pub fn compare_values(
        left: &serde_json::Value,
        right: &serde_json::Value,
        pointer: &str,
        policy: &DiffPolicy,
        deltas: &mut Vec<FieldDelta>,
    ) {
        let sub_ptr = if pointer.contains("/exchange/") || pointer.contains("/matched_pair/") {
            let parts: Vec<&str> = pointer.splitn(4, '/').collect();
            if parts.len() >= 4 {
                format!("/{}", parts[3..].join("/"))
            } else {
                pointer.to_string()
            }
        } else {
            pointer.to_string()
        };

        if policy.ignore_volatile_fields && policy.volatile_pointers.contains(&sub_ptr) {
            return;
        }

        match (left, right) {
            (serde_json::Value::Object(l_map), serde_json::Value::Object(r_map)) => {
                let is_headers_obj = policy.normalize_header_case
                    && (sub_ptr == "/request/headers" || sub_ptr == "/response/headers");

                let (norm_l, norm_r);
                let (l_ref, r_ref) = if is_headers_obj {
                    norm_l = l_map
                        .iter()
                        .map(|(k, v)| (k.to_lowercase(), v.clone()))
                        .collect::<serde_json::Map<String, serde_json::Value>>();
                    norm_r = r_map
                        .iter()
                        .map(|(k, v)| (k.to_lowercase(), v.clone()))
                        .collect::<serde_json::Map<String, serde_json::Value>>();
                    (&norm_l, &norm_r)
                } else {
                    (l_map, r_map)
                };

                let mut all_keys: HashSet<String> =
                    l_ref.keys().chain(r_ref.keys()).cloned().collect();
                let mut sorted_keys: Vec<String> = all_keys.drain().collect();
                sorted_keys.sort();

                for key in sorted_keys {
                    let next_ptr = if pointer.is_empty() {
                        format!("/{}", key)
                    } else {
                        format!("{}/{}", pointer, key)
                    };

                    match (l_ref.get(&key), r_ref.get(&key)) {
                        (Some(l_val), Some(r_val)) => {
                            Self::compare_values(l_val, r_val, &next_ptr, policy, deltas);
                        }
                        (Some(l_val), None) => {
                            let next_sub_ptr = if next_ptr.contains("/exchange/")
                                || next_ptr.contains("/matched_pair/")
                            {
                                let parts: Vec<&str> = next_ptr.splitn(4, '/').collect();
                                if parts.len() >= 4 {
                                    format!("/{}", parts[3..].join("/"))
                                } else {
                                    next_ptr.clone()
                                }
                            } else {
                                next_ptr.clone()
                            };
                            if !(policy.ignore_volatile_fields
                                && policy.volatile_pointers.contains(&next_sub_ptr))
                            {
                                deltas.push(FieldDelta {
                                    pointer: next_ptr,
                                    delta_kind: DeltaKind::Removed,
                                    left_value: Some(l_val.clone()),
                                    right_value: None,
                                    limitation: None,
                                });
                            }
                        }
                        (None, Some(r_val)) => {
                            let next_sub_ptr = if next_ptr.contains("/exchange/")
                                || next_ptr.contains("/matched_pair/")
                            {
                                let parts: Vec<&str> = next_ptr.splitn(4, '/').collect();
                                if parts.len() >= 4 {
                                    format!("/{}", parts[3..].join("/"))
                                } else {
                                    next_ptr.clone()
                                }
                            } else {
                                next_ptr.clone()
                            };
                            if !(policy.ignore_volatile_fields
                                && policy.volatile_pointers.contains(&next_sub_ptr))
                            {
                                deltas.push(FieldDelta {
                                    pointer: next_ptr,
                                    delta_kind: DeltaKind::Added,
                                    left_value: None,
                                    right_value: Some(r_val.clone()),
                                    limitation: None,
                                });
                            }
                        }
                        (None, None) => {}
                    }
                }
            }
            (serde_json::Value::Array(l_arr), serde_json::Value::Array(r_arr)) => {
                let max_len = l_arr.len().max(r_arr.len());
                for i in 0..max_len {
                    let next_ptr = format!("{}/{}", pointer, i);
                    match (l_arr.get(i), r_arr.get(i)) {
                        (Some(l_val), Some(r_val)) => {
                            Self::compare_values(l_val, r_val, &next_ptr, policy, deltas);
                        }
                        (Some(l_val), None) => {
                            deltas.push(FieldDelta {
                                pointer: next_ptr,
                                delta_kind: DeltaKind::Removed,
                                left_value: Some(l_val.clone()),
                                right_value: None,
                                limitation: None,
                            });
                        }
                        (None, Some(r_val)) => {
                            deltas.push(FieldDelta {
                                pointer: next_ptr,
                                delta_kind: DeltaKind::Added,
                                left_value: None,
                                right_value: Some(r_val.clone()),
                                limitation: None,
                            });
                        }
                        (None, None) => {}
                    }
                }
            }
            (l_prim, r_prim) => {
                if l_prim != r_prim {
                    if policy.normalize_list_tokens {
                        if let (Some(l_str), Some(r_str)) = (l_prim.as_str(), r_prim.as_str()) {
                            if is_comma_separated_equal(l_str, r_str) {
                                return;
                            }
                        }
                    }
                    deltas.push(FieldDelta {
                        pointer: pointer.to_string(),
                        delta_kind: DeltaKind::Modified,
                        left_value: Some(l_prim.clone()),
                        right_value: Some(r_prim.clone()),
                        limitation: None,
                    });
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pairing helpers (PairMode::SharedBlob / Positional)
// ---------------------------------------------------------------------------

/// The set of `(harness, target_host, path)` exchange-shape keys present in
/// an archive (any carving on either side).
fn exchange_shapes(
    archive: &CaptureArchive,
) -> std::collections::BTreeSet<(String, String, String)> {
    let mut keys = std::collections::BTreeSet::new();
    for rec in archive.records.iter() {
        if rec.request.carving.is_some() || rec.response.carving.is_some() {
            keys.insert((
                rec.request.harness.clone(),
                rec.request.target_host.clone(),
                rec.request.path.clone(),
            ));
        }
    }
    keys
}

/// Flatten an archive into (request carvings, response carvings) in archive
/// order. Records without a carving contribute nothing to their side.
fn flatten_sides(archive: &CaptureArchive) -> (Vec<&Carving>, Vec<&Carving>) {
    let mut reqs = Vec::new();
    let mut resps = Vec::new();
    for rec in archive.records.iter() {
        if let Some(c) = rec.request.carving.as_ref() {
            reqs.push(c);
        }
        if let Some(c) = rec.response.carving.as_ref() {
            resps.push(c);
        }
    }
    (reqs, resps)
}

/// Zip two sides' carving lists pairwise (requests, then responses) up to
/// the shorter side of each kind, returning pairs plus unpaired counts.
fn zip_sides<'a>(
    left_req: impl IntoIterator<Item = &'a Carving>,
    right_req: impl IntoIterator<Item = &'a Carving>,
    left_resp: impl IntoIterator<Item = &'a Carving>,
    right_resp: impl IntoIterator<Item = &'a Carving>,
) -> (Vec<(Carving, Carving)>, usize, usize) {
    let left_req: Vec<&Carving> = left_req.into_iter().collect();
    let right_req: Vec<&Carving> = right_req.into_iter().collect();
    let left_resp: Vec<&Carving> = left_resp.into_iter().collect();
    let right_resp: Vec<&Carving> = right_resp.into_iter().collect();

    let mut pairs = Vec::new();
    for (l, r) in left_req.iter().zip(right_req.iter()) {
        pairs.push(((*l).clone(), (*r).clone()));
    }
    for (l, r) in left_resp.iter().zip(right_resp.iter()) {
        pairs.push(((*l).clone(), (*r).clone()));
    }
    let unpaired_left = left_req.len().saturating_sub(right_req.len())
        + left_resp.len().saturating_sub(right_resp.len());
    let unpaired_right = right_req.len().saturating_sub(left_req.len())
        + right_resp.len().saturating_sub(left_resp.len());
    (pairs, unpaired_left, unpaired_right)
}

/// Greedy one-to-one matching of left/right carvings by shared blob digest
/// weight. Requests pair only with requests, responses only with responses.
/// Deterministic: candidates are tried in (weight desc, left index asc,
/// right index asc) order; each carving is used at most once.
fn greedy_shared_blob<'a>(
    left_req: Vec<&'a Carving>,
    right_req: Vec<&'a Carving>,
    left_resp: Vec<&'a Carving>,
    right_resp: Vec<&'a Carving>,
) -> (Vec<(Carving, Carving)>, usize, usize) {
    let mut pairs: Vec<(Carving, Carving)> = Vec::new();
    let mut used_left = 0usize;
    let mut used_right = 0usize;

    for (lefts, rights) in [
        (left_req.as_slice(), right_req.as_slice()),
        (left_resp.as_slice(), right_resp.as_slice()),
    ] {
        let mut candidates: Vec<(usize, usize, usize)> = Vec::new();
        for (li, l) in lefts.iter().enumerate() {
            let blobs = blob_digests(l);
            if blobs.is_empty() {
                continue;
            }
            for (ri, r) in rights.iter().enumerate() {
                let weight = shared_blob_weight(&blobs, r);
                if weight > 0 {
                    candidates.push((weight, li, ri));
                }
            }
        }
        // Deterministic: weight desc, then left index asc, then right index asc.
        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        let mut left_used = vec![false; lefts.len()];
        let mut right_used = vec![false; rights.len()];
        for (_, li, ri) in candidates {
            if left_used[li] || right_used[ri] {
                continue;
            }
            left_used[li] = true;
            right_used[ri] = true;
            pairs.push(((*lefts[li]).clone(), (*rights[ri]).clone()));
        }
        used_left += left_used.iter().filter(|b| **b).count();
        used_right += right_used.iter().filter(|b| **b).count();
    }

    let total_left = left_req.len() + left_resp.len();
    let total_right = right_req.len() + right_resp.len();
    (pairs, total_left - used_left, total_right - used_right)
}

/// All `TextBlob` digest sha256s reachable in a carving's segment tree.
fn blob_digests(carving: &Carving) -> std::collections::BTreeSet<String> {
    fn walk(seg: &crate::carver::Segment, out: &mut std::collections::BTreeSet<String>) {
        if let crate::carver::SegmentKind::TextBlob { digest } = &seg.kind {
            out.insert(digest.sha256.clone());
        }
        for c in &seg.children {
            walk(c, out);
        }
    }
    let mut out = std::collections::BTreeSet::new();
    walk(&carving.root, &mut out);
    out
}

/// Sum of `len` over distinct blob digests shared by `left_blobs` and the
/// right carving's blobs.
fn shared_blob_weight(left_blobs: &std::collections::BTreeSet<String>, right: &Carving) -> usize {
    let mut weight = 0usize;
    let mut seen = std::collections::BTreeSet::new();
    fn walk(
        seg: &crate::carver::Segment,
        left_blobs: &std::collections::BTreeSet<String>,
        seen: &mut std::collections::BTreeSet<String>,
        weight: &mut usize,
    ) {
        if let crate::carver::SegmentKind::TextBlob { digest } = &seg.kind {
            if seen.insert(digest.sha256.clone()) && left_blobs.contains(&digest.sha256) {
                *weight += digest.len;
            }
        }
        for c in &seg.children {
            walk(c, left_blobs, seen, weight);
        }
    }
    walk(&right.root, left_blobs, &mut seen, &mut weight);
    weight
}
