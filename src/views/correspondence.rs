//! Correspondence view: cross-dialect axis learning from paired carvings.
//!
//! When the same scenario is captured against two dialects, fields carrying
//! the same value or digest at different paths *self-align*. Evidence is
//! value/digest coincidence with two-sided uniqueness; `providers/*.json`
//! may seed or sanity-check the result but is never required (ADR 0009).
//!
//! v1 scope: leaf-level axes from one carving pair. Corpus-level aggregation
//! (evidence counts across many pairs) composes on top of this — see
//! [`aggregate`]. Pairing is the caller's concern and lives outside this view
//! (in `semantic_diff::engine`): [`crate::semantic_diff::engine::DiffEngine::
//! pair_corpora_with_mode`] offers `group` (same harness/host/path), `shared-blob`
//! (cross-dialect scenario-linking by identical digested text blobs — the former
//! "automatic scenario-linking" refinement, now implemented), and `positional`
//! (archive-order zip) modes.

use crate::carver::{Carving, Segment, SegmentKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const CORRESPONDENCE_VIEW_VERSION: &str = "views.correspondence.v1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "evidence")]
pub enum AxisEvidence {
    /// Both paths carry an identical digested text blob.
    EqualBlobDigest { sha256: String },
    /// Both paths carry an identical inline string.
    EqualString { value: String },
    /// Both paths carry an identical inline number.
    EqualNumber { value: serde_json::Number },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AxisCandidate {
    pub left_path: String,
    pub right_path: String,
    pub evidence: AxisEvidence,
    /// Heuristic strength in [0, 1]: blob digests strongest, short strings
    /// and small numbers weakest.
    pub confidence: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrespondenceView {
    pub view_version: String,
    pub axes: Vec<AxisCandidate>,
}

/// Learn axis candidates from one scenario-paired carving pair.
///
/// Rules: a fingerprint contributes an axis only when it occurs at exactly
/// one path on each side (two-sided uniqueness kills ambiguity), and the
/// paths differ (identity matches are trivial). Booleans and nulls are never
/// evidence — their value space is too small to mean anything.
pub fn correspond(left: &Carving, right: &Carving) -> CorrespondenceView {
    let left_index = index_leaves(left);
    let right_index = index_leaves(right);

    let mut axes = Vec::new();
    for (fingerprint, left_paths) in &left_index {
        let [left_path] = left_paths.as_slice() else {
            continue; // ambiguous on the left
        };
        let Some(right_paths) = right_index.get(fingerprint) else {
            continue;
        };
        let [right_path] = right_paths.as_slice() else {
            continue; // ambiguous on the right
        };
        if left_path == right_path {
            continue; // identity: not drift
        }
        axes.push(AxisCandidate {
            left_path: left_path.clone(),
            right_path: right_path.clone(),
            confidence: fingerprint.confidence(),
            evidence: fingerprint.to_evidence(),
        });
    }

    axes.sort_by(|a, b| (&a.left_path, &a.right_path).cmp(&(&b.left_path, &b.right_path)));
    CorrespondenceView {
        view_version: CORRESPONDENCE_VIEW_VERSION.to_string(),
        axes,
    }
}

/// One carving pair plus the bundle provenance of each side (Work 4).
/// Source labels name the input (`bundle:<bundle_path>:<exchange_id>`) so
/// aggregated results stay reproducible from the bundles alone. The
/// carvings themselves come from the bundle bridge's authorized views
/// (recomputed over artifact bytes, never recorder sidecars); the labels
/// record where each side came from without changing the v1 comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourcedView {
    /// provenance of the left carving, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_source: Option<String>,
    /// provenance of the right carving, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_source: Option<String>,
    pub view: CorrespondenceView,
}

/// [`correspond`] with explicit per-side provenance labels. `None` labels
/// keep the historical unlabeled behavior.
pub fn correspond_with_sources(
    left: &Carving,
    right: &Carving,
    left_source: Option<String>,
    right_source: Option<String>,
) -> SourcedView {
    SourcedView {
        left_source,
        right_source,
        view: correspond(left, right),
    }
}

// ---------------------------------------------------------------------------
// Corpus-level aggregation (views.correspondence.v2)
// ---------------------------------------------------------------------------

pub const CORRESPONDENCE_REPORT_VERSION: &str = "views.correspondence.v2";

/// Evidence-kind tally for one aggregated axis. All three fields count the
/// occurrences across the pairs that contained the axis; a BTreeMap is
/// deliberately avoided so the serialized shape is a fixed struct.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct EvidenceCounts {
    /// Pairs whose evidence was an identical digested text blob.
    pub blobs: u64,
    /// Pairs whose evidence was an identical inline string.
    pub strings: u64,
    /// Pairs whose evidence was an identical inline number.
    pub numbers: u64,
}

impl EvidenceCounts {
    fn tally(&mut self, evidence: &AxisEvidence) {
        match evidence {
            AxisEvidence::EqualBlobDigest { .. } => self.blobs += 1,
            AxisEvidence::EqualString { .. } => self.strings += 1,
            AxisEvidence::EqualNumber { .. } => self.numbers += 1,
        }
    }

    /// Total evidence occurrences across all pairs containing the axis.
    pub fn total(&self) -> u64 {
        self.blobs + self.strings + self.numbers
    }
}

/// One recurring axis across a corpus of pairs: the same `(left_path,
/// right_path)` alignment observed in `pairs_seen` of the pairs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AggregatedAxis {
    pub left_path: String,
    pub right_path: String,
    /// Number of pairs that contained this exact axis.
    pub pairs_seen: usize,
    /// Fraction of pairs containing the axis (`pairs_seen / pairs_total`).
    pub support: f64,
    /// Evidence-kind tally across the containing pairs.
    pub evidence: EvidenceCounts,
    /// Lowest per-pair confidence across occurrences.
    pub min_confidence: f64,
    /// Mean per-pair confidence across occurrences.
    pub mean_confidence: f64,
    /// True when `pairs_seen >= min_support` — recurrence is evidence; a
    /// singleton axis is one lucky alignment and ranks below every supported
    /// axis regardless of confidence.
    pub supported: bool,
}

/// A path whose alignment disagrees across the corpus. One `left_path`
/// mapped to two or more distinct `right_path`s (or vice versa) is flagged
/// as a conflict — never averaged or silently merged: the two alignments are
/// mutually exclusive hypotheses about the dialect pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathConflict {
    /// Which side owns the ambiguous path: "left" or "right".
    pub side: String,
    /// The ambiguous path itself.
    pub path: String,
    /// Distinct partner paths it aligned with across the corpus (≥ 2).
    pub partners: Vec<String>,
}

/// Aggregated corpus view: recurring axes ranked by support, plus flagged
/// path conflicts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrespondenceReport {
    pub view_version: String,
    /// Number of carving pairs aggregated over.
    pub pairs_total: usize,
    /// Minimum number of pairs an axis must appear in to rank as supported.
    pub min_support: usize,
    pub axes: Vec<AggregatedAxis>,
    /// Conflicting alignments, never merged.
    pub conflicts: Vec<PathConflict>,
    /// Shared left input across all aggregated pairs, if every pair named
    /// the same one (Work 4: `bundle:<path>:<exchange_id>` per pair).
    /// `None` for mixed inputs or unlabeled pairs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_source: Option<String>,
    /// Shared right input, same rule as `left_source`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_source: Option<String>,
}

/// Aggregate many single-pair correspondence views into one corpus report.
///
/// Rules:
/// * Axes are keyed by exact `(left_path, right_path)`; each occurrence
///   accumulates `pairs_seen`, evidence-kind tallies, and confidence stats.
/// * Ranking: `pairs_seen` descending, then `mean_confidence` descending,
///   then path order — a total order, so serialization is stable.
/// * A `left_path` mapping to ≥ 2 distinct `right_path`s across the corpus
///   is a conflict (and symmetrically for `right_path`); conflicts are
///   reported separately and never contribute a merged axis.
/// * Booleans/nulls never appear: they are excluded upstream in [`correspond`]
///   and aggregation only re-tallies what v1 emitted.
/// * Deterministic: BTree maps throughout; equal-confidence axes fall back
///   to lexicographic path order.
pub fn aggregate(
    views: impl IntoIterator<Item = CorrespondenceView>,
    min_support: usize,
) -> CorrespondenceReport {
    let views: Vec<CorrespondenceView> = views.into_iter().collect();
    let pairs_total = views.len();
    let min_support = min_support.max(1);

    // (left_path, right_path) -> accumulated stats over its occurrences.
    let mut axes: BTreeMap<(String, String), AxisAccumulator> = BTreeMap::new();
    // left_path -> distinct partner right_paths; right_path -> distinct partners.
    let mut left_partners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut right_partners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for view in &views {
        for axis in &view.axes {
            let key = (axis.left_path.clone(), axis.right_path.clone());
            axes.entry(key).or_default().add(axis);
            left_partners
                .entry(axis.left_path.clone())
                .or_default()
                .insert(axis.right_path.clone());
            right_partners
                .entry(axis.right_path.clone())
                .or_default()
                .insert(axis.left_path.clone());
        }
    }

    let mut aggregated: Vec<AggregatedAxis> = axes
        .into_iter()
        .map(|((left_path, right_path), acc)| {
            acc.finish(left_path, right_path, pairs_total, min_support)
        })
        .collect();
    aggregated.sort_by(|a, b| {
        b.pairs_seen
            .cmp(&a.pairs_seen)
            .then_with(|| {
                b.mean_confidence
                    .partial_cmp(&a.mean_confidence)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.left_path.cmp(&b.left_path))
            .then_with(|| a.right_path.cmp(&b.right_path))
    });

    let mut conflicts = Vec::new();
    for (path, partners) in &left_partners {
        if partners.len() >= 2 {
            conflicts.push(PathConflict {
                side: "left".to_string(),
                path: path.clone(),
                partners: partners.iter().cloned().collect(),
            });
        }
    }
    for (path, partners) in &right_partners {
        if partners.len() >= 2 {
            conflicts.push(PathConflict {
                side: "right".to_string(),
                path: path.clone(),
                partners: partners.iter().cloned().collect(),
            });
        }
    }
    // Deterministic order: side, then path.
    conflicts.sort_by(|a, b| {
        a.side
            .cmp(&b.side)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.partners.cmp(&b.partners))
    });

    CorrespondenceReport {
        view_version: CORRESPONDENCE_REPORT_VERSION.to_string(),
        pairs_total,
        min_support,
        axes: aggregated,
        conflicts,
        // Unlabeled inputs: `aggregate_sourced` fills these when every
        // pair names the same bundle provenance.
        left_source: None,
        right_source: None,
    }
}

/// Aggregate [`SourcedView`] pairs (Work 4): the axis/conflict computation
/// is identical to [`aggregate`], and the report additionally names the
/// shared left/right inputs when every pair labels the same one
/// (`bundle:<bundle_path>:<exchange_id>`). Mixed inputs or unlabeled
/// pairs leave the report sources `None` rather than merging distinct
/// provenances.
pub fn aggregate_sourced(
    views: impl IntoIterator<Item = SourcedView>,
    min_support: usize,
) -> CorrespondenceReport {
    let views: Vec<SourcedView> = views.into_iter().collect();
    let left_source = common_source(&views, |v| &v.left_source);
    let right_source = common_source(&views, |v| &v.right_source);
    let mut report = aggregate(views.into_iter().map(|v| v.view), min_support);
    report.left_source = left_source;
    report.right_source = right_source;
    report
}

/// The shared provenance label across all pairs, or `None` when pairs
/// disagree (or are unlabeled): distinct inputs are never merged.
fn common_source(
    views: &[SourcedView],
    pick: impl Fn(&SourcedView) -> &Option<String>,
) -> Option<String> {
    let first = views.first().and_then(|v| pick(v).clone())?;
    if views
        .iter()
        .all(|v| pick(v).as_deref() == Some(first.as_str()))
    {
        Some(first)
    } else {
        None
    }
}

#[derive(Default)]
struct AxisAccumulator {
    pairs_seen: usize,
    evidence: EvidenceCounts,
    min_confidence: f64,
    confidence_sum: f64,
}

impl AxisAccumulator {
    fn add(&mut self, axis: &AxisCandidate) {
        self.pairs_seen += 1;
        self.evidence.tally(&axis.evidence);
        if self.pairs_seen == 1 {
            self.min_confidence = axis.confidence;
        } else {
            self.min_confidence = self.min_confidence.min(axis.confidence);
        }
        self.confidence_sum += axis.confidence;
    }

    fn finish(
        self,
        left_path: String,
        right_path: String,
        pairs_total: usize,
        min_support: usize,
    ) -> AggregatedAxis {
        let mean_confidence = if self.pairs_seen == 0 {
            0.0
        } else {
            self.confidence_sum / self.pairs_seen as f64
        };
        let support = if pairs_total == 0 {
            0.0
        } else {
            self.pairs_seen as f64 / pairs_total as f64
        };
        AggregatedAxis {
            left_path,
            right_path,
            pairs_seen: self.pairs_seen,
            support,
            evidence: self.evidence,
            min_confidence: self.min_confidence,
            mean_confidence,
            supported: self.pairs_seen >= min_support,
        }
    }
}

// ---------------------------------------------------------------------------
// Fingerprinting
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Fingerprint {
    Blob(String),
    Str(String),
    Num(String),
}

impl Fingerprint {
    fn confidence(&self) -> f64 {
        match self {
            Fingerprint::Blob(_) => 0.95,
            Fingerprint::Str(s) => (0.3 + 0.05 * s.len() as f64).min(0.9),
            Fingerprint::Num(n) => {
                // Distinctive magnitudes are better evidence than 0/1/2.
                if n.trim_start_matches('-').len() >= 3 {
                    0.6
                } else {
                    0.3
                }
            }
        }
    }

    fn to_evidence(&self) -> AxisEvidence {
        match self {
            Fingerprint::Blob(sha) => AxisEvidence::EqualBlobDigest {
                sha256: sha.clone(),
            },
            Fingerprint::Str(value) => AxisEvidence::EqualString {
                value: value.clone(),
            },
            Fingerprint::Num(repr) => AxisEvidence::EqualNumber {
                value: repr
                    .parse::<serde_json::Number>()
                    .unwrap_or_else(|_| serde_json::Number::from(0)),
            },
        }
    }
}

fn index_leaves(carving: &Carving) -> BTreeMap<Fingerprint, Vec<String>> {
    let mut index = BTreeMap::new();
    walk(&carving.root, &mut index);
    index
}

fn walk(seg: &Segment, index: &mut BTreeMap<Fingerprint, Vec<String>>) {
    let fingerprint = match &seg.kind {
        SegmentKind::TextBlob { digest } => Some(Fingerprint::Blob(digest.sha256.clone())),
        SegmentKind::ShortText { value } => Some(Fingerprint::Str(value.clone())),
        SegmentKind::IdLike { value, .. } => Some(Fingerprint::Str(value.clone())),
        SegmentKind::NumberVal { value } => Some(Fingerprint::Num(value.to_string())),
        // Booleans/null: value space too small. Containers/schemas/opaque:
        // their leaves align individually.
        _ => None,
    };
    if let Some(fp) = fingerprint {
        index.entry(fp).or_default().push(seg.path.clone());
    }
    for c in &seg.children {
        walk(c, index);
    }
}
