//! Volatility view: empirical stable/volatile classification per path.
//!
//! Gate G3 of docs/structural-carver-spec.md: given a group of carvings from
//! comparable exchanges, classify each path by how its value fingerprint
//! churns. Ids, nonces, and timestamps self-identify by varying on every
//! observation — no registry hints, no format knowledge beyond the carving.

use crate::carver::{Carving, Segment};
use crate::semantic_diff::primitives::DiffPolicy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const VOLATILITY_VIEW_VERSION: &str = "views.volatility.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stability {
    /// One distinct fingerprint across all observations.
    Stable,
    /// A different fingerprint on every observation (n > 1).
    Volatile,
    /// Some repetition, some churn.
    Mixed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathStability {
    pub path: String,
    pub observations: usize,
    pub distinct: usize,
    pub stability: Stability,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VolatilityView {
    pub view_version: String,
    /// Number of carvings analyzed.
    pub group_size: usize,
    pub paths: Vec<PathStability>,
}

impl VolatilityView {
    pub fn stability_of(&self, path: &str) -> Option<Stability> {
        self.paths
            .iter()
            .find(|p| p.path == path)
            .map(|p| p.stability)
    }
}

/// Analyze a group of carvings from comparable exchanges (same identity,
/// host, path — grouping is the caller's concern; this view only counts churn).
pub fn analyze<'a>(carvings: impl IntoIterator<Item = &'a Carving>) -> VolatilityView {
    let mut group_size = 0usize;
    let mut per_path: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();

    for carving in carvings {
        group_size += 1;
        collect(&carving.root, &mut per_path);
    }

    let paths = per_path
        .into_iter()
        .map(|(path, (observations, fingerprints))| {
            let distinct = fingerprints.len();
            let stability = if distinct <= 1 {
                Stability::Stable
            } else if distinct == observations {
                Stability::Volatile
            } else {
                Stability::Mixed
            };
            PathStability {
                path,
                observations,
                distinct,
                stability,
            }
        })
        .collect();

    VolatilityView {
        view_version: VOLATILITY_VIEW_VERSION.to_string(),
        group_size,
        paths,
    }
}

/// Extend a diff policy with learned volatile body paths, namespaced under
/// the record's raw-body pointers on both request and response sides.
///
/// Only volatility *sources* are masked: a Volatile path with a Volatile
/// strict descendant is a container churning because of its children —
/// masking it wholesale would hide genuine drift next to the noisy field.
/// The carving root (empty path) is always such a container — its fingerprint
/// covers the whole subtree, so any leaf churn makes it Volatile — yet the
/// descendant check can never match it (`"" + "/"` matches no real path).
/// Without this guard the root pointer lands in the policy and
/// `compare_values` prunes the *entire body* in one cut, hiding cross-harness
/// drift while derived surfaces like `known_params` still report it.
pub fn apply_to_policy(view: &VolatilityView, policy: &mut DiffPolicy) {
    let volatile: Vec<&str> = view
        .paths
        .iter()
        .filter(|p| p.stability == Stability::Volatile)
        .map(|p| p.path.as_str())
        .collect();
    for path in &volatile {
        if path.is_empty() {
            continue;
        }
        let subtree_prefix = format!("{path}/");
        let has_volatile_descendant = volatile
            .iter()
            .any(|other| other != path && other.starts_with(&subtree_prefix));
        if has_volatile_descendant {
            continue;
        }
        policy
            .volatile_pointers
            .insert(format!("/request/raw_body_json{path}"));
        policy
            .volatile_pointers
            .insert(format!("/response/raw_body_json{path}"));
    }
}

/// A leaf's value fingerprint is its serialized kind (inline value or digest);
/// containers fingerprint by their kind serialization too (key sets, lengths,
/// subtree digests), so structural churn is visible at envelope level as well.
fn collect(seg: &Segment, per_path: &mut BTreeMap<String, (usize, BTreeSet<String>)>) {
    let fingerprint = serde_json::to_string(&seg.kind).unwrap_or_default();
    let entry = per_path.entry(seg.path.clone()).or_default();
    entry.0 += 1;
    entry.1.insert(fingerprint);
    for c in &seg.children {
        collect(c, per_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stability(path: &str, observations: usize, distinct: usize) -> PathStability {
        let stability = if distinct <= 1 {
            Stability::Stable
        } else if distinct == observations {
            Stability::Volatile
        } else {
            Stability::Mixed
        };
        PathStability {
            path: path.to_string(),
            observations,
            distinct,
            stability,
        }
    }

    #[test]
    fn test_apply_to_policy_never_masks_carving_root() {
        // The root fingerprint covers the whole subtree, so any leaf churn
        // makes it Volatile. Masking it would prune the entire body in one
        // cut (compare_values matches the pointer exactly at the subtree
        // root) while derived surfaces keep reporting the same differences.
        let view = VolatilityView {
            view_version: VOLATILITY_VIEW_VERSION.to_string(),
            group_size: 3,
            paths: vec![
                stability("", 3, 3),
                stability("/session_id", 3, 3),
                stability("/model", 3, 1),
            ],
        };
        let mut policy = DiffPolicy::default();
        apply_to_policy(&view, &mut policy);
        assert!(
            !policy.volatile_pointers.contains("/request/raw_body_json"),
            "carving root must never mask the whole body"
        );
        assert!(!policy.volatile_pointers.contains("/response/raw_body_json"));
        assert!(
            policy
                .volatile_pointers
                .contains("/request/raw_body_json/session_id")
        );
        assert!(
            !policy
                .volatile_pointers
                .iter()
                .any(|p| p.contains("/model"))
        );
    }
}
