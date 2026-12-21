//! AttributionEngine — Specimen Diagnostic & Causal Mapping Core.
//!
//! Maps empirical wire diffs between control and treatment capture specimens back to
//! declared harness configuration levers, rulesets, and protocol extensions (Proven,
//! Supported, Ambiguous, Contradicted).

use crate::diff::FieldDelta;
use crate::diff::{BundleLimitation, DeltaKind};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AssertionStatus {
    Proven,
    Supported,
    Ambiguous,
    Unknown,
    Contradicted,
}

impl std::fmt::Display for AssertionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttributionRule {
    pub rule_id: String,
    pub rule_version: String,
    pub target_pointer: String,
    pub source_category: String,
    pub source_ref: String,
    pub expected_treatment_value: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSet {
    pub version: String,
    pub rules: Vec<AttributionRule>,
}

/// Determines whether a rule target pointer matches a delta pointer.
pub fn is_rule_match(rule_ptr: &str, sub_ptr: &str) -> bool {
    if rule_ptr == sub_ptr || sub_ptr.starts_with(&format!("{rule_ptr}/")) {
        return true;
    }
    let r_segs: Vec<&str> = rule_ptr.split('/').collect();
    let s_segs: Vec<&str> = sub_ptr.split('/').collect();

    let check_len = if r_segs.last() == Some(&"*") {
        r_segs.len().saturating_sub(1)
    } else if s_segs.len() == r_segs.len() || s_segs.len() > r_segs.len() {
        r_segs.len()
    } else {
        return false;
    };

    if s_segs.len() < check_len {
        return false;
    }
    r_segs[..check_len]
        .iter()
        .zip(&s_segs[..check_len])
        .all(|(&r, &s)| r == "*" || r == s)
}

impl Default for RuleSet {
    fn default() -> Self {
        RuleSet {
            version: "v1.0".to_string(),
            rules: vec![
                AttributionRule {
                    rule_id: "rule_max_tokens_lever".to_string(),
                    rule_version: "v1.0".to_string(),
                    target_pointer: "/request/raw_body_json/max_tokens".to_string(),
                    source_category: "extension_lever".to_string(),
                    source_ref: "pi-anthropic-jang.levers.maxTokens".to_string(),
                    expected_treatment_value: Some(serde_json::json!(64000)),
                },
                AttributionRule {
                    rule_id: "rule_user_agent_lever".to_string(),
                    rule_version: "v1.0".to_string(),
                    target_pointer: "/request/headers/user-agent".to_string(),
                    source_category: "extension_lever".to_string(),
                    source_ref: "pi-anthropic-jang.levers.userAgent".to_string(),
                    expected_treatment_value: None,
                },
                AttributionRule {
                    rule_id: "rule_beta_context_mgmt".to_string(),
                    rule_version: "v1.0".to_string(),
                    target_pointer: "/request/headers/anthropic-beta".to_string(),
                    source_category: "coupled_rule".to_string(),
                    source_ref: "pi-anthropic-jang.REQUIRED_BETA_FOR.contextManagement".to_string(),
                    expected_treatment_value: None,
                },
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttributionAssertion {
    pub assertion_id: String,
    pub experiment_id: String,
    pub rule_id: String,
    pub rule_version: String,
    pub status: AssertionStatus,
    pub source_category: String,
    pub source_ref: String,
    pub pointer: String,
    pub evidence_delta: FieldDelta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttributionReport {
    pub experiment_id: String,
    pub control_path: String,
    pub treatment_path: String,
    pub rule_set_version: String,
    pub assertions: Vec<AttributionAssertion>,
    /// Bundle evidence gaps consulted via the underlying diff (Work 4).
    /// Empty for capture-file inputs. Each entry names its bundle path +
    /// exchange id so the attribution is reproducible from the bundles.
    #[serde(default)]
    pub limitations: Vec<BundleLimitation>,
}

impl AttributionReport {
    /// Compute counts: (proven, supported, ambiguous, contradicted, unknown)
    pub fn breakdown(&self) -> (usize, usize, usize, usize, usize) {
        let mut proven = 0;
        let mut supported = 0;
        let mut ambiguous = 0;
        let mut contradicted = 0;
        let mut unknown = 0;

        for a in &self.assertions {
            match a.status {
                AssertionStatus::Proven => proven += 1,
                AssertionStatus::Supported => supported += 1,
                AssertionStatus::Ambiguous => ambiguous += 1,
                AssertionStatus::Contradicted => contradicted += 1,
                AssertionStatus::Unknown => unknown += 1,
            }
        }
        (proven, supported, ambiguous, contradicted, unknown)
    }
}

/// The stateful diagnostic attribution engine.
pub struct AttributionEngine {
    pub ruleset: RuleSet,
}

impl AttributionEngine {
    pub fn new(ruleset: RuleSet) -> Self {
        Self { ruleset }
    }

    /// Load ruleset from path with robust fallback discovery for missing default paths.
    pub fn load_ruleset<P: AsRef<Path>>(path: P) -> Result<RuleSet> {
        let path_ref = path.as_ref();
        if path_ref.exists() {
            let mut file = File::open(path_ref)?;
            let mut content = String::new();
            file.read_to_string(&mut content)?;
            let ruleset: RuleSet = serde_json::from_str(&content)?;
            return Ok(ruleset);
        }

        // If path does not exist, check fallback candidate locations
        let candidate_paths = [
            PathBuf::from("rulesets/v1.json"),
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".snoop/rulesets/v1.json"),
            Path::new(env!("CARGO_MANIFEST_DIR")).join("rulesets/v1.json"),
        ];

        for cand in &candidate_paths {
            if cand.exists() {
                if let Ok(mut file) = File::open(cand) {
                    let mut content = String::new();
                    if file.read_to_string(&mut content).is_ok() {
                        if let Ok(ruleset) = serde_json::from_str::<RuleSet>(&content) {
                            return Ok(ruleset);
                        }
                    }
                }
            }
        }

        Ok(RuleSet::default())
    }

    /// Evaluate attribution across two in-memory capture records.
    pub fn evaluate_captures(
        control: &crate::models::CaptureRecord,
        treatment: &crate::models::CaptureRecord,
        ruleset: &RuleSet,
    ) -> Result<AttributionReport> {
        let policy = crate::diff::DiffPolicy::default();
        let deltas = crate::diff::DiffEngine::diff_records(control, treatment, &policy, "");
        let diff_report = crate::diff::DiffReport {
            policy_name: policy.name,
            left_path: "in_memory_control".to_string(),
            right_path: "in_memory_treatment".to_string(),
            deltas,
            semantic_report: None,
            limitations: Vec::new(),
        };
        Ok(Self::evaluate_diff_report(
            "in_memory_control",
            "in_memory_treatment",
            diff_report,
            ruleset,
        ))
    }

    /// Evaluate attribution across two capture archives from disk.
    ///
    /// Both paths may be `snoop.contract.v3` bundle directories
    /// (`export.ndjson` + `bytes/`): they resolve through
    /// [`crate::store::CaptureArchive::open`]'s bundle bridge with the
    /// original capture directory unavailable. Bundle evidence gaps surface
    /// as [`DeltaKind::Unknown`] deltas (never silent substitution) and are
    /// collected machine-readably in [`AttributionReport::limitations`].
    pub fn evaluate_experiment<P: AsRef<Path>>(
        control_path: P,
        treatment_path: P,
        ruleset: &RuleSet,
    ) -> Result<AttributionReport> {
        let policy = crate::diff::DiffPolicy::default();
        let diff_report =
            crate::diff::DiffEngine::diff_archives(&control_path, &treatment_path, &policy)?;
        let limitations = diff_report.limitations.clone();
        let mut report = Self::evaluate_diff_report(
            &control_path.as_ref().to_string_lossy(),
            &treatment_path.as_ref().to_string_lossy(),
            diff_report,
            ruleset,
        );
        report.limitations = limitations;
        Ok(report)
    }

    /// Core attribution mapping logic over a diff report and ruleset.
    fn evaluate_diff_report(
        control_label: &str,
        treatment_label: &str,
        diff_report: crate::diff::DiffReport,
        ruleset: &RuleSet,
    ) -> AttributionReport {
        let experiment_id = format!("exp_{}", uuid::Uuid::now_v7());
        let mut assertions = Vec::new();

        for delta in diff_report.deltas {
            let sub_ptr = if delta.pointer.contains("/exchange/")
                || delta.pointer.contains("/matched_pair/")
            {
                let parts: Vec<&str> = delta.pointer.splitn(4, '/').collect();
                if parts.len() >= 4 {
                    format!("/{}", parts[3..].join("/"))
                } else {
                    delta.pointer.clone()
                }
            } else {
                delta.pointer.clone()
            };

            let matching_rules: Vec<_> = ruleset
                .rules
                .iter()
                .filter(|r| is_rule_match(&r.target_pointer, &sub_ptr))
                .collect();

            let exact_matches: Vec<_> = matching_rules
                .iter()
                .copied()
                .filter(|r| r.target_pointer == sub_ptr)
                .collect();

            let selected_rules = if !exact_matches.is_empty() {
                exact_matches
            } else {
                let max_len = matching_rules
                    .iter()
                    .map(|r| r.target_pointer.len())
                    .max()
                    .unwrap_or(0);

                matching_rules
                    .into_iter()
                    .filter(|r| r.target_pointer.len() == max_len)
                    .collect()
            };

            if selected_rules.is_empty() {
                assertions.push(AttributionAssertion {
                    assertion_id: format!("ast_{}", uuid::Uuid::now_v7()),
                    experiment_id: experiment_id.clone(),
                    rule_id: "unknown_rule".to_string(),
                    rule_version: ruleset.version.clone(),
                    status: AssertionStatus::Unknown,
                    source_category: "unknown".to_string(),
                    source_ref: "unmapped_delta".to_string(),
                    pointer: delta.pointer.clone(),
                    evidence_delta: delta,
                });
            } else if selected_rules.len() == 1 {
                let rule = selected_rules[0];
                // Work 4: a delta whose evidence is bundle-unavailable
                // (DeltaKind::Unknown) is undecidable: it must not prove
                // or contradict a rule, even when the surviving side
                // happens to equal (or miss) the expected value.
                let status = if delta.delta_kind == DeltaKind::Unknown {
                    AssertionStatus::Unknown
                } else if let Some(ref exp_val) = rule.expected_treatment_value {
                    if delta.right_value.as_ref() == Some(exp_val) {
                        AssertionStatus::Proven
                    } else {
                        AssertionStatus::Contradicted
                    }
                } else {
                    AssertionStatus::Supported
                };

                assertions.push(AttributionAssertion {
                    assertion_id: format!("ast_{}", uuid::Uuid::now_v7()),
                    experiment_id: experiment_id.clone(),
                    rule_id: rule.rule_id.clone(),
                    rule_version: rule.rule_version.clone(),
                    status,
                    source_category: rule.source_category.clone(),
                    source_ref: rule.source_ref.clone(),
                    pointer: delta.pointer.clone(),
                    evidence_delta: delta,
                });
            } else {
                // If multiple rules match, check if one rule uniquely matches the expected value
                let mut matched_proven = Vec::new();
                let mut other_rules = Vec::new();

                for rule in &selected_rules {
                    if let Some(ref exp_val) = rule.expected_treatment_value {
                        if delta.right_value.as_ref() == Some(exp_val) {
                            matched_proven.push(*rule);
                        } else {
                            other_rules.push((*rule, AssertionStatus::Contradicted));
                        }
                    } else {
                        other_rules.push((*rule, AssertionStatus::Ambiguous));
                    }
                }

                if matched_proven.len() == 1
                    && other_rules
                        .iter()
                        .all(|(_, s)| *s == AssertionStatus::Contradicted)
                    && delta.delta_kind != DeltaKind::Unknown
                {
                    let rule = matched_proven[0];
                    assertions.push(AttributionAssertion {
                        assertion_id: format!("ast_{}", uuid::Uuid::now_v7()),
                        experiment_id: experiment_id.clone(),
                        rule_id: rule.rule_id.clone(),
                        rule_version: rule.rule_version.clone(),
                        status: AssertionStatus::Proven,
                        source_category: rule.source_category.clone(),
                        source_ref: rule.source_ref.clone(),
                        pointer: delta.pointer.clone(),
                        evidence_delta: delta.clone(),
                    });
                } else if delta.delta_kind == DeltaKind::Unknown {
                    for rule in selected_rules {
                        assertions.push(AttributionAssertion {
                            assertion_id: format!("ast_{}", uuid::Uuid::now_v7()),
                            experiment_id: experiment_id.clone(),
                            rule_id: rule.rule_id.clone(),
                            rule_version: rule.rule_version.clone(),
                            status: AssertionStatus::Unknown,
                            source_category: rule.source_category.clone(),
                            source_ref: rule.source_ref.clone(),
                            pointer: delta.pointer.clone(),
                            evidence_delta: delta.clone(),
                        });
                    }
                } else {
                    for rule in selected_rules {
                        assertions.push(AttributionAssertion {
                            assertion_id: format!("ast_{}", uuid::Uuid::now_v7()),
                            experiment_id: experiment_id.clone(),
                            rule_id: rule.rule_id.clone(),
                            rule_version: rule.rule_version.clone(),
                            status: AssertionStatus::Ambiguous,
                            source_category: rule.source_category.clone(),
                            source_ref: rule.source_ref.clone(),
                            pointer: delta.pointer.clone(),
                            evidence_delta: delta.clone(),
                        });
                    }
                }
            }
        }

        AttributionReport {
            experiment_id,
            control_path: control_label.to_string(),
            treatment_path: treatment_label.to_string(),
            rule_set_version: ruleset.version.clone(),
            assertions,
            limitations: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_attribution_evaluation() {
        let control_json = serde_json::json!({
            "timestamp": "2026-07-26T08:00:00Z",
            "duration_ms": 100,
            "request": {
                "method": "POST",
                "target_url": "https://api.anthropic.com/v1/messages",
                "target_host": "api.anthropic.com",
                "path": "/v1/messages",
                "headers": {},
                "harness": "pi",
                "model": "claude-opus-5",
                "known_params": {},
                "unknown_params": {},
                "raw_body_json": {"max_tokens": 128000}
            },
            "response": {
                "status": 200,
                "headers": {},
                "body_preview": "ok",
                "bytes_len": 2,
                "sse_events_count": 0
            }
        });

        let treatment_json = serde_json::json!({
            "timestamp": "2026-07-26T08:00:00Z",
            "duration_ms": 100,
            "request": {
                "method": "POST",
                "target_url": "https://api.anthropic.com/v1/messages",
                "target_host": "api.anthropic.com",
                "path": "/v1/messages",
                "headers": {},
                "harness": "pi",
                "model": "claude-opus-5",
                "known_params": {},
                "unknown_params": {},
                "raw_body_json": {"max_tokens": 64000}
            },
            "response": {
                "status": 200,
                "headers": {},
                "body_preview": "ok",
                "bytes_len": 2,
                "sse_events_count": 0
            }
        });

        let mut ctrl_file = NamedTempFile::new().unwrap();
        writeln!(ctrl_file, "{}", control_json).unwrap();

        let mut treat_file = NamedTempFile::new().unwrap();
        writeln!(treat_file, "{}", treatment_json).unwrap();

        let ruleset = RuleSet::default();
        let report =
            AttributionEngine::evaluate_experiment(ctrl_file.path(), treat_file.path(), &ruleset)
                .unwrap();

        assert_eq!(report.assertions.len(), 1);
        assert_eq!(report.assertions[0].status, AssertionStatus::Proven);
        assert_eq!(
            report.assertions[0].source_ref,
            "pi-anthropic-jang.levers.maxTokens"
        );
    }

    #[test]
    fn test_is_rule_match_patterns() {
        assert!(is_rule_match(
            "/request/headers/user-agent",
            "/request/headers/user-agent"
        ));
        assert!(!is_rule_match(
            "/request/headers/user-agent",
            "/request/headers/authorization"
        ));

        assert!(is_rule_match(
            "/request/raw_body_json/tools/*",
            "/request/raw_body_json/tools/0"
        ));
        assert!(is_rule_match(
            "/request/raw_body_json/tools/*",
            "/request/raw_body_json/tools/0/function/name"
        ));
        assert!(!is_rule_match(
            "/request/raw_body_json/tools/*",
            "/request/raw_body_json/tool_choice"
        ));

        assert!(is_rule_match(
            "/request/raw_body_json/system/*/cache_control",
            "/request/raw_body_json/system/0/cache_control"
        ));
        assert!(is_rule_match(
            "/request/raw_body_json/system/*/cache_control",
            "/request/raw_body_json/system/1/cache_control"
        ));
    }
}
