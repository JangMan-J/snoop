//! Conversational turn alignment and greedy bipartite matching algorithms.

use super::dimensional::DimensionalRollup;
use crate::models::{CaptureRecord, ProviderDefinition, ProviderRegistry};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub fn is_comma_separated_equal(a: &str, b: &str) -> bool {
    let set_a: HashSet<&str> = a.split(',').map(|s| s.trim()).collect();
    let set_b: HashSet<&str> = b.split(',').map(|s| s.trim()).collect();
    set_a == set_b
}

/// Conversation turn signature extracted from a request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnSignature {
    pub role_sequence: Vec<String>,
    pub message_count: usize,
    pub user_content_digest: Option<String>,
}

impl TurnSignature {
    pub fn extract(
        body: Option<&serde_json::Value>,
        provider: Option<&ProviderDefinition>,
    ) -> Self {
        let val = match body {
            Some(v) => v,
            None => {
                return TurnSignature {
                    role_sequence: Vec::new(),
                    message_count: 0,
                    user_content_digest: None,
                };
            }
        };

        let fallback_ptrs = [
            "/messages",
            "/contents",
            "/request/contents",
            "/input",
            "/prompt",
            "/params/messages",
            "/params/prompt",
        ];
        let candidate_ptrs: Vec<&str> = if let Some(def) = provider {
            let mut ptrs: Vec<&str> = def
                .payload_aliases
                .messages
                .iter()
                .map(String::as_str)
                .collect();
            for fb in &fallback_ptrs {
                if !ptrs.contains(fb) {
                    ptrs.push(fb);
                }
            }
            ptrs
        } else {
            fallback_ptrs.to_vec()
        };

        let mut role_sequence = Vec::new();
        let mut user_texts = Vec::new();

        for ptr in candidate_ptrs {
            if let Some(arr) = val.pointer(ptr).and_then(|v| v.as_array()) {
                for item in arr {
                    let role = item
                        .get("role")
                        .and_then(|r| r.as_str())
                        .unwrap_or("user")
                        .to_lowercase();
                    role_sequence.push(role.clone());

                    if role == "user" {
                        if let Some(content) = item.get("content") {
                            if let Some(s) = content.as_str() {
                                let norm = s.trim().to_string();
                                if !norm.is_empty() {
                                    user_texts.push(norm);
                                }
                            } else if let Some(blocks) = content.as_array() {
                                let mut block_texts = Vec::new();
                                for b in blocks {
                                    if let Some(t) = b.get("text").and_then(|t| t.as_str()) {
                                        let trimmed = t.trim();
                                        if !trimmed.is_empty() {
                                            block_texts.push(trimmed.to_string());
                                        }
                                    } else if let Some(t) = b.as_str() {
                                        let trimmed = t.trim();
                                        if !trimmed.is_empty() {
                                            block_texts.push(trimmed.to_string());
                                        }
                                    }
                                }
                                if !block_texts.is_empty() {
                                    user_texts.push(block_texts.join("\n"));
                                }
                            }
                        } else if let Some(parts) = item.get("parts").and_then(|p| p.as_array()) {
                            // Gemini format
                            let mut part_texts = Vec::new();
                            for p in parts {
                                if let Some(t) = p.get("text").and_then(|t| t.as_str()) {
                                    let trimmed = t.trim();
                                    if !trimmed.is_empty() {
                                        part_texts.push(trimmed.to_string());
                                    }
                                }
                            }
                            if !part_texts.is_empty() {
                                user_texts.push(part_texts.join("\n"));
                            }
                        } else if let Some(t) = item.get("text").and_then(|t| t.as_str()) {
                            let trimmed = t.trim();
                            if !trimmed.is_empty() {
                                user_texts.push(trimmed.to_string());
                            }
                        }
                    }
                }
                break;
            } else if let Some(prompt_str) = val.pointer(ptr).and_then(|v| v.as_str()) {
                // String prompt format (e.g. /prompt)
                role_sequence.push("user".to_string());
                let norm = prompt_str.trim().to_string();
                if !norm.is_empty() {
                    user_texts.push(norm);
                }
                break;
            }
        }

        let message_count = role_sequence.len();
        let user_content_digest = if !user_texts.is_empty() {
            let combined = user_texts.join("\n---\n");
            let mut hasher = Sha256::new();
            hasher.update(combined.as_bytes());
            let hex = format!("{:x}", hasher.finalize());
            Some(hex[..16].to_string())
        } else {
            None
        };

        TurnSignature {
            role_sequence,
            message_count,
            user_content_digest,
        }
    }
}

/// Composite match key for identifying and pairing equivalent LLM exchanges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchKey {
    pub provider_family: String,
    pub host: String,
    pub normalized_path: String,
    pub model_pattern: String,
    pub turn_signature: TurnSignature,
}

impl MatchKey {
    pub fn extract(record: &CaptureRecord, registry: &ProviderRegistry) -> Self {
        let provider = registry.detect_provider(
            &record.request.headers,
            Some(&record.request.target_host),
            Some(&record.request.path),
            record.request.raw_body_json.as_ref(),
        );

        let provider_family = provider.map(|p| p.id.clone()).unwrap_or_else(|| {
            if record.request.method.eq_ignore_ascii_case("STDIO")
                || record.request.target_url.starts_with("stdio://")
            {
                "stdio".to_string()
            } else {
                "unknown".to_string()
            }
        });

        let host = record.request.target_host.to_lowercase();

        let normalized_path = normalize_request_path(&record.request.path);

        let model_pattern = if !record.request.model.is_empty()
            && record.request.model != "Unknown"
            && record.request.model != "unknown"
        {
            record.request.model.to_lowercase()
        } else if let Some(ref m) = record.request.known_params.model {
            m.to_lowercase()
        } else if let Some(ref body) = record.request.raw_body_json {
            let model_ptrs = provider
                .map(|p| p.payload_aliases.model.as_slice())
                .unwrap_or(&[]);
            crate::models::extract_string_by_pointers(body, model_ptrs)
                .or_else(|| crate::models::extract_string_by_pointers(body, &["/model"]))
                .map(|s| s.to_lowercase())
                .unwrap_or_default()
        } else {
            String::new()
        };

        let turn_signature =
            TurnSignature::extract(record.request.raw_body_json.as_ref(), provider);

        MatchKey {
            provider_family,
            host,
            normalized_path,
            model_pattern,
            turn_signature,
        }
    }
}

pub fn normalize_request_path(path: &str) -> String {
    // Absolute-form request-target (`POST http://127.0.0.1:9999/v1/messages`)
    // shows up when a client honors ANTHROPIC_BASE_URL / HTTPS_PROXY and
    // sends the rewritten URL as the request-target. Pairing wants the
    // upstream path, not the proxy hop.
    let path = if let Some(rest) = path
        .strip_prefix("http://")
        .or_else(|| path.strip_prefix("https://"))
    {
        rest.find('/').map(|i| &rest[i..]).unwrap_or("/")
    } else {
        path
    };
    let base = path.split('?').next().unwrap_or(path);
    let trimmed = base.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else if let Some(idx) = trimmed.find("/models/") {
        // Normalize endpoint paths with embedded model names:
        // e.g. /v1beta/models/gemini-2.5-flash:generateContent -> /v1beta/models/:action:generateContent
        let prefix = &trimmed[..idx + "/models/".len()];
        let rest = &trimmed[idx + "/models/".len()..];
        if let Some(colon_idx) = rest.find(':') {
            let action = &rest[colon_idx..];
            format!("{}/:action{}", prefix.trim_end_matches('/'), action)
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    }
}

/// Confidence category for record matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchConfidence {
    Exact,
    High,
    Medium,
    Low,
}

/// Detailed scoring breakdown for matching a pair of records.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MatchScore {
    pub total: f64,
    pub confidence: MatchConfidence,
    pub provider_family_match: bool,
    pub host_match: bool,
    pub path_match: bool,
    pub model_match: bool,
    pub role_sequence_match: bool,
    pub message_count_match: bool,
    pub user_digest_match: bool,
    pub locality_distance: usize,
}

impl MatchScore {
    pub fn calculate(
        left_key: &MatchKey,
        right_key: &MatchKey,
        left_idx: usize,
        right_idx: usize,
    ) -> Self {
        let provider_family_match = !left_key.provider_family.is_empty()
            && left_key.provider_family != "unknown"
            && left_key.provider_family == right_key.provider_family;

        let host_match = !left_key.host.is_empty() && left_key.host == right_key.host;

        let path_match = !left_key.normalized_path.is_empty()
            && left_key.normalized_path == right_key.normalized_path;

        let model_match =
            if !left_key.model_pattern.is_empty() && !right_key.model_pattern.is_empty() {
                left_key.model_pattern == right_key.model_pattern
                    || left_key.model_pattern.contains(&right_key.model_pattern)
                    || right_key.model_pattern.contains(&left_key.model_pattern)
            } else {
                false
            };

        let role_sequence_match = !left_key.turn_signature.role_sequence.is_empty()
            && left_key.turn_signature.role_sequence == right_key.turn_signature.role_sequence;

        let message_count_match = left_key.turn_signature.message_count > 0
            && left_key.turn_signature.message_count == right_key.turn_signature.message_count;

        let user_digest_match = left_key.turn_signature.user_content_digest.is_some()
            && left_key.turn_signature.user_content_digest
                == right_key.turn_signature.user_content_digest;

        let locality_distance = left_idx.abs_diff(right_idx);

        let mut total = 0.0;

        if user_digest_match {
            total += 0.35;
        }
        if role_sequence_match {
            total += 0.10;
        }
        if message_count_match {
            total += 0.05;
        }
        if provider_family_match {
            total += 0.20;
        }
        if model_match {
            total += 0.15;
        }
        if path_match {
            total += 0.10;
        }
        if host_match {
            total += 0.05;
        }

        let confidence = if total >= 0.85 {
            MatchConfidence::Exact
        } else if total >= 0.65 {
            MatchConfidence::High
        } else if total >= 0.35 {
            MatchConfidence::Medium
        } else {
            MatchConfidence::Low
        };

        MatchScore {
            total,
            confidence,
            provider_family_match,
            host_match,
            path_match,
            model_match,
            role_sequence_match,
            message_count_match,
            user_digest_match,
            locality_distance,
        }
    }
}

/// Strategy for matching exchanges between two archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    #[default]
    Auto,
    Canonical,
    Positional,
}

impl std::str::FromStr for MatchMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "auto" => Ok(MatchMode::Auto),
            "canonical" => Ok(MatchMode::Canonical),
            "positional" => Ok(MatchMode::Positional),
            other => anyhow::bail!(
                "Invalid match mode '{}'. Expected auto, canonical, or positional.",
                other
            ),
        }
    }
}

/// A matched pair of capture records.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RecordPair {
    pub left_index: usize,
    pub right_index: usize,
    pub score: MatchScore,
    pub left_record: CaptureRecord,
    pub right_record: CaptureRecord,
    pub match_key_left: MatchKey,
    pub match_key_right: MatchKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimensional_rollup: Option<DimensionalRollup>,
}

/// An unmatched capture record from the left archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnmatchedLeft {
    pub left_index: usize,
    pub record: CaptureRecord,
    pub match_key: MatchKey,
    pub reason: String,
}

/// An unmatched capture record from the right archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnmatchedRight {
    pub right_index: usize,
    pub record: CaptureRecord,
    pub match_key: MatchKey,
    pub reason: String,
}

/// Greedy bipartite matching engine.
pub struct BipartiteMatcher {
    pub confidence_threshold: f64,
}

impl Default for BipartiteMatcher {
    fn default() -> Self {
        Self {
            confidence_threshold: 0.35,
        }
    }
}

impl BipartiteMatcher {
    pub fn new(confidence_threshold: f64) -> Self {
        Self {
            confidence_threshold,
        }
    }

    pub fn match_records(
        &self,
        left_records: &[CaptureRecord],
        right_records: &[CaptureRecord],
        mode: MatchMode,
        registry: &ProviderRegistry,
    ) -> (Vec<RecordPair>, Vec<UnmatchedLeft>, Vec<UnmatchedRight>) {
        let left_keys: Vec<MatchKey> = left_records
            .iter()
            .map(|r| MatchKey::extract(r, registry))
            .collect();
        let right_keys: Vec<MatchKey> = right_records
            .iter()
            .map(|r| MatchKey::extract(r, registry))
            .collect();

        if mode == MatchMode::Positional {
            let mut pairs = Vec::new();
            let mut matched_left = HashSet::new();
            let mut matched_right = HashSet::new();

            let min_len = left_records.len().min(right_records.len());
            for i in 0..min_len {
                let score = MatchScore::calculate(&left_keys[i], &right_keys[i], i, i);
                matched_left.insert(i);
                matched_right.insert(i);
                pairs.push(RecordPair {
                    left_index: i,
                    right_index: i,
                    score,
                    left_record: left_records[i].clone(),
                    right_record: right_records[i].clone(),
                    match_key_left: left_keys[i].clone(),
                    match_key_right: right_keys[i].clone(),
                    dimensional_rollup: None,
                });
            }

            let mut unmatched_left = Vec::new();
            for i in min_len..left_records.len() {
                unmatched_left.push(UnmatchedLeft {
                    left_index: i,
                    record: left_records[i].clone(),
                    match_key: left_keys[i].clone(),
                    reason: "Positional index exceeded right archive length".to_string(),
                });
            }

            let mut unmatched_right = Vec::new();
            for j in min_len..right_records.len() {
                unmatched_right.push(UnmatchedRight {
                    right_index: j,
                    record: right_records[j].clone(),
                    match_key: right_keys[j].clone(),
                    reason: "Positional index exceeded left archive length".to_string(),
                });
            }

            return (pairs, unmatched_left, unmatched_right);
        }

        // Canonical & Auto bipartite matching
        struct Candidate {
            left_idx: usize,
            right_idx: usize,
            score: MatchScore,
        }

        let mut candidates = Vec::new();
        for (i, l_key) in left_keys.iter().enumerate() {
            for (j, r_key) in right_keys.iter().enumerate() {
                let score = MatchScore::calculate(l_key, r_key, i, j);
                if score.total >= self.confidence_threshold {
                    candidates.push(Candidate {
                        left_idx: i,
                        right_idx: j,
                        score,
                    });
                }
            }
        }

        candidates.sort_by(|a, b| {
            b.score
                .total
                .partial_cmp(&a.score.total)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.score.locality_distance.cmp(&b.score.locality_distance))
                .then_with(|| a.left_idx.cmp(&b.left_idx))
                .then_with(|| a.right_idx.cmp(&b.right_idx))
        });

        let mut matched_left = HashSet::new();
        let mut matched_right = HashSet::new();
        let mut pairs = Vec::new();

        for cand in candidates {
            if !matched_left.contains(&cand.left_idx) && !matched_right.contains(&cand.right_idx) {
                matched_left.insert(cand.left_idx);
                matched_right.insert(cand.right_idx);
                pairs.push(RecordPair {
                    left_index: cand.left_idx,
                    right_index: cand.right_idx,
                    score: cand.score,
                    left_record: left_records[cand.left_idx].clone(),
                    right_record: right_records[cand.right_idx].clone(),
                    match_key_left: left_keys[cand.left_idx].clone(),
                    match_key_right: right_keys[cand.right_idx].clone(),
                    dimensional_rollup: None,
                });
            }
        }

        pairs.sort_by_key(|p| p.left_index);

        let mut unmatched_left = Vec::new();
        for (i, rec) in left_records.iter().enumerate() {
            if !matched_left.contains(&i) {
                unmatched_left.push(UnmatchedLeft {
                    left_index: i,
                    record: rec.clone(),
                    match_key: left_keys[i].clone(),
                    reason: "No candidate match above confidence threshold".to_string(),
                });
            }
        }

        let mut unmatched_right = Vec::new();
        for (j, rec) in right_records.iter().enumerate() {
            if !matched_right.contains(&j) {
                unmatched_right.push(UnmatchedRight {
                    right_index: j,
                    record: rec.clone(),
                    match_key: right_keys[j].clone(),
                    reason: "No candidate match above confidence threshold".to_string(),
                });
            }
        }

        (pairs, unmatched_left, unmatched_right)
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_request_path;

    #[test]
    fn test_normalize_strips_absolute_form_and_query() {
        assert_eq!(
            normalize_request_path("http://127.0.0.1:9999/v1/messages?beta=true"),
            "/v1/messages"
        );
        assert_eq!(
            normalize_request_path("https://api.anthropic.com/v1/messages?beta=true"),
            "/v1/messages"
        );
        assert_eq!(
            normalize_request_path("/v1/messages?beta=true"),
            "/v1/messages"
        );
        assert_eq!(normalize_request_path("/v1/messages/"), "/v1/messages");
        assert_eq!(normalize_request_path("/"), "/");
    }
}
