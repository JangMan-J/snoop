//! Six-dimensional structural difference hierarchy isolating semantic layers.

use super::bipartite::TurnSignature;
use super::canonicalizer::{
    SystemPromptCanonicalizer, ToolDiff, ToolDiffStatus, ToolSchemaNormalizer,
};
use super::engine::DiffEngine;
use super::primitives::{DeltaKind, DiffPolicy, FieldDelta};
use crate::models::{CaptureRecord, ProviderRegistry};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Category classification for headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderCategory {
    Volatile,
    HarnessIdentity,
    Semantic,
}

pub fn classify_header(name: &str) -> HeaderCategory {
    let lower = name.to_lowercase();
    const VOLATILE_EXACT: &[&str] = &[
        "date",
        "request-id",
        "x-request-id",
        "traceparent",
        "x-cloud-trace-context",
        "cf-ray",
        "server-timing",
        "x-envoy-upstream-service-time",
        "x-cloudaicompanion-trace-id",
        "authorization",
        "x-api-key",
        "api-key",
        "cookie",
        "set-cookie",
        "connection",
        "keep-alive",
        "host",
        "content-length",
        "transfer-encoding",
    ];

    if VOLATILE_EXACT.contains(&lower.as_str()) {
        return HeaderCategory::Volatile;
    }

    if lower == "user-agent"
        || lower == "x-app"
        || lower == "x-client-investigation-id"
        || lower == "x-pi-agent"
        || lower == "x-goog-api-client"
        || lower == "x-goog-user-project"
        || lower == "http-referer"
        || lower == "x-title"
        || lower == "x-anthropic-billing-header"
        || lower == "anthropic-billing-header"
        || lower.starts_with("x-stainless-")
    {
        return HeaderCategory::HarnessIdentity;
    }

    HeaderCategory::Semantic
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Delta<T> {
    pub left: Option<T>,
    pub right: Option<T>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParameterDimensionDiff {
    pub model: Option<Delta<String>>,
    pub max_tokens: Option<Delta<u64>>,
    pub temperature: Option<Delta<f64>>,
    pub top_p: Option<Delta<f64>>,
    pub top_k: Option<Delta<u64>>,
    pub stream: Option<Delta<bool>>,
    pub thinking: Option<Delta<serde_json::Value>>,
    pub unknown_params_deltas: Vec<FieldDelta>,
    pub has_discrepancies: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SystemPromptDimensionDiff {
    pub left_len: usize,
    pub right_len: usize,
    pub digest_match: bool,
    pub is_identical: bool,
    pub unified_diff: Option<String>,
    pub changed_lines_count: usize,
    pub has_discrepancies: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolDimensionDiff {
    pub left_count: usize,
    pub right_count: usize,
    pub tools_diff: Vec<ToolDiff>,
    pub has_discrepancies: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MessageStructureDimensionDiff {
    pub left_message_count: usize,
    pub right_message_count: usize,
    pub role_sequence_match: bool,
    pub left_role_sequence: Vec<String>,
    pub right_role_sequence: Vec<String>,
    pub user_digest_match: bool,
    pub has_discrepancies: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HeaderDimensionDiff {
    pub semantic_header_deltas: Vec<FieldDelta>,
    pub harness_identity_deltas: Vec<FieldDelta>,
    pub has_semantic_header_mismatch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TransportDimensionDiff {
    pub method_match: bool,
    pub left_method: String,
    pub right_method: String,
    pub path_match: bool,
    pub left_path: String,
    pub right_path: String,
    pub status_match: bool,
    pub left_status: u16,
    pub right_status: u16,
    pub response_bytes_delta: i64,
    pub sse_events_match: bool,
    pub transport_flags_match: bool,
    pub has_discrepancies: bool,
}

/// Six-dimensional structural rollup isolating distinct semantic layers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DimensionalRollup {
    pub parameters: ParameterDimensionDiff,
    pub system_prompt: SystemPromptDimensionDiff,
    pub tool_definitions: ToolDimensionDiff,
    pub message_structure: MessageStructureDimensionDiff,
    pub headers: HeaderDimensionDiff,
    pub transport: TransportDimensionDiff,
    pub has_semantic_differences: bool,
    pub summary: String,
}

impl DimensionalRollup {
    pub fn compute(
        left: &CaptureRecord,
        right: &CaptureRecord,
        registry: &ProviderRegistry,
    ) -> Self {
        let provider_left = registry.detect_provider(
            &left.request.headers,
            Some(&left.request.target_host),
            Some(&left.request.path),
            left.request.raw_body_json.as_ref(),
        );
        let provider_right = registry.detect_provider(
            &right.request.headers,
            Some(&right.request.target_host),
            Some(&right.request.path),
            right.request.raw_body_json.as_ref(),
        );

        // 1. Parameters
        let kp_left = &left.request.known_params;
        let kp_right = &right.request.known_params;

        let model_delta = if kp_left.model != kp_right.model {
            Some(Delta {
                left: kp_left.model.clone(),
                right: kp_right.model.clone(),
            })
        } else {
            None
        };

        let max_tokens_delta = if kp_left.max_tokens != kp_right.max_tokens {
            Some(Delta {
                left: kp_left.max_tokens,
                right: kp_right.max_tokens,
            })
        } else {
            None
        };

        let temp_delta = match (kp_left.temperature, kp_right.temperature) {
            (Some(l), Some(r)) => {
                if (l - r).abs() > 1e-6 {
                    Some(Delta {
                        left: Some(l),
                        right: Some(r),
                    })
                } else {
                    None
                }
            }
            (None, None) => None,
            (l, r) => Some(Delta { left: l, right: r }),
        };

        let top_p_left = left.request.raw_body_json.as_ref().and_then(|b| {
            let ptrs = provider_left
                .map(|p| p.payload_aliases.top_p.as_slice())
                .unwrap_or(&[]);
            crate::models::extract_f64_by_pointers(b, ptrs).or_else(|| {
                crate::models::extract_f64_by_pointers(
                    b,
                    &["/top_p", "/generationConfig/topP", "/options/top_p"],
                )
            })
        });
        let top_p_right = right.request.raw_body_json.as_ref().and_then(|b| {
            let ptrs = provider_right
                .map(|p| p.payload_aliases.top_p.as_slice())
                .unwrap_or(&[]);
            crate::models::extract_f64_by_pointers(b, ptrs).or_else(|| {
                crate::models::extract_f64_by_pointers(
                    b,
                    &["/top_p", "/generationConfig/topP", "/options/top_p"],
                )
            })
        });

        let top_p_delta = match (top_p_left, top_p_right) {
            (Some(l), Some(r)) => {
                if (l - r).abs() > 1e-6 {
                    Some(Delta {
                        left: Some(l),
                        right: Some(r),
                    })
                } else {
                    None
                }
            }
            (None, None) => None,
            (l, r) => Some(Delta { left: l, right: r }),
        };

        let top_k_left = left.request.raw_body_json.as_ref().and_then(|b| {
            let ptrs = provider_left
                .map(|p| p.payload_aliases.top_k.as_slice())
                .unwrap_or(&[]);
            crate::models::extract_u64_by_pointers(b, ptrs).or_else(|| {
                crate::models::extract_u64_by_pointers(
                    b,
                    &["/top_k", "/generationConfig/topK", "/options/top_k"],
                )
            })
        });
        let top_k_right = right.request.raw_body_json.as_ref().and_then(|b| {
            let ptrs = provider_right
                .map(|p| p.payload_aliases.top_k.as_slice())
                .unwrap_or(&[]);
            crate::models::extract_u64_by_pointers(b, ptrs).or_else(|| {
                crate::models::extract_u64_by_pointers(
                    b,
                    &["/top_k", "/generationConfig/topK", "/options/top_k"],
                )
            })
        });

        let top_k_delta = if top_k_left != top_k_right {
            Some(Delta {
                left: top_k_left,
                right: top_k_right,
            })
        } else {
            None
        };

        let stream_delta = if kp_left.stream != kp_right.stream {
            Some(Delta {
                left: kp_left.stream,
                right: kp_right.stream,
            })
        } else {
            None
        };

        let thinking_delta = if kp_left.thinking != kp_right.thinking {
            Some(Delta {
                left: kp_left.thinking.clone(),
                right: kp_right.thinking.clone(),
            })
        } else {
            None
        };

        let mut unknown_params_deltas = Vec::new();
        let left_un =
            serde_json::to_value(&left.request.unknown_params).unwrap_or(serde_json::Value::Null);
        let right_un =
            serde_json::to_value(&right.request.unknown_params).unwrap_or(serde_json::Value::Null);
        let policy = DiffPolicy::default();
        DiffEngine::compare_values(
            &left_un,
            &right_un,
            "/unknown_params",
            &policy,
            &mut unknown_params_deltas,
        );

        let params_has_discrepancies = model_delta.is_some()
            || max_tokens_delta.is_some()
            || temp_delta.is_some()
            || top_p_delta.is_some()
            || top_k_delta.is_some()
            || stream_delta.is_some()
            || thinking_delta.is_some()
            || !unknown_params_deltas.is_empty();

        let parameters = ParameterDimensionDiff {
            model: model_delta,
            max_tokens: max_tokens_delta,
            temperature: temp_delta,
            top_p: top_p_delta,
            top_k: top_k_delta,
            stream: stream_delta,
            thinking: thinking_delta,
            unknown_params_deltas,
            has_discrepancies: params_has_discrepancies,
        };

        // 2. System Prompt
        let left_sys = SystemPromptCanonicalizer::extract_system_prompt(
            left.request.raw_body_json.as_ref(),
            provider_left,
        );
        let right_sys = SystemPromptCanonicalizer::extract_system_prompt(
            right.request.raw_body_json.as_ref(),
            provider_right,
        );

        let sys_diff = SystemPromptCanonicalizer::diff(left_sys.as_deref(), right_sys.as_deref());

        let system_prompt = SystemPromptDimensionDiff {
            left_len: sys_diff.left_canonical.len(),
            right_len: sys_diff.right_canonical.len(),
            digest_match: sys_diff.left_digest == sys_diff.right_digest,
            is_identical: sys_diff.is_identical,
            unified_diff: sys_diff.text_diff_unified,
            changed_lines_count: sys_diff.changed_lines_count,
            has_discrepancies: !sys_diff.is_identical,
        };

        // 3. Tool Definitions
        let left_tools = ToolSchemaNormalizer::extract_and_normalize_tools(
            left.request.raw_body_json.as_ref(),
            provider_left,
        );
        let right_tools = ToolSchemaNormalizer::extract_and_normalize_tools(
            right.request.raw_body_json.as_ref(),
            provider_right,
        );

        let tools_diff = ToolSchemaNormalizer::diff_tools(&left_tools, &right_tools);
        let tools_has_discrepancies = tools_diff
            .iter()
            .any(|t| t.status != ToolDiffStatus::Unchanged);

        let tool_definitions = ToolDimensionDiff {
            left_count: left_tools.len(),
            right_count: right_tools.len(),
            tools_diff,
            has_discrepancies: tools_has_discrepancies,
        };

        // 4. Message Structure
        let left_sig = TurnSignature::extract(left.request.raw_body_json.as_ref(), provider_left);
        let right_sig =
            TurnSignature::extract(right.request.raw_body_json.as_ref(), provider_right);

        let role_sequence_match = left_sig.role_sequence == right_sig.role_sequence;
        let user_digest_match = left_sig.user_content_digest.is_some()
            && left_sig.user_content_digest == right_sig.user_content_digest;

        let msg_has_discrepancies = !role_sequence_match
            || left_sig.message_count != right_sig.message_count
            || (!user_digest_match
                && (left_sig.user_content_digest.is_some()
                    || right_sig.user_content_digest.is_some()));

        let message_structure = MessageStructureDimensionDiff {
            left_message_count: left_sig.message_count,
            right_message_count: right_sig.message_count,
            role_sequence_match,
            left_role_sequence: left_sig.role_sequence,
            right_role_sequence: right_sig.role_sequence,
            user_digest_match,
            has_discrepancies: msg_has_discrepancies,
        };

        // 5. Headers (with harness identity isolation)
        let mut all_headers: HashSet<String> = left
            .request
            .headers
            .keys()
            .chain(right.request.headers.keys())
            .map(|k| k.to_lowercase())
            .collect();
        let mut sorted_headers: Vec<String> = all_headers.drain().collect();
        sorted_headers.sort();

        let mut semantic_header_deltas = Vec::new();
        let mut harness_identity_deltas = Vec::new();

        for header_key in sorted_headers {
            let l_val = left
                .request
                .headers
                .iter()
                .find(|(k, _)| k.to_lowercase() == header_key)
                .map(|(_, v)| v.as_str());
            let r_val = right
                .request
                .headers
                .iter()
                .find(|(k, _)| k.to_lowercase() == header_key)
                .map(|(_, v)| v.as_str());

            if l_val != r_val {
                let cat = classify_header(&header_key);
                let delta = match (l_val, r_val) {
                    (Some(l), Some(r)) => FieldDelta {
                        pointer: format!("/request/headers/{}", header_key),
                        delta_kind: DeltaKind::Modified,
                        left_value: Some(serde_json::Value::String(l.to_string())),
                        right_value: Some(serde_json::Value::String(r.to_string())),
                        limitation: None,
                    },
                    (Some(l), None) => FieldDelta {
                        pointer: format!("/request/headers/{}", header_key),
                        delta_kind: DeltaKind::Removed,
                        left_value: Some(serde_json::Value::String(l.to_string())),
                        right_value: None,
                        limitation: None,
                    },
                    (None, Some(r)) => FieldDelta {
                        pointer: format!("/request/headers/{}", header_key),
                        delta_kind: DeltaKind::Added,
                        left_value: None,
                        right_value: Some(serde_json::Value::String(r.to_string())),
                        limitation: None,
                    },
                    (None, None) => continue,
                };

                match cat {
                    HeaderCategory::Volatile => {}
                    HeaderCategory::HarnessIdentity => harness_identity_deltas.push(delta),
                    HeaderCategory::Semantic => semantic_header_deltas.push(delta),
                }
            }
        }

        let has_semantic_header_mismatch = !semantic_header_deltas.is_empty();
        let headers = HeaderDimensionDiff {
            semantic_header_deltas,
            harness_identity_deltas,
            has_semantic_header_mismatch,
        };

        // 6. Transport
        let method_match = left.request.method == right.request.method;
        let path_match = left.request.path == right.request.path;
        let status_match = left.response.status == right.response.status;
        let response_bytes_delta = right.response.bytes_len as i64 - left.response.bytes_len as i64;
        let sse_events_match = left.response.sse_events_count == right.response.sse_events_count;
        let transport_flags_match = left.transport_flags == right.transport_flags;

        let transport_has_discrepancies = !method_match || !status_match;

        let transport = TransportDimensionDiff {
            method_match,
            left_method: left.request.method.clone(),
            right_method: right.request.method.clone(),
            path_match,
            left_path: left.request.path.clone(),
            right_path: right.request.path.clone(),
            status_match,
            left_status: left.response.status,
            right_status: right.response.status,
            response_bytes_delta,
            sse_events_match,
            transport_flags_match,
            has_discrepancies: transport_has_discrepancies,
        };

        // Overall semantic disparity rollup
        let has_semantic_differences = parameters.has_discrepancies
            || system_prompt.has_discrepancies
            || tool_definitions.has_discrepancies
            || message_structure.has_discrepancies
            || headers.has_semantic_header_mismatch
            || transport.has_discrepancies;

        let mut diff_dims = Vec::new();
        if parameters.has_discrepancies {
            diff_dims.push("parameters");
        }
        if system_prompt.has_discrepancies {
            diff_dims.push("system_prompt");
        }
        if tool_definitions.has_discrepancies {
            diff_dims.push("tool_definitions");
        }
        if message_structure.has_discrepancies {
            diff_dims.push("message_structure");
        }
        if headers.has_semantic_header_mismatch {
            diff_dims.push("semantic_headers");
        }
        if transport.has_discrepancies {
            diff_dims.push("transport");
        }

        let summary = if diff_dims.is_empty() {
            "IDENTICAL_PARITY".to_string()
        } else {
            format!("DISCREPANCIES: {}", diff_dims.join(", "))
        };

        DimensionalRollup {
            parameters,
            system_prompt,
            tool_definitions,
            message_structure,
            headers,
            transport,
            has_semantic_differences,
            summary,
        }
    }
}
