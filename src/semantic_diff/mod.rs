//! Canonical Structural Diff & Matching Engine
//!
//! Provides schema-aware semantic matching and multi-dimensional diffing
//! across capture archives and provider formats.

pub mod bipartite;
pub mod canonicalizer;
pub mod dimensional;
pub mod engine;
pub mod primitives;

pub use bipartite::*;
pub use canonicalizer::*;
pub use dimensional::*;
pub use engine::*;
pub use primitives::*;

use serde::{Deserialize, Serialize};

/// Comprehensive semantic diff report across two archives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticDiffReport {
    pub match_mode: MatchMode,
    pub matched_pairs: Vec<RecordPair>,
    pub unmatched_left: Vec<UnmatchedLeft>,
    pub unmatched_right: Vec<UnmatchedRight>,
    pub total_left_records: usize,
    pub total_right_records: usize,
    pub total_matched: usize,
    pub total_semantic_discrepancies: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        CaptureRecord, KnownParams, ProviderRegistry, RequestLogRecord, ResponseLogRecord,
    };
    use anyhow::Result;
    use std::collections::BTreeMap;

    fn make_test_record(
        host: &str,
        path: &str,
        model: &str,
        headers: &[(&str, &str)],
        body: serde_json::Value,
    ) -> CaptureRecord {
        let mut hdr_map = BTreeMap::new();
        for (k, v) in headers {
            hdr_map.insert(k.to_string(), v.to_string());
        }

        CaptureRecord {
            evidence: Default::default(),
            exchange_id: String::new(),
            timestamp: "2026-08-13T18:00:00Z".to_string(),
            duration_ms: 100,
            request: RequestLogRecord {
                method: "POST".to_string(),
                target_url: format!("https://{}{}", host, path),
                target_host: host.to_string(),
                path: path.to_string(),
                headers: hdr_map,
                harness: "test-harness".to_string(),
                model: model.to_string(),
                known_params: KnownParams {
                    model: Some(model.to_string()),
                    ..Default::default()
                },
                unknown_params: BTreeMap::new(),
                raw_body_json: Some(body),
                body_ref: None,
                body_shape: None,
                carving: None,
                ..Default::default()
            },
            response: ResponseLogRecord {
                status: 200,
                headers: BTreeMap::new(),
                body_preview: "{}".to_string(),
                bytes_len: 2,
                sse_events_count: 0,
                sse_event_counts: BTreeMap::new(),
                body_ref: None,
                timing_ref: None,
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
            transport_flags: vec!["reframed-by-snoop".to_string()],
        }
    }

    #[test]
    fn test_match_key_extraction_all_8_providers() {
        let registry = ProviderRegistry::embedded_default();

        // 1. Anthropic
        let r_anthropic = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[("anthropic-version", "2023-06-01"), ("x-api-key", "secret")],
            serde_json::json!({
                "model": "claude-3-5-sonnet-20241022",
                "system": "You are Claude.",
                "messages": [{"role": "user", "content": "Hello Anthropic"}]
            }),
        );
        let key = MatchKey::extract(&r_anthropic, &registry);
        assert_eq!(key.provider_family, "anthropic");
        assert_eq!(key.host, "api.anthropic.com");
        assert_eq!(key.normalized_path, "/v1/messages");
        assert_eq!(key.model_pattern, "claude-3-5-sonnet-20241022");
        assert_eq!(key.turn_signature.role_sequence, vec!["user"]);
        assert!(key.turn_signature.user_content_digest.is_some());

        // 2. OpenAI
        let r_openai = make_test_record(
            "api.openai.com",
            "/v1/chat/completions",
            "gpt-4o",
            &[("authorization", "Bearer sk-test"), ("openai-beta", "v2")],
            serde_json::json!({
                "model": "gpt-4o",
                "messages": [
                    {"role": "system", "content": "You are ChatGPT."},
                    {"role": "user", "content": "Hello OpenAI"}
                ]
            }),
        );
        let key = MatchKey::extract(&r_openai, &registry);
        assert_eq!(key.provider_family, "openai");
        assert_eq!(key.host, "api.openai.com");
        assert_eq!(key.normalized_path, "/v1/chat/completions");
        assert_eq!(key.model_pattern, "gpt-4o");
        assert_eq!(key.turn_signature.role_sequence, vec!["system", "user"]);
        assert!(key.turn_signature.user_content_digest.is_some());

        // 3. Google Gemini
        let r_gemini = make_test_record(
            "generativelanguage.googleapis.com",
            "/v1beta/models/gemini-2.5-flash:generateContent",
            "gemini-2.5-flash",
            &[("x-goog-api-client", "gl-rust/1.0")],
            serde_json::json!({
                "systemInstruction": {"parts": [{"text": "You are Gemini."}]},
                "contents": [{"role": "user", "parts": [{"text": "Hello Gemini"}]}]
            }),
        );
        let key = MatchKey::extract(&r_gemini, &registry);
        assert_eq!(key.provider_family, "google_gemini");
        assert_eq!(key.host, "generativelanguage.googleapis.com");
        assert_eq!(
            key.normalized_path,
            "/v1beta/models/:action:generateContent"
        );
        assert_eq!(key.model_pattern, "gemini-2.5-flash");
        assert_eq!(key.turn_signature.role_sequence, vec!["user"]);
        assert!(key.turn_signature.user_content_digest.is_some());

        // 4. Google CloudCode
        let r_cloudcode = make_test_record(
            "cloudcode-pa.googleapis.com",
            "/v1internal:generateCode",
            "gemini-2.5-flash",
            &[],
            serde_json::json!({
                "model": "gemini-2.5-flash",
                "request": {
                    "systemInstruction": {"parts": [{"text": "You are CloudCode."}]},
                    "contents": [{"role": "user", "parts": [{"text": "Hello CloudCode"}]}]
                }
            }),
        );
        let key = MatchKey::extract(&r_cloudcode, &registry);
        assert_eq!(key.provider_family, "google_cloudcode");
        assert_eq!(key.host, "cloudcode-pa.googleapis.com");
        assert_eq!(key.normalized_path, "/v1internal:generateCode");
        assert_eq!(key.turn_signature.role_sequence, vec!["user"]);
        assert!(key.turn_signature.user_content_digest.is_some());

        // 5. Ollama
        let r_ollama = make_test_record(
            "127.0.0.1",
            "/api/chat",
            "llama3.3:70b",
            &[("user-agent", "Ollama/0.5.0")],
            serde_json::json!({
                "model": "llama3.3:70b",
                "system": "You are Llama.",
                "messages": [{"role": "user", "content": "Hello Ollama"}]
            }),
        );
        let key = MatchKey::extract(&r_ollama, &registry);
        assert_eq!(key.provider_family, "ollama");
        assert_eq!(key.host, "127.0.0.1");
        assert_eq!(key.normalized_path, "/api/chat");
        assert_eq!(key.turn_signature.role_sequence, vec!["user"]);

        // 6. DeepSeek
        let r_deepseek = make_test_record(
            "api.deepseek.com",
            "/v1/chat/completions",
            "deepseek-reasoner",
            &[("authorization", "Bearer ds-key")],
            serde_json::json!({
                "model": "deepseek-reasoner",
                "messages": [{"role": "user", "content": "Hello DeepSeek"}]
            }),
        );
        let key = MatchKey::extract(&r_deepseek, &registry);
        assert_eq!(key.provider_family, "deepseek");
        assert_eq!(key.host, "api.deepseek.com");
        assert_eq!(key.normalized_path, "/v1/chat/completions");

        // 7. Mistral
        let r_mistral = make_test_record(
            "api.mistral.ai",
            "/v1/chat/completions",
            "mistral-large-latest",
            &[("authorization", "Bearer mistral-key")],
            serde_json::json!({
                "model": "mistral-large-latest",
                "messages": [{"role": "user", "content": "Hello Mistral"}]
            }),
        );
        let key = MatchKey::extract(&r_mistral, &registry);
        assert_eq!(key.provider_family, "mistral");
        assert_eq!(key.host, "api.mistral.ai");

        // 8. OpenRouter
        let r_openrouter = make_test_record(
            "openrouter.ai",
            "/api/v1/chat/completions",
            "anthropic/claude-3.5-sonnet",
            &[("http-referer", "https://snoop.dev"), ("x-title", "snoop")],
            serde_json::json!({
                "model": "anthropic/claude-3.5-sonnet",
                "messages": [{"role": "user", "content": "Hello OpenRouter"}]
            }),
        );
        let key = MatchKey::extract(&r_openrouter, &registry);
        assert_eq!(key.provider_family, "openrouter");
        assert_eq!(key.host, "openrouter.ai");
    }

    #[test]
    fn test_turn_signature_extraction_and_multi_turn_digest() {
        let single_turn_body = serde_json::json!({
            "messages": [
                {"role": "user", "content": "Analyze this code"}
            ]
        });
        let sig1 = TurnSignature::extract(Some(&single_turn_body), None);
        assert_eq!(sig1.role_sequence, vec!["user"]);
        assert_eq!(sig1.message_count, 1);
        assert!(sig1.user_content_digest.is_some());

        let multi_turn_body = serde_json::json!({
            "messages": [
                {"role": "user", "content": "Analyze this code"},
                {"role": "assistant", "content": "Here is the analysis."},
                {"role": "user", "content": "Refactor it."}
            ]
        });
        let sig2 = TurnSignature::extract(Some(&multi_turn_body), None);
        assert_eq!(sig2.role_sequence, vec!["user", "assistant", "user"]);
        assert_eq!(sig2.message_count, 3);
        assert!(sig2.user_content_digest.is_some());
        assert_ne!(sig1.user_content_digest, sig2.user_content_digest);

        // Same user prompt across different assistant responses should have different role sequences but stable user digest
        let multi_turn_body2 = serde_json::json!({
            "messages": [
                {"role": "user", "content": "Analyze this code"},
                {"role": "assistant", "content": "Alternative analysis."},
                {"role": "user", "content": "Refactor it."}
            ]
        });
        let sig3 = TurnSignature::extract(Some(&multi_turn_body2), None);
        assert_eq!(sig2.user_content_digest, sig3.user_content_digest);
    }

    #[test]
    fn test_bipartite_greedy_matcher_telemetry_vs_model_calls() {
        let registry = ProviderRegistry::embedded_default();

        // Build a 25-call archive on left with 23 telemetry calls and 2 model calls
        let mut left_records = Vec::new();
        for i in 0..23 {
            let tel_rec = make_test_record(
                "telemetry.anthropic.com",
                "/v1/metrics",
                "none",
                &[],
                serde_json::json!({"metric_id": i, "data": "ping"}),
            );
            left_records.push(tel_rec);
        }

        let model_rec_1 = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[("anthropic-version", "2023-06-01")],
            serde_json::json!({
                "model": "claude-3-5-sonnet-20241022",
                "messages": [{"role": "user", "content": "Task 1"}]
            }),
        );
        let model_rec_2 = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[("anthropic-version", "2023-06-01")],
            serde_json::json!({
                "model": "claude-3-5-sonnet-20241022",
                "messages": [{"role": "user", "content": "Task 2"}]
            }),
        );
        left_records.push(model_rec_1);
        left_records.push(model_rec_2);

        // Build a 2-call archive on right with just the 2 model calls (in reverse order)
        let right_model_2 = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[("anthropic-version", "2023-06-01")],
            serde_json::json!({
                "model": "claude-3-5-sonnet-20241022",
                "messages": [{"role": "user", "content": "Task 2"}]
            }),
        );
        let right_model_1 = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[("anthropic-version", "2023-06-01")],
            serde_json::json!({
                "model": "claude-3-5-sonnet-20241022",
                "messages": [{"role": "user", "content": "Task 1"}]
            }),
        );
        let right_records = vec![right_model_2, right_model_1];

        let matcher = BipartiteMatcher::default();
        let (pairs, unmatched_left, unmatched_right) = matcher.match_records(
            &left_records,
            &right_records,
            MatchMode::Canonical,
            &registry,
        );

        assert_eq!(pairs.len(), 2, "Both model calls should be paired");
        assert_eq!(
            unmatched_left.len(),
            23,
            "23 telemetry calls should be unmatched on left"
        );
        assert_eq!(
            unmatched_right.len(),
            0,
            "All right records should be matched"
        );

        // Check that task 1 is paired with right_model_1 and task 2 with right_model_2
        let pair_1 = pairs.iter().find(|p| p.left_index == 23).unwrap();
        assert_eq!(pair_1.right_index, 1);
        assert!(pair_1.score.user_digest_match);

        let pair_2 = pairs.iter().find(|p| p.left_index == 24).unwrap();
        assert_eq!(pair_2.right_index, 0);
        assert!(pair_2.score.user_digest_match);
    }

    #[test]
    fn test_system_prompt_canonicalization_and_diffing() {
        let raw_crlf = "You are an AI assistant.\r\n\r\nFollow instructions carefully.   \r\n";
        let raw_lf = "You are an AI assistant.\n\nFollow instructions carefully.\n";

        let diff = SystemPromptCanonicalizer::diff(Some(raw_crlf), Some(raw_lf));
        assert!(
            diff.is_identical,
            "Whitespace/CRLF differences should be canonicalized to identical"
        );
        assert_eq!(diff.left_digest, diff.right_digest);
        assert_eq!(diff.changed_lines_count, 0);

        let different_prompt = "You are a specialized code refactoring assistant.\n";
        let diff2 = SystemPromptCanonicalizer::diff(Some(raw_lf), Some(different_prompt));
        assert!(!diff2.is_identical);
        assert!(diff2.text_diff_unified.is_some());
        assert!(diff2.changed_lines_count > 0);
    }

    #[test]
    fn test_tool_schema_cross_format_normalization() {
        let anthropic_tool = serde_json::json!({
            "name": "read_file",
            "description": "Reads a file from disk",
            "input_schema": {
                "type": "OBJECT",
                "properties": {
                    "path": {"type": "STRING"}
                },
                "required": ["path"]
            }
        });

        let openai_tool = serde_json::json!({
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Reads a file from disk",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"}
                    },
                    "required": ["path"]
                },
                "strict": true
            }
        });

        let norm_anthropic = ToolSchemaNormalizer::normalize_tool(&anthropic_tool).unwrap();
        let norm_openai = ToolSchemaNormalizer::normalize_tool(&openai_tool).unwrap();

        assert_eq!(norm_anthropic.name, norm_openai.name);
        assert_eq!(norm_anthropic.description, norm_openai.description);
        assert_eq!(norm_anthropic.parameters, norm_openai.parameters);
        assert_eq!(norm_anthropic.schema_digest, norm_openai.schema_digest);

        let diffs =
            ToolSchemaNormalizer::diff_tools(&[norm_anthropic], std::slice::from_ref(&norm_openai));
        assert_eq!(diffs.len(), 1);
        // Note: strict differed (None vs Some(true)), so tool is modified on strictness
        assert_eq!(diffs[0].name, "read_file");
        assert_eq!(diffs[0].strict_diff, Some((None, Some(true))));
        assert!(diffs[0].parameter_deltas.is_empty());
    }

    #[test]
    fn test_harness_identity_header_isolation() {
        assert_eq!(
            classify_header("user-agent"),
            HeaderCategory::HarnessIdentity
        );
        assert_eq!(
            classify_header("x-stainless-lang"),
            HeaderCategory::HarnessIdentity
        );
        assert_eq!(
            classify_header("x-goog-api-client"),
            HeaderCategory::HarnessIdentity
        );
        assert_eq!(
            classify_header("x-pi-agent"),
            HeaderCategory::HarnessIdentity
        );

        assert_eq!(classify_header("date"), HeaderCategory::Volatile);
        assert_eq!(classify_header("traceparent"), HeaderCategory::Volatile);
        assert_eq!(classify_header("authorization"), HeaderCategory::Volatile);
        assert_eq!(
            classify_header("x-cloudaicompanion-trace-id"),
            HeaderCategory::Volatile
        );

        let policy = DiffPolicy::default();
        assert!(
            policy
                .volatile_pointers
                .contains("/response/headers/x-cloudaicompanion-trace-id")
        );
        let mut deltas = Vec::new();
        DiffEngine::compare_values(
            &serde_json::json!({"response": {"headers": {
                "x-cloudaicompanion-trace-id": "trace-a"
            }}}),
            &serde_json::json!({"response": {"headers": {
                "x-cloudaicompanion-trace-id": "trace-b"
            }}}),
            "/matched_pair/0",
            &policy,
            &mut deltas,
        );
        assert!(deltas.is_empty());

        assert_eq!(
            classify_header("anthropic-version"),
            HeaderCategory::Semantic
        );
        assert_eq!(classify_header("anthropic-beta"), HeaderCategory::Semantic);
        assert_eq!(classify_header("openai-beta"), HeaderCategory::Semantic);

        let registry = ProviderRegistry::embedded_default();
        let left = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[
                ("user-agent", "claude-cli/2.1.75"),
                ("anthropic-version", "2023-06-01"),
            ],
            serde_json::json!({"model": "claude-3-5-sonnet-20241022"}),
        );
        let right = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[
                ("user-agent", "pi/1.0.0"),
                ("anthropic-version", "2023-06-01"),
            ],
            serde_json::json!({"model": "claude-3-5-sonnet-20241022"}),
        );

        let rollup = DimensionalRollup::compute(&left, &right, &registry);
        assert!(
            !rollup.headers.has_semantic_header_mismatch,
            "user-agent difference alone must NOT trigger semantic header mismatch"
        );
        assert_eq!(rollup.headers.harness_identity_deltas.len(), 1);
        assert_eq!(rollup.headers.semantic_header_deltas.len(), 0);
        assert_eq!(rollup.summary, "IDENTICAL_PARITY");
    }

    #[test]
    fn test_positional_vs_canonical_matching() {
        let registry = ProviderRegistry::embedded_default();

        let rec_a = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[],
            serde_json::json!({"messages": [{"role": "user", "content": "Prompt A"}]}),
        );
        let rec_b = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[],
            serde_json::json!({"messages": [{"role": "user", "content": "Prompt B"}]}),
        );

        let left_records = vec![rec_a.clone(), rec_b.clone()];
        // Right is reversed: B then A
        let right_records = vec![rec_b.clone(), rec_a.clone()];

        let matcher = BipartiteMatcher::default();

        // Positional matching maps 0 -> 0 (A -> B) and 1 -> 1 (B -> A)
        let (pos_pairs, pos_un_l, pos_un_r) = matcher.match_records(
            &left_records,
            &right_records,
            MatchMode::Positional,
            &registry,
        );
        assert_eq!(pos_pairs.len(), 2);
        assert_eq!(pos_un_l.len(), 0);
        assert_eq!(pos_un_r.len(), 0);
        assert_eq!(pos_pairs[0].left_index, 0);
        assert_eq!(pos_pairs[0].right_index, 0);
        assert!(!pos_pairs[0].score.user_digest_match);

        // Canonical matching maps 0 -> 1 (A -> A) and 1 -> 0 (B -> B)
        let (canon_pairs, canon_un_l, canon_un_r) = matcher.match_records(
            &left_records,
            &right_records,
            MatchMode::Canonical,
            &registry,
        );
        assert_eq!(canon_pairs.len(), 2);
        assert_eq!(canon_un_l.len(), 0);
        assert_eq!(canon_un_r.len(), 0);
        assert_eq!(canon_pairs[0].left_index, 0);
        assert_eq!(canon_pairs[0].right_index, 1);
        assert!(canon_pairs[0].score.user_digest_match);
        assert_eq!(canon_pairs[1].left_index, 1);
        assert_eq!(canon_pairs[1].right_index, 0);
        assert!(canon_pairs[1].score.user_digest_match);
    }

    #[test]
    fn test_locality_tie_breaking() {
        let registry = ProviderRegistry::embedded_default();

        // Left has one record at index 1
        let left_dummy = make_test_record(
            "api.anthropic.com",
            "/dummy",
            "none",
            &[],
            serde_json::json!({}),
        );
        let left_target = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[],
            serde_json::json!({"messages": [{"role": "user", "content": "Identical Prompt"}]}),
        );
        let left_records = vec![left_dummy, left_target];

        // Right has two identical records at index 0 and index 1
        let right_0 = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[],
            serde_json::json!({"messages": [{"role": "user", "content": "Identical Prompt"}]}),
        );
        let right_1 = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[],
            serde_json::json!({"messages": [{"role": "user", "content": "Identical Prompt"}]}),
        );
        let right_records = vec![right_0, right_1];

        let matcher = BipartiteMatcher::default();
        let (pairs, _un_l, _un_r) = matcher.match_records(
            &left_records,
            &right_records,
            MatchMode::Canonical,
            &registry,
        );

        // left_records[1] should tie-break to right_records[1] because |1 - 1| = 0 < |1 - 0| = 1
        let matched_target = pairs.iter().find(|p| p.left_index == 1).unwrap();
        assert_eq!(
            matched_target.right_index, 1,
            "Locality tie-breaking should prefer closest index distance"
        );
    }

    #[test]
    fn test_semantic_header_discrepancy_detection() {
        let registry = ProviderRegistry::embedded_default();

        let left = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[
                ("anthropic-version", "2023-06-01"),
                ("anthropic-beta", "prompt-caching-2024-07-25"),
            ],
            serde_json::json!({"messages": [{"role": "user", "content": "Hello"}]}),
        );
        let right = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[
                ("anthropic-version", "2023-06-01"),
                ("anthropic-beta", "tools-2024-04-04"),
            ],
            serde_json::json!({"messages": [{"role": "user", "content": "Hello"}]}),
        );

        let rollup = DimensionalRollup::compute(&left, &right, &registry);
        assert!(rollup.headers.has_semantic_header_mismatch);
        assert_eq!(rollup.headers.semantic_header_deltas.len(), 1);
        assert!(rollup.has_semantic_differences);
        assert!(rollup.summary.contains("semantic_headers"));
    }

    #[test]
    fn test_tool_schema_gemini_uppercase_normalization() {
        let gemini_tool = serde_json::json!({
            "name": "calculate",
            "description": "Calculates math expression",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "expression": {
                        "type": "STRING",
                        "description": "The math expression"
                    },
                    "precision": {
                        "type": "INTEGER"
                    }
                },
                "required": ["expression"]
            }
        });

        let norm = ToolSchemaNormalizer::normalize_tool(&gemini_tool).unwrap();
        assert_eq!(norm.name, "calculate");
        assert_eq!(
            norm.parameters.pointer("/type").and_then(|v| v.as_str()),
            Some("object")
        );
        assert_eq!(
            norm.parameters
                .pointer("/properties/expression/type")
                .and_then(|v| v.as_str()),
            Some("string")
        );
        assert_eq!(
            norm.parameters
                .pointer("/properties/precision/type")
                .and_then(|v| v.as_str()),
            Some("integer")
        );
    }

    #[test]
    fn test_diff_archives_semantic_e2e() -> Result<()> {
        let left_rec = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[
                ("anthropic-version", "2023-06-01"),
                ("user-agent", "claude-cli/1.0"),
            ],
            serde_json::json!({
                "model": "claude-3-5-sonnet-20241022",
                "system": "You are an assistant.",
                "messages": [{"role": "user", "content": "Help me write a test"}]
            }),
        );
        let right_rec = make_test_record(
            "api.anthropic.com",
            "/v1/messages",
            "claude-3-5-sonnet-20241022",
            &[
                ("anthropic-version", "2023-06-01"),
                ("user-agent", "pi/2.0"),
            ],
            serde_json::json!({
                "model": "claude-3-5-sonnet-20241022",
                "system": "You are an assistant.",
                "messages": [{"role": "user", "content": "Help me write a test"}]
            }),
        );

        let temp_dir = tempfile::tempdir()?;
        let left_file = temp_dir.path().join("left.jsonl");
        let right_file = temp_dir.path().join("right.jsonl");

        std::fs::write(
            &left_file,
            format!("{}\n", serde_json::to_string(&left_rec)?),
        )?;
        std::fs::write(
            &right_file,
            format!("{}\n", serde_json::to_string(&right_rec)?),
        )?;

        let policy = DiffPolicy::default();
        let report =
            DiffEngine::diff_archives_semantic(&left_file, &right_file, &policy, MatchMode::Auto)?;

        assert_eq!(report.policy_name, "default");
        assert!(report.semantic_report.is_some());
        let sem = report.semantic_report.unwrap();
        assert_eq!(sem.total_matched, 1);
        assert_eq!(sem.total_semantic_discrepancies, 0);
        assert_eq!(sem.matched_pairs[0].left_index, 0);
        assert_eq!(sem.matched_pairs[0].right_index, 0);
        assert!(sem.matched_pairs[0].score.user_digest_match);

        let rollup = sem.matched_pairs[0].dimensional_rollup.as_ref().unwrap();
        assert_eq!(rollup.summary, "IDENTICAL_PARITY");
        assert_eq!(rollup.headers.harness_identity_deltas.len(), 1);
        assert_eq!(rollup.headers.semantic_header_deltas.len(), 0);

        Ok(())
    }
}
