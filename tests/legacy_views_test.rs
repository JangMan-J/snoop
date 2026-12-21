//! G1 + G2 gates: legacy views derived from carvings.
//!
//! G1 (reproduction): `derive_known_params` / `derive_body_shape` must
//! reproduce the registry-driven extractor's output for dialects the registry
//! handled well (anthropic/openai shapes) — strict supersets allowed.
//! G2 (superset): dialects the registry's `build_body_shape` was blind to
//! (gemini/cloudcode `contents`) must yield non-empty message shapes.

use snoop::carver::carve_json;
use snoop::models::KnownParams;
use snoop::shape_extractor::{ShapeExtractor, build_body_shape};
use snoop::views::legacy::{derive_body_shape, derive_known_params};
use std::collections::BTreeMap;

fn old_extraction(
    body: &serde_json::Value,
    host: &str,
    path: &str,
) -> (KnownParams, snoop::models::BodyShape) {
    let extractor = ShapeExtractor::new();
    let headers = BTreeMap::new();
    let result = extractor.extract(Some(body), &headers, host, path);
    (result.known_params, build_body_shape(body))
}

/// Superset rule: every field the old extractor populated must be reproduced
/// exactly; fields the old extractor missed may be filled in.
fn assert_known_params_superset(old: &KnownParams, derived: &KnownParams, ctx: &str) {
    if old.model.is_some() {
        assert_eq!(old.model, derived.model, "{ctx}: model regressed");
    }
    if old.max_tokens.is_some() {
        assert_eq!(
            old.max_tokens, derived.max_tokens,
            "{ctx}: max_tokens regressed"
        );
    }
    if old.temperature.is_some() {
        assert_eq!(
            old.temperature, derived.temperature,
            "{ctx}: temperature regressed"
        );
    }
    if old.stream.is_some() {
        assert_eq!(old.stream, derived.stream, "{ctx}: stream regressed");
    }
    if old.thinking.is_some() {
        assert_eq!(old.thinking, derived.thinking, "{ctx}: thinking regressed");
    }
    if old.system_prompt_len > 0 {
        assert_eq!(
            old.system_prompt_len, derived.system_prompt_len,
            "{ctx}: system_prompt_len regressed"
        );
    }
    if old.messages_count > 0 {
        assert_eq!(
            old.messages_count, derived.messages_count,
            "{ctx}: messages_count regressed"
        );
    }
    if old.tools_count > 0 {
        assert_eq!(
            old.tools_count, derived.tools_count,
            "{ctx}: tools_count regressed"
        );
        assert_eq!(
            old.tools_list, derived.tools_list,
            "{ctx}: tools_list regressed"
        );
    }
}

#[test]
fn derived_views_preserve_known_fields() {
    for (host, url_path, request) in [
        (
            "api.openai.com",
            "/v1/chat/completions",
            serde_json::json!({"model":"test","messages":[{"role":"user","content":"hi"}],"temperature":0.4}),
        ),
        (
            "generativelanguage.googleapis.com",
            "/v1/models/test:generateContent",
            serde_json::json!({"contents":[{"role":"user","parts":[{"text":"hi"}]}]}),
        ),
    ] {
        let body = &request;
        let ctx = host.to_owned();
        let (old_params, old_shape) = old_extraction(body, host, url_path);
        let carving = carve_json(body);
        let derived_params = derive_known_params(&carving, url_path);
        let derived_shape = derive_body_shape(&carving);

        assert_known_params_superset(&old_params, &derived_params, &ctx);

        assert_eq!(
            old_shape.top_level_keys, derived_shape.top_level_keys,
            "{ctx}: top_level_keys"
        );
        assert_eq!(
            old_shape.body_digest, derived_shape.body_digest,
            "{ctx}: body_digest"
        );
        if old_shape.system.is_some() {
            assert_eq!(
                old_shape.system, derived_shape.system,
                "{ctx}: system digest"
            );
        }
        if !old_shape.messages.is_empty() {
            assert_eq!(
                old_shape.messages, derived_shape.messages,
                "{ctx}: messages"
            );
        }
        if !old_shape.tools.is_empty() {
            assert_eq!(old_shape.tools, derived_shape.tools, "{ctx}: tools");
        }
    }
}
// ---------------------------------------------------------------------------
// G1 exact equality on registry-native dialects
// ---------------------------------------------------------------------------

#[test]
fn g1_anthropic_dialect_derives_exactly() {
    let body = serde_json::json!({
        "model": "claude-sonnet-4-6",
        "max_tokens": 64000,
        "temperature": 0.5,
        "stream": true,
        "thinking": {"type": "enabled", "budget_tokens": 16000},
        "system": [
            {"type": "text", "text": "You are a rigorous assistant. Keep every answer concise and complete."},
            {"type": "text", "text": "Second block."}
        ],
        "messages": [
            {"role": "user", "content": "hello"},
            {"role": "assistant", "content": [
                {"type": "text", "text": "hi"},
                {"type": "tool_use", "id": "toolu_01", "name": "ls", "input": {"path": "."}}
            ]}
        ],
        "tools": [
            {"name": "ls", "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}}
        ]
    });
    let (old_params, old_shape) = old_extraction(&body, "api.anthropic.com", "/v1/messages");
    let carving = carve_json(&body);
    assert_eq!(old_params, derive_known_params(&carving, "/v1/messages"));
    assert_eq!(old_shape, derive_body_shape(&carving));
}

#[test]
fn g1_openai_dialect_with_tool_calls_derives_exactly() {
    let body = serde_json::json!({
        "model": "gpt-5.6-sol",
        "max_completion_tokens": 32000,
        "stream": false,
        "messages": [
            {"role": "system", "content": "You are terse."},
            {"role": "user", "content": "list files"},
            {"role": "assistant", "content": null, "tool_calls": [
                {"id": "call_1", "type": "function", "function": {"name": "ls", "arguments": "{}"}}
            ]}
        ],
        "tools": [
            {"type": "function", "function": {"name": "ls", "parameters": {"type": "object", "properties": {}}}}
        ]
    });
    let (old_params, old_shape) = old_extraction(&body, "api.openai.com", "/v1/chat/completions");
    let carving = carve_json(&body);
    let derived_params = derive_known_params(&carving, "/v1/chat/completions");
    assert_eq!(old_params, derived_params);
    assert_eq!(old_params.system_prompt_len, "You are terse.".len());
    assert_eq!(old_shape, derive_body_shape(&carving));
}

// ---------------------------------------------------------------------------
// G2: dialects the registry-era BodyShape was blind to
// ---------------------------------------------------------------------------

#[test]
fn g2_cloudcode_message_and_tool_shapes_are_visible() {
    let body = serde_json::json!({
        "project": "synthetic-project",
        "model": "gemini-3.6-flash-low",
        "request": {
            "contents": [
                {"role": "user", "parts": [{"text": "hi"}]},
                {"role": "model", "parts": [{"text": "hello"}]}
            ],
            "systemInstruction": {"role": "user", "parts": [{"text": "You are Antigravity."}]},
            "generationConfig": {"maxOutputTokens": 65536},
            "tools": [{"functionDeclarations": [
                {"name": "read_file", "parameters": {"type": "object", "properties": {}}}
            ]}]
        },
        "requestType": "agent"
    });
    // The registry-era shape builder is blind to this dialect.
    let old_shape = build_body_shape(&body);
    assert!(old_shape.messages.is_empty());
    assert!(old_shape.tools.is_empty());
    assert!(old_shape.system.is_none());

    let carving = carve_json(&body);
    let derived_shape = derive_body_shape(&carving);
    assert_eq!(derived_shape.messages.len(), 2, "contents visible");
    assert_eq!(derived_shape.messages[0].role, "user");
    assert_eq!(derived_shape.messages[1].role, "model");
    assert!(
        !derived_shape.messages[0].blocks.is_empty(),
        "parts carved as blocks"
    );
    assert_eq!(derived_shape.tools.len(), 1);
    assert_eq!(derived_shape.tools[0].name, "read_file");
    assert!(derived_shape.tools[0].schema_digest.is_some());
    assert!(derived_shape.system.is_some(), "systemInstruction digested");

    let derived_params = derive_known_params(&carving, "/v1internal:streamGenerateContent");
    assert_eq!(derived_params.messages_count, 2);
    assert_eq!(derived_params.max_tokens, Some(65536));
    assert_eq!(derived_params.tools_count, 1);
    assert_eq!(derived_params.tools_list, vec!["read_file".to_string()]);
    assert_eq!(
        derived_params.system_prompt_len,
        "You are Antigravity.".len()
    );
}

#[test]
fn g2_ollama_options_params_are_visible() {
    let body = serde_json::json!({
        "model": "qwen3:32b",
        "options": {"num_predict": 2048, "temperature": 0.6, "think": true},
        "messages": [{"role": "user", "content": "hi"}]
    });
    let derived = derive_known_params(&carve_json(&body), "/api/chat");
    assert_eq!(derived.max_tokens, Some(2048));
    assert_eq!(derived.temperature, Some(0.6));
    assert_eq!(derived.thinking, Some(serde_json::json!(true)));
}

#[test]
fn model_falls_back_to_url_path() {
    let body = serde_json::json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]});
    let derived = derive_known_params(
        &carve_json(&body),
        "/v1beta/models/gemini-2.5-flash:generateContent",
    );
    assert_eq!(derived.model.as_deref(), Some("gemini-2.5-flash"));
}

#[test]
fn g2_top_level_max_output_tokens_is_visible() {
    // Registry-era gemini alias `/max_output_tokens` (providers/google_gemini
    // and providers/openai both list it) must be reproduced by the derived
    // view: the union lists cover every alias that appeared in providers/*.json.
    let body = serde_json::json!({
        "model": "gemini-2.5-pro",
        "max_output_tokens": 65536,
        "stream": true,
        "thinking_config": {"thinking_budget": 8192}
    });
    let derived = derive_known_params(&carve_json(&body), "");
    assert_eq!(derived.model.as_deref(), Some("gemini-2.5-pro"));
    assert_eq!(derived.max_tokens, Some(65536));
    assert_eq!(derived.stream, Some(true));
}
