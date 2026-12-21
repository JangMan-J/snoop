use snoop::models::{ProviderRegistry, analyze_request_json_with_registry};
use std::collections::BTreeMap;

#[test]
fn test_empirical_multi_message_system_prompt_length_accumulation() {
    let registry = ProviderRegistry::embedded_default();

    // 1. Single system message
    let headers = BTreeMap::from([("user-agent".to_string(), "OpenAI/Python 1.0".to_string())]);
    let body_single = serde_json::json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "System prompt"}
        ]
    });
    let (_, known_single, _) = analyze_request_json_with_registry(
        Some(&body_single),
        &headers,
        "api.openai.com",
        "/v1/chat/completions",
        &registry,
    );
    assert_eq!(known_single.system_prompt_len, 13);

    // 2. Multiple system and developer messages combined
    let body_multi = serde_json::json!({
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "System prompt 1 (15)"}, // 20 chars
            {"role": "developer", "content": "Developer instructions"}, // 22 chars
            {"role": "user", "content": "User message here"}, // User message should be ignored for system_prompt_len
            {"role": "developer", "content": "Developer rules 2"}, // 17 chars
            {"role": "system", "content": "System prompt 2"} // 15 chars
        ]
    });
    let (_, known_multi, _) = analyze_request_json_with_registry(
        Some(&body_multi),
        &headers,
        "api.openai.com",
        "/v1/chat/completions",
        &registry,
    );
    let expected_len = "System prompt 1 (15)".len()
        + "Developer instructions".len()
        + "Developer rules 2".len()
        + "System prompt 2".len();
    assert_eq!(known_multi.system_prompt_len, expected_len);
    assert_eq!(known_multi.system_prompt_len, 20 + 22 + 17 + 15);
    assert_eq!(known_multi.system_prompt_len, 74);

    // 3. Developer role message with content array of text blocks
    let body_content_array = serde_json::json!({
        "model": "o3-mini",
        "messages": [
            {
                "role": "developer",
                "content": [
                    {"type": "text", "text": "Block 1 content"},
                    {"type": "text", "text": "Block 2 content"}
                ]
            }
        ]
    });
    let (_, known_array, _) = analyze_request_json_with_registry(
        Some(&body_content_array),
        &headers,
        "api.openai.com",
        "/v1/chat/completions",
        &registry,
    );
    assert_eq!(
        known_array.system_prompt_len,
        "Block 1 content".len() + "Block 2 content".len()
    );
    assert_eq!(known_array.system_prompt_len, 15 + 15);
    assert_eq!(known_array.system_prompt_len, 30);
}

#[test]
fn test_empirical_responses_instructions_count_as_system_prompt() {
    let registry = ProviderRegistry::embedded_default();
    let headers = BTreeMap::from([("user-agent".to_string(), "pi/1.5.2".to_string())]);
    let instructions = "Follow the protocol exactly.";
    let body = serde_json::json!({
        "type": "response.create",
        "model": "gpt-test",
        "instructions": instructions,
        "input": [{"role": "user", "content": [{"type": "input_text", "text": "Ping"}]}],
        "stream": true
    });
    let (_, known, unknown) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "chatgpt.com",
        "/backend-api/codex/responses",
        &registry,
    );
    assert_eq!(known.system_prompt_len, instructions.len());
    assert!(!unknown.contains_key("instructions"));

    // A bare string `input` is user content, not a system prompt.
    let body_input_string = serde_json::json!({
        "type": "response.create",
        "model": "gpt-test",
        "input": "Ping",
        "stream": true
    });
    let (_, known_input_string, _) = analyze_request_json_with_registry(
        Some(&body_input_string),
        &headers,
        "chatgpt.com",
        "/backend-api/codex/responses",
        &registry,
    );
    assert_eq!(known_input_string.system_prompt_len, 0);
}

#[test]
fn test_empirical_grok_build_responses_extraction() {
    let registry = ProviderRegistry::embedded_default();
    let headers = BTreeMap::from([(
        "user-agent".to_string(),
        "grok-shell/1.0.89 (linux; x86_64)".to_string(),
    )]);
    let system = "You are Grok Build.";
    let body = serde_json::json!({
        "model": "grok-4.7-build-fast",
        "instructions": system,
        "input": [{"role": "user", "content": [{"type": "input_text", "text": "Ping"}]}],
        "tools": [{"type": "function", "name": "read_file", "parameters": {"type": "object"}}],
        "reasoning": {"effort": "high", "summary": "concise"},
        "stream": true
    });
    let (harness, known, unknown) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "cli-chat-proxy.grok.com",
        "/v1/responses",
        &registry,
    );
    assert_eq!(harness, "grok");
    assert_eq!(known.model.as_deref(), Some("grok-4.7-build-fast"));
    assert_eq!(known.system_prompt_len, system.len());
    assert_eq!(known.tools_list, ["read_file"]);
    assert!(!unknown.contains_key("instructions"));
}

#[test]
fn test_empirical_gemini_max_output_tokens_extraction() {
    let registry = ProviderRegistry::embedded_default();

    let mut headers = BTreeMap::new();
    headers.insert(
        "x-goog-api-client".to_string(),
        "gl-python/3.11.0".to_string(),
    );

    // 1. Extraction from /generationConfig/maxOutputTokens
    let body_nested = serde_json::json!({
        "model": "gemini-2.5-pro",
        "generationConfig": {
            "maxOutputTokens": 65536
        },
        "contents": [{"role": "user", "parts": [{"text": "Hello"}]}]
    });
    let (_, known_nested, _) = analyze_request_json_with_registry(
        Some(&body_nested),
        &headers,
        "generativelanguage.googleapis.com",
        "/v1beta/models/gemini-2.5-pro:generateContent",
        &registry,
    );
    assert_eq!(known_nested.max_tokens, Some(65536));

    // 2. Extraction from root /max_output_tokens
    let body_root = serde_json::json!({
        "model": "gemini-2.5-flash",
        "max_output_tokens": 16384,
        "contents": [{"role": "user", "parts": [{"text": "Hello"}]}]
    });
    let (_, known_root, _) = analyze_request_json_with_registry(
        Some(&body_root),
        &headers,
        "generativelanguage.googleapis.com",
        "/v1beta/models/gemini-2.5-flash:generateContent",
        &registry,
    );
    assert_eq!(known_root.max_tokens, Some(16384));

    // 3. Precedence test: when both /generationConfig/maxOutputTokens and /max_output_tokens are provided
    let body_both = serde_json::json!({
        "model": "gemini-2.5-pro",
        "generationConfig": {
            "maxOutputTokens": 8192
        },
        "max_output_tokens": 4096,
        "contents": [{"role": "user", "parts": [{"text": "Hello"}]}]
    });
    let (_, known_both, _) = analyze_request_json_with_registry(
        Some(&body_both),
        &headers,
        "generativelanguage.googleapis.com",
        "/v1beta/models/gemini-2.5-pro:generateContent",
        &registry,
    );
    assert_eq!(known_both.max_tokens, Some(8192));
}
