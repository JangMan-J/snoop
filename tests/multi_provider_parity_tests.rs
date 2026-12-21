use snoop::diff::{DiffEngine, DiffPolicy};
use snoop::map::{AttributionEngine, RuleSet};
use snoop::models::{
    CaptureRecord, ProviderRegistry, RequestLogRecord, ResponseLogRecord,
    analyze_request_json_with_registry,
};
use std::collections::BTreeMap;

// ============================================================================
// TIER 1: HAPPY-PATH UNIT & INTEGRATION TESTS
// ============================================================================

#[test]
fn test_tier1_provider_registry_loads_all_embedded_scaffolds() {
    let registry = ProviderRegistry::embedded_default();
    assert_eq!(
        registry.providers.len(),
        ProviderRegistry::EMBEDDED_PROVIDER_FILES.len(),
        "Every embedded provider definition must load"
    );

    let expected_ids = vec![
        "anthropic",
        "openai",
        "openai-codex",
        "google_gemini",
        "google_cloudcode",
        "ollama",
        "deepseek",
        "mistral",
        "openrouter",
    ];
    for id in expected_ids {
        assert!(
            registry.providers.iter().any(|p| p.id == id),
            "Registry missing scaffold for provider: {}",
            id
        );
    }
}

#[test]
fn test_tier1_anthropic_signature_matching_and_extraction() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert("anthropic-version".to_string(), "2023-06-01".to_string());
    headers.insert("user-agent".to_string(), "claude-cli/2.1.220".to_string());

    let body = serde_json::json!({
        "model": "claude-3-7-sonnet-20250219",
        "max_tokens": 64000,
        "thinking": {"type": "enabled", "budget_tokens": 16000},
        "system": "System prompt",
        "messages": [{"role": "user", "content": "Hello"}]
    });

    let matched = registry.detect_provider(
        &headers,
        Some("api.anthropic.com"),
        Some("/v1/messages"),
        Some(&body),
    );
    assert!(matched.is_some(), "Anthropic request should match registry");
    let provider = matched.unwrap();
    assert_eq!(provider.id, "anthropic");

    let (harness, known, unknown) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "api.anthropic.com",
        "/v1/messages",
        &registry,
    );
    assert_eq!(known.model.as_deref(), Some("claude-3-7-sonnet-20250219"));
    assert_eq!(known.max_tokens, Some(64000));
    assert!(known.thinking.is_some());
    assert!(unknown.is_empty());
    assert_eq!(harness, "claude-code");
}

#[test]
fn test_tier1_openai_signature_matching_and_extraction() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert("openai-beta".to_string(), "reasoning-2025-01".to_string());
    headers.insert("user-agent".to_string(), "OpenAI/Python 1.55.0".to_string());

    let body = serde_json::json!({
        "model": "o3-mini",
        "max_completion_tokens": 16000,
        "reasoning_effort": "high",
        "messages": [{"role": "user", "content": "Solve math puzzle"}]
    });

    let matched = registry.detect_provider(
        &headers,
        Some("api.openai.com"),
        Some("/v1/chat/completions"),
        Some(&body),
    );
    assert!(matched.is_some(), "OpenAI request should match registry");
    assert_eq!(matched.unwrap().id, "openai");

    let (_, known, _) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "api.openai.com",
        "/v1/chat/completions",
        &registry,
    );
    assert_eq!(known.model.as_deref(), Some("o3-mini"));
    assert_eq!(known.max_tokens, Some(16000));
    assert_eq!(known.thinking, Some(serde_json::json!("high")));
}

#[test]
fn test_tier1_gemini_signature_matching_and_extraction() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert(
        "x-goog-api-client".to_string(),
        "gl-python/3.11.0".to_string(),
    );
    headers.insert("user-agent".to_string(), "Antigravity/2.0".to_string());

    let body = serde_json::json!({
        "model": "gemini-2.5-pro",
        "generationConfig": {
            "maxOutputTokens": 65536,
            "thinkingConfig": {"thinking_budget": 8192}
        },
        "contents": [{"role": "user", "parts": [{"text": "Explain quantum computing"}]}]
    });

    let matched = registry.detect_provider(
        &headers,
        Some("generativelanguage.googleapis.com"),
        Some("/v1beta/models/gemini-2.5-pro:generateContent"),
        Some(&body),
    );
    assert!(
        matched.is_some(),
        "Google Gemini request should match registry"
    );
    assert_eq!(matched.unwrap().id, "google_gemini");

    let (_, known, _) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "generativelanguage.googleapis.com",
        "/v1beta/models/gemini-2.5-pro:generateContent",
        &registry,
    );
    assert_eq!(known.model.as_deref(), Some("gemini-2.5-pro"));
    assert_eq!(known.max_tokens, Some(65536));
}

#[test]
fn test_tier1_ollama_signature_matching_and_extraction() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert(
        "user-agent".to_string(),
        "ollama/0.5.7 (x86_64-linux)".to_string(),
    );

    let body = serde_json::json!({
        "model": "llama3.3:70b",
        "stream": true,
        "options": {
            "temperature": 0.7,
            "num_predict": 4096
        },
        "messages": [{"role": "user", "content": "Local model query"}]
    });

    let matched = registry.detect_provider(
        &headers,
        Some("localhost:11434"),
        Some("/api/chat"),
        Some(&body),
    );
    assert!(matched.is_some(), "Ollama request should match registry");
    assert_eq!(matched.unwrap().id, "ollama");

    let (_, known, _) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "localhost:11434",
        "/api/chat",
        &registry,
    );
    assert_eq!(known.model.as_deref(), Some("llama3.3:70b"));
    assert_eq!(known.max_tokens, Some(4096));
    assert_eq!(known.temperature, Some(0.7));
}

#[test]
fn test_tier1_deepseek_signature_matching_and_extraction() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert(
        "user-agent".to_string(),
        "DeepSeek/Python 1.1.0".to_string(),
    );

    let body = serde_json::json!({
        "model": "deepseek-reasoner",
        "max_tokens": 8192,
        "reasoning_effort": "high"
    });

    let matched = registry.detect_provider(
        &headers,
        Some("api.deepseek.com"),
        Some("/v1/chat/completions"),
        Some(&body),
    );
    assert!(matched.is_some(), "DeepSeek request should match registry");
    assert_eq!(matched.unwrap().id, "deepseek");

    let (_, known, _) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "api.deepseek.com",
        "/v1/chat/completions",
        &registry,
    );
    assert_eq!(known.model.as_deref(), Some("deepseek-reasoner"));
    assert_eq!(known.max_tokens, Some(8192));
}

#[test]
fn test_tier1_mistral_signature_matching_and_extraction() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert(
        "user-agent".to_string(),
        "mistral-client-python/1.2.0".to_string(),
    );

    let body = serde_json::json!({
        "model": "mistral-large-2411",
        "max_tokens": 4096,
        "temperature": 0.3
    });

    let matched = registry.detect_provider(
        &headers,
        Some("api.mistral.ai"),
        Some("/v1/chat/completions"),
        Some(&body),
    );
    assert!(matched.is_some(), "Mistral request should match registry");
    assert_eq!(matched.unwrap().id, "mistral");

    let (_, known, _) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "api.mistral.ai",
        "/v1/chat/completions",
        &registry,
    );
    assert_eq!(known.model.as_deref(), Some("mistral-large-2411"));
    assert_eq!(known.max_tokens, Some(4096));
    assert_eq!(known.temperature, Some(0.3));
}

#[test]
fn test_tier1_openrouter_signature_matching_and_extraction() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert("user-agent".to_string(), "OpenRouter-JS/2.0.0".to_string());

    let body = serde_json::json!({
        "model": "anthropic/claude-3.5-sonnet",
        "max_tokens": 4096,
        "stream": true
    });

    let matched = registry.detect_provider(
        &headers,
        Some("openrouter.ai"),
        Some("/api/v1/chat/completions"),
        Some(&body),
    );
    assert!(
        matched.is_some(),
        "OpenRouter request should match registry"
    );
    assert_eq!(matched.unwrap().id, "openrouter");

    let (_, known, _) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "openrouter.ai",
        "/api/v1/chat/completions",
        &registry,
    );
    assert_eq!(known.model.as_deref(), Some("anthropic/claude-3.5-sonnet"));
    assert_eq!(known.max_tokens, Some(4096));
    assert_eq!(known.stream, Some(true));
}

// ============================================================================
// TIER 2: EDGE CASES & BOUNDARY CONDITIONS
// ============================================================================

#[test]
fn test_tier2_detect_provider_missing_headers_null_body() {
    let registry = ProviderRegistry::embedded_default();
    let headers = BTreeMap::new();
    let matched = registry.detect_provider(&headers, None, None, None);
    assert!(
        matched.is_none(),
        "Unidentified empty request should return None"
    );
}

#[test]
fn test_tier2_detect_provider_case_insensitive_headers() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert(
        "X-Goog-Api-Client".to_string(),
        "gl-python/3.11.0".to_string(),
    );
    headers.insert("User-Agent".to_string(), "ANTIGRAVITY/2.0".to_string());

    let matched = registry.detect_provider(
        &headers,
        Some("generativelanguage.googleapis.com"),
        Some("/v1beta/models/gemini-2.5-pro:generateContent"),
        None,
    );
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().id, "google_gemini");
}

#[test]
fn test_tier2_detect_provider_host_fallback_via_model_pointer() {
    let registry = ProviderRegistry::embedded_default();
    let headers = BTreeMap::new();
    let body = serde_json::json!({
        "model": "deepseek-reasoner",
        "max_tokens": 1024
    });

    let matched = registry.detect_provider(
        &headers,
        Some("custom-proxy.internal"),
        Some("/v1/chat/completions"),
        Some(&body),
    );
    assert!(
        matched.is_some(),
        "Should detect deepseek via body model pointer"
    );
    assert_eq!(matched.unwrap().id, "deepseek");
}

#[test]
fn test_tier2_malformed_json_payload_robustness() {
    let registry = ProviderRegistry::embedded_default();
    let headers = BTreeMap::new();
    let malformed_body = serde_json::json!("not an object");

    let (harness, known, unknown) = analyze_request_json_with_registry(
        Some(&malformed_body),
        &headers,
        "unknown.host",
        "/v1/unknown",
        &registry,
    );

    assert_eq!(harness, "unknown");
    assert!(known.model.is_none());
    assert!(known.max_tokens.is_none());
    assert!(unknown.is_empty());
}

#[test]
fn test_tier2_max_tokens_boundary_values() {
    let registry = ProviderRegistry::embedded_default();
    let headers = BTreeMap::new();

    // 0 max_tokens
    let body_zero = serde_json::json!({"model": "gpt-4o", "max_tokens": 0});
    let (_, known_zero, _) = analyze_request_json_with_registry(
        Some(&body_zero),
        &headers,
        "api.openai.com",
        "/v1/chat/completions",
        &registry,
    );
    assert_eq!(known_zero.max_tokens, Some(0));

    // 128000 max_tokens
    let body_huge =
        serde_json::json!({"model": "claude-3-7-sonnet-20250219", "max_tokens": 128000});
    let (_, known_huge, _) = analyze_request_json_with_registry(
        Some(&body_huge),
        &headers,
        "api.anthropic.com",
        "/v1/messages",
        &registry,
    );
    assert_eq!(known_huge.max_tokens, Some(128000));
}

#[test]
fn test_tier2_large_tools_array_extraction() {
    let registry = ProviderRegistry::embedded_default();
    let headers = BTreeMap::new();

    let mut tools = Vec::new();
    for i in 0..50 {
        tools.push(serde_json::json!({"name": format!("tool_{}", i), "type": "custom"}));
    }
    let body = serde_json::json!({
        "model": "gpt-4o",
        "tools": tools
    });

    let (_, known, _) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "api.openai.com",
        "/v1/chat/completions",
        &registry,
    );

    assert_eq!(known.tools_count, 50);
    assert_eq!(known.tools_list.len(), 50);
    assert_eq!(known.tools_list[0], "tool_0");
    assert_eq!(known.tools_list[49], "tool_49");
}

#[test]
fn test_tier4_scenario1_openai_sdk_proxying() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert(
        "authorization".to_string(),
        "Bearer sk-proj-testkey".to_string(),
    );
    headers.insert("user-agent".to_string(), "OpenAI/Python 1.55.0".to_string());
    headers.insert("x-stainless-lang".to_string(), "python".to_string());

    let body = serde_json::json!({
        "model": "gpt-4o",
        "max_tokens": 4096,
        "temperature": 0.7,
        "stream": true,
        "response_format": {"type": "json_object"},
        "messages": [{"role": "user", "content": "Generate JSON schema"}]
    });

    let matched = registry.detect_provider(
        &headers,
        Some("api.openai.com"),
        Some("/v1/chat/completions"),
        Some(&body),
    );
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().id, "openai");

    let (harness, known, unknown) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "api.openai.com",
        "/v1/chat/completions",
        &registry,
    );

    // An SDK user-agent is not a harness: reported verbatim, never guessed.
    assert_eq!(harness, "OpenAI/Python 1.55.0");
    assert_eq!(known.model.as_deref(), Some("gpt-4o"));
    assert_eq!(known.max_tokens, Some(4096));
    assert_eq!(known.temperature, Some(0.7));
    assert_eq!(known.stream, Some(true));
    assert!(unknown.is_empty());
}

#[test]
fn test_tier4_scenario2_gemini_api_stream_packet_inspection() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert(
        "x-goog-api-client".to_string(),
        "gl-python/3.11.0 gdcl/2.0.0".to_string(),
    );

    let body = serde_json::json!({
        "model": "gemini-2.5-pro",
        "generationConfig": {
            "maxOutputTokens": 65536,
            "thinkingConfig": {"thinking_budget": 8192}
        },
        "contents": [{"parts": [{"text": "Write rust library"}]}]
    });

    let matched = registry.detect_provider(
        &headers,
        Some("generativelanguage.googleapis.com"),
        Some("/v1beta/models/gemini-2.5-pro:generateContent"),
        Some(&body),
    );
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().id, "google_gemini");

    let (_, known, _) = analyze_request_json_with_registry(
        Some(&body),
        &headers,
        "generativelanguage.googleapis.com",
        "/v1beta/models/gemini-2.5-pro:generateContent",
        &registry,
    );
    assert_eq!(known.model.as_deref(), Some("gemini-2.5-pro"));
    assert_eq!(known.max_tokens, Some(65536));
}

#[test]
fn test_tier4_scenario3_deepseek_reasoning_token_capture() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert(
        "user-agent".to_string(),
        "DeepSeek/Python 1.1.0".to_string(),
    );

    let body = serde_json::json!({
        "model": "deepseek-reasoner",
        "max_tokens": 8192,
        "reasoning_effort": "high"
    });

    let matched = registry.detect_provider(
        &headers,
        Some("api.deepseek.com"),
        Some("/v1/chat/completions"),
        Some(&body),
    );
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().id, "deepseek");
}

#[test]
fn test_tier4_scenario5_ollama_local_harness_parity() {
    let registry = ProviderRegistry::embedded_default();
    let mut headers = BTreeMap::new();
    headers.insert(
        "user-agent".to_string(),
        "ollama/0.5.7 (x86_64-linux)".to_string(),
    );

    let body = serde_json::json!({
        "model": "llama3.3:70b",
        "stream": true,
        "options": {
            "temperature": 0.7,
            "num_predict": 4096
        }
    });

    let matched = registry.detect_provider(
        &headers,
        Some("127.0.0.1:11434"),
        Some("/api/chat"),
        Some(&body),
    );
    assert!(matched.is_some());
    assert_eq!(matched.unwrap().id, "ollama");
}

#[test]
fn test_tier4_attribution_engine_and_diff_engine_api() {
    let ruleset = RuleSet::default();
    assert!(!ruleset.rules.is_empty());

    let loaded = AttributionEngine::load_ruleset("rulesets/v1.json");
    assert!(loaded.is_ok());

    let policy = DiffPolicy::default();
    let r1 = CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2026-07-26T00:00:00Z".to_string(),
        duration_ms: 100,
        request: RequestLogRecord::default(),
        response: ResponseLogRecord::default(),
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: vec![],
    };
    let r2 = r1.clone();
    let deltas = DiffEngine::diff_records(&r1, &r2, &policy, "/exchange/0");
    assert!(deltas.is_empty());
}

#[test]
fn test_m3_f7_viewport_layout_thinking_reasoning_rendering() {
    use snoop::viewport::{ViewportDimensions, ViewportLayoutEngine};

    let mut req = RequestLogRecord::default();
    req.known_params.max_tokens = Some(8192);
    req.known_params.temperature = Some(0.7);
    req.known_params.thinking = Some(serde_json::json!({"type": "enabled", "budget_tokens": 2048}));

    let rec = CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2026-07-27T00:00:00Z".to_string(),
        duration_ms: 100,
        request: req,
        response: ResponseLogRecord::default(),
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: vec![],
    };

    let engine = ViewportLayoutEngine::new();
    let scene = engine.compute_layout(
        &rec,
        ViewportDimensions {
            width: 120,
            height: 40,
        },
    );

    let thinking_line = scene
        .lines
        .iter()
        .find(|l| l.contains("thinking / reasoning:"));
    assert!(
        thinking_line.is_some(),
        "Viewport scene must include 'thinking / reasoning:' line"
    );
}
