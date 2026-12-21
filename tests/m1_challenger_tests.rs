use snoop::models::{ProviderRegistry, analyze_request_json_with_registry};
use std::collections::BTreeMap;
use std::sync::{Arc, Barrier};
use std::thread;

/// 1. Multi-threaded stress test across all 7 provider families under high thread contention.
#[test]
fn test_multithreaded_provider_registry_stress() {
    let registry = Arc::new(ProviderRegistry::embedded_default());
    let thread_count = 64;
    let iterations_per_thread = 1000;
    let barrier = Arc::new(Barrier::new(thread_count));

    let provider_test_cases = vec![
        // Anthropic
        (
            "anthropic",
            "api.anthropic.com",
            "/v1/messages",
            vec![
                ("anthropic-version", "2023-06-01"),
                ("x-api-key", "sk-ant-123"),
            ],
            serde_json::json!({"model": "claude-3-7-sonnet-20250219"}),
        ),
        // OpenAI
        (
            "openai",
            "api.openai.com",
            "/v1/chat/completions",
            vec![("openai-organization", "org-123")],
            serde_json::json!({"model": "gpt-4o"}),
        ),
        // Google Gemini
        (
            "google_gemini",
            "generativelanguage.googleapis.com",
            "/v1beta/models/gemini-2.5-pro:generateContent",
            vec![("x-goog-api-key", "AIzaSy123")],
            serde_json::json!({"model": "gemini-2.5-pro"}),
        ),
        // Ollama
        (
            "ollama",
            "127.0.0.1",
            "/api/chat",
            vec![("user-agent", "Ollama/0.5.7")],
            serde_json::json!({"model": "llama3.3"}),
        ),
        // DeepSeek
        (
            "deepseek",
            "api.deepseek.com",
            "/v1/chat/completions",
            vec![("authorization", "Bearer sk-ds-123")],
            serde_json::json!({"model": "deepseek-r1"}),
        ),
        // Mistral
        (
            "mistral",
            "api.mistral.ai",
            "/v1/chat/completions",
            vec![("authorization", "Bearer sk-mis-123")],
            serde_json::json!({"model": "mistral-large"}),
        ),
        // OpenRouter
        (
            "openrouter",
            "openrouter.ai",
            "/api/v1/chat/completions",
            vec![("http-referer", "https://my-app.com"), ("x-title", "MyApp")],
            serde_json::json!({"model": "meta-llama/llama-3.3-70b-instruct"}),
        ),
    ];

    let provider_cases_arc = Arc::new(provider_test_cases);
    let mut handles = Vec::new();

    for thread_id in 0..thread_count {
        let reg = Arc::clone(&registry);
        let bar = Arc::clone(&barrier);
        let cases = Arc::clone(&provider_cases_arc);

        handles.push(thread::spawn(move || {
            bar.wait();
            for i in 0..iterations_per_thread {
                let case_idx = (thread_id + i) % cases.len();
                let (expected_id, host, path, hdrs, body) = &cases[case_idx];

                let mut headers = BTreeMap::new();
                for (k, v) in hdrs {
                    headers.insert(k.to_string(), v.to_string());
                }

                let detected = reg.detect_provider(&headers, Some(host), Some(path), Some(body));
                assert!(
                    detected.is_some(),
                    "Thread {} iteration {} failed to detect provider for {}",
                    thread_id,
                    i,
                    expected_id
                );
                assert_eq!(
                    detected.unwrap().id,
                    *expected_id,
                    "Thread {} iteration {} expected {}, got {}",
                    thread_id,
                    i,
                    expected_id,
                    detected.unwrap().id
                );

                // Also test analyze_request_json_with_registry concurrently
                let (_harness, known, _unknown) =
                    analyze_request_json_with_registry(Some(body), &headers, host, path, &reg);
                assert!(known.model.is_some(), "Known model extraction failed");
            }
        }));
    }

    for h in handles {
        h.join().expect("Thread panicked during stress test");
    }
}

/// 2. Test global OnceLock singleton concurrency across multiple threads.
#[test]
fn test_multithreaded_global_singleton_access() {
    let thread_count = 32;
    let mut handles = Vec::new();
    let expected_count = ProviderRegistry::load_default().providers.len();

    for _ in 0..thread_count {
        handles.push(thread::spawn(move || {
            for _ in 0..100 {
                let reg = ProviderRegistry::global();
                assert_eq!(reg.providers.len(), expected_count);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
}

/// 3. Boundary & Edge Case inputs for detect_provider.
#[test]
fn test_boundary_inputs_detect_provider() {
    let registry = ProviderRegistry::embedded_default();

    // Null/empty inputs
    let empty_headers = BTreeMap::new();
    assert!(
        registry
            .detect_provider(&empty_headers, None, None, None)
            .is_none()
    );
    assert!(
        registry
            .detect_provider(&empty_headers, Some(""), Some(""), None)
            .is_none()
    );
    assert!(
        registry
            .detect_provider(&empty_headers, Some("  "), Some("  "), None)
            .is_none()
    );

    // Host matching behavior with port
    // Test host "127.0.0.1:11434" vs host "127.0.0.1"
    let host_with_port_res =
        registry.detect_provider(&empty_headers, Some("127.0.0.1:11434"), None, None);
    // Since provider host list contains "127.0.0.1", "127.0.0.1:11434".eq_ignore_ascii_case("127.0.0.1") is false
    // and "127.0.0.1:11434".ends_with(".127.0.0.1") is false.
    // Host matching fails for host strings containing explicit port numbers unless headers/path/body provide score.
    assert!(
        host_with_port_res.is_none(),
        "Host matching directly fails when host string contains port number (e.g. 127.0.0.1:11434)"
    );

    let host_without_port_res =
        registry.detect_provider(&empty_headers, Some("127.0.0.1"), None, None);
    assert!(host_without_port_res.is_some());
    assert_eq!(host_without_port_res.unwrap().id, "ollama");

    // Extreme payload types
    let non_object_payloads = vec![
        serde_json::json!(null),
        serde_json::json!(true),
        serde_json::json!(42),
        serde_json::json!("string_payload"),
        serde_json::json!([1, 2, 3]),
    ];

    for val in non_object_payloads {
        let res = registry.detect_provider(
            &empty_headers,
            Some("api.openai.com"),
            Some("/v1/chat/completions"),
            Some(&val),
        );
        assert!(res.is_some());
        assert_eq!(res.unwrap().id, "openai");
    }

    // Deeply nested JSON payload
    let mut nested = serde_json::json!({"model": "gpt-4o"});
    for _ in 0..100 {
        nested = serde_json::json!({"nested": nested});
    }
    let res_nested = registry.detect_provider(
        &empty_headers,
        Some("api.openai.com"),
        Some("/v1/chat/completions"),
        Some(&nested),
    );
    assert!(res_nested.is_some());
    assert_eq!(res_nested.unwrap().id, "openai");
}

/// 4. Empirical verification of all 7 provider families
#[test]
fn test_all_7_provider_family_detection_and_extraction() {
    let registry = ProviderRegistry::embedded_default();

    // Anthropic
    let mut ant_headers = BTreeMap::new();
    ant_headers.insert("anthropic-version".to_string(), "2023-06-01".to_string());
    let ant_body = serde_json::json!({
        "model": "claude-3-5-sonnet-20241022",
        "max_tokens": 4096,
        "temperature": 0.7,
        "system": "You are helpful",
        "messages": [{"role": "user", "content": "Hi"}]
    });
    let ant_res = registry.detect_provider(
        &ant_headers,
        Some("api.anthropic.com"),
        Some("/v1/messages"),
        Some(&ant_body),
    );
    assert_eq!(ant_res.expect("Anthropic detection failed").id, "anthropic");
    let (_, ant_known, _) = analyze_request_json_with_registry(
        Some(&ant_body),
        &ant_headers,
        "api.anthropic.com",
        "/v1/messages",
        &registry,
    );
    assert_eq!(
        ant_known.model.as_deref(),
        Some("claude-3-5-sonnet-20241022")
    );
    assert_eq!(ant_known.max_tokens, Some(4096));

    // OpenAI
    let mut oai_headers = BTreeMap::new();
    oai_headers.insert("openai-organization".to_string(), "org-test".to_string());
    let oai_body = serde_json::json!({
        "model": "gpt-4o",
        "max_completion_tokens": 2048,
        "temperature": 0.5,
        "messages": [{"role": "system", "content": "System prompt"}, {"role": "user", "content": "Hello"}]
    });
    let oai_res = registry.detect_provider(
        &oai_headers,
        Some("api.openai.com"),
        Some("/v1/chat/completions"),
        Some(&oai_body),
    );
    assert_eq!(oai_res.expect("OpenAI detection failed").id, "openai");
    let (_, oai_known, _) = analyze_request_json_with_registry(
        Some(&oai_body),
        &oai_headers,
        "api.openai.com",
        "/v1/chat/completions",
        &registry,
    );
    assert_eq!(oai_known.model.as_deref(), Some("gpt-4o"));
    assert_eq!(oai_known.max_tokens, Some(2048));

    // Google Gemini
    let mut gem_headers = BTreeMap::new();
    gem_headers.insert("x-goog-api-key".to_string(), "key-123".to_string());
    let gem_body = serde_json::json!({
        "model": "gemini-2.5-flash",
        "generationConfig": {"maxOutputTokens": 8192, "temperature": 0.2},
        "contents": [{"role": "user", "parts": [{"text": "Summarize text"}]}]
    });
    let gem_res = registry.detect_provider(
        &gem_headers,
        Some("generativelanguage.googleapis.com"),
        Some("/v1beta/models/gemini-2.5-flash:generateContent"),
        Some(&gem_body),
    );
    assert_eq!(
        gem_res.expect("Gemini detection failed").id,
        "google_gemini"
    );
    let (_, gem_known, _) = analyze_request_json_with_registry(
        Some(&gem_body),
        &gem_headers,
        "generativelanguage.googleapis.com",
        "/v1beta/models/gemini-2.5-flash:generateContent",
        &registry,
    );
    assert_eq!(gem_known.model.as_deref(), Some("gemini-2.5-flash"));
    assert_eq!(gem_known.max_tokens, Some(8192));

    // Ollama
    let mut oll_headers = BTreeMap::new();
    oll_headers.insert("user-agent".to_string(), "Ollama/0.5.1".to_string());
    let oll_body = serde_json::json!({
        "model": "qwen2.5:latest",
        "options": {"num_predict": 1024, "temperature": 0.8},
        "messages": [{"role": "user", "content": "Local query"}]
    });
    let oll_res = registry.detect_provider(
        &oll_headers,
        Some("localhost"),
        Some("/api/chat"),
        Some(&oll_body),
    );
    assert_eq!(oll_res.expect("Ollama detection failed").id, "ollama");
    let (_, oll_known, _) = analyze_request_json_with_registry(
        Some(&oll_body),
        &oll_headers,
        "localhost",
        "/api/chat",
        &registry,
    );
    assert_eq!(oll_known.model.as_deref(), Some("qwen2.5:latest"));
    assert_eq!(oll_known.max_tokens, Some(1024));

    // DeepSeek
    let mut ds_headers = BTreeMap::new();
    ds_headers.insert("authorization".to_string(), "Bearer sk-ds".to_string());
    let ds_body = serde_json::json!({
        "model": "deepseek-chat",
        "max_tokens": 4096,
        "temperature": 1.0
    });
    let ds_res = registry.detect_provider(
        &ds_headers,
        Some("api.deepseek.com"),
        Some("/v1/chat/completions"),
        Some(&ds_body),
    );
    assert_eq!(ds_res.expect("DeepSeek detection failed").id, "deepseek");
    let (_, ds_known, _) = analyze_request_json_with_registry(
        Some(&ds_body),
        &ds_headers,
        "api.deepseek.com",
        "/v1/chat/completions",
        &registry,
    );
    assert_eq!(ds_known.model.as_deref(), Some("deepseek-chat"));
    assert_eq!(ds_known.max_tokens, Some(4096));

    // Mistral
    let mut mis_headers = BTreeMap::new();
    mis_headers.insert("authorization".to_string(), "Bearer sk-mis".to_string());
    let mis_body = serde_json::json!({
        "model": "mistral-large-2411",
        "max_tokens": 2048,
        "temperature": 0.0
    });
    let mis_res = registry.detect_provider(
        &mis_headers,
        Some("api.mistral.ai"),
        Some("/v1/chat/completions"),
        Some(&mis_body),
    );
    assert_eq!(mis_res.expect("Mistral detection failed").id, "mistral");
    let (_, mis_known, _) = analyze_request_json_with_registry(
        Some(&mis_body),
        &mis_headers,
        "api.mistral.ai",
        "/v1/chat/completions",
        &registry,
    );
    assert_eq!(mis_known.model.as_deref(), Some("mistral-large-2411"));
    assert_eq!(mis_known.max_tokens, Some(2048));

    // OpenRouter
    let mut or_headers = BTreeMap::new();
    or_headers.insert("authorization".to_string(), "Bearer sk-or".to_string());
    or_headers.insert("http-referer".to_string(), "http://localhost".to_string());
    let or_body = serde_json::json!({
        "model": "anthropic/claude-3-opus",
        "max_tokens": 4096
    });
    let or_res = registry.detect_provider(
        &or_headers,
        Some("openrouter.ai"),
        Some("/api/v1/chat/completions"),
        Some(&or_body),
    );
    assert_eq!(
        or_res.expect("OpenRouter detection failed").id,
        "openrouter"
    );
    let (_, or_known, _) = analyze_request_json_with_registry(
        Some(&or_body),
        &or_headers,
        "openrouter.ai",
        "/api/v1/chat/completions",
        &registry,
    );
    assert_eq!(or_known.model.as_deref(), Some("anthropic/claude-3-opus"));
    assert_eq!(or_known.max_tokens, Some(4096));
}

/// 5. Substring regex pattern empirical check in HeaderMatchConfig
#[test]
fn test_header_pattern_matching_nuance() {
    let registry = ProviderRegistry::embedded_default();

    // Test how "User-Agent: fastapi-client/1.0" matches Anthropic due to pattern "pi" substring
    let mut headers = BTreeMap::new();
    headers.insert("user-agent".to_string(), "fastapi-client/1.0".to_string());

    let detected_no_host = registry.detect_provider(&headers, None, None, None);
    assert_eq!(
        detected_no_host.map(|p| p.id.as_str()),
        Some("anthropic"),
        "User-Agent containing 'api' matches 'pi' in anthropic regex rule when no host/path provided"
    );

    // When host or model is present, host/model scoring correctly overrides
    let oai_body = serde_json::json!({"model": "gpt-4o"});
    let detected_with_oai_model = registry.detect_provider(
        &headers,
        Some("api.openai.com"),
        Some("/v1/chat/completions"),
        Some(&oai_body),
    );
    assert_eq!(
        detected_with_oai_model.map(|p| p.id.as_str()),
        Some("openai"),
        "OpenAI host and path and model score higher than spurious header match"
    );
}
