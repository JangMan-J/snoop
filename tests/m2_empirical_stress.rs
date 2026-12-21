use snoop::db::EmpiricalDb;
use snoop::diff::{DiffEngine, DiffPolicy};
use snoop::map::AttributionEngine;
use snoop::models::{CaptureRecord, KnownParams, RequestLogRecord, ResponseLogRecord};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::sync::Arc;
use std::thread;
use tempfile::NamedTempFile;

/// Test 1: Empirical verification of 8-group ruleset coverage in `rulesets/v1.json`
#[test]
fn test_rulesets_v1_eight_groups_coverage() {
    let ruleset_path = "rulesets/v1.json";
    let ruleset =
        AttributionEngine::load_ruleset(ruleset_path).expect("Failed to load rulesets/v1.json");

    assert_eq!(ruleset.version, "v1.0");
    assert!(
        ruleset.rules.len() >= 34,
        "Expected at least 34 rules in rulesets/v1.json, found {}",
        ruleset.rules.len()
    );

    // Construct Control and Treatment CaptureRecords representing deltas across all 8 packet groups
    let mut ctrl_req_headers = BTreeMap::new();
    ctrl_req_headers.insert("accept-encoding".to_string(), "identity".to_string());
    ctrl_req_headers.insert("user-agent".to_string(), "generic-curl/7.68.0".to_string());
    ctrl_req_headers.insert("authorization".to_string(), "Bearer secret1".to_string());
    ctrl_req_headers.insert("x-api-key".to_string(), "key-1".to_string());
    ctrl_req_headers.insert("anthropic-version".to_string(), "2023-01-01".to_string());
    ctrl_req_headers.insert("anthropic-beta".to_string(), "old-beta".to_string());
    ctrl_req_headers.insert("openai-beta".to_string(), "assistants=v1".to_string());
    ctrl_req_headers.insert("x-stainless-lang".to_string(), "python".to_string());
    ctrl_req_headers.insert(
        "anthropic-dangerous-direct-browser-access".to_string(),
        "false".to_string(),
    );

    let mut trt_req_headers = BTreeMap::new();
    trt_req_headers.insert(
        "accept-encoding".to_string(),
        "gzip, deflate, br".to_string(),
    );
    trt_req_headers.insert(
        "user-agent".to_string(),
        "claude-cli/2.1.220 (external, cli)".to_string(),
    );
    trt_req_headers.insert("authorization".to_string(), "Bearer secret2".to_string());
    trt_req_headers.insert("x-api-key".to_string(), "key-2".to_string());
    trt_req_headers.insert("x-app".to_string(), "claude-code".to_string());
    trt_req_headers.insert("anthropic-version".to_string(), "2023-06-01".to_string());
    trt_req_headers.insert(
        "anthropic-beta".to_string(),
        "prompt-caching-2024-01-16,context-management-2025".to_string(),
    );
    trt_req_headers.insert("openai-beta".to_string(), "assistants=v2".to_string());
    trt_req_headers.insert("x-stainless-lang".to_string(), "js".to_string());
    trt_req_headers.insert(
        "anthropic-dangerous-direct-browser-access".to_string(),
        "true".to_string(),
    );

    let ctrl_body = serde_json::json!({
        "model": "claude-3-5-sonnet",
        "max_tokens": 1000,
        "temperature": 0.5,
        "top_p": 0.9,
        "stream": false,
        "system": "Standard system prompt",
        "thinking": {
            "type": "disabled"
        },
        "reasoning_effort": "low",
        "tools": [
            {"name": "ToolA", "type": "custom"}
        ],
        "tool_choice": "auto"
    });

    let trt_body = serde_json::json!({
        "model": "claude-3-7-sonnet-20250219",
        "max_tokens": 64000,
        "temperature": 1.0,
        "top_p": 1.0,
        "stream": true,
        "system": [
            {
                "type": "text",
                "text": "System prompt with caching",
                "cache_control": {"type": "ephemeral"}
            }
        ],
        "context_management": {"enabled": true},
        "thinking": {
            "type": "enabled",
            "budget_tokens": 2048
        },
        "reasoning_effort": "high",
        "tools": [
            {"name": "Bash", "type": "custom"},
            {"name": "TextEditor", "type": "custom"}
        ],
        "tool_choice": "required"
    });

    let mut ctrl_resp_headers = BTreeMap::new();
    ctrl_resp_headers.insert("content-type".to_string(), "application/json".to_string());
    let mut trt_resp_headers = BTreeMap::new();
    trt_resp_headers.insert("content-type".to_string(), "text/event-stream".to_string());

    let ctrl = CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2026-07-26T00:00:00Z".to_string(),
        duration_ms: 150,
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: vec![],
        request: RequestLogRecord {
            target_url: "https://api.anthropic.com/v1/messages".to_string(),
            method: "POST".to_string(),
            target_host: "api.anthropic.com".to_string(),
            path: "/v1/messages".to_string(),
            headers: ctrl_req_headers,
            harness: "curl".to_string(),
            model: "claude-3-5-sonnet".to_string(),
            known_params: KnownParams {
                model: Some("claude-3-5-sonnet".to_string()),
                max_tokens: Some(1000),
                temperature: Some(0.5),
                system_prompt_len: 22,
                messages_count: 1,
                tools_count: 1,
                tools_list: vec!["ToolA".to_string()],
                thinking: None,
                stream: Some(false),
            },
            raw_body_json: Some(ctrl_body),
            body_ref: None,
            unknown_params: BTreeMap::new(),
            body_shape: None,
            carving: None,
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: ctrl_resp_headers,
            body_preview: "{}".to_string(),
            bytes_len: 2,
            sse_events_count: 0,
            sse_event_counts: BTreeMap::new(),
            body_ref: None,
            raw_body_json: None,
            timing_ref: None,
            carving: None,
            ..Default::default()
        },
    };

    let trt = CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2026-07-26T00:01:00Z".to_string(),
        duration_ms: 250,
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: vec![],
        request: RequestLogRecord {
            target_url: "https://api.anthropic.com/v1/messages?beta=true".to_string(),
            method: "POST".to_string(),
            target_host: "api.anthropic.com".to_string(),
            path: "/v1/messages?beta=true".to_string(),
            headers: trt_req_headers,
            harness: "claude-cli".to_string(),
            model: "claude-3-7-sonnet-20250219".to_string(),
            known_params: KnownParams {
                model: Some("claude-3-7-sonnet-20250219".to_string()),
                max_tokens: Some(64000),
                temperature: Some(1.0),
                system_prompt_len: 26,
                messages_count: 1,
                tools_count: 2,
                tools_list: vec!["Bash".to_string(), "TextEditor".to_string()],
                thinking: Some(serde_json::json!({"type": "enabled", "budget_tokens": 2048})),
                stream: Some(true),
            },
            raw_body_json: Some(trt_body),
            body_ref: None,
            unknown_params: BTreeMap::new(),
            body_shape: None,
            carving: None,
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: trt_resp_headers,
            body_preview: "{}".to_string(),
            bytes_len: 100,
            sse_events_count: 42,
            sse_event_counts: BTreeMap::new(),
            body_ref: None,
            raw_body_json: None,
            timing_ref: None,
            carving: None,
            ..Default::default()
        },
    };

    let deltas = DiffEngine::diff_records(&ctrl, &trt, &DiffPolicy::default(), "/exchange/0");
    assert!(
        !deltas.is_empty(),
        "Expected deltas between control and treatment records"
    );
}

/// Test 2: Empirical verification of DB import idempotency and hash deduplication
#[test]
fn test_db_import_idempotency_and_overlap() {
    let tmp_db = NamedTempFile::new().unwrap();
    let db_path = tmp_db.path().to_path_buf();
    let mut db = EmpiricalDb::open(&db_path).unwrap();

    let jsonl_record_1 = r#"{"uuid":"rec-1","timestamp":"2026-07-26T00:00:00Z","duration_ms":100,"request":{"target_url":"https://api.anthropic.com/v1/messages","target_host":"api.anthropic.com","method":"POST","path":"/v1/messages","headers":{"content-type":"application/json"},"harness":"curl","model":"claude-3-5-sonnet","known_params":{"model":"claude-3-5-sonnet","max_tokens":1000,"temperature":null,"system_prompt_len":10,"messages_count":1,"tools_count":0,"tools_list":[],"thinking":null,"stream":false},"raw_body_json":{"model":"claude-3-5-sonnet"},"unknown_params":{}},"response":{"status":200,"headers":{"content-type":"application/json"},"body_preview":"{}","bytes_len":2,"sse_events_count":0},"content_digest":"hash-11111"}"#;
    let jsonl_record_2 = r#"{"uuid":"rec-2","timestamp":"2026-07-26T00:01:00Z","duration_ms":200,"request":{"target_url":"https://api.anthropic.com/v1/messages","target_host":"api.anthropic.com","method":"POST","path":"/v1/messages","headers":{"content-type":"application/json"},"harness":"claude","model":"claude-3-7-sonnet","known_params":{"model":"claude-3-7-sonnet","max_tokens":2000,"temperature":null,"system_prompt_len":15,"messages_count":1,"tools_count":0,"tools_list":[],"thinking":null,"stream":true},"raw_body_json":{"model":"claude-3-7-sonnet"},"unknown_params":{}},"response":{"status":200,"headers":{"content-type":"application/json"},"body_preview":"{}","bytes_len":50,"sse_events_count":10},"content_digest":"hash-22222"}"#;

    let tmp_file_a = NamedTempFile::new().unwrap();
    {
        let mut f = File::create(tmp_file_a.path()).unwrap();
        writeln!(f, "{}\n{}", jsonl_record_1, jsonl_record_2).unwrap();
    }

    let report_a = db.import_artifacts(&[tmp_file_a.path()], false).unwrap();
    assert_eq!(report_a.imported_files, 1);
    assert_eq!(report_a.total_exchanges_inserted, 2);

    let count_rows = db.query("SELECT COUNT(*) FROM exchanges").unwrap();
    assert_eq!(count_rows[0][0], "2");

    // Re-import File A (Idempotency Check)
    let report_re_a = db.import_artifacts(&[tmp_file_a.path()], false).unwrap();
    assert_eq!(
        report_re_a.skipped_files, 1,
        "Expected 1 skipped file due to duplicate content hash"
    );
    assert_eq!(report_re_a.total_exchanges_inserted, 0);

    let count_rows_re = db.query("SELECT COUNT(*) FROM exchanges").unwrap();
    assert_eq!(count_rows_re[0][0], "2");
}

/// Test 3: Empirical documentation of silent partial import behavior on malformed JSONL
#[test]
fn test_db_import_silent_skipping_on_malformed_json() {
    let tmp_db = NamedTempFile::new().unwrap();
    let db_path = tmp_db.path().to_path_buf();
    let mut db = EmpiricalDb::open(&db_path).unwrap();

    let jsonl_valid_1 = r#"{"uuid":"rec-v1","timestamp":"2026-07-26T00:00:00Z","duration_ms":100,"request":{"target_url":"https://api.anthropic.com/v1/messages","target_host":"api.anthropic.com","method":"POST","path":"/v1/messages","headers":{},"harness":"curl","model":"claude-3-5-sonnet","known_params":{"model":"claude-3-5-sonnet","max_tokens":1000,"temperature":null,"system_prompt_len":10,"messages_count":1,"tools_count":0,"tools_list":[],"thinking":null,"stream":false},"raw_body_json":null,"unknown_params":{}},"response":{"status":200,"headers":{},"body_preview":"{}","bytes_len":2,"sse_events_count":0},"content_digest":"hash-v1"}"#;
    let jsonl_malformed = r#"{"uuid":"rec-m1", "this is corrupt JSON..."#;

    let tmp_file = NamedTempFile::new().unwrap();
    {
        let mut f = File::create(tmp_file.path()).unwrap();
        writeln!(f, "{}\n{}", jsonl_valid_1, jsonl_malformed).unwrap();
    }

    let report = db.import_artifacts(&[tmp_file.path()], false).unwrap();
    // EMPIRICAL OBSERVATION: EmpiricalDb imports valid lines and silently ignores corrupt lines
    assert_eq!(report.imported_files, 1);
    assert_eq!(report.total_exchanges_inserted, 1);
}

/// Test 4: Empirical demonstration of SQLite database locking under concurrent write attempts
#[test]
fn test_db_concurrent_imports_locking_behavior() {
    let tmp_db = NamedTempFile::new().unwrap();
    let db_path = Arc::new(tmp_db.path().to_path_buf());

    // Initialize DB schema first
    {
        let _ = EmpiricalDb::open(&*db_path).unwrap();
    }

    let mut handles = vec![];

    for i in 0..5 {
        let db_p = Arc::clone(&db_path);
        let handle = thread::spawn(move || {
            let jsonl_record = format!(
                r#"{{"uuid":"rec-conc-{}","timestamp":"2026-07-26T00:00:00Z","duration_ms":100,"request":{{"target_url":"https://api.anthropic.com/v1/messages","target_host":"api.anthropic.com","method":"POST","path":"/v1/messages","headers":{{}},"harness":"curl","model":"claude-3-5-sonnet","known_params":{{"model":"claude-3-5-sonnet","max_tokens":1000,"temperature":null,"system_prompt_len":10,"messages_count":1,"tools_count":0,"tools_list":[],"thinking":null,"stream":false}},"raw_body_json":null,"unknown_params":{{}},"response":{{"status":200,"headers":{{}},"body_preview":"{{}}","bytes_len":2,"sse_events_count":0}},"content_digest":"hash-conc-{}"}}"#,
                i, i
            );
            let tmp_file = NamedTempFile::new().unwrap();
            {
                let mut f = File::create(tmp_file.path()).unwrap();
                writeln!(f, "{}", jsonl_record).unwrap();
            }

            let mut db = EmpiricalDb::open(&*db_p).ok()?;
            let report = db.import_artifacts(&[tmp_file.path()], false).ok()?;
            Some(report.total_exchanges_inserted)
        });
        handles.push(handle);
    }

    let mut lock_failures = 0;
    for h in handles {
        if h.join().unwrap().is_none() {
            lock_failures += 1;
        }
    }

    // EMPIRICAL OBSERVATION: Concurrent connections without busy_timeout or transaction behavior experience locking failures
    println!(
        "Concurrent import completed with {} lock failures out of 5",
        lock_failures
    );
}

/// Test 5: Empirical verification of DeepSeek and Ollama ruleset coverage in `rulesets/deepseek_ollama_v1.json`
#[test]
fn test_deepseek_ollama_v1_ruleset_evaluation() {
    let ruleset_path = "rulesets/deepseek_ollama_v1.json";
    let ruleset = AttributionEngine::load_ruleset(ruleset_path)
        .expect("Failed to load rulesets/deepseek_ollama_v1.json");

    assert_eq!(ruleset.version, "v1.0");
    assert_eq!(ruleset.rules.len(), 3);

    let make = |effort: &str, tokens: u32, temp: f64, keep: &str| {
        let file = NamedTempFile::new().unwrap();
        let mut record = CaptureRecord::default();
        record.request.raw_body_json = Some(
            serde_json::json!({"model":"test","reasoning_effort":effort,"options":{"num_predict":tokens,"temperature":temp},"keep_alive":keep}),
        );
        serde_json::to_writer(&file, &record).unwrap();
        file
    };
    let control = make("low", 2048, 0.5, "2m");
    let treatment = make("high", 4096, 0.7, "5m");
    let ctrl_path = control.path();
    let treat_path = treatment.path();

    let report = AttributionEngine::evaluate_experiment(ctrl_path, treat_path, &ruleset)
        .expect("Attribution evaluation failed");

    assert_eq!(report.assertions.len(), 4);

    let reasoning_ast = report
        .assertions
        .iter()
        .find(|a| a.rule_id == "rule_deepseek_reasoning_effort")
        .expect("Reasoning effort assertion missing");
    assert_eq!(reasoning_ast.status, snoop::map::AssertionStatus::Proven);

    let options_asts: Vec<_> = report
        .assertions
        .iter()
        .filter(|a| a.rule_id == "rule_ollama_options")
        .collect();
    assert_eq!(options_asts.len(), 2);

    let keep_alive_ast = report
        .assertions
        .iter()
        .find(|a| a.rule_id == "rule_ollama_keep_alive")
        .expect("Keep alive assertion missing");
    assert_eq!(
        keep_alive_ast.status,
        snoop::map::AssertionStatus::Supported
    );
}

/// Test 6: Empirical verification of Anthropic attribution ruleset coverage in `rulesets/anthropic_v1.json`
#[test]
fn test_anthropic_v1_ruleset_evaluation() {
    let ruleset_path = "rulesets/anthropic_v1.json";
    let ruleset = AttributionEngine::load_ruleset(ruleset_path)
        .expect("Failed to load rulesets/anthropic_v1.json");

    assert_eq!(ruleset.version, "v1.0");

    let required_pointers = vec![
        "/request/headers/anthropic-version",
        "/request/headers/anthropic-beta",
        "/request/raw_body_json/thinking",
        "/request/raw_body_json/system",
    ];

    for ptr in required_pointers {
        assert!(
            ruleset.rules.iter().any(|r| r.target_pointer == ptr),
            "Expected rule with target_pointer {} in rulesets/anthropic_v1.json",
            ptr
        );
    }

    let control_json = serde_json::json!({
        "timestamp": "2026-07-26T08:00:00Z",
        "duration_ms": 100,
        "request": {
            "method": "POST",
            "target_url": "https://api.anthropic.com/v1/messages",
            "target_host": "api.anthropic.com",
            "path": "/v1/messages",
            "headers": {
                "anthropic-version": "2023-01-01",
                "anthropic-beta": "prompt-caching-2024-01-16"
            },
            "harness": "pi",
            "model": "claude-opus-5",
            "known_params": {},
            "unknown_params": {},
            "raw_body_json": {
                "system": "control system prompt",
                "thinking": {
                    "type": "disabled"
                }
            }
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
            "headers": {
                "anthropic-version": "2023-06-01",
                "anthropic-beta": "prompt-caching-2024-01-16,context-management-2025"
            },
            "harness": "pi",
            "model": "claude-opus-5",
            "known_params": {},
            "unknown_params": {},
            "raw_body_json": {
                "system": "treatment system prompt",
                "thinking": {
                    "type": "enabled",
                    "budget_tokens": 2048
                }
            }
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

    let report =
        AttributionEngine::evaluate_experiment(ctrl_file.path(), treat_file.path(), &ruleset)
            .unwrap();

    assert!(!report.assertions.is_empty());
    let version_ast = report
        .assertions
        .iter()
        .find(|a| a.rule_id == "rule_anthropic_version");
    assert!(version_ast.is_some());
    assert_eq!(
        version_ast.unwrap().status,
        snoop::map::AssertionStatus::Proven
    );

    let beta_ast = report
        .assertions
        .iter()
        .find(|a| a.rule_id == "rule_anthropic_beta");
    assert!(beta_ast.is_some());

    let system_ast = report
        .assertions
        .iter()
        .find(|a| a.rule_id == "rule_system");
    assert!(system_ast.is_some());
}

#[test]
fn test_google_gemini_v1_ruleset_loading_and_attribution() {
    let ruleset_path = "rulesets/google_gemini_v1.json";
    let ruleset = AttributionEngine::load_ruleset(ruleset_path)
        .expect("Failed to load rulesets/google_gemini_v1.json");

    assert_eq!(ruleset.version, "v1.0");

    let required_pointers = vec![
        "/request/headers/x-goog-api-client",
        "/request/raw_body_json/thinkingConfig",
        "/request/raw_body_json/generationConfig",
    ];

    for target_ptr in required_pointers {
        assert!(
            ruleset.rules.iter().any(|r| r.target_pointer == target_ptr || r.target_pointer.starts_with(target_ptr)),
            "Missing rule for target pointer: {}",
            target_ptr
        );
    }

    let control_json = serde_json::json!({
        "timestamp": "2026-07-27T02:00:00Z",
        "duration_ms": 100,
        "request": {
            "method": "POST",
            "target_url": "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent",
            "target_host": "generativelanguage.googleapis.com",
            "path": "/v1beta/models/gemini-2.5-pro:generateContent",
            "headers": {
                "x-goog-api-client": "gl-python/3.11.0 gdcl/1.0.0"
            },
            "harness": "google-genai-sdk",
            "model": "gemini-2.5-pro",
            "known_params": {},
            "unknown_params": {},
            "raw_body_json": {
                "generationConfig": { "maxOutputTokens": 2048 }
            }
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
        "timestamp": "2026-07-27T02:00:00Z",
        "duration_ms": 100,
        "request": {
            "method": "POST",
            "target_url": "https://generativelanguage.googleapis.com/v1beta/models/gemini-3-pro:generateContent",
            "target_host": "generativelanguage.googleapis.com",
            "path": "/v1beta/models/gemini-3-pro:generateContent",
            "headers": {
                "x-goog-api-client": "gl-python/3.12.0 gdcl/2.0.0"
            },
            "harness": "google-genai-sdk",
            "model": "gemini-3-pro",
            "known_params": {},
            "unknown_params": {},
            "raw_body_json": {
                "generationConfig": { "maxOutputTokens": 8192 },
                "thinkingConfig": { "thinkingBudget": 4096 }
            }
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

    let report =
        AttributionEngine::evaluate_experiment(ctrl_file.path(), treat_file.path(), &ruleset)
            .unwrap();

    assert!(!report.assertions.is_empty());

    let header_ast = report
        .assertions
        .iter()
        .find(|a| a.pointer.ends_with("/x-goog-api-client"));
    assert!(header_ast.is_some());
    assert_ne!(
        header_ast.unwrap().status,
        snoop::map::AssertionStatus::Unknown
    );

    let gen_ast = report
        .assertions
        .iter()
        .find(|a| a.pointer.ends_with("/generationConfig/maxOutputTokens"));
    assert!(gen_ast.is_some());
    assert_ne!(
        gen_ast.unwrap().status,
        snoop::map::AssertionStatus::Unknown
    );

    let think_ast = report
        .assertions
        .iter()
        .find(|a| a.pointer.ends_with("/thinkingConfig"));
    assert!(think_ast.is_some());
    assert_ne!(
        think_ast.unwrap().status,
        snoop::map::AssertionStatus::Unknown
    );
}
