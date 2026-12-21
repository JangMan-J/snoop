use snoop::db::EmpiricalDb;
use snoop::diff::{DiffEngine, DiffPolicy};
use snoop::map::{AssertionStatus, AttributionEngine, is_rule_match};
use snoop::models::{CaptureRecord, KnownParams, RequestLogRecord, ResponseLogRecord};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use tempfile::NamedTempFile;

// ============================================================================
// 1. Stress test rulesets/v1.json loading and validation
// ============================================================================

#[test]
fn stress_test_ruleset_v1_loading_and_structure() {
    let ruleset_path = Path::new("rulesets/v1.json");
    assert!(
        ruleset_path.exists(),
        "rulesets/v1.json must exist in repository root"
    );

    let ruleset = AttributionEngine::load_ruleset(ruleset_path)
        .expect("rulesets/v1.json must parse as valid RuleSet");

    assert_eq!(ruleset.version, "v1.0");
    assert!(
        ruleset.rules.len() >= 34,
        "Expected at least 34 rules, got {}",
        ruleset.rules.len()
    );

    // Verify all rule_ids are unique
    let mut rule_ids = std::collections::HashSet::new();
    for rule in &ruleset.rules {
        assert!(
            rule_ids.insert(&rule.rule_id),
            "Duplicate rule_id found in rulesets/v1.json: {}",
            rule.rule_id
        );
    }

    // Verify 8 packet groups coverage
    let expected_groups = [
        (
            "Transport & URL",
            vec![
                "/request/target_url",
                "/request/path",
                "/request/headers/accept-encoding",
            ],
        ),
        (
            "Client Identity & Auth",
            vec![
                "/request/headers/user-agent",
                "/request/headers/x-app",
                "/request/headers/authorization",
                "/request/headers/x-api-key",
            ],
        ),
        (
            "Provider Version & Betas",
            vec![
                "/request/headers/anthropic-version",
                "/request/headers/anthropic-beta",
                "/request/headers/openai-beta",
            ],
        ),
        (
            "System Block Layout & Caching",
            vec![
                "/request/raw_body_json/system/*/cache_control",
                "/request/raw_body_json/context_management",
                "/request/raw_body_json/system",
            ],
        ),
        (
            "Thinking Configuration",
            vec![
                "/request/raw_body_json/thinking",
                "/request/raw_body_json/thinking/budget_tokens",
                "/request/raw_body_json/thinking/type",
                "/request/raw_body_json/reasoning_effort",
            ],
        ),
        (
            "Tool Definitions",
            vec![
                "/request/raw_body_json/tools",
                "/request/raw_body_json/tools/*",
                "/request/raw_body_json/tool_choice",
            ],
        ),
        (
            "Model & Sampling",
            vec![
                "/request/model",
                "/request/raw_body_json/model",
                "/request/raw_body_json/max_tokens",
                "/request/raw_body_json/temperature",
                "/request/raw_body_json/top_p",
            ],
        ),
        (
            "Stream Formatting",
            vec![
                "/request/raw_body_json/stream",
                "/response/sse_events_count",
                "/response/headers/content-type",
            ],
        ),
    ];

    for (group_name, pointers) in &expected_groups {
        for ptr in pointers {
            let found = ruleset.rules.iter().any(|r| r.target_pointer == *ptr);
            assert!(
                found,
                "Group '{}' requires target_pointer '{}' in rulesets/v1.json",
                group_name, ptr
            );
        }
    }
}

#[test]
fn stress_test_ruleset_fallback_on_missing_file() {
    let fallback_ruleset = AttributionEngine::load_ruleset("non_existent_ruleset.json")
        .expect("Missing ruleset should fall back to default RuleSet");
    assert!(!fallback_ruleset.rules.is_empty());
}

// ============================================================================
// 2. Stress test src/map.rs attribution mapping (is_rule_match & edge cases)
// ============================================================================

#[test]
fn stress_test_is_rule_match_edge_cases() {
    // Exact match
    assert!(is_rule_match(
        "/request/headers/user-agent",
        "/request/headers/user-agent"
    ));
    assert!(!is_rule_match(
        "/request/headers/user-agent",
        "/request/headers/authorization"
    ));

    // Trailing wildcard
    assert!(is_rule_match(
        "/request/raw_body_json/tools/*",
        "/request/raw_body_json/tools/0"
    ));
    assert!(is_rule_match(
        "/request/raw_body_json/tools/*",
        "/request/raw_body_json/tools/99/function/parameters"
    ));
    assert!(!is_rule_match(
        "/request/raw_body_json/tools/*",
        "/request/raw_body_json/tool_choice"
    ));

    // Middle wildcard
    assert!(is_rule_match(
        "/request/raw_body_json/system/*/cache_control",
        "/request/raw_body_json/system/0/cache_control"
    ));
    assert!(is_rule_match(
        "/request/raw_body_json/system/*/cache_control",
        "/request/raw_body_json/system/42/cache_control"
    ));

    // Deeply nested paths
    assert!(is_rule_match(
        "/request/raw_body_json/thinking",
        "/request/raw_body_json/thinking/level1/level2/level3/token"
    ));
}

#[test]
fn stress_test_middle_wildcard_prefix_isolation() {
    // Check if system_other wrongly matches system/*/cache_control
    let matches_other = is_rule_match(
        "/request/raw_body_json/system/*/cache_control",
        "/request/raw_body_json/system_other/cache_control",
    );
    // Document behavior: parts[0] is "/request/raw_body_json/system"
    println!(
        "Middle wildcard system_other match result: {}",
        matches_other
    );
}

#[test]
fn stress_test_multiple_wildcards_behavior() {
    // Rule with multiple wildcards
    let rule_ptr = "/request/raw_body_json/tools/*/parameters/*/type";
    let sub_ptr = "/request/raw_body_json/tools/0/parameters/foo/type";
    let is_match = is_rule_match(rule_ptr, sub_ptr);
    println!("Multiple wildcards match result: {}", is_match);
}

#[test]
fn stress_test_complex_attribution_evaluation() {
    let ruleset = AttributionEngine::load_ruleset("rulesets/v1.json").unwrap();

    let control_json = serde_json::json!({
        "timestamp": "2026-07-26T08:00:00Z",
        "duration_ms": 100,
        "request": {
            "method": "POST",
            "target_url": "https://api.anthropic.com/v1/messages",
            "target_host": "api.anthropic.com",
            "path": "/v1/messages",
            "headers": {
                "user-agent": "claude-cli/2.1.200",
                "anthropic-version": "2023-06-01",
                "anthropic-beta": "prompt-caching-2024-07-31"
            },
            "harness": "pi",
            "model": "claude-opus-5",
            "known_params": {},
            "unknown_params": {},
            "raw_body_json": {
                "max_tokens": 4096,
                "thinking": {
                    "type": "disabled"
                },
                "system": [
                    {
                        "type": "text",
                        "text": "You are a helpful assistant.",
                        "cache_control": null
                    }
                ],
                "tools": [
                    {
                        "name": "bash",
                        "description": "Execute bash commands"
                    }
                ]
            }
        },
        "response": {
            "status": 200,
            "headers": {
                "content-type": "application/json"
            },
            "body_preview": "ok",
            "bytes_len": 2,
            "sse_events_count": 0
        }
    });

    let treatment_json = serde_json::json!({
        "timestamp": "2026-07-26T08:05:00Z",
        "duration_ms": 250,
        "request": {
            "method": "POST",
            "target_url": "https://api.anthropic.com/v1/messages",
            "target_host": "api.anthropic.com",
            "path": "/v1/messages",
            "headers": {
                "user-agent": "claude-cli/2.1.220 (external, cli)",
                "anthropic-version": "2023-06-01",
                "anthropic-beta": "prompt-caching-2024-07-31,output-128k-2025-02-19"
            },
            "harness": "pi",
            "model": "claude-opus-5",
            "known_params": {},
            "unknown_params": {},
            "raw_body_json": {
                "max_tokens": 64000,
                "thinking": {
                    "type": "enabled",
                    "budget_tokens": 2048
                },
                "system": [
                    {
                        "type": "text",
                        "text": "You are a helpful assistant.",
                        "cache_control": {
                            "type": "ephemeral"
                        }
                    }
                ],
                "tools": [
                    {
                        "name": "bash",
                        "description": "Execute bash commands safely"
                    }
                ]
            }
        },
        "response": {
            "status": 200,
            "headers": {
                "content-type": "text/event-stream"
            },
            "body_preview": "event: message_start...",
            "bytes_len": 500,
            "sse_events_count": 25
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

    // Verify max_tokens delta is attributed as Proven (matches expected treatment value 64000)
    let max_tokens_ast = report
        .assertions
        .iter()
        .find(|a| a.rule_id == "rule_max_tokens_lever");
    assert!(
        max_tokens_ast.is_some(),
        "max_tokens lever should be attributed"
    );
    assert_eq!(max_tokens_ast.unwrap().status, AssertionStatus::Proven);

    // Verify user-agent delta is attributed as Proven
    let ua_asts: Vec<_> = report
        .assertions
        .iter()
        .filter(|a| a.pointer.ends_with("/user-agent"))
        .collect();
    println!(
        "UA assertions count: {}, content: {:#?}",
        ua_asts.len(),
        ua_asts
    );
    let ua_ast = ua_asts
        .iter()
        .find(|a| a.rule_id == "rule_user_agent_lever");
    assert!(ua_ast.is_some(), "user-agent lever should be attributed");
    assert_eq!(ua_ast.unwrap().status, AssertionStatus::Proven);

    println!("All assertions ({:#?}):", report.assertions.len());
    for ast in &report.assertions {
        println!(
            "  rule_id={}, ptr={}, status={:?}, expected={:?}, right_val={:?}",
            ast.rule_id,
            ast.pointer,
            ast.status,
            ruleset
                .rules
                .iter()
                .find(|r| r.rule_id == ast.rule_id)
                .and_then(|r| r.expected_treatment_value.as_ref()),
            ast.evidence_delta.right_value
        );
    }
}

// ============================================================================
// 3. Stress test src/diff.rs header case normalization & volatile headers
// ============================================================================

fn make_record_with_headers(
    req_headers: BTreeMap<String, String>,
    resp_headers: BTreeMap<String, String>,
) -> CaptureRecord {
    CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2026-07-26T08:00:00Z".to_string(),
        duration_ms: 100,
        request: RequestLogRecord {
            method: "POST".to_string(),
            target_url: "https://api.anthropic.com/v1/messages".to_string(),
            target_host: "api.anthropic.com".to_string(),
            path: "/v1/messages".to_string(),
            headers: req_headers,
            harness: "pi".to_string(),
            model: "claude-opus-5".to_string(),
            known_params: KnownParams::default(),
            unknown_params: BTreeMap::new(),
            raw_body_json: None,
            body_ref: None,
            body_shape: None,
            carving: None,
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: resp_headers,
            body_preview: "OK".to_string(),
            bytes_len: 2,
            sse_events_count: 0,
            sse_event_counts: BTreeMap::new(),
            body_ref: None,
            raw_body_json: None,
            timing_ref: None,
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
fn stress_test_all_volatile_headers_excluded() {
    let volatile_req_headers = [
        ("date", "Sun, 26 Jul 2026 08:00:00 GMT"),
        ("request-id", "req_12345"),
        ("x-request-id", "xreq_67890"),
        (
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ),
        ("x-cloud-trace-context", "105445aa7843bc8bf206b120001000/1"),
    ];

    let volatile_resp_headers = [
        ("date", "Sun, 26 Jul 2026 08:00:01 GMT"),
        ("request-id", "resp_req_12345"),
        ("x-request-id", "resp_xreq_67890"),
        ("cf-ray", "8a9c1d0e12345678-SJC"),
        ("server-timing", "cdn-cache; desc=HIT"),
        ("x-envoy-upstream-service-time", "42"),
    ];

    let mut left_req = BTreeMap::new();
    let mut right_req = BTreeMap::new();
    for (k, v) in &volatile_req_headers {
        left_req.insert(k.to_string(), v.to_string());
        right_req.insert(k.to_string(), format!("{}_modified", v));
    }

    let mut left_resp = BTreeMap::new();
    let mut right_resp = BTreeMap::new();
    for (k, v) in &volatile_resp_headers {
        left_resp.insert(k.to_string(), v.to_string());
        right_resp.insert(k.to_string(), format!("{}_modified", v));
    }

    let left = make_record_with_headers(left_req, left_resp);
    let right = make_record_with_headers(right_req, right_resp);

    let policy = DiffPolicy::default();
    let deltas = DiffEngine::diff_records(&left, &right, &policy, "/exchange/0");

    assert_eq!(
        deltas.len(),
        0,
        "All volatile request and response headers must be ignored when ignore_volatile_fields is true. Deltas found: {:?}",
        deltas
    );
}

#[test]
fn stress_test_header_case_normalization_variations() {
    let mut left_req = BTreeMap::new();
    left_req.insert("Content-Type".to_string(), "application/json".to_string());
    left_req.insert("X-Api-Key".to_string(), "secret1".to_string());

    let mut right_req = BTreeMap::new();
    right_req.insert("content-type".to_string(), "application/json".to_string());
    right_req.insert("x-api-key".to_string(), "secret1".to_string());

    let left = make_record_with_headers(left_req, BTreeMap::new());
    let right = make_record_with_headers(right_req, BTreeMap::new());

    // When normalize_header_case is true
    let policy_norm = DiffPolicy::default();
    let deltas_norm = DiffEngine::diff_records(&left, &right, &policy_norm, "/exchange/0");
    assert_eq!(
        deltas_norm.len(),
        0,
        "Header casing differences should produce 0 deltas when normalized"
    );

    // When normalize_header_case is false
    let policy_no_norm = DiffPolicy {
        normalize_header_case: false,
        ..Default::default()
    };
    let deltas_no_norm = DiffEngine::diff_records(&left, &right, &policy_no_norm, "/exchange/0");
    assert!(
        !deltas_no_norm.is_empty(),
        "Header casing differences should produce deltas when normalize_header_case is false"
    );
}

#[test]
fn stress_test_mixed_case_volatile_headers() {
    let mut left_req = BTreeMap::new();
    left_req.insert("TraceParent".to_string(), "00-aaa-bbb-01".to_string());
    left_req.insert("X-Request-ID".to_string(), "id1".to_string());

    let mut right_req = BTreeMap::new();
    right_req.insert("TRACEPARENT".to_string(), "00-ccc-ddd-01".to_string());
    right_req.insert("x-request-id".to_string(), "id2".to_string());

    let left = make_record_with_headers(left_req, BTreeMap::new());
    let right = make_record_with_headers(right_req, BTreeMap::new());

    let policy = DiffPolicy::default();
    let deltas = DiffEngine::diff_records(&left, &right, &policy, "/exchange/0");
    assert_eq!(
        deltas.len(),
        0,
        "Mixed case volatile headers must be normalized and ignored as volatile"
    );
}

// ============================================================================
// 4. Stress test src/db.rs idempotent ingestion
// ============================================================================

#[test]
fn stress_test_db_idempotency_multiple_rounds() {
    let mut db = EmpiricalDb::in_memory().expect("Failed to open in-memory DB");

    let record_str = r#"{"timestamp":"2026-07-26T08:00:00Z","duration_ms":100,"request":{"method":"POST","target_url":"https://api.anthropic.com/v1/messages","target_host":"api.anthropic.com","path":"/v1/messages","headers":{},"harness":"pi","model":"claude-opus-5","known_params":{},"unknown_params":{},"raw_body_json":null},"response":{"status":200,"headers":{},"body_preview":"ok","bytes_len":2,"sse_events_count":0},"provenance":null,"transport_flags":["reframed-by-snoop"]}"#;

    let mut temp1 = NamedTempFile::new().unwrap();
    writeln!(temp1, "{}", record_str).unwrap();

    let mut temp2 = NamedTempFile::new().unwrap();
    writeln!(temp2, "{}", record_str).unwrap();

    let paths1 = vec![temp1.path().to_path_buf()];
    let paths2 = vec![temp2.path().to_path_buf()];

    // Round 1: Import temp1
    let rep1 = db.import_artifacts(&paths1, false).unwrap();
    assert_eq!(rep1.imported_files, 1);
    assert_eq!(rep1.skipped_files, 0);
    assert_eq!(rep1.total_exchanges_inserted, 1);

    // Round 2: Import temp1 again (same path)
    let rep2 = db.import_artifacts(&paths1, false).unwrap();
    assert_eq!(rep2.imported_files, 0);
    assert_eq!(rep2.skipped_files, 1);
    assert_eq!(rep2.total_exchanges_inserted, 0);

    // Round 3: Import temp2 (different path, SAME content hash)
    let rep3 = db.import_artifacts(&paths2, false).unwrap();
    assert_eq!(rep3.imported_files, 0);
    assert_eq!(rep3.skipped_files, 1);
    assert_eq!(rep3.total_exchanges_inserted, 0);

    // Verify DB count
    let artifact_count: i64 = db
        .conn
        .query_row("SELECT COUNT(*) FROM capture_artifacts", [], |r| r.get(0))
        .unwrap();
    let exchange_count: i64 = db
        .conn
        .query_row("SELECT COUNT(*) FROM exchanges", [], |r| r.get(0))
        .unwrap();

    assert_eq!(artifact_count, 1, "Exactly 1 capture artifact in DB");
    assert_eq!(exchange_count, 1, "Exactly 1 exchange in DB");
}

#[test]
fn stress_test_db_idempotency_with_duplicate_empty_captures() {
    let dir = tempfile::tempdir().unwrap();
    let paths = ["first.jsonl", "empty.jsonl", "also-empty.jsonl"].map(|p| dir.path().join(p));
    let record = make_record_with_headers(BTreeMap::new(), BTreeMap::new());
    std::fs::write(&paths[0], serde_json::to_vec(&record).unwrap()).unwrap();
    std::fs::write(&paths[1], b"").unwrap();
    std::fs::write(&paths[2], b"").unwrap();

    let mut db = EmpiricalDb::in_memory().expect("In-memory DB");

    // Two eagerly created empty captures have the same content digest.
    let rep1 = db
        .import_artifacts(&paths, false)
        .expect("First import failed");
    assert_eq!(rep1.imported_files, 2);
    assert_eq!(rep1.duplicates_in_batch, 1);
    assert_eq!(rep1.skipped_files, 0);
    assert_eq!(rep1.total_exchanges_inserted, 1);

    let initial_exchanges = rep1.total_exchanges_inserted;

    // Second import run with exact same paths
    let rep2 = db
        .import_artifacts(&paths, false)
        .expect("Second import failed");

    assert_eq!(rep2.imported_files, 0);
    assert_eq!(rep2.skipped_files, paths.len());
    assert_eq!(rep2.total_exchanges_inserted, 0);

    // Verify total exchanges in DB did NOT increase
    let db_exchanges: i64 = db
        .conn
        .query_row("SELECT COUNT(*) FROM exchanges", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        db_exchanges as usize, initial_exchanges,
        "Exchange count in DB must remain identical after re-importing"
    );
}

#[test]
fn stress_test_db_near_identical_captures() {
    let mut db = EmpiricalDb::in_memory().expect("In-memory DB");

    let record1_str = r#"{"timestamp":"2026-07-26T08:00:00Z","duration_ms":100,"request":{"method":"POST","target_url":"https://api.anthropic.com/v1/messages","target_host":"api.anthropic.com","path":"/v1/messages","headers":{"x-api-key":"key1"},"harness":"pi","model":"claude-opus-5","known_params":{},"unknown_params":{},"raw_body_json":null},"response":{"status":200,"headers":{},"body_preview":"ok","bytes_len":2,"sse_events_count":0},"provenance":null,"transport_flags":["reframed-by-snoop"]}"#;
    let record2_str = r#"{"timestamp":"2026-07-26T08:00:00Z","duration_ms":100,"request":{"method":"POST","target_url":"https://api.anthropic.com/v1/messages","target_host":"api.anthropic.com","path":"/v1/messages","headers":{"x-api-key":"key2"},"harness":"pi","model":"claude-opus-5","known_params":{},"unknown_params":{},"raw_body_json":null},"response":{"status":200,"headers":{},"body_preview":"ok","bytes_len":2,"sse_events_count":0},"provenance":null,"transport_flags":["reframed-by-snoop"]}"#;

    let mut temp1 = NamedTempFile::new().unwrap();
    writeln!(temp1, "{}", record1_str).unwrap();

    let mut temp2 = NamedTempFile::new().unwrap();
    writeln!(temp2, "{}", record2_str).unwrap();

    let rep = db
        .import_artifacts(
            &[temp1.path().to_path_buf(), temp2.path().to_path_buf()],
            false,
        )
        .unwrap();

    assert_eq!(rep.imported_files, 2);
    assert_eq!(rep.skipped_files, 0);
    assert_eq!(rep.total_exchanges_inserted, 2);

    let count: i64 = db
        .conn
        .query_row("SELECT COUNT(*) FROM exchanges", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        count, 2,
        "Near-identical files with different content hashes are both imported as separate artifacts"
    );
}
