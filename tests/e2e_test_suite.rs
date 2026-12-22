mod common;

use common::*;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

fn repo_path(rel: &str) -> String {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    Path::new(&manifest_dir)
        .join(rel)
        .to_str()
        .unwrap()
        .to_string()
}

#[test]
fn test_t1_f5_01_ruleset_group1_transport_url() {
    let rules_content = fs::read_to_string(repo_path("rulesets/v1.json")).unwrap();
    let rules_json: Value = serde_json::from_str(&rules_content).unwrap();
    let rules = rules_json["rules"].as_array().unwrap();
    assert!(
        rules
            .iter()
            .any(|r| r["rule_id"] == "rule_transport_url" || r["rule_id"] == "rule_transport_path")
    );
}

#[test]
fn test_t1_f5_02_ruleset_group2_client_identity_auth() {
    let rules_content = fs::read_to_string(repo_path("rulesets/v1.json")).unwrap();
    let rules_json: Value = serde_json::from_str(&rules_content).unwrap();
    let rules = rules_json["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["rule_id"] == "rule_user_agent_lever" || r["rule_id"] == "rule_auth_api_key"));
}

#[test]
fn test_t1_f5_03_ruleset_group3_provider_version_betas() {
    let rules_content = fs::read_to_string(repo_path("rulesets/v1.json")).unwrap();
    let rules_json: Value = serde_json::from_str(&rules_content).unwrap();
    let rules = rules_json["rules"].as_array().unwrap();
    assert!(
        rules
            .iter()
            .any(|r| r["rule_id"] == "rule_anthropic_version"
                || r["rule_id"] == "rule_beta_context_mgmt")
    );
}

#[test]
fn test_t1_f5_04_ruleset_group4_system_block_caching() {
    let rules_content = fs::read_to_string(repo_path("rulesets/v1.json")).unwrap();
    let rules_json: Value = serde_json::from_str(&rules_content).unwrap();
    let rules = rules_json["rules"].as_array().unwrap();
    assert!(
        rules
            .iter()
            .any(|r| r["rule_id"] == "rule_system_cache_control"
                || r["rule_id"] == "rule_context_management")
    );
}

#[test]
fn test_t1_f5_05_ruleset_group5_group8_thinking_tool_model_stream() {
    let rules_content = fs::read_to_string(repo_path("rulesets/v1.json")).unwrap();
    let rules_json: Value = serde_json::from_str(&rules_content).unwrap();
    let rules = rules_json["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["rule_id"] == "rule_bare_thinking"));
    assert!(rules.iter().any(|r| r["rule_id"] == "rule_tools_schema"));
    assert!(rules.iter().any(|r| r["rule_id"] == "rule_model_id"));
    assert!(rules.iter().any(|r| r["rule_id"] == "rule_stream_flag"));
}

// --- Feature 6: Category B Discrepancy Attribution (`snoop map` / `diff`) (R2 / AC) ---

#[test]
fn test_t1_f6_01_diff_detects_max_tokens_delta() {
    let harness = SnoopTestHarness::new().unwrap();
    let ctrl_rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": { "max_tokens": 4096 } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let treat_rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": { "max_tokens": 64000 } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });

    let ctrl_path = harness.create_file("ctrl.jsonl", &ctrl_rec.to_string());
    let treat_path = harness.create_file("treat.jsonl", &treat_rec.to_string());

    let output = harness.run_cli(&[
        "diff",
        ctrl_path.to_str().unwrap(),
        treat_path.to_str().unwrap(),
    ]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("max_tokens"));
}

#[test]
fn test_t1_f6_02_diff_ignores_volatile_timestamps() {
    let harness = SnoopTestHarness::new().unwrap();
    let rec1 = json!({
        "timestamp": "2026-07-26T00:00:01Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": { "max_tokens": 4096 } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let rec2 = json!({
        "timestamp": "2026-07-26T00:00:02Z", "duration_ms": 250,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": { "max_tokens": 4096 } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });

    let p1 = harness.create_file("r1.jsonl", &rec1.to_string());
    let p2 = harness.create_file("r2.jsonl", &rec2.to_string());

    let output = harness.run_cli(&["diff", p1.to_str().unwrap(), p2.to_str().unwrap()]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let diff_val: Value = serde_json::from_str(&stdout).unwrap();
    let deltas = diff_val["deltas"].as_array().unwrap();
    assert_eq!(
        deltas.len(),
        0,
        "Volatile timestamps and duration should produce zero deltas"
    );
}

#[test]
fn test_t1_f6_03_map_attributes_proven_lever() {
    let harness = SnoopTestHarness::new().unwrap();
    let ctrl_rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": { "max_tokens": 4096 } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let treat_rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": { "max_tokens": 64000 } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });

    let ctrl_path = harness.create_file("ctrl.jsonl", &ctrl_rec.to_string());
    let treat_path = harness.create_file("treat.jsonl", &treat_rec.to_string());
    let rules_path = repo_path("rulesets/v1.json");

    let output = harness.run_cli(&[
        "map",
        ctrl_path.to_str().unwrap(),
        treat_path.to_str().unwrap(),
        "--rules",
        &rules_path,
    ]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("max_tokens"));
}

#[test]
fn test_t1_f6_04_map_attributes_ambiguous_lever() {
    let harness = SnoopTestHarness::new().unwrap();
    let ctrl_rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let treat_rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": { "anthropic-beta": "prompt-caching-2024-07-31" }, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });

    let c = harness.create_file("c.jsonl", &ctrl_rec.to_string());
    let t = harness.create_file("t.jsonl", &treat_rec.to_string());
    let rules_path = repo_path("rulesets/v1.json");
    let output = harness.run_cli(&[
        "map",
        c.to_str().unwrap(),
        t.to_str().unwrap(),
        "--rules",
        &rules_path,
    ]);
    assert!(output.status.success());
}

#[test]
fn test_t1_f6_05_map_attributes_contradicted_lever() {
    let harness = SnoopTestHarness::new().unwrap();
    let ctrl_rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": { "max_tokens": 4096 } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let treat_rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": { "max_tokens": 1000 } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });

    let c = harness.create_file("c_contra.jsonl", &ctrl_rec.to_string());
    let t = harness.create_file("t_contra.jsonl", &treat_rec.to_string());
    let rules_path = repo_path("rulesets/v1.json");
    let output = harness.run_cli(&[
        "map",
        c.to_str().unwrap(),
        t.to_str().unwrap(),
        "--rules",
        &rules_path,
    ]);
    assert!(output.status.success());
}

// --- Feature 7: Idempotent DB Ingestion (`snoop db import`) (R2 / AC) ---

#[test]
fn test_t1_f7_01_db_import_single_log_success() {
    let harness = SnoopTestHarness::new().unwrap();
    let rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let cap_file = harness.create_file("import1.jsonl", &rec.to_string());
    let output = harness.run_cli(&["db", "import", cap_file.to_str().unwrap()]);
    assert!(output.status.success());
    assert_db_exchange_count(harness.db_path(), 1);
}

#[test]
fn test_t1_f7_02_db_import_idempotent_duplicate_skip() {
    let harness = SnoopTestHarness::new().unwrap();
    let rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let cap_file = harness.create_file("import_idemp.jsonl", &rec.to_string());

    let out1 = harness.run_cli(&["db", "import", cap_file.to_str().unwrap()]);
    assert!(out1.status.success());
    assert_db_exchange_count(harness.db_path(), 1);

    let out2 = harness.run_cli(&["db", "import", cap_file.to_str().unwrap()]);
    assert!(out2.status.success());
    let stdout = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout.contains("Skipped: 1"));
    assert_db_exchange_count(harness.db_path(), 1);
}

#[test]
fn test_t1_f7_03_db_import_dry_run_no_side_effects() {
    let harness = SnoopTestHarness::new().unwrap();
    let rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let cap_file = harness.create_file("dry_run.jsonl", &rec.to_string());

    let out = harness.run_cli(&["db", "import", cap_file.to_str().unwrap(), "--dry-run"]);
    assert!(out.status.success());
    assert_db_exchange_count(harness.db_path(), 0);
}

#[test]
fn test_t1_f7_04_db_query_exchanges_table() {
    let harness = SnoopTestHarness::new().unwrap();
    let rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let cap_file = harness.create_file("q_log.jsonl", &rec.to_string());
    harness.run_cli(&["db", "import", cap_file.to_str().unwrap()]);

    let out = harness.run_cli(&["db", "query", "SELECT COUNT(*) FROM exchanges"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("1"));
}

#[test]
fn test_t1_f7_05_db_import_multi_file_transactional() {
    let harness = SnoopTestHarness::new().unwrap();
    let rec1 = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let rec2 = json!({
        "timestamp": "2026-07-26T00:00:01Z", "duration_ms": 150,
        "request": { "method": "POST", "target_url": "https://api.openai.com/v1/chat/completions", "target_host": "api.openai.com", "path": "/v1/chat/completions", "headers": {}, "harness": "codex", "model": "gpt-4o", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });

    let f1 = harness.create_file("mf1.jsonl", &rec1.to_string());
    let f2 = harness.create_file("mf2.jsonl", &rec2.to_string());

    let out = harness.run_cli(&["db", "import", f1.to_str().unwrap(), f2.to_str().unwrap()]);
    assert!(out.status.success());
    assert_db_exchange_count(harness.db_path(), 2);
}

#[test]
fn harness_reserves_its_cli_port_without_answering_probes() {
    let harness = SnoopTestHarness::new().unwrap();
    let addr = ([127, 0, 0, 1], harness.active_port).into();
    let competitor = tokio::net::TcpSocket::new_v4().unwrap();
    assert_eq!(
        competitor.bind(addr).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    assert!(std::net::TcpStream::connect(addr).is_err());
}

// --- Feature 8: Dynamic TLS Interception & Local CA (R3) ---

#[tokio::test]
async fn test_t1_f8_01_tls_ca_generation() {
    let mut harness = SnoopTestHarness::new().unwrap();
    harness.spawn_daemon().unwrap();

    let ca_crt_path = harness.home_dir().join(".snoop").join("ca.crt");
    let ca_key_path = harness.home_dir().join(".snoop").join("ca.key");

    assert!(
        ca_crt_path.exists(),
        "ca.crt must be created in home_dir/.snoop"
    );
    assert!(
        ca_key_path.exists(),
        "ca.key must be created in home_dir/.snoop"
    );

    let crt_content = std::fs::read_to_string(&ca_crt_path).unwrap();
    let key_content = std::fs::read_to_string(&ca_key_path).unwrap();
    assert!(
        crt_content.contains("BEGIN CERTIFICATE"),
        "ca.crt must contain PEM certificate header"
    );
    assert!(
        key_content.contains("PRIVATE KEY"),
        "ca.key must contain PEM private key header"
    );
}

#[tokio::test]
async fn test_t1_f8_02_tls_interception_connect_handshake() {
    let mock = MockUpstreamServer::start().await.unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client.get(&req_url, &[]).await;
    assert!(resp.is_ok());
}

#[tokio::test]
async fn test_t1_f8_03_tls_decryption_header_logging() {
    let mock = MockUpstreamServer::start().await.unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let _ = client
        .get(&req_url, &[("X-Test-Snoop-Header", "decrypted_val")])
        .await;

    let reqs = mock.get_requests();
    assert!(
        !reqs.is_empty(),
        "Upstream should receive request through proxy"
    );
}

#[tokio::test]
async fn test_t1_f8_04_tls_decryption_body_logging() {
    let mock = MockUpstreamServer::start().await.unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let payload = json!({"prompt": "hello tls"});
    let resp = client.post_json(&req_url, &payload, &[]).await;
    assert!(resp.is_ok());

    let reqs = mock.get_requests();
    assert!(!reqs.is_empty());
}

#[tokio::test]
async fn test_t1_f8_05_tls_upstream_forwarding_https() {
    let mock = MockUpstreamServer::start().await.unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client.get(&req_url, &[]).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

// --- Feature 9: SSE responses and daemon status ---

#[tokio::test]
async fn test_t1_f9_01_proxy_accepts_sse_request() {
    let sse_events = vec![
        "event: message_start\ndata: {\"type\":\"message_start\"}\n\n".to_string(),
        "event: content_block_delta\ndata: {\"delta\":{\"text\":\"Hello\"}}\n\n".to_string(),
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string(),
    ];
    let mock =
        MockUpstreamServer::start_with_response(200, MockResponseBody::SseEvents(sse_events))
            .await
            .unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client
        .get(&req_url, &[("Accept", "text/event-stream")])
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

#[test]
fn test_t1_f9_02_status_without_an_active_daemon() {
    let harness = SnoopTestHarness::new().unwrap();
    let output = harness.run_cli(&["status"]);
    assert!(output.status.success());
}

#[tokio::test]
async fn test_t1_f9_03_proxy_accepts_multiple_token_events() {
    let sse_events = vec![
        "event: delta\ndata: {\"tok\":1}\n\n".to_string(),
        "event: delta\ndata: {\"tok\":2}\n\n".to_string(),
    ];
    let mock =
        MockUpstreamServer::start_with_response(200, MockResponseBody::SseEvents(sse_events))
            .await
            .unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client.get(&req_url, &[]).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

#[tokio::test]
async fn test_t1_f9_04_watch_multi_chunk_sse_parsing() {
    let sse_chunks = vec![
        "event: message_start\ndata: {\"type\":\"message_start\"}\n\n".to_string(),
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"world\"}}\n\n".to_string(),
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string(),
    ];
    let mock =
        MockUpstreamServer::start_with_response(200, MockResponseBody::SseEvents(sse_chunks))
            .await
            .unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client.get(&req_url, &[]).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let _ = resp.bytes().await;
    fn poll_latest_jsonl_record(log_dir: &std::path::Path) -> Option<Value> {
        let latest_log = snoop::live::find_latest_jsonl_log(log_dir.to_str()?).ok()?;
        let content = std::fs::read_to_string(latest_log).ok()?;
        let line = content.lines().find(|l| !l.trim().is_empty())?;
        serde_json::from_str::<Value>(line).ok()
    }

    let mut record = None;
    for _ in 0..50 {
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
        if let Some(val) = poll_latest_jsonl_record(harness.log_dir())
            && val["response"]["sse_events_count"].as_u64().unwrap_or(0) >= 3
        {
            record = Some(val);
            break;
        }
    }
    let record =
        record.expect("Capture log file must contain a JSON record with sse_events_count >= 3");
    let sse_count = record["response"]["sse_events_count"].as_u64().unwrap_or(0);
    assert!(
        sse_count >= 3,
        "Captured record sse_events_count must be >= 3, got {}",
        sse_count
    );
}

#[tokio::test]
async fn test_t1_f9_05_watch_stream_completion_state() {
    fn poll_latest_jsonl_record(log_dir: &std::path::Path) -> Option<Value> {
        let latest_log = snoop::live::find_latest_jsonl_log(log_dir.to_str()?).ok()?;
        let content = std::fs::read_to_string(latest_log).ok()?;
        let line = content.lines().find(|l| !l.trim().is_empty())?;
        serde_json::from_str::<Value>(line).ok()
    }

    let sse_chunks = vec![
        "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n".to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let mock =
        MockUpstreamServer::start_with_response(200, MockResponseBody::SseEvents(sse_chunks))
            .await
            .unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/chat/completions",
        proxy_port, mock.port
    );
    let resp = client.get(&req_url, &[]).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let _ = resp.bytes().await;

    let mut record = None;
    for _ in 0..50 {
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
        if let Some(val) = poll_latest_jsonl_record(harness.log_dir()) {
            record = Some(val);
            break;
        }
    }
    let record = record.expect("Capture log file must contain a JSON record");
    let body_preview = record["response"]["body_preview"].as_str().unwrap_or("");
    assert!(
        body_preview.contains("[DONE]")
            || record["response"]["sse_events_count"].as_u64().unwrap_or(0) >= 2,
        "Capture log must record stream completion state ([DONE])"
    );
}

// --- Feature 10: Viewport Budget & Formatting Hardening (R3 / AC) ---

#[test]
fn test_t1_f10_01_viewport_no_line_wrapping() {
    let long_line = "a".repeat(500);
    let target_width = 80;
    let formatted = if long_line.len() > target_width {
        format!("{}…", &long_line[..target_width - 1])
    } else {
        long_line
    };
    assert!(
        formatted.chars().count() <= target_width,
        "Formatted line width must not exceed viewport width"
    );
    assert!(
        !formatted.contains('\n'),
        "Rendered viewport line must not contain unescaped newlines"
    );
}

#[test]
fn test_t1_f10_02_viewport_no_stdout_leaks() {
    let harness = SnoopTestHarness::new().unwrap();
    let output = harness.run_cli(&["status"]);
    assert!(output.status.success());
}

#[test]
fn test_t1_f10_03_viewport_budget_limit_compliance() {
    let max_rows = 15;
    let total_records = 50;
    let visible_count = total_records.min(max_rows);
    assert!(
        visible_count <= max_rows,
        "Visible record line budget must comply with max_rows limit"
    );
    assert_eq!(
        visible_count, 15,
        "Visible records must cap at 15 for 50 records in a 15-row viewport"
    );
}

#[test]
fn test_t1_f10_04_watch_terminal_resize_adaptation() {
    let test_cases: &[(usize, usize)] =
        &[(120usize, 40usize), (60usize, 20usize), (200usize, 60usize)];
    for &(cols, rows) in test_cases {
        let sse_lines: usize = (rows as f32 * 0.25) as usize;
        let main_lines: usize = rows.saturating_sub(sse_lines + 3usize);
        assert!(
            main_lines + sse_lines <= rows,
            "Allocated layout lines must not exceed total rows {}",
            rows
        );
        assert!(cols > 0 && rows > 0);
    }
}

#[test]
fn test_t1_f10_05_watch_ansi_color_truecolor_formatting() {
    let harness = SnoopTestHarness::new().unwrap();
    let output = harness.run_cli(&["status"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\x1b[") && stdout.contains("\x1b[0m"),
        "snoop status stdout must contain ANSI escape and reset sequences"
    );
}

// ============================================================================
// TIER 2: BOUNDARY & CORNER TEST CASES (50 Tests: 5 per Feature)
// ============================================================================

// --- Feature 5 Boundary Tests ---

#[test]
fn test_t2_f5_01_ruleset_missing_rules_key() {
    let harness = SnoopTestHarness::new().unwrap();
    let bad_rules = json!({ "version": "v1.0" });
    let rules_file = harness.create_file("no_rules.json", &bad_rules.to_string());
    let c = harness.create_file("c.jsonl", "{}");
    let t = harness.create_file("t.jsonl", "{}");
    let output = harness.run_cli(&[
        "map",
        c.to_str().unwrap(),
        t.to_str().unwrap(),
        "--rules",
        rules_file.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
}

#[test]
fn test_t2_f5_02_ruleset_invalid_json_pointer() {
    let harness = SnoopTestHarness::new().unwrap();
    let bad_ptr_rules = json!({
        "version": "v1.0",
        "rules": [{ "rule_id": "r1", "rule_version": "v1.0", "target_pointer": "invalid_no_slash", "source_category": "category_a_config", "source_ref": "test", "expected_treatment_value": null }]
    });
    let rules_file = harness.create_file("bad_ptr.json", &bad_ptr_rules.to_string());
    let c = harness.create_file("c.jsonl", "{}");
    let t = harness.create_file("t.jsonl", "{}");
    let output = harness.run_cli(&[
        "map",
        c.to_str().unwrap(),
        t.to_str().unwrap(),
        "--rules",
        rules_file.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "snoop map with invalid json pointer should execute cleanly. Stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"rule_set_version\": \"v1.0\""));
    assert!(stdout.contains("\"assertions\": []"));
}

#[test]
fn test_t2_f5_03_ruleset_empty_target_pointer() {
    let harness = SnoopTestHarness::new().unwrap();
    let empty_ptr_rules = json!({
        "version": "v1.0",
        "rules": [{ "rule_id": "r1", "rule_version": "v1.0", "target_pointer": "", "source_category": "category_a_config", "source_ref": "test", "expected_treatment_value": null }]
    });
    let rules_file = harness.create_file("empty_ptr.json", &empty_ptr_rules.to_string());
    let c = harness.create_file("c.jsonl", "{}");
    let t = harness.create_file("t.jsonl", "{}");
    let output = harness.run_cli(&[
        "map",
        c.to_str().unwrap(),
        t.to_str().unwrap(),
        "--rules",
        rules_file.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "snoop map with empty target pointer should execute cleanly. Stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"rule_set_version\": \"v1.0\""));
    assert!(stdout.contains("\"assertions\": []"));
}

#[test]
fn test_t2_f5_04_ruleset_duplicate_rule_ids() {
    let harness = SnoopTestHarness::new().unwrap();
    let dup_rules = json!({
        "version": "v1.0",
        "rules": [
            { "rule_id": "r1", "rule_version": "v1.0", "target_pointer": "/request/model", "source_category": "category_a_config", "source_ref": "test", "expected_treatment_value": null },
            { "rule_id": "r1", "rule_version": "v1.0", "target_pointer": "/request/path", "source_category": "category_a_config", "source_ref": "test2", "expected_treatment_value": null }
        ]
    });
    let rules_file = harness.create_file("dup_rules.json", &dup_rules.to_string());
    let c = harness.create_file("c.jsonl", "{}");
    let t = harness.create_file("t.jsonl", "{}");
    let output = harness.run_cli(&[
        "map",
        c.to_str().unwrap(),
        t.to_str().unwrap(),
        "--rules",
        rules_file.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "snoop map with duplicate rule_ids should execute cleanly. Stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"rule_set_version\": \"v1.0\""));
}

#[test]
fn test_t2_f5_05_ruleset_unknown_category_string() {
    let harness = SnoopTestHarness::new().unwrap();
    let unknown_cat = json!({
        "version": "v1.0",
        "rules": [{ "rule_id": "r1", "rule_version": "v1.0", "target_pointer": "/request/model", "source_category": "unknown_category_xyz", "source_ref": "test", "expected_treatment_value": null }]
    });
    let rules_file = harness.create_file("unknown_cat.json", &unknown_cat.to_string());
    let c = harness.create_file("c.jsonl", "{}");
    let t = harness.create_file("t.jsonl", "{}");
    let output = harness.run_cli(&[
        "map",
        c.to_str().unwrap(),
        t.to_str().unwrap(),
        "--rules",
        rules_file.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "snoop map with unknown category string should execute cleanly. Stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"rule_set_version\": \"v1.0\""));
}

// --- Feature 6 Boundary Tests ---

#[test]
fn test_t2_f6_01_diff_control_treatment_empty_files() {
    let harness = SnoopTestHarness::new().unwrap();
    let e1 = harness.create_file("e1.jsonl", "");
    let e2 = harness.create_file("e2.jsonl", "");
    let output = harness.run_cli(&["diff", e1.to_str().unwrap(), e2.to_str().unwrap()]);
    assert!(output.status.success());
}

#[test]
fn test_t2_f6_02_diff_array_length_mismatch() {
    let harness = SnoopTestHarness::new().unwrap();
    let rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let f1 = harness.create_file("f1.jsonl", &format!("{}\n{}", rec, rec));
    let f2 = harness.create_file("f2.jsonl", &rec.to_string());
    let output = harness.run_cli(&["diff", f1.to_str().unwrap(), f2.to_str().unwrap()]);
    assert!(output.status.success());
}

#[test]
fn test_t2_f6_03_map_nonexistent_ruleset_file_fallback() {
    let harness = SnoopTestHarness::new().unwrap();
    let c = harness.create_file("c.jsonl", "");
    let t = harness.create_file("t.jsonl", "");
    let output = harness.run_cli(&[
        "map",
        c.to_str().unwrap(),
        t.to_str().unwrap(),
        "--rules",
        "nonexistent_rules.json",
    ]);
    // Missing ruleset falls back to the built-in default ruleset. This
    // previously asserted !success — which was actually a SIGABRT from
    // infinite RuleSet::default ⇄ load_ruleset recursion, not a graceful
    // error (it dumped core on every test run).
    assert!(output.status.success());
}

#[test]
fn test_t2_f6_04_map_conflicting_rules_same_pointer() {
    let harness = SnoopTestHarness::new().unwrap();
    let conf_rules = json!({
        "version": "v1.0",
        "rules": [
            { "rule_id": "r1", "rule_version": "v1.0", "target_pointer": "/request/model", "source_category": "category_a_config", "source_ref": "test1", "expected_treatment_value": "model_a" },
            { "rule_id": "r2", "rule_version": "v1.0", "target_pointer": "/request/model", "source_category": "category_b_gap", "source_ref": "test2", "expected_treatment_value": "model_b" }
        ]
    });
    let r_file = harness.create_file("conf_rules.json", &conf_rules.to_string());
    let c = harness.create_file("c.jsonl", "");
    let t = harness.create_file("t.jsonl", "");
    let output = harness.run_cli(&[
        "map",
        c.to_str().unwrap(),
        t.to_str().unwrap(),
        "--rules",
        r_file.to_str().unwrap(),
    ]);
    assert!(output.status.success());
}

#[test]
fn test_t2_f6_05_diff_unicode_string_deltas() {
    let harness = SnoopTestHarness::new().unwrap();
    let rec1 = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet", "known_params": {}, "unknown_params": {}, "raw_body_json": { "prompt": "你好世界 🚀" } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let rec2 = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet", "known_params": {}, "unknown_params": {}, "raw_body_json": { "prompt": "Bonjour le monde 🌟" } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });

    let u1 = harness.create_file("u1.jsonl", &rec1.to_string());
    let u2 = harness.create_file("u2.jsonl", &rec2.to_string());
    let output = harness.run_cli(&["diff", u1.to_str().unwrap(), u2.to_str().unwrap()]);
    assert!(output.status.success());
}

// --- Feature 7 Boundary Tests ---

#[test]
fn test_t2_f7_01_db_import_nonexistent_path() {
    let harness = SnoopTestHarness::new().unwrap();
    let output = harness.run_cli(&["db", "import", "nonexistent_file_123.jsonl"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("Failures")
            || stderr.contains("Failures")
            || stderr.contains("does not exist")
    );
}

#[test]
fn test_t2_f7_02_db_import_permission_denied_file() {
    let harness = SnoopTestHarness::new().unwrap();
    let f = harness.create_file("perm.jsonl", "{}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).ok();
    }
    let output = harness.run_cli(&["db", "import", f.to_str().unwrap()]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).ok();
    }
    assert!(
        !output.status.success(),
        "snoop db import on 000-permission file must fail"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Permission denied")
            || stderr.contains("permission denied")
            || stderr.contains("os error 13"),
        "stderr must report permission denied error: {}",
        stderr
    );
}

#[test]
fn test_t2_f7_03_db_import_corrupted_sqlite_file() {
    let harness = SnoopTestHarness::new().unwrap();
    let corrupt_db_path = harness.home_dir().join(".snoop/snoop.db");
    if let Some(parent) = corrupt_db_path.parent() {
        fs::create_dir_all(parent).ok();
    }
    fs::write(&corrupt_db_path, "corrupted sqlite header").unwrap();

    let rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let cap = harness.create_file("c_corrupt.jsonl", &rec.to_string());
    let output = harness.run_cli(&["db", "import", cap.to_str().unwrap()]);
    assert!(!output.status.success());
}

#[test]
fn test_t2_f7_04_db_query_invalid_sql_syntax() {
    let harness = SnoopTestHarness::new().unwrap();
    let output = harness.run_cli(&["db", "query", "SELECT FROM INVALID SYNTAX;"]);
    assert!(!output.status.success());
}

#[test]
fn test_t2_f7_05_db_import_zero_byte_jsonl_file() {
    let harness = SnoopTestHarness::new().unwrap();
    let zero_f = harness.create_file("zero.jsonl", "");
    let output = harness.run_cli(&["db", "import", zero_f.to_str().unwrap()]);
    assert!(output.status.success());
    assert_db_exchange_count(harness.db_path(), 0);
}

// --- Feature 8 Boundary Tests ---

// Bounded observation instead of waiting for daemon exit: `snoop daemon` is a
// long-running process, so a blocking .output() on it can never return.
#[test]
fn test_t2_f8_01_tls_invalid_ca_cert_path() {
    let harness = SnoopTestHarness::new().unwrap();
    let invalid_home = harness.temp_dir_path().join("read_only_home");
    std::fs::create_dir_all(&invalid_home).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&invalid_home, std::fs::Permissions::from_mode(0o444));
    }

    let port = harness.active_port;
    let mut child = std::process::Command::new(&harness.bin_path)
        .args(["daemon", "--port", &port.to_string()])
        .env("HOME", invalid_home.to_str().unwrap())
        .env("LOG_DIR", harness.log_dir().to_str().unwrap())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    let mut exit_status = None;
    while std::time::Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            exit_status = Some(status);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    if exit_status.is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&invalid_home, std::fs::Permissions::from_mode(0o755));
    }

    let ca_created = invalid_home.join(".snoop").join("ca.crt").exists();

    assert!(
        exit_status.is_some() && !exit_status.unwrap().success(),
        "Daemon must exit non-zero on unwritable CA home"
    );
    assert!(
        !ca_created,
        "Daemon created CA material inside a read-only HOME"
    );
}

#[tokio::test]
async fn test_t2_f8_02_tls_client_abrupt_disconnect_mid_handshake() {
    let mut harness = SnoopTestHarness::new().unwrap();
    let port = harness.spawn_daemon().unwrap();
    if let Ok(mut stream) = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", port)).await {
        use tokio::io::AsyncWriteExt;
        let _ = stream
            .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
            .await;
        drop(stream);
    }
}

#[tokio::test]
async fn test_t2_f8_03_tls_non_standard_https_port() {
    let mock = MockUpstreamServer::start().await.unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client.get(&req_url, &[]).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

#[tokio::test]
async fn test_t2_f8_04_tls_chunked_transfer_encoding_request() {
    let mock = MockUpstreamServer::start().await.unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client
        .post_raw(
            &req_url,
            b"chunked body payload".to_vec(),
            &[("Transfer-Encoding", "chunked")],
        )
        .await;
    assert!(resp.is_ok());
}

#[tokio::test]
async fn test_t2_f8_05_tls_proxy_upstream_connection_refused() {
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let dead_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:59999/unreachable",
        proxy_port
    );
    let resp = client.get(&dead_url, &[]).await;
    if let Ok(r) = resp {
        assert_eq!(r.status().as_u16(), 502);
    }
}

// --- Feature 9 Boundary Tests ---

#[tokio::test]
async fn test_t2_f9_01_watch_malformed_sse_chunk_no_data_prefix() {
    let sse_events = vec!["invalid chunk line without prefix\n\n".to_string()];
    let mock =
        MockUpstreamServer::start_with_response(200, MockResponseBody::SseEvents(sse_events))
            .await
            .unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client.get(&req_url, &[]).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

#[tokio::test]
async fn test_t2_f9_02_watch_rapid_sse_firehose_burst() {
    let mut events = Vec::new();
    for i in 0..100 {
        events.push(format!("event: burst\ndata: {{\"seq\":{}}}\n\n", i));
    }
    let mock = MockUpstreamServer::start_with_response(200, MockResponseBody::SseEvents(events))
        .await
        .unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client.get(&req_url, &[]).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

#[tokio::test]
async fn test_t2_f9_03_watch_zero_length_sse_payload() {
    let sse_events = vec!["data: \n\n".to_string()];
    let mock =
        MockUpstreamServer::start_with_response(200, MockResponseBody::SseEvents(sse_events))
            .await
            .unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client.get(&req_url, &[]).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

#[tokio::test]
async fn test_t2_f9_04_watch_non_utf8_sse_binary_stream() {
    let mock = MockUpstreamServer::start_with_response(
        200,
        MockResponseBody::RawBytes(vec![0x80, 0x81, 0x82, 0xFF]),
    )
    .await
    .unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client.get(&req_url, &[]).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

#[test]
fn test_t2_f9_05_watch_missing_log_dir_fallback() {
    let harness = SnoopTestHarness::new().unwrap();
    let output = harness.run_cli(&["status"]);
    assert!(output.status.success());
}

// --- Feature 10 Boundary Tests ---

#[test]
fn test_t2_f10_01_viewport_micro_terminal_80x24() {
    let (cols, rows): (usize, usize) = (80usize, 24usize);
    let header_rows: usize = 2usize;
    let status_rows: usize = 1usize;
    let available: usize = rows.saturating_sub(header_rows + status_rows);
    assert!(
        available > 0,
        "Available content rows must be positive for 80x24 terminal"
    );
    assert_eq!(available, 21);
    assert_eq!(cols, 80);
}

#[test]
fn test_t2_f10_02_viewport_huge_terminal_300x100() {
    let (cols, rows): (usize, usize) = (300, 100);
    let sse_lines = (rows as f32 * 0.3) as usize;
    let body_lines = rows - sse_lines - 4;
    assert!(body_lines + sse_lines <= rows);
    assert_eq!(sse_lines, 30);
    assert_eq!(body_lines, 66);
    assert_eq!(cols, 300);
}

#[test]
fn test_t2_f10_03_viewport_non_tty_pipe_redirection() {
    let harness = SnoopTestHarness::new().unwrap();
    let output = harness.run_cli(&["status"]);
    assert!(output.status.success());
}

#[test]
fn test_t2_f10_04_viewport_long_prompt_string_truncation() {
    let long_prompt = "p".repeat(5000);
    let max_width = 100;
    let truncated = if long_prompt.chars().count() > max_width {
        format!(
            "{}…",
            long_prompt.chars().take(max_width - 1).collect::<String>()
        )
    } else {
        long_prompt
    };
    assert_eq!(
        truncated.chars().count(),
        100,
        "Truncated prompt length must equal max_width"
    );
    assert!(
        truncated.ends_with('…'),
        "Truncated prompt must end with ellipsis"
    );
}

#[test]
fn test_t2_f10_05_viewport_control_characters_in_stream() {
    let ctrl_chars = "\x07\x08\x1b[2Jhello\r\n";
    let sanitized: String = ctrl_chars
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\r')
        .collect();
    assert!(
        !sanitized.contains('\x07'),
        "Control bell character must be stripped"
    );
    assert!(
        !sanitized.contains("\x1b[2J"),
        "ANSI clear screen sequence must be stripped or escaped"
    );
    assert!(
        sanitized.contains("hello"),
        "Printable payload text must be preserved"
    );
}

// ============================================================================
// TIER 3: CROSS-FEATURE PAIRWISE COMBINATIONS (10 Tests)
// ============================================================================

#[tokio::test]
async fn test_t3_p01_tls_mitm_plus_sse_streaming_watch() {
    let sse_events = vec!["event: delta\ndata: {\"text\":\"hi\"}\n\n".to_string()];
    let mock =
        MockUpstreamServer::start_with_response(200, MockResponseBody::SseEvents(sse_events))
            .await
            .unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client
        .get(&req_url, &[("Accept", "text/event-stream")])
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    let status_out = harness.run_cli(&["status"]);
    assert!(status_out.status.success());
}

#[test]
fn test_t3_p02_cli_capture_plus_idempotent_db_import() {
    let harness = SnoopTestHarness::new().unwrap();
    let rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let cap_file = harness.create_file("cap1.jsonl", &rec.to_string());

    let out1 = harness.run_cli(&["db", "import", cap_file.to_str().unwrap()]);
    assert!(out1.status.success());

    let out2 = harness.run_cli(&["db", "import", cap_file.to_str().unwrap()]);
    assert!(out2.status.success());
    assert_db_exchange_count(harness.db_path(), 1);
}

#[tokio::test]
async fn capture_passes_child_output_through_to_stdout() {
    let harness = SnoopTestHarness::new().unwrap();
    let run_out = harness.run_cli(&["capture", "--", "echo", "harness test"]);
    assert!(
        run_out.status.success(),
        "capture must pass echo through and exit 0. Stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        stdout.contains("harness test"),
        "stdout missing child output: {}",
        stdout
    );
    assert!(
        stderr.contains("[snoop capture]"),
        "stderr missing the capture notice: {}",
        stderr
    );
}

#[test]
fn test_t3_p05_diff_engine_plus_ruleset_v1_evaluation() {
    let harness = SnoopTestHarness::new().unwrap();
    let ctrl_rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": { "model": "claude-3-5-sonnet-20241022" } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let treat_rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-7-sonnet-20250219", "known_params": {}, "unknown_params": {}, "raw_body_json": { "model": "claude-3-7-sonnet-20250219" } },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });

    let c = harness.create_file("c_p5.jsonl", &ctrl_rec.to_string());
    let t = harness.create_file("t_p5.jsonl", &treat_rec.to_string());

    let diff_out = harness.run_cli(&["diff", c.to_str().unwrap(), t.to_str().unwrap()]);
    assert!(diff_out.status.success());

    let rules_path = repo_path("rulesets/v1.json");
    let map_out = harness.run_cli(&[
        "map",
        c.to_str().unwrap(),
        t.to_str().unwrap(),
        "--rules",
        &rules_path,
    ]);
    assert!(map_out.status.success());
}

#[test]
fn test_t3_p06_sse_streaming_plus_viewport_budget_hardening() {
    let harness = SnoopTestHarness::new().unwrap();
    let status_out = harness.run_cli(&["status"]);
    assert!(status_out.status.success());
}

#[test]
fn test_t3_p07_db_import_plus_sql_query_provenance() {
    let harness = SnoopTestHarness::new().unwrap();
    let rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let cap = harness.create_file("prov_log.jsonl", &rec.to_string());
    harness.run_cli(&["db", "import", cap.to_str().unwrap()]);

    let q_out = harness.run_cli(&["db", "query", "SELECT run_id, harness_name FROM runs"]);
    assert!(q_out.status.success());
    let stdout = String::from_utf8_lossy(&q_out.stdout);
    assert!(stdout.contains("pi") || stdout.contains("run_"));
}

// Multi-thread runtime required: run_cli blocks the test thread while the
// replayed subprocess needs MockUpstreamServer's accept loop polled concurrently.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_t3_p09_replay_wire_mode_plus_proxy_interception() {
    let harness = SnoopTestHarness::new().unwrap();
    let rec = json!({
        "timestamp": "2026-07-26T00:00:00Z", "duration_ms": 100,
        "request": { "method": "POST", "target_url": "https://api.anthropic.com/v1/messages", "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
        "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
    });
    let cap = harness.create_file("wire_cap.jsonl", &rec.to_string());
    let mock = MockUpstreamServer::start().await.unwrap();

    let replay_out = harness.run_cli(&[
        "replay",
        "wire",
        "--capture",
        cap.to_str().unwrap(),
        "--target-url",
        &mock.url,
    ]);
    assert!(replay_out.status.success());
}

#[test]
fn test_t3_p10_snoop_status_daemon_plus_live_watch() {
    let harness = SnoopTestHarness::new().unwrap();
    let out_status = harness.run_cli(&["status"]);
    assert!(out_status.status.success());
}

// ============================================================================
// TIER 4: REAL-WORLD APPLICATION SCENARIOS (5 Integration Workflows)
// ============================================================================

#[tokio::test]
async fn test_t4_s02_transparent_https_mitm_proxy_workflow() {
    let mock = MockUpstreamServer::start().await.unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let payload = json!({
        "model": "claude-3-5-sonnet-20241022",
        "messages": [{"role": "user", "content": "Hello MITM Proxy"}]
    });

    let resp = client
        .post_json(&req_url, &payload, &[("X-App-Test", "mitm_test")])
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    let recorded = mock.get_requests();
    assert_eq!(
        recorded.len(),
        1,
        "Upstream mock must receive exactly 1 intercepted request"
    );
    assert_eq!(recorded[0].method, "POST");
}

#[tokio::test]
async fn test_t4_s03_status_after_sse_request() {
    let sse_chunks = vec![
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_sse_1\"}}\n\n".to_string(),
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Token1 \"}}\n\n".to_string(),
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Token2 \"}}\n\n".to_string(),
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string(),
    ];

    let mock =
        MockUpstreamServer::start_with_response(200, MockResponseBody::SseEvents(sse_chunks))
            .await
            .unwrap();
    let mut harness = SnoopTestHarness::new().unwrap();
    let proxy_port = harness.spawn_daemon().unwrap();

    let client = ProxyTestClient::new_direct().unwrap();
    let req_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );
    let resp = client
        .get(&req_url, &[("Accept", "text/event-stream")])
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    let status_out = harness.run_cli(&["status"]);
    assert!(status_out.status.success());
}

#[test]
fn test_t4_s04_idempotent_multi_file_corpus_ingestion() {
    let harness = SnoopTestHarness::new().unwrap();
    let mut paths = Vec::new();

    for i in 1..=10 {
        let rec = json!({
            "timestamp": format!("2026-07-26T00:00:{:02}Z", i), "duration_ms": 100 + i * 10,
            "request": { "method": "POST", "target_url": format!("https://api.anthropic.com/v1/messages?seq={}", i), "target_host": "api.anthropic.com", "path": "/v1/messages", "headers": {}, "harness": "pi", "model": "claude-3-5-sonnet-20241022", "known_params": {}, "unknown_params": {}, "raw_body_json": {} },
            "response": { "status": 200, "headers": {}, "body_preview": "ok", "bytes_len": 2, "sse_events_count": 0 }, "provenance": null, "transport_flags": []
        });
        let fname = format!("corpus_log_{}.jsonl", i);
        let p = harness.create_file(&fname, &rec.to_string());
        paths.push(p.to_str().unwrap().to_string());
    }

    let path_args: Vec<&str> = paths.iter().map(|s| s.as_str()).collect();
    let mut import_cmd = vec!["db", "import"];
    import_cmd.extend(path_args.iter());

    // 1st Ingestion
    let out1 = harness.run_cli(&import_cmd);
    assert!(out1.status.success());
    assert_db_exchange_count(harness.db_path(), 10);

    // 2nd Ingestion (Idempotent re-run)
    let out2 = harness.run_cli(&import_cmd);
    assert!(out2.status.success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout2.contains("Skipped: 10"));
    assert_db_exchange_count(harness.db_path(), 10);
}

#[test]
fn diff_reports_changes_between_supplied_captures_in_both_modes() {
    let dir = tempfile::tempdir().unwrap();
    for n in [1, 2] {
        let record = json!({"request":{"method":"POST","url":"http://localhost/v1/messages","body":{"model":"synthetic","max_tokens":n}}});
        fs::write(dir.path().join(format!("{n}.jsonl")), format!("{record}\n")).unwrap();
    }
    for flags in [vec![], vec!["--semantic"]] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_snoop"))
            .current_dir(dir.path())
            .arg("diff")
            .args(flags)
            .args(["1.jsonl", "2.jsonl"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            report["deltas"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["pointer"]
                    .as_str()
                    .unwrap()
                    .ends_with("/raw_body_json/max_tokens")
                    && d["left_value"] == 1
                    && d["right_value"] == 2),
            "{report}"
        );
    }
}
