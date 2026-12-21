use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use snoop::capture_spec::CaptureSpec;
use snoop::proxy::ProxyServer;
use walkdir::WalkDir;

#[path = "common/mod.rs"]
mod common;
use common::{MockResponseBody, MockUpstreamServer};

fn repo_path(rel: &str) -> String {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    Path::new(&manifest_dir)
        .join(rel)
        .to_str()
        .unwrap()
        .to_string()
}

fn get_free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Bind a primary listener on an ephemeral loopback port and HOLD the fd,
/// so the port cannot be stolen before the server uses it. Returns the live
/// tokio listener and its port, eliminating the free-then-rebind TOCTOU race
/// that `get_free_port()` + `bind()` has under parallel test load.
fn bind_primary_listener() -> (tokio::net::TcpListener, u16) {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("failed to bind ephemeral loopback listener");
    let port = std_listener
        .local_addr()
        .expect("bound listener has no local addr")
        .port();
    std_listener
        .set_nonblocking(true)
        .expect("failed to set nonblocking");
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .expect("failed to convert std listener to tokio");
    (listener, port)
}

/// Poll until the capture files under `dir` hold at least `expected` non-empty
/// JSONL lines in total (a missing tree counts as zero). The proxy writes one
/// file per channel and eagerly creates a "default" file at startup; when the
/// suite runs under an agent harness, peer attribution routes the traffic to a
/// harness channel, so the tree can hold more than one file. Counting across
/// the tree keeps the assertion about the traffic, not about the file name.
/// Daemon-side record writes are synchronous but can trail client-visible
/// response completion under parallel test load, so fixed sleeps are
/// unreliable.
async fn wait_for_capture_tree_lines(dir: &Path, expected: usize) -> Vec<String> {
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
    loop {
        let mut lines: Vec<String> = Vec::new();
        for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
            let name = entry.file_name().to_string_lossy().to_string();
            if !entry.file_type().is_file() || !name.starts_with("capture_") {
                continue;
            }
            if !name.ends_with(".jsonl") {
                continue;
            }
            let content = fs::read_to_string(entry.path()).unwrap_or_default();
            lines.extend(
                content
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(str::to_string),
            );
        }
        if lines.len() >= expected || tokio::time::Instant::now() >= deadline {
            return lines;
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn test_empirical_eager_capture_file_creation() {
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("eager_log_test");

    // Ensure directory does not exist prior to try_new
    assert!(!log_dir.exists());

    let port = get_free_port();
    let server = ProxyServer::try_new(port, log_dir.to_str().unwrap()).unwrap();

    // 1. Directory must be created
    assert!(log_dir.exists(), "Log directory must be eagerly created");

    // Check directory permissions (0700 on Unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::metadata(&log_dir).unwrap().permissions();
        assert_eq!(
            perms.mode() & 0o777,
            0o700,
            "Log directory mode should be 0700"
        );
    }

    // 2. Exactly one capture_*.jsonl file must be created immediately before traffic.
    //    Files now nest under `<log_dir>/<port>/<channel>/`; scan recursively.
    let captures: Vec<_> = walkdir::WalkDir::new(&log_dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .map(|n| n.starts_with("capture_") && n.ends_with(".jsonl"))
                .unwrap_or(false)
        })
        .collect();

    assert_eq!(
        captures.len(),
        1,
        "Expected exactly 1 capture file created eagerly"
    );

    let capture_file = captures[0].path();
    assert!(capture_file.exists(), "Capture file must exist on disk");

    // File size should be 0 bytes before any requests
    let metadata = fs::metadata(capture_file).unwrap();
    assert_eq!(
        metadata.len(),
        0,
        "Capture log file must be empty (0 bytes) before traffic"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = metadata.permissions();
        assert_eq!(
            perms.mode() & 0o777,
            0o600,
            "Capture log file mode should be 0600"
        );
    }

    drop(server);
}

#[tokio::test]
async fn test_empirical_concurrent_request_proxying_log_integrity() {
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("concurrent_log_test");

    let (primary_listener, proxy_port) = bind_primary_listener();
    // Asserts on captured request bodies (request_index), so it needs the
    // replay-grade 'full' capture spec rather than the default 'shape'.
    // Pool size 0: this test exercises the primary port only.
    let server = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary_listener,
            log_dir.to_str().unwrap(),
            CaptureSpec::full(),
            0,
        )
        .unwrap(),
    );

    let (primary_listener, pool_listeners) = server.bind().await.unwrap();
    let server_run = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let _ = server_run
            .run_with_listeners(primary_listener, pool_listeners)
            .await;
    });

    // Start mock upstream server
    let mock = MockUpstreamServer::start_with_response(
        200,
        MockResponseBody::Json(r#"{"status":"ok","message":"concurrency response"}"#.to_string()),
    )
    .await
    .unwrap();

    let concurrent_count = 100;
    let mut handles = Vec::new();

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    for i in 0..concurrent_count {
        let client_clone = client.clone();
        let target_url = format!(
            "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
            proxy_port, mock.port
        );

        let handle = tokio::spawn(async move {
            let req_body = serde_json::json!({
                "model": "claude-3-5-sonnet-20241022",
                "request_index": i,
                "messages": [{"role": "user", "content": format!("Concurrent test request {}", i)}]
            });

            let resp = client_clone
                .post(&target_url)
                // Route the whole burst to one log without a synchronous
                // /proc/net/tcp scan per request on the single test thread.
                .header("X-Snoop-Channel", "concurrent")
                .header("x-api-key", format!("key-{}", i))
                .json(&req_body)
                .send()
                .await;

            (i, resp)
        });
        handles.push(handle);
    }

    let mut successful_responses = 0;
    for handle in handles {
        let (i, res) = handle.await.unwrap();
        match res {
            Ok(resp) => {
                assert_eq!(resp.status().as_u16(), 200, "Request {} failed status", i);
                successful_responses += 1;
            }
            Err(e) => panic!("Request {} failed with error: {}", i, e),
        }
    }

    assert_eq!(successful_responses, concurrent_count);

    let lines = wait_for_capture_tree_lines(&log_dir, concurrent_count).await;
    assert_eq!(
        lines.len(),
        concurrent_count,
        "Log file must contain exactly {} records, found {}",
        concurrent_count,
        lines.len()
    );

    // Verify each line is valid, uncorrupted JSON and extract request_index
    let mut indices_seen = std::collections::HashSet::new();
    for (idx, line) in lines.iter().enumerate() {
        let record: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => panic!("Line {} is corrupted JSON: {}\nContent: {}", idx, e, line),
        };

        assert_eq!(record["channel"], "concurrent");
        assert_eq!(record["response"]["status"].as_u64(), Some(200));
        // Bodies are stored in sidecar files; resolve via body_ref.
        let body_path = record["request"]["body_ref"]["path"]
            .as_str()
            .unwrap_or_else(|| panic!("Line {}: body_ref missing", idx));
        let body_bytes = fs::read(body_path)
            .unwrap_or_else(|e| panic!("Line {}: sidecar read failed: {}", idx, e));
        let body: serde_json::Value = serde_json::from_slice(&body_bytes)
            .unwrap_or_else(|e| panic!("Line {}: sidecar JSON parse failed: {}", idx, e));
        let req_idx = body["request_index"]
            .as_u64()
            .expect("Request index missing in captured body");
        indices_seen.insert(req_idx);
    }

    assert_eq!(
        indices_seen.len(),
        concurrent_count,
        "All {} unique request indices must be captured without duplication or loss",
        concurrent_count
    );

    server_task.abort();
}

#[tokio::test]
async fn test_empirical_concurrent_sse_streaming_integrity() {
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("concurrent_sse_log_test");

    let (primary_listener, proxy_port) = bind_primary_listener();
    // Asserts on captured request bodies (request_index), so it needs the
    // replay-grade 'full' capture spec rather than the default 'shape'.
    // Pool size 0: this test exercises the primary port only.
    let server = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary_listener,
            log_dir.to_str().unwrap(),
            CaptureSpec::full(),
            0,
        )
        .unwrap(),
    );

    let (primary_listener, pool_listeners) = server.bind().await.unwrap();
    let server_run = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let _ = server_run
            .run_with_listeners(primary_listener, pool_listeners)
            .await;
    });

    let sse_chunks = vec![
        "event: message_start\ndata: {\"type\":\"message_start\"}\n\n".to_string(),
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"SSE content\"}}\n\n".to_string(),
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string(),
    ];

    let mock =
        MockUpstreamServer::start_with_response(200, MockResponseBody::SseEvents(sse_chunks))
            .await
            .unwrap();

    let concurrent_count = 30;
    let mut handles = Vec::new();

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    for i in 0..concurrent_count {
        let client_clone = client.clone();
        let target_url = format!(
            "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
            proxy_port, mock.port
        );

        let handle = tokio::spawn(async move {
            let req_body = serde_json::json!({
                "model": "claude-3-5-sonnet-20241022",
                "request_index": i,
                "stream": true,
                "messages": [{"role": "user", "content": "hello"}]
            });

            let resp = client_clone
                .post(&target_url)
                .header("X-Snoop-Channel", "concurrent-sse")
                .json(&req_body)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            resp.bytes().await.unwrap();
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.await.unwrap();
    }

    let lines = wait_for_capture_tree_lines(&log_dir, concurrent_count).await;

    assert_eq!(lines.len(), concurrent_count);
    for (idx, line) in lines.iter().enumerate() {
        let record: serde_json::Value = serde_json::from_str(line).unwrap_or_else(|e| {
            panic!(
                "Line {} corrupted SSE record: {}\nContent: {}",
                idx, e, line
            )
        });
        assert_eq!(record["response"]["status"].as_u64(), Some(200));
        assert_eq!(record["channel"], "concurrent-sse");
        assert!(record["response"]["sse_events_count"].as_u64().unwrap_or(0) >= 3);
    }

    server_task.abort();
}

#[test]
fn test_empirical_universal_interceptor_deep_robustness() {
    let temp_dir = tempfile::tempdir().unwrap();
    let fake_home = temp_dir.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // Case 1: Corrupted models-store.json + Corrupted providers/*.json
    let pi_dir = fake_home.join(".pi").join("agent");
    fs::create_dir_all(&pi_dir).unwrap();
    fs::write(
        pi_dir.join("models-store.json"),
        "{ invalid_json_syntax: [ ",
    )
    .unwrap();

    let providers_dir = temp_dir.path().join("providers");
    fs::create_dir_all(&providers_dir).unwrap();
    fs::write(
        providers_dir.join("corrupt_provider.json"),
        "NOT VALID JSON",
    )
    .unwrap();
    fs::write(providers_dir.join("empty.json"), "").unwrap();

    let interceptor_path = repo_path("snoop-hook.cjs");

    let test_js = format!(
        r#"
const fs = require('fs');
const path = require('path');
const assert = require('assert');

process.env.HOME = {:?};

const code = fs.readFileSync({:?}, 'utf8');
eval(code);

// 1. Mandatory static routes must be matched even with corrupt files
const mandatoryStaticRoutes = [
  'https://api.anthropic.com/v1/messages',
  'https://api.openai.com/v1/chat/completions',
  'https://generativelanguage.googleapis.com/v1/models',
  'https://openrouter.ai/api/v1',
  'https://api.deepseek.com/chat/completions',
  'https://api.groq.com/openai/v1',
  'https://api.together.xyz/v1',
  'https://api.mistral.ai/v1',
  'https://api.moonshot.ai/v1',
  'https://chatgpt.com/backend-api',
  'https://token-plan.ap-southeast-1.maas.aliyuncs.com/v1'
];

for (const urlStr of mandatoryStaticRoutes) {{
  assert.strictEqual(isSnoopTargetHost(urlStr), true, `Static route ${{urlStr}} must match!`);
}}

// Non-target host should be false
assert.strictEqual(isSnoopTargetHost('https://example.com/api'), false, 'Non-target host should not match');

console.log("DEEP_ROBUSTNESS_PASS");
"#,
        fake_home.to_str().unwrap(),
        interceptor_path
    );

    let js_file = temp_dir.path().join("test_interceptor.js");
    fs::write(&js_file, test_js).unwrap();

    let output = Command::new("node")
        .arg(&js_file)
        .env_remove("PI_CODING_AGENT_DIR")
        .env_remove("SNOOP_WATCH_FILE")
        .env_remove("NODE_OPTIONS")
        .current_dir(temp_dir.path())
        .output()
        .expect("Failed to execute node command");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "Node script failed with exit code {:?}\nStderr: {}\nStdout: {}",
        output.status.code(),
        stderr,
        stdout
    );
    assert!(
        stdout.contains("DEEP_ROBUSTNESS_PASS"),
        "Interceptor did not pass deep robustness verification. Stdout: {}",
        stdout
    );
}

#[test]
fn test_empirical_universal_interceptor_dynamic_host_loading() {
    let temp_dir = tempfile::tempdir().unwrap();
    let fake_home = temp_dir.path().join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // Create valid models-store.json with custom host
    let pi_dir = fake_home.join(".pi").join("agent");
    fs::create_dir_all(&pi_dir).unwrap();
    let models_store_json = serde_json::json!({
        "custom_provider": {
            "baseUrl": "https://custom-ai-host.internal/v1",
            "models": {
                "custom-model": {
                    "baseUrl": "https://model-host.internal/v1"
                }
            }
        }
    });
    fs::write(
        pi_dir.join("models-store.json"),
        models_store_json.to_string(),
    )
    .unwrap();

    // Create valid provider JSON with custom host
    let providers_dir = temp_dir.path().join("providers");
    fs::create_dir_all(&providers_dir).unwrap();
    let provider_json = serde_json::json!({
        "id": "test_provider",
        "matching": {
            "hosts": ["provider-host.internal"]
        }
    });
    fs::write(
        providers_dir.join("test_provider.json"),
        provider_json.to_string(),
    )
    .unwrap();

    let interceptor_path = repo_path("snoop-hook.cjs");

    let test_js = format!(
        r#"
const fs = require('fs');
const path = require('path');
const assert = require('assert');

process.env.HOME = {:?};

const code = fs.readFileSync({:?}, 'utf8');
eval(code);

assert.strictEqual(isSnoopTargetHost('https://custom-ai-host.internal/v1/chat'), true, 'custom-ai-host must be dynamically loaded');
assert.strictEqual(isSnoopTargetHost('https://model-host.internal/v1/chat'), true, 'model-host must be dynamically loaded');
assert.strictEqual(isSnoopTargetHost('https://provider-host.internal/v1/chat'), true, 'provider-host must be dynamically loaded');

console.log("DYNAMIC_HOST_LOADING_PASS");
"#,
        fake_home.to_str().unwrap(),
        interceptor_path
    );

    let js_file = temp_dir.path().join("test_dynamic.js");
    fs::write(&js_file, test_js).unwrap();

    let output = Command::new("node")
        .arg(&js_file)
        .env_remove("PI_CODING_AGENT_DIR")
        .env_remove("SNOOP_WATCH_FILE")
        .env_remove("NODE_OPTIONS")
        .current_dir(temp_dir.path())
        .output()
        .expect("Failed to execute node command");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "Node script failed with exit code {:?}\nStderr: {}\nStdout: {}",
        output.status.code(),
        stderr,
        stdout
    );
    assert!(
        stdout.contains("DYNAMIC_HOST_LOADING_PASS"),
        "Dynamic host loading failed. Stdout: {}",
        stdout
    );
}

#[tokio::test]
async fn test_channel_routing_separates_concurrent_channels() {
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("channel_routing_test");

    let (primary_listener, proxy_port) = bind_primary_listener();
    let server = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary_listener,
            log_dir.to_str().unwrap(),
            CaptureSpec::full(),
            0,
        )
        .unwrap(),
    );
    let (primary_listener, pool_listeners) = server.bind().await.unwrap();
    let server_run = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let _ = server_run
            .run_with_listeners(primary_listener, pool_listeners)
            .await;
    });

    let mock = MockUpstreamServer::start_with_response(
        200,
        MockResponseBody::Json(r#"{"status":"ok"}"#.to_string()),
    )
    .await
    .unwrap();

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    let target_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        proxy_port, mock.port
    );

    // Send one request on channel "alpha" and one on channel "beta".
    for channel in ["alpha", "beta"] {
        let body = serde_json::json!({
            "model": "claude-test",
            "channel_marker": channel,
            "messages": [{"role": "user", "content": format!("req for {}", channel)}]
        });
        let resp = client
            .post(&target_url)
            .header("x-api-key", "key-test")
            .header("X-Snoop-Channel", channel)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    // Each channel must have its own capture file under <log_dir>/<port>/<channel>/.
    let find_channel_capture = |ch: &str| -> Option<std::path::PathBuf> {
        WalkDir::new(&log_dir)
            .into_iter()
            .filter_map(|e| e.ok())
            .find(|e| {
                e.path().to_string_lossy().contains(&format!("/{}/", ch))
                    && e.file_name()
                        .to_str()
                        .map(|n| n.starts_with("capture_") && n.ends_with(".jsonl"))
                        .unwrap_or(false)
            })
            .map(|e| e.path().to_path_buf())
    };

    // Poll until both channel files exist with content; a fixed sleep races
    // the daemon-side write under parallel test load.
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
    let (alpha_path, beta_path) = loop {
        let alpha = find_channel_capture("alpha");
        let beta = find_channel_capture("beta");
        let has_content = |p: &std::path::Path| {
            fs::read_to_string(p)
                .map(|c| !c.trim().is_empty())
                .unwrap_or(false)
        };
        let ready = alpha
            .as_ref()
            .zip(beta.as_ref())
            .map(|(a, b)| has_content(a) && has_content(b))
            .unwrap_or(false);
        if ready {
            break (alpha.unwrap(), beta.unwrap());
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "alpha/beta channel capture files never appeared"
        );
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    };
    server_task.abort();
    assert_ne!(alpha_path, beta_path, "channels must not share a file");

    // Each file must contain exactly one record, carrying its own channel_marker.
    for (path, expected_marker) in [(&alpha_path, "alpha"), (&beta_path, "beta")] {
        let content = fs::read_to_string(path).unwrap();
        let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 1, "channel file should have exactly 1 record");
        let record = serde_json::from_str::<serde_json::Value>(lines[0]).unwrap();
        let body_path = record["request"]["body_ref"]["path"]
            .as_str()
            .unwrap_or_else(|| panic!("body_ref missing in {}", path.display()));
        let body: serde_json::Value =
            serde_json::from_slice(&fs::read(body_path).unwrap()).unwrap();
        assert_eq!(body["channel_marker"], expected_marker);
    }
}

#[tokio::test]
async fn test_pool_port_serves_traffic_to_own_log_subtree() {
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("pool_port_test");

    let (primary_listener, _) = bind_primary_listener();
    let server = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary_listener,
            log_dir.to_str().unwrap(),
            CaptureSpec::full(),
            1,
        )
        .unwrap(),
    );
    let (primary_listener, pool_listeners) = server.bind().await.unwrap();
    let server_run = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let _ = server_run
            .run_with_listeners(primary_listener, pool_listeners)
            .await;
    });

    // The pool should have bound exactly 1 data port.
    let pool = server.pool_ports();
    assert_eq!(pool.len(), 1, "expected 1 pool port, got {:?}", pool);
    let pool_port = pool[0];

    let mock = MockUpstreamServer::start_with_response(
        200,
        MockResponseBody::Json(r#"{"status":"ok"}"#.to_string()),
    )
    .await
    .unwrap();

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    // Send traffic to the pool port (not the primary port).
    let pool_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        pool_port, mock.port
    );
    let body = serde_json::json!({
        "model": "claude-test",
        "pool_marker": "pool-req",
        "messages": [{"role": "user", "content": "hi from pool port"}]
    });
    let resp = client
        .post(&pool_url)
        .header("x-api-key", "k")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // The capture must land under <log_dir>/<pool_port>/, NOT under the primary
    // port's subtree — proving the port is the coarse channel. The channel
    // directory below the port depends on peer attribution, so match the port
    // component and then require the file to hold records. Poll for it: the
    // write can trail the client-visible response.
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
    let pool_capture = loop {
        let candidate = WalkDir::new(&log_dir)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.path()
                    .to_string_lossy()
                    .contains(&format!("/{pool_port}/"))
                    && e.file_name()
                        .to_str()
                        .map(|n| n.starts_with("capture_") && n.ends_with(".jsonl"))
                        .unwrap_or(false)
            })
            .map(|e| e.path().to_path_buf())
            .find(|p| {
                fs::read_to_string(p)
                    .map(|c| !c.trim().is_empty())
                    .unwrap_or(false)
            });
        if let Some(path) = candidate {
            break path;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "pool-port capture file never appeared under its own subtree"
        );
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    };
    server_task.abort();

    let content = fs::read_to_string(&pool_capture).unwrap();
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        1,
        "pool-port file should have exactly 1 record; got {} in {}",
        lines.len(),
        pool_capture.display()
    );
    let record = serde_json::from_str::<serde_json::Value>(lines[0]).unwrap();
    let body_path = record["request"]["body_ref"]["path"]
        .as_str()
        .unwrap_or_else(|| panic!("body_ref missing"));
    let body: serde_json::Value = serde_json::from_slice(&fs::read(body_path).unwrap()).unwrap();
    assert_eq!(body["pool_marker"], "pool-req");
}

#[tokio::test]
async fn test_control_api_allocate_route_release() {
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("control_api_test");

    let (primary_listener, proxy_port) = bind_primary_listener();
    // Pool size 2 so allocation has a port to hand out.
    let server = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary_listener,
            log_dir.to_str().unwrap(),
            CaptureSpec::full(),
            2,
        )
        .unwrap(),
    );
    let (primary_listener, pool_listeners) = server.bind().await.unwrap();
    let server_run = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let _ = server_run
            .run_with_listeners(primary_listener, pool_listeners)
            .await;
    });

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    // 1. Health check.
    let health: serde_json::Value = client
        .get(format!("http://127.0.0.1:{}/__snoop/health", proxy_port))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["pool_size"], 2);
    assert!(health["ports"].as_array().unwrap().len() >= 3); // primary + 2 pool

    // 2. Allocate a named channel.
    let alloc: serde_json::Value = client
        .post(format!("http://127.0.0.1:{}/__snoop/channels", proxy_port))
        .json(&serde_json::json!({"channel": "pi-run-42"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let channel_port = alloc["port"].as_u64().unwrap() as u16;
    assert_eq!(alloc["channel"], "pi-run-42");
    assert!(
        channel_port != proxy_port,
        "allocated port must be a pool port"
    );

    // 3. Idempotent re-allocate returns the same port.
    let alloc2: serde_json::Value = client
        .post(format!("http://127.0.0.1:{}/__snoop/channels", proxy_port))
        .json(&serde_json::json!({"channel": "pi-run-42"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alloc2["port"].as_u64().unwrap() as u16, channel_port);

    // 4. Send traffic to the allocated port with the matching channel header.
    let mock = MockUpstreamServer::start_with_response(
        200,
        MockResponseBody::Json(r#"{"status":"ok"}"#.to_string()),
    )
    .await
    .unwrap();
    let target_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        channel_port, mock.port
    );
    let resp = client
        .post(&target_url)
        .header("x-api-key", "k")
        .header("X-Snoop-Channel", "pi-run-42")
        .json(&serde_json::json!({
            "model": "claude-test",
            "marker": "control-api-req",
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // 5. List channels — pi-run-42 should show record_count >= 1. Poll: the
    // counter bump lands with the record write, which can trail the response.
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
    let found = loop {
        let list: serde_json::Value = client
            .get(format!("http://127.0.0.1:{}/__snoop/channels", proxy_port))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let chans = list["channels"].as_array().unwrap().clone();
        if let Some(ch) = chans
            .into_iter()
            .find(|c| c["channel"] == "pi-run-42" && c["record_count"].as_u64().unwrap_or(0) >= 1)
        {
            break ch;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "pi-run-42 record_count never reached >= 1"
        );
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
    };

    // 6. The capture landed in the channel's log dir.
    let log_dir_str = found["log_dir"].as_str().unwrap();
    let cap_files: Vec<_> = WalkDir::new(log_dir_str)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .map(|n| n.starts_with("capture_") && n.ends_with(".jsonl"))
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(
        cap_files.len(),
        1,
        "channel log_dir should have one capture file"
    );

    // 7. Release the channel.
    let rel: serde_json::Value = client
        .delete(format!(
            "http://127.0.0.1:{}/__snoop/channels/pi-run-42",
            proxy_port
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rel["released"], true);

    // 8. After release, list is empty.
    let list2: serde_json::Value = client
        .get(format!("http://127.0.0.1:{}/__snoop/channels", proxy_port))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(list2["channels"].as_array().unwrap().is_empty());

    server_task.abort();
}

#[tokio::test]
async fn test_control_api_pool_exhaustion_returns_503() {
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("exhaustion_test");

    let (primary_listener, proxy_port) = bind_primary_listener();
    // Pool size 1 — one allocation should succeed, the second should 503.
    let server = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary_listener,
            log_dir.to_str().unwrap(),
            CaptureSpec::full(),
            1,
        )
        .unwrap(),
    );
    let (primary_listener, pool_listeners) = server.bind().await.unwrap();
    let server_run = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let _ = server_run
            .run_with_listeners(primary_listener, pool_listeners)
            .await;
    });

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    let r1 = client
        .post(format!("http://127.0.0.1:{}/__snoop/channels", proxy_port))
        .json(&serde_json::json!({"channel": "a"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 200);

    let r2 = client
        .post(format!("http://127.0.0.1:{}/__snoop/channels", proxy_port))
        .json(&serde_json::json!({"channel": "b"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status().as_u16(), 503);
    let body: serde_json::Value = r2.json().await.unwrap();
    assert_eq!(body["error"], "pool exhausted");

    server_task.abort();
}

#[tokio::test]
async fn test_control_api_pool_ports_do_not_serve_control() {
    // A control request to a pool port must NOT be handled as control —
    // pool ports are data-only. It should be proxied (or fail), not return
    // a control JSON response.
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("pool_no_control_test");

    let (primary_listener, _) = bind_primary_listener();
    let server = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary_listener,
            log_dir.to_str().unwrap(),
            CaptureSpec::full(),
            1,
        )
        .unwrap(),
    );
    let (primary_listener, pool_listeners) = server.bind().await.unwrap();
    let server_run = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let _ = server_run
            .run_with_listeners(primary_listener, pool_listeners)
            .await;
    });

    let pool_port = server.pool_ports()[0];
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .unwrap();

    // A /__snoop/health request to a pool port should NOT return control JSON.
    // It will be treated as a proxy request (path doesn't start with /http://),
    // so the daemon will try to forward it upstream and fail. We just assert
    // it doesn't return the health JSON body.
    let resp = client
        .get(format!("http://127.0.0.1:{}/__snoop/health", pool_port))
        .send()
        .await;
    // Either an error (no upstream) or a non-200 — but never the health JSON.
    if let Ok(r) = resp {
        let text = r.text().await.unwrap_or_default();
        assert!(
            !text.contains("\"pid\""),
            "pool port must not serve control API; got: {text}"
        );
    }

    server_task.abort();
}

#[test]
fn test_interceptor_injects_channel_header_when_env_set() {
    let temp_dir = tempfile::tempdir().unwrap();
    let interceptor_path = repo_path("snoop-hook.cjs");

    // Patch http.request BEFORE eval-ing the interceptor so we can capture
    // the final rewritten options (the interceptor's https.request shim
    // calls http.request internally with the rewritten host/port/headers).
    let test_js = format!(
        r#"
const http = require('http');
const origHttpRequest = http.request;
let captured = null;
http.request = function (options, cb) {{
  captured = options;
  // Return a minimal mock ClientRequest-like object without making a real
  // connection: the interceptor only synchronously builds options and
  // returns; our script reads `captured` after the call.
  return {{
    on: function () {{ return this; }},
    end: function () {{ return this; }},
    write: function () {{ return this; }},
    setTimeout: function () {{ return this; }},
    abort: function () {{}},
  }};
}};

process.env.SNOOP_PORT = '9999';
process.env.SNOOP_CHANNEL = 'pi-run-42';

const fs = require('fs');
const code = fs.readFileSync({:?}, 'utf8');
eval(code);

// Now call the patched https.request with a target host.
const https = require('https');
https.request('https://api.anthropic.com/v1/messages', {{}});

if (!captured) throw new Error('http.request was not called by the interceptor');
if (!captured.headers) throw new Error('no headers on captured request');
if (captured.headers['X-Snoop-Channel'] !== 'pi-run-42') {{
  throw new Error('X-Snoop-Channel not injected: ' + JSON.stringify(captured.headers));
}}
console.log("CHANNEL_INJECTION_PASS");
"#,
        interceptor_path
    );

    let js_file = temp_dir.path().join("test_channel_inject.js");
    fs::write(&js_file, test_js).unwrap();

    let output = Command::new("node")
        .arg(&js_file)
        .current_dir(temp_dir.path())
        .env_remove("SNOOP_WATCH_FILE")
        .env_remove("NODE_OPTIONS")
        .output()
        .expect("Failed to execute node command");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "Node script failed\nStderr: {}\nStdout: {}",
        stderr,
        stdout
    );
    assert!(
        stdout.contains("CHANNEL_INJECTION_PASS"),
        "channel injection failed. Stdout: {}\nStderr: {}",
        stdout,
        stderr
    );
}

#[test]
fn test_interceptor_omits_channel_header_when_env_unset() {
    let temp_dir = tempfile::tempdir().unwrap();
    let interceptor_path = repo_path("snoop-hook.cjs");

    let test_js = format!(
        r#"
const http = require('http');
let captured = null;
http.request = function (options, cb) {{
  captured = options;
  return {{ on: function(){{return this;}}, end: function(){{return this;}}, write: function(){{return this;}}, setTimeout: function(){{return this;}}, abort: function(){{}} }};
}};

process.env.SNOOP_PORT = '9999';
delete process.env.SNOOP_CHANNEL;

const fs = require('fs');
const code = fs.readFileSync({:?}, 'utf8');
eval(code);

const https = require('https');
https.request('https://api.anthropic.com/v1/messages', {{}});

if (!captured) throw new Error('http.request was not called');
if (captured.headers && captured.headers['X-Snoop-Channel'] !== undefined) {{
  throw new Error('X-Snoop-Channel should be absent when SNOOP_CHANNEL unset: ' + JSON.stringify(captured.headers));
}}
console.log("NO_CHANNEL_INJECTION_PASS");
"#,
        interceptor_path
    );

    let js_file = temp_dir.path().join("test_no_channel.js");
    fs::write(&js_file, test_js).unwrap();

    let output = Command::new("node")
        .arg(&js_file)
        .current_dir(temp_dir.path())
        .env_remove("SNOOP_WATCH_FILE")
        .env_remove("NODE_OPTIONS")
        .output()
        .expect("Failed to execute node command");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "Node script failed\nStderr: {}\nStdout: {}",
        stderr,
        stdout
    );
    assert!(stdout.contains("NO_CHANNEL_INJECTION_PASS"));
}

#[tokio::test]
async fn test_replay_engine_orchestrates_via_control_api() {
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("replay_orch_test");

    let (primary_listener, proxy_port) = bind_primary_listener();
    // Pool size 2 so two harnesses can each get a channel.
    let server = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary_listener,
            log_dir.to_str().unwrap(),
            CaptureSpec::full(),
            2,
        )
        .unwrap(),
    );
    let (primary_listener, pool_listeners) = server.bind().await.unwrap();
    let server_run = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let _ = server_run
            .run_with_listeners(primary_listener, pool_listeners)
            .await;
    });

    // Mock upstream so proxied requests succeed.
    let mock = MockUpstreamServer::start_with_response(
        200,
        MockResponseBody::Json(r#"{"status":"ok"}"#.to_string()),
    )
    .await
    .unwrap();
    let mock_port = mock.port;

    // Two fake harnesses: each is a `sh -c` that sends one request to the
    // ANTHROPIC_BASE_URL the replay engine sets (pointing at the allocated
    // port). The {prompt} token is unused; the harness just needs to make an
    // HTTP call through the proxy so a capture is produced.
    let fake_harness = |name: &str| snoop::harness::HarnessSpec {
        name: name.to_string(),
        invoke: vec![
            "sh".to_string(),
            "-c".to_string(),
            format!(
                "curl -s -X POST \"$ANTHROPIC_BASE_URL/http://127.0.0.1:{mock_port}/v1/messages\" \
                 -H 'content-type: application/json' \
                 -H \"X-Snoop-Channel: $SNOOP_CHANNEL\" \
                 -d '{{\"model\":\"test\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}]}}' \
                 >/dev/null 2>&1 || true"
            ),
        ],
        cwd: None,
        interception: snoop::harness::InterceptionConfig::default(),
        libraries: Vec::new(),
        config: Default::default(),
    };

    let plan = snoop::replay::ReplayPlan {
        corpus: snoop::corpus::PromptCorpus {
            prompts: vec![snoop::corpus::PromptEntry {
                index: 0,
                text: "hi".to_string(),
                origin: snoop::corpus::PromptOrigin::Synthetic,
                provenance: None,
            }],
            limitations: Vec::new(),
        },
        harnesses: vec![fake_harness("fakepi"), fake_harness("fakeclaude")],
        out_dir: temp_dir.path().join("replay_out"),
        daemon_port: proxy_port,
        run_id: "citest".to_string(),
    };

    // ReplayEngine::run uses reqwest::blocking internally, so run it on a
    // blocking thread to avoid dropping a blocking runtime inside an async
    // context.
    let report =
        tokio::task::spawn_blocking(move || snoop::replay::ReplayEngine::run(plan).unwrap())
            .await
            .unwrap();
    assert_eq!(report.harness_results.len(), 2);

    // Each harness produced a distinct archive under its own channel log dir.
    let arches: Vec<_> = report
        .harness_results
        .iter()
        .map(|h| h.archive_path.clone())
        .collect();
    assert_ne!(
        arches[0], arches[1],
        "harnesses must produce distinct archives"
    );

    // Each archive is non-empty (the fake harness sent a request).
    for arch in &arches {
        let content = fs::read_to_string(arch).unwrap();
        let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
        assert!(
            !lines.is_empty(),
            "archive {} should have ≥1 record",
            arch.display()
        );
    }

    // After replay, all channels should be released (pool fully free again).
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let list: serde_json::Value = client
        .get(format!("http://127.0.0.1:{}/__snoop/channels", proxy_port))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        list["channels"].as_array().unwrap().is_empty(),
        "channels should be released after replay"
    );

    server_task.abort();
}

/// Regression: a request whose resolved upstream targets a port the daemon
/// itself listens on (primary or pool) must be refused with 400, never
/// forwarded. Forwarding it connects the daemon to itself; each hop
/// re-forwards, amplifying one stray seed request into an unbounded
/// self-connection storm that can exhaust ephemeral ports.
#[tokio::test]
async fn test_proxy_refuses_self_forwarding_to_own_ports() {
    let temp_dir = tempfile::tempdir().unwrap();
    let log_dir = temp_dir.path().join("self_forward_test");

    let (primary_listener, proxy_port) = bind_primary_listener();
    let server = Arc::new(
        ProxyServer::try_new_with_pool_and_listener(
            primary_listener,
            log_dir.to_str().unwrap(),
            CaptureSpec::full(),
            1,
        )
        .unwrap(),
    );
    let (primary_listener, pool_listeners) = server.bind().await.unwrap();
    let server_run = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let _ = server_run
            .run_with_listeners(primary_listener, pool_listeners)
            .await;
    });
    let pool_port = server.pool_ports()[0];
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    // Via the primary port, targeting a pool port.
    let resp = client
        .get(format!(
            "http://127.0.0.1:{proxy_port}/http://127.0.0.1:{pool_port}/"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400, "primary->pool must be refused");

    // Via the pool port, targeting the primary port through a hostname alias.
    let resp = client
        .get(format!(
            "http://127.0.0.1:{pool_port}/http://localhost:{proxy_port}/"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400, "pool->primary must be refused");

    // CONNECT into our own ports must be refused before tunneling.
    // (Blocking socket I/O runs off the current-thread tokio runtime, or
    // the daemon task spawned on the same runtime could never answer.)
    let refused_target = pool_port;
    let reply = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let mut connect = std::net::TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        connect
            .write_all(
                format!(
                    "CONNECT 127.0.0.1:{refused_target} HTTP/1.1\r\nHost: 127.0.0.1:{refused_target}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let mut buf = vec![0u8; 512];
        let n = connect.read(&mut buf).unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    })
    .await
    .unwrap();
    assert!(
        reply.starts_with("HTTP/1.1 400"),
        "CONNECT to own port must be refused, got: {}",
        reply.lines().next().unwrap_or("")
    );

    server_task.abort();
}
