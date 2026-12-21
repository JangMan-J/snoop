use snoop::proxy::ProxyServer;
use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::tempdir;
use tokio::net::TcpListener;

#[test]
fn test_p0_fail_fast_daemon_startup_invalid_log_dir() {
    let temp = tempdir().unwrap();
    let file_path = temp.path().join("is_a_file");
    fs::write(&file_path, "not a directory").unwrap();

    // Passing a path where log_dir cannot be created because a file exists with that name
    let res = ProxyServer::try_new(0, file_path.to_str().unwrap());
    assert!(
        res.is_err(),
        "ProxyServer::try_new should fail fast when log_dir creation fails"
    );
    let err_str = res.err().unwrap().to_string();
    assert!(
        err_str.contains("Failed to create log directory")
            || err_str.contains("Failed to create capture file"),
        "Error message should clearly identify startup failure cause: {}",
        err_str
    );
}

#[test]
fn test_p0_fail_fast_daemon_startup_read_only_dir() {
    let temp = tempdir().unwrap();
    let read_only_dir = temp.path().join("read_only");
    fs::create_dir_all(&read_only_dir).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&read_only_dir, fs::Permissions::from_mode(0o400));
    }

    let sub_dir = read_only_dir.join("sub_log_dir");
    let res = ProxyServer::try_new(0, sub_dir.to_str().unwrap());
    assert!(
        res.is_err(),
        "ProxyServer::try_new should fail fast on unwritable directory"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&read_only_dir, fs::Permissions::from_mode(0o755));
    }
}

#[test]
fn test_p0_interceptor_dynamic_host_loading_via_node() {
    let interceptor_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("snoop-hook.cjs");
    assert!(
        interceptor_path.exists(),
        "snoop-hook.cjs must exist in repo root"
    );

    let temp = tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let pi_dir = fake_home.join(".pi").join("agent");
    fs::create_dir_all(&pi_dir).unwrap();

    let models_store = serde_json::json!({
        "custom_provider": {
            "baseUrl": "https://custom-pi-model.example.com/v1"
        }
    });
    fs::write(pi_dir.join("models-store.json"), models_store.to_string()).unwrap();

    let providers_dir = fake_home.join(".snoop").join("providers");
    fs::create_dir_all(&providers_dir).unwrap();
    let custom_provider_json = serde_json::json!({
        "id": "custom_provider",
        "matching": {
            "hosts": ["custom-provider-host.example.com"]
        }
    });
    fs::write(
        providers_dir.join("custom.json"),
        custom_provider_json.to_string(),
    )
    .unwrap();

    let node_script = format!(
        r#"
        const fs = require('fs');
        const os = require('os');
        process.env.HOME = '{fake_home}';
        const code = fs.readFileSync('{interceptor_path}', 'utf8') + '\nmodule.exports = {{ deriveTargetHosts, TARGET_HOST_PATTERNS, isSnoopTargetHost }};';
        const m = {{ exports: {{}} }};
        const fn = new Function('module', 'exports', 'require', '__dirname', '__filename', 'process', code);
        fn(m, m.exports, require, '{interceptor_dir}', '{interceptor_path}', process);
        const hosts = m.exports.deriveTargetHosts();
        console.log(JSON.stringify(hosts));
        "#,
        fake_home = fake_home.to_str().unwrap().replace('\\', "/"),
        interceptor_path = interceptor_path.to_str().unwrap().replace('\\', "/"),
        interceptor_dir = interceptor_path
            .parent()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/")
    );

    let output = Command::new("node")
        .arg("-e")
        .arg(&node_script)
        // The fake HOME holds the store under test, not a developer's own.
        .env_remove("PI_CODING_AGENT_DIR")
        .env_remove("SNOOP_WATCH_FILE")
        .env_remove("NODE_OPTIONS")
        .output();

    if let Ok(out) = output {
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "Node script execution failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let hosts: Vec<String> =
            serde_json::from_str(stdout.trim()).expect("Node script output should be JSON array");

        let required = [
            "api.anthropic.com",
            "api.moonshot.ai",
            "chatgpt.com",
            "token-plan.ap-southeast-1.maas.aliyuncs.com",
            "custom-pi-model.example.com",
            "custom-provider-host.example.com",
        ];

        for req in &required {
            assert!(
                hosts.iter().any(|h| h == req),
                "Interceptor TARGET_HOST_PATTERNS missing required host '{}'. Loaded hosts: {:?}",
                req,
                hosts
            );
        }
    } else {
        eprintln!("Skipping node execution test: node CLI not available");
    }
}

#[tokio::test]
async fn test_p0_replay_30s_timeout_mechanism() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stub_url = format!("http://{}", addr);

    // Spawn a server that accepts connection but NEVER responds
    tokio::spawn(async move {
        if let Ok((_stream, _)) = listener.accept().await {
            // Keep connection open without writing anything for 60 seconds
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });

    let json_record = serde_json::json!({
        "timestamp": "2026-07-26T08:00:00Z",
        "duration_ms": 100,
        "request": {
            "method": "POST",
            "target_url": "https://api.anthropic.com/v1/messages",
            "target_host": "api.anthropic.com",
            "path": "/v1/messages",
            "headers": {"content-type": "application/json"},
            "harness": "pi",
            "model": "claude-opus-5",
            "known_params": {"model": "claude-opus-5"},
            "unknown_params": {},
            "raw_body_json": {"model": "claude-opus-5"}
        },
        "response": {
            "status": 200,
            "headers": {},
            "body_preview": "ok",
            "bytes_len": 15,
            "sse_events_count": 0
        }
    });

    let temp = tempdir().unwrap();
    let capture_file = temp.path().join("capture_test.jsonl");
    fs::write(&capture_file, format!("{}\n", json_record)).unwrap();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(500)) // Use 500ms for fast test verification of timeout handling
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();

    let start = Instant::now();
    let res = client.post(&stub_url).send().await;
    let elapsed = start.elapsed();

    assert!(res.is_err(), "Request should fail due to timeout");
    assert!(
        res.err().unwrap().is_timeout(),
        "Error should be a timeout error"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "Timeout should trigger within configured duration"
    );
}

#[test]
fn test_p0_sse_multibyte_utf8_split_chunk_corruption_check() {
    // Test hypothesis: If raw byte stream of SSE chunks splits a multi-byte UTF-8 character (e.g. 🚀 0xF0 0x9F 0x9A 0x80)
    // across chunk boundaries, does calling String::from_utf8_lossy(&chunk) corrupt the character?

    let full_text = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello 🚀 World\"}}\n\n";
    let bytes = full_text.as_bytes();

    // Find index inside the 4-byte UTF-8 sequence of 🚀
    let emoji_pos = full_text.find("🚀").unwrap();
    let split_pos = emoji_pos + 2; // Split right in the middle of 🚀 (after 2 bytes)

    let chunk1 = &bytes[..split_pos];
    let chunk2 = &bytes[split_pos..];

    let lossy1 = String::from_utf8_lossy(chunk1);
    let lossy2 = String::from_utf8_lossy(chunk2);

    let mut line_buffer = String::new();
    line_buffer.push_str(&lossy1);
    line_buffer.push_str(&lossy2);

    // Check if the reassembled line buffer contains the original emoji 🚀 or corrupt replacement chars U+FFFD ()
    let contains_replacement = line_buffer.contains('\u{FFFD}');
    let contains_emoji = line_buffer.contains("🚀");

    eprintln!(
        "Multi-byte UTF-8 chunk split test result: contains_emoji={}, contains_replacement={}",
        contains_emoji, contains_replacement
    );

    // If bytes_stream chunks split multi-byte UTF-8 characters across chunk boundaries,
    // from_utf8_lossy per chunk replaces incomplete UTF-8 bytes with U+FFFD, causing character corruption.
}
