use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use serde_json::Value;
use snoop::capture_spec::CaptureSpec;
use snoop::proxy::ProxyServer;
use tokio::net::TcpListener;
use tokio::time::{Instant, sleep};

#[path = "common/mod.rs"]
mod common;
use common::{MockResponseBody, MockUpstreamServer};

type TypeChecker = fn(&Value) -> bool;

fn is_integer(v: &Value) -> bool {
    v.as_i64().is_some() || v.as_u64().is_some()
}

fn is_string(v: &Value) -> bool {
    v.is_string()
}

fn is_boolean(v: &Value) -> bool {
    v.is_boolean()
}

fn is_array(v: &Value) -> bool {
    v.is_array()
}

fn is_int_array(v: &Value) -> bool {
    v.as_array()
        .is_some_and(|arr| !arr.is_empty() && arr.iter().all(is_integer))
}

/// Asserts the key-set and value types of a JSON object.
///
/// Ensures every expected key is present and matches its expected type.
/// Additive fields are explicitly tolerated so agents can safely receive
/// forward-compatible payloads. Missing or renamed fields cause an immediate panic.
fn assert_contract(val: &Value, expected: &[(&str, &str, TypeChecker)]) {
    let obj = val
        .as_object()
        .unwrap_or_else(|| panic!("Expected JSON object, got: {val}"));
    for (key, type_desc, check) in expected {
        let field = obj.get(*key).unwrap_or_else(|| {
            panic!(
                "Contract violation: expected key {:?} missing from object. Available keys: {:?}",
                key,
                obj.keys().collect::<Vec<_>>()
            );
        });
        assert!(
            check(field),
            "Contract violation: key {:?} expected type {}, got: {:?}",
            key,
            type_desc,
            field
        );
    }
}

fn bind_primary_listener() -> (TcpListener, u16) {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("failed to bind ephemeral loopback listener");
    let port = std_listener
        .local_addr()
        .expect("bound listener has no local addr")
        .port();
    std_listener
        .set_nonblocking(true)
        .expect("failed to set nonblocking");
    let listener =
        TcpListener::from_std(std_listener).expect("failed to convert std listener to tokio");
    (listener, port)
}

struct TestDaemon {
    pub proxy_port: u16,
    pub pool_size: usize,
    pub client: Client,
    _temp_dir: tempfile::TempDir,
    server_task: tokio::task::JoinHandle<()>,
}

impl TestDaemon {
    async fn start(pool_size: usize) -> Self {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let log_dir = temp_dir.path().join("logs");
        let (primary_listener, proxy_port) = bind_primary_listener();
        let server = Arc::new(
            ProxyServer::try_new_with_pool_and_listener(
                primary_listener,
                log_dir.to_str().unwrap(),
                CaptureSpec::full(),
                pool_size,
            )
            .expect("create proxy server"),
        );
        let (primary_listener, pool_listeners) = server.bind().await.expect("bind listeners");
        let server_run = Arc::clone(&server);
        let server_task = tokio::spawn(async move {
            let _ = server_run
                .run_with_listeners(primary_listener, pool_listeners)
                .await;
        });

        let client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("build client");

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(resp) = client
                .get(format!("http://127.0.0.1:{proxy_port}/__snoop/health"))
                .send()
                .await
                && resp.status().is_success()
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "TestDaemon timed out waiting for /__snoop/health"
            );
            sleep(Duration::from_millis(10)).await;
        }

        Self {
            proxy_port,
            pool_size,
            client,
            _temp_dir: temp_dir,
            server_task,
        }
    }
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

#[test]
fn test_contract_assertion_semantics() {
    let base = serde_json::json!({
        "channel": "chan_a",
        "port": 12345,
        "active": true
    });
    let schema: &[(&str, &str, TypeChecker)] = &[
        ("channel", "string", is_string),
        ("port", "integer", is_integer),
        ("active", "boolean", is_boolean),
    ];

    // Exact match passes
    assert_contract(&base, schema);

    // Additive keys pass (contract is resilient to forward-compatible additions)
    let additive = serde_json::json!({
        "channel": "chan_a",
        "port": 12345,
        "active": true,
        "new_feature_flag": "enabled"
    });
    assert_contract(&additive, schema);

    // Missing key fails
    let missing = serde_json::json!({
        "channel": "chan_a",
        "active": true
    });
    let res = std::panic::catch_unwind(|| assert_contract(&missing, schema));
    assert!(res.is_err(), "Missing key must trigger contract violation");

    // Renamed key fails
    let renamed = serde_json::json!({
        "channel_name": "chan_a",
        "port": 12345,
        "active": true
    });
    let res = std::panic::catch_unwind(|| assert_contract(&renamed, schema));
    assert!(res.is_err(), "Renamed key must trigger contract violation");

    // Type mismatch fails
    let wrong_type = serde_json::json!({
        "channel": 999,
        "port": 12345,
        "active": true
    });
    let res = std::panic::catch_unwind(|| assert_contract(&wrong_type, schema));
    assert!(
        res.is_err(),
        "Wrong value type must trigger contract violation"
    );
}

#[tokio::test]
async fn test_get_health_contract() {
    let daemon = TestDaemon::start(2).await;
    let resp = daemon
        .client
        .get(format!(
            "http://127.0.0.1:{}/__snoop/health",
            daemon.proxy_port
        ))
        .send()
        .await
        .expect("send GET /__snoop/health");

    assert_eq!(resp.status().as_u16(), 200);

    let body: Value = resp.json().await.expect("parse json");
    let health_schema: &[(&str, &str, TypeChecker)] = &[
        ("pid", "integer", is_integer),
        ("port", "integer", is_integer),
        ("ports", "array of integers", is_int_array),
        ("capture_spec", "string", is_string),
        ("pool_size", "integer", is_integer),
    ];
    assert_contract(&body, health_schema);

    assert_eq!(body["port"], daemon.proxy_port);
    assert_eq!(body["pool_size"], daemon.pool_size);
    assert_eq!(body["capture_spec"], "full");
    assert_eq!(body["capture_facets"]["http_raw"], true);
    assert_eq!(body["capture_facets"]["ws_raw"], true);
    assert_eq!(body["evidence_limits"], serde_json::json!([]));
    let ports = body["ports"].as_array().expect("ports array");
    assert_eq!(
        ports.len(),
        1 + daemon.pool_size,
        "ports list must include primary + pool"
    );
    assert_eq!(ports[0], daemon.proxy_port);
}

#[tokio::test]
async fn test_get_channels_empty_contract() {
    let daemon = TestDaemon::start(2).await;
    let resp = daemon
        .client
        .get(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .send()
        .await
        .expect("send GET /__snoop/channels");

    assert_eq!(resp.status().as_u16(), 200);

    let body: Value = resp.json().await.expect("parse json");
    let schema: &[(&str, &str, TypeChecker)] = &[("channels", "array", is_array)];
    assert_contract(&body, schema);

    assert!(
        body["channels"].as_array().unwrap().is_empty(),
        "channels list should be empty initially"
    );
}

#[tokio::test]
async fn test_post_channels_named_allocation_contract() {
    let daemon = TestDaemon::start(2).await;
    let resp = daemon
        .client
        .post(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .json(&serde_json::json!({
            "channel": "agent-primary",
            "log_dir": "/tmp/snoop-test-channel-log"
        }))
        .send()
        .await
        .expect("send POST /__snoop/channels");

    assert_eq!(resp.status().as_u16(), 200);

    let body: Value = resp.json().await.expect("parse json");
    let alloc_schema: &[(&str, &str, TypeChecker)] = &[
        ("port", "integer", is_integer),
        ("channel", "string", is_string),
        ("log_dir", "string", is_string),
        ("created_at", "string", is_string),
    ];
    assert_contract(&body, alloc_schema);

    assert_eq!(body["channel"], "agent-primary");
    assert_eq!(body["log_dir"], "/tmp/snoop-test-channel-log");
    let allocated_port = body["port"].as_u64().unwrap() as u16;
    assert_ne!(
        allocated_port, daemon.proxy_port,
        "allocated port must be a pool port"
    );
}

#[tokio::test]
async fn test_post_channels_anonymous_allocation_contract() {
    let daemon = TestDaemon::start(2).await;
    let resp = daemon
        .client
        .post(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .json(&serde_json::json!({}))
        .send()
        .await
        .expect("send POST /__snoop/channels empty body");

    assert_eq!(resp.status().as_u16(), 200);

    let body: Value = resp.json().await.expect("parse json");
    let alloc_schema: &[(&str, &str, TypeChecker)] = &[
        ("port", "integer", is_integer),
        ("channel", "string", is_string),
        ("log_dir", "string", is_string),
        ("created_at", "string", is_string),
    ];
    assert_contract(&body, alloc_schema);

    let channel_name = body["channel"].as_str().unwrap();
    assert!(
        channel_name.starts_with("ch_"),
        "Anonymous channel name should start with 'ch_', got: {channel_name}"
    );
}

#[tokio::test]
async fn test_post_channels_idempotent_reallocation_contract() {
    let daemon = TestDaemon::start(2).await;

    // First allocation
    let resp1 = daemon
        .client
        .post(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .json(&serde_json::json!({"channel": "idempotent-chan"}))
        .send()
        .await
        .expect("allocate first");
    assert_eq!(resp1.status().as_u16(), 200);
    let body1: Value = resp1.json().await.unwrap();

    // Second allocation of same channel name
    let resp2 = daemon
        .client
        .post(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .json(&serde_json::json!({"channel": "idempotent-chan"}))
        .send()
        .await
        .expect("allocate second");
    assert_eq!(resp2.status().as_u16(), 200);
    let body2: Value = resp2.json().await.unwrap();

    let alloc_schema: &[(&str, &str, TypeChecker)] = &[
        ("port", "integer", is_integer),
        ("channel", "string", is_string),
        ("log_dir", "string", is_string),
        ("created_at", "string", is_string),
    ];
    assert_contract(&body2, alloc_schema);

    assert_eq!(body1["port"], body2["port"]);
    assert_eq!(body1["channel"], body2["channel"]);
    assert_eq!(body1["log_dir"], body2["log_dir"]);
    assert_eq!(body1["created_at"], body2["created_at"]);
}

#[tokio::test]
async fn test_get_channels_populated_contract() {
    let daemon = TestDaemon::start(2).await;

    // Allocate a channel first
    let _ = daemon
        .client
        .post(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .json(&serde_json::json!({"channel": "chan-list-item"}))
        .send()
        .await
        .expect("allocate channel");

    let resp = daemon
        .client
        .get(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .send()
        .await
        .expect("send GET /__snoop/channels");

    assert_eq!(resp.status().as_u16(), 200);

    let body: Value = resp.json().await.expect("parse json");
    assert_contract(&body, &[("channels", "array", is_array)]);

    let channels = body["channels"].as_array().unwrap();
    assert_eq!(channels.len(), 1);

    let item_schema: &[(&str, &str, TypeChecker)] = &[
        ("channel", "string", is_string),
        ("port", "integer", is_integer),
        ("log_dir", "string", is_string),
        ("record_count", "integer", is_integer),
        ("created_at", "string", is_string),
    ];
    assert_contract(&channels[0], item_schema);
    assert_eq!(channels[0]["channel"], "chan-list-item");
    assert_eq!(channels[0]["record_count"], 0);
}

#[tokio::test]
async fn test_delete_channel_success_contract() {
    let daemon = TestDaemon::start(2).await;

    // Allocate channel
    let alloc_resp = daemon
        .client
        .post(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .json(&serde_json::json!({"channel": "to-delete-chan"}))
        .send()
        .await
        .expect("allocate");
    let alloc_body: Value = alloc_resp.json().await.unwrap();
    let port = alloc_body["port"].as_u64().unwrap();

    // DELETE channel
    let del_resp = daemon
        .client
        .delete(format!(
            "http://127.0.0.1:{}/__snoop/channels/to-delete-chan",
            daemon.proxy_port
        ))
        .send()
        .await
        .expect("delete");

    assert_eq!(del_resp.status().as_u16(), 200);

    let del_body: Value = del_resp.json().await.expect("parse json");
    let release_schema: &[(&str, &str, TypeChecker)] = &[
        ("released", "boolean", is_boolean),
        ("channel", "string", is_string),
        ("port", "integer", is_integer),
    ];
    assert_contract(&del_body, release_schema);

    assert_eq!(del_body["released"], true);
    assert_eq!(del_body["channel"], "to-delete-chan");
    assert_eq!(del_body["port"], port);

    // Verify channel list is now empty
    let list_resp = daemon
        .client
        .get(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .send()
        .await
        .unwrap();
    let list_body: Value = list_resp.json().await.unwrap();
    assert!(list_body["channels"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn test_delete_channel_nonexistent_contract() {
    let daemon = TestDaemon::start(2).await;

    let resp = daemon
        .client
        .delete(format!(
            "http://127.0.0.1:{}/__snoop/channels/nonexistent-channel-id",
            daemon.proxy_port
        ))
        .send()
        .await
        .expect("delete nonexistent");

    assert_eq!(resp.status().as_u16(), 404);

    let body: Value = resp.json().await.expect("parse json");
    let error_schema: &[(&str, &str, TypeChecker)] = &[("error", "string", is_string)];
    assert_contract(&body, error_schema);

    assert_eq!(body["error"], "no such channel: nonexistent-channel-id");
}

#[tokio::test]
async fn test_unknown_route_contract() {
    let daemon = TestDaemon::start(2).await;

    let test_cases = [
        ("GET", "/__snoop/unknown_endpoint"),
        ("POST", "/__snoop/does_not_exist"),
        ("DELETE", "/__snoop/bad_prefix"),
        ("PUT", "/__snoop/channels"),
    ];

    let error_schema: &[(&str, &str, TypeChecker)] = &[("error", "string", is_string)];

    for (method, path) in test_cases {
        let req = match method {
            "GET" => daemon
                .client
                .get(format!("http://127.0.0.1:{}{path}", daemon.proxy_port)),
            "POST" => daemon
                .client
                .post(format!("http://127.0.0.1:{}{path}", daemon.proxy_port)),
            "DELETE" => daemon
                .client
                .delete(format!("http://127.0.0.1:{}{path}", daemon.proxy_port)),
            "PUT" => daemon
                .client
                .put(format!("http://127.0.0.1:{}{path}", daemon.proxy_port)),
            _ => unreachable!(),
        };

        let resp = req.send().await.expect("send request");
        assert_eq!(
            resp.status().as_u16(),
            404,
            "Unknown endpoint {method} {path} must return 404"
        );

        let body: Value = resp.json().await.expect("parse json");
        assert_contract(&body, error_schema);

        let expected_msg = format!("unknown control endpoint: {method} {path}");
        assert_eq!(body["error"], expected_msg);
    }
}

#[tokio::test]
async fn test_post_channels_malformed_json_contract() {
    let daemon = TestDaemon::start(2).await;

    // Send malformed JSON bytes with application/json header
    let resp = daemon
        .client
        .post(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .header("Content-Type", "application/json")
        .body(b"{invalid json [[ payload".to_vec())
        .send()
        .await
        .expect("send malformed json body");

    // Behavior check: control_api parses with serde_json::from_slice(body).unwrap_or(Value::Null).
    // It falls back to Null and successfully allocates an anonymous channel.
    assert_eq!(resp.status().as_u16(), 200);

    let body: Value = resp.json().await.expect("parse json");
    let alloc_schema: &[(&str, &str, TypeChecker)] = &[
        ("port", "integer", is_integer),
        ("channel", "string", is_string),
        ("log_dir", "string", is_string),
        ("created_at", "string", is_string),
    ];
    assert_contract(&body, alloc_schema);

    let name = body["channel"].as_str().unwrap();
    assert!(
        name.starts_with("ch_"),
        "Malformed body fallback should allocate anonymous channel starting with ch_, got: {name}"
    );
}

#[tokio::test]
async fn test_post_channels_pool_exhaustion_contract() {
    // Pool size 1: can only allocate one channel before exhaustion
    let daemon = TestDaemon::start(1).await;

    // Allocate the one available port
    let resp1 = daemon
        .client
        .post(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .json(&serde_json::json!({"channel": "first-slot"}))
        .send()
        .await
        .expect("first allocation");
    assert_eq!(resp1.status().as_u16(), 200);

    // Attempt second allocation when pool is exhausted
    let resp2 = daemon
        .client
        .post(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .json(&serde_json::json!({"channel": "second-slot"}))
        .send()
        .await
        .expect("second allocation");

    assert_eq!(resp2.status().as_u16(), 503);

    let body: Value = resp2.json().await.expect("parse json");
    let exhaustion_schema: &[(&str, &str, TypeChecker)] = &[
        ("error", "string", is_string),
        ("pool_size", "integer", is_integer),
    ];
    assert_contract(&body, exhaustion_schema);

    assert_eq!(body["error"], "pool exhausted");
    assert_eq!(body["pool_size"], 1);
}

#[tokio::test]
async fn test_channel_record_count_observable_contract() {
    let daemon = TestDaemon::start(2).await;

    // 1. Allocate channel
    let alloc_resp = daemon
        .client
        .post(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .json(&serde_json::json!({"channel": "counted-worker"}))
        .send()
        .await
        .expect("allocate channel");
    assert_eq!(alloc_resp.status().as_u16(), 200);
    let alloc_body: Value = alloc_resp.json().await.unwrap();
    let channel_port = alloc_body["port"].as_u64().unwrap() as u16;

    // 2. Query channel list: record_count must be observable and 0
    let list_resp = daemon
        .client
        .get(format!(
            "http://127.0.0.1:{}/__snoop/channels",
            daemon.proxy_port
        ))
        .send()
        .await
        .expect("list channels");
    assert_eq!(list_resp.status().as_u16(), 200);
    let list_body: Value = list_resp.json().await.unwrap();
    let channels = list_body["channels"].as_array().unwrap();
    let chan_meta = channels
        .iter()
        .find(|c| c["channel"] == "counted-worker")
        .expect("channel present in list");
    assert_eq!(chan_meta["record_count"], 0);

    // 3. Start mock upstream server
    let mock_upstream = MockUpstreamServer::start_with_response(
        200,
        MockResponseBody::Json(r#"{"status":"recorded"}"#.to_string()),
    )
    .await
    .expect("start mock upstream");

    // 4. Send traffic through the channel's pool port with X-Snoop-Channel header
    let target_url = format!(
        "http://127.0.0.1:{}/http://127.0.0.1:{}/v1/messages",
        channel_port, mock_upstream.port
    );

    let proxy_resp1 = daemon
        .client
        .post(&target_url)
        .header("x-api-key", "test-key")
        .header("X-Snoop-Channel", "counted-worker")
        .json(&serde_json::json!({
            "model": "claude-3-7-sonnet-20250219",
            "messages": [{"role": "user", "content": "ping 1"}]
        }))
        .send()
        .await
        .expect("send request 1 through channel port");
    assert_eq!(proxy_resp1.status().as_u16(), 200);

    // 5. Poll GET /__snoop/channels until record_count updates to >= 1
    let deadline = Instant::now() + Duration::from_secs(5);
    let count_after_req1 = loop {
        let list: Value = daemon
            .client
            .get(format!(
                "http://127.0.0.1:{}/__snoop/channels",
                daemon.proxy_port
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(ch) = list["channels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["channel"] == "counted-worker")
        {
            let count = ch["record_count"].as_u64().unwrap_or(0);
            if count >= 1 {
                break count;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for record_count to increment to 1"
        );
        sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(count_after_req1, 1);

    // 6. Send second request through channel port
    let proxy_resp2 = daemon
        .client
        .post(&target_url)
        .header("x-api-key", "test-key")
        .header("X-Snoop-Channel", "counted-worker")
        .json(&serde_json::json!({
            "model": "claude-3-7-sonnet-20250219",
            "messages": [{"role": "user", "content": "ping 2"}]
        }))
        .send()
        .await
        .expect("send request 2 through channel port");
    assert_eq!(proxy_resp2.status().as_u16(), 200);

    // 7. Poll GET /__snoop/channels until record_count updates to 2
    let deadline2 = Instant::now() + Duration::from_secs(5);
    let count_after_req2 = loop {
        let list: Value = daemon
            .client
            .get(format!(
                "http://127.0.0.1:{}/__snoop/channels",
                daemon.proxy_port
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(ch) = list["channels"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["channel"] == "counted-worker")
        {
            let count = ch["record_count"].as_u64().unwrap_or(0);
            if count >= 2 {
                break count;
            }
        }
        assert!(
            Instant::now() < deadline2,
            "timed out waiting for record_count to increment to 2"
        );
        sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(count_after_req2, 2);
}
