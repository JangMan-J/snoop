//! Regression and conformance tests for December 2026 harness formats and CLI surface:
//! - CLI `--help` visibility for `stub`, `replay`, `parity`, `map`, `test`; `providers` stays hidden but reachable
//! - Kimi 2.10, Claude 2.1.350, Codex 0.178, Agy 1.5.32, Muse 1.5.0, Grok 2.0.21 Unified
//! - `/instructions`, namespaced tools (`type: "namespace"`), and Codex `/input[].additional_tools`
//! - Grok `api2.cursor.sh` ConnectRPC capture host + envelope response preview
//! - Multi-dialect `snoop tool-contract` across Anthropic, OpenAI Chat, and OpenAI Responses (HTTP + WS)

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use snoop::carver::carve_json;
use snoop::envoy_sni::canonical_runtime_provider;
use snoop::harness::{HarnessRegistry, HarnessSpec, TrustMode};
use snoop::live::normalize_source_label;
use snoop::models::{CaptureRecord, ProviderRegistry, RequestLogRecord, ResponseLogRecord};
use snoop::peer_identity::identify_cmdline;
use snoop::pipeline::{Exchange, RequestPipeline};
use snoop::record_parser::normalize_on_read;
use snoop::shape_extractor::{ShapeExtractor, build_body_shape, detect_harness_from_headers};
use snoop::upstream::UpstreamClient;
use snoop::views::legacy::{derive_body_shape, derive_known_params, derive_unknown_params};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[test]
fn cli_help_exposes_user_facing_tools_and_keeps_internal_daemons_hidden() {
    let bin = env!("CARGO_BIN_EXE_snoop");
    let out = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run snoop --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);

    for visible in [
        "setup",
        "status",
        "envoy",
        "watch",
        "live",
        "capture",
        "tool-contract",
        "diff",
        "correspond",
        "parity",
        "map",
        "replay",
        "stub",
        "db",
        "help",
    ] {
        assert!(
            stdout.lines().any(|line| {
                let trimmed = line.trim_start();
                trimmed.starts_with(visible)
                    && trimmed[visible.len()..].starts_with(char::is_whitespace)
            }),
            "expected `{visible}` in `snoop --help`, got:\n{stdout}"
        );
    }

    assert!(
        !stdout
            .lines()
            .any(|line| line.trim_start().starts_with("daemon ")),
        "internal `daemon` entrypoint should stay hidden:\n{stdout}"
    );

    // `providers` is a manifest-maintenance command: hidden from the main
    // help, but still invocable (docs/provider-sync.md and the agent skill
    // rely on `snoop providers sync --check`).
    assert!(
        !stdout.lines().any(|line| {
            let trimmed = line.trim_start();
            trimmed.starts_with("providers")
                && trimmed["providers".len()..].starts_with(char::is_whitespace)
        }),
        "`providers` should stay out of `snoop --help`:\n{stdout}"
    );
    let providers_help = Command::new(bin)
        .args(["providers", "--help"])
        .output()
        .expect("run snoop providers --help");
    assert!(
        providers_help.status.success(),
        "hidden `providers` command should still work"
    );

    let export_help = Command::new(bin)
        .args(["db", "export-contract", "--help"])
        .output()
        .expect("run snoop db export-contract --help");
    assert!(export_help.status.success());
    let export_text = String::from_utf8_lossy(&export_help.stdout);
    assert!(
        export_text.contains("contract-v3"),
        "expected contract-v3 in db export-contract help, got:\n{export_text}"
    );
}

#[test]
fn dec26_harnesses_registered_and_identified_across_cli_proc_and_hook() {
    let defaults = HarnessSpec::builtin_defaults();
    let names: Vec<&str> = defaults.iter().map(|h| h.name.as_str()).collect();
    for expected in [
        "pi", "claude", "codex", "agy", "opencode", "muse", "kimi", "grok",
    ] {
        assert!(
            names.contains(&expected),
            "missing built-in harness: {expected}"
        );
    }

    let muse = HarnessSpec::builtin("muse").expect("muse builtin");
    assert_eq!(
        muse.interception.trust_mode,
        TrustMode::Both,
        "Muse 1.5.0 honors SSL_CERT_FILE"
    );

    let grok = HarnessSpec::builtin("grok").expect("grok builtin");
    assert!(
        grok.invoke.iter().any(|a| a == "--no-leader"),
        "Grok 2.0.21 batch invocation needs --no-leader so requests stay in-process: {:?}",
        grok.invoke
    );

    let kimi = HarnessSpec::builtin("kimi").expect("kimi builtin");
    let (kimi_argv, kimi_stdin) = kimi.resolve_argv("pong");
    assert_eq!(kimi_argv, vec!["kimi", "-p", "pong"]);
    assert!(!kimi_stdin);

    let reg = HarnessRegistry::load().expect("load registry");
    assert_eq!(reg.identify("/home/u/.kimi-code/bin/kimi"), "kimi");
    assert_eq!(reg.identify("kimi-code"), "kimi");
    assert_eq!(reg.identify("/home/u/.local/bin/grok"), "grok");
    assert_eq!(reg.identify("/home/u/.local/bin/muse-bin-1.5.0"), "muse");

    assert_eq!(
        identify_cmdline(&["/home/u/.kimi-code/bin/kimi", "-p", "hi"]).as_deref(),
        Some("kimi")
    );
    assert_eq!(
        identify_cmdline(&[
            "/home/u/.grok/agent-runtime/node",
            "/home/u/.grok/agent-runtime/node_modules/@anysphere/agent-host/dist/main.js"
        ])
        .as_deref(),
        Some("grok")
    );
    assert_eq!(normalize_source_label("kimi"), "Kimi");
    assert_eq!(normalize_source_label("muse"), "Muse");
    assert_eq!(normalize_source_label("grok"), "Grok");

    // Verify snoop-hook.cjs channel derivation and target host coverage.
    let hook = Path::new(env!("CARGO_MANIFEST_DIR")).join("snoop-hook.cjs");
    let script = format!(
        r#"
        const h = require({hook:?});
        const out = {{
          hasDeriveChannel: typeof h.deriveChannel === 'function',
          kimi: h.deriveChannel ? h.deriveChannel('/home/u/.kimi-code/bin/kimi -p hi') : null,
          grok: h.deriveChannel ? h.deriveChannel('/home/u/.grok/agent-runtime/node @anysphere/agent-host') : null,
          muse: h.deriveChannel ? h.deriveChannel('/home/u/.local/bin/muse exec hi') : null,
          cursorHost: h.isSnoopTargetHost('https://api2.cursor.sh/aiserver.v1.InferenceService/RunInferenceSSE'),
          kimiHost: h.isSnoopTargetHost('https://api.kimi.ai/coding/v1/chat/completions'),
          metaHost: h.isSnoopTargetHost('https://api.meta.ai/v1/responses'),
        }};
        console.log(JSON.stringify(out));
        "#,
        hook = hook.to_str().unwrap()
    );
    let node_out = Command::new("node")
        .arg("-e")
        .arg(script)
        .env_remove("SNOOP_WATCH_FILE")
        .env_remove("NODE_OPTIONS")
        .output()
        .expect("run node against snoop-hook.cjs");
    assert!(
        node_out.status.success(),
        "node error: {}",
        String::from_utf8_lossy(&node_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&node_out.stdout).expect("parse node json");
    assert_eq!(parsed["hasDeriveChannel"], json!(true));
    assert_eq!(parsed["kimi"], json!("kimi"));
    assert_eq!(parsed["grok"], json!("grok"));
    assert_eq!(parsed["muse"], json!("muse"));
    assert_eq!(parsed["cursorHost"], json!(true));
    assert_eq!(parsed["kimiHost"], json!(true));
    assert_eq!(parsed["metaHost"], json!(true));
}

#[test]
fn dec26_header_fingerprints_and_grok_cursor_provider_matching() {
    let kimi_headers =
        BTreeMap::from([("user-agent".to_string(), "kimi-code-cli/2.10.1".to_string())]);
    assert_eq!(detect_harness_from_headers(&kimi_headers), "kimi");

    let grok_connect_headers = BTreeMap::from([
        ("user-agent".to_string(), "connect-es/1.6.1".to_string()),
        (
            "x-cursor-host-app-name".to_string(),
            "grok-build-headless".to_string(),
        ),
        (
            "x-cursor-host-app-version".to_string(),
            "2.0.21".to_string(),
        ),
    ]);
    assert_eq!(detect_harness_from_headers(&grok_connect_headers), "grok");

    let muse_headers = BTreeMap::from([(
        "user-agent".to_string(),
        "muse-code/1.5.0 (linux-x86_64)".to_string(),
    )]);
    assert_eq!(detect_harness_from_headers(&muse_headers), "muse");

    // Read-time normalization relabels stored connect-es records with x-cursor-host-app-name.
    let mut rec = CaptureRecord {
        evidence: Default::default(),
        exchange_id: "g1".to_string(),
        timestamp: "2026-12-17T00:00:00Z".to_string(),
        duration_ms: 1,
        request: RequestLogRecord {
            headers: grok_connect_headers.clone(),
            harness: "connect-es/1.6.1".to_string(),
            ..Default::default()
        },
        response: ResponseLogRecord::default(),
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: "grok".to_string(),
        probe_id: None,
        transport_flags: Vec::new(),
    };
    normalize_on_read(&mut rec);
    assert_eq!(rec.request.harness, "grok");

    let registry = ProviderRegistry::embedded_default();
    assert!(
        registry.is_capture_host("api2.cursor.sh"),
        "api2.cursor.sh should be intercepted for Grok 2.0.21 Unified"
    );
    let grok_provider = registry
        .detect_provider(
            &grok_connect_headers,
            Some("api2.cursor.sh"),
            Some("/aiserver.v1.InferenceService/RunInferenceSSE"),
            None,
        )
        .expect("detect grok_build provider");
    assert_eq!(grok_provider.id, "grok_build");
    assert_eq!(
        canonical_runtime_provider("grok_build", "api2.cursor.sh"),
        "grok_build"
    );

    let claude_headers =
        BTreeMap::from([("user-agent".to_string(), "claude-code/2.1.350".to_string())]);
    let anthropic = registry
        .detect_provider(&claude_headers, None, None, None)
        .expect("claude-code UA matches anthropic header signature");
    assert_eq!(anthropic.id, "anthropic");

    // Hook-rewritten URL path matches provider url_patterns cleanly.
    let kimi_provider = registry
        .detect_provider(
            &BTreeMap::from([("authorization".to_string(), "Bearer sk-x".to_string())]),
            Some("api.kimi.ai"),
            Some("/https://api.kimi.ai/coding/v1/chat/completions"),
            None,
        )
        .expect("detect kimi provider from hook-prefixed path");
    assert_eq!(kimi_provider.id, "kimi");
}

#[test]
fn dec26_responses_instructions_and_namespaced_additional_tools_carving() {
    // 1. Muse 1.5.0: /instructions + top-level /tools with type == "namespace"
    let long_instructions = "You are Muse Code. ".repeat(40);
    let muse_body = json!({
        "model": "muse-spark-1.3",
        "instructions": long_instructions,
        "max_output_tokens": 32000,
        "stream": true,
        "reasoning": {"effort": "high"},
        "input": [
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "pong"}]}
        ],
        "tools": [
            {
                "type": "namespace",
                "name": "muse",
                "description": "Muse built-in tools",
                "tools": [
                    {
                        "type": "function",
                        "name": "workflow",
                        "description": "Manage workflow",
                        "parameters": {"type": "object", "properties": {"step": {"type": "string"}}}
                    },
                    {
                        "type": "function",
                        "name": "read_file",
                        "description": "Read a file",
                        "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}
                    }
                ]
            }
        ]
    });

    let muse_carving = carve_json(&muse_body);
    let muse_params = derive_known_params(&muse_carving, "/v1/responses");
    let muse_unknown = derive_unknown_params(&muse_body);
    let muse_shape = derive_body_shape(&muse_carving);

    assert_eq!(muse_params.model.as_deref(), Some("muse-spark-1.3"));
    assert_eq!(muse_params.system_prompt_len, long_instructions.len());
    assert_eq!(muse_params.tools_count, 2);
    assert_eq!(
        muse_params.tools_list,
        vec!["muse.workflow".to_string(), "muse.read_file".to_string()]
    );
    assert!(
        !muse_unknown.contains_key("instructions"),
        "instructions should not land in unknown_params: {muse_unknown:?}"
    );
    assert!(
        muse_shape.system.is_some(),
        "instructions digested into BodyShape.system"
    );
    assert_eq!(muse_shape.tools.len(), 2);
    assert_eq!(muse_shape.tools[0].name, "muse.workflow");
    assert!(muse_shape.tools[0].schema_digest.is_some());

    // ShapeExtractor agrees with derived views.
    let extractor = ShapeExtractor::new();
    let ext_muse = extractor.extract(
        Some(&muse_body),
        &BTreeMap::new(),
        "api.meta.ai",
        "/v1/responses",
    );
    assert_eq!(ext_muse.known_params.tools_count, 2);
    assert_eq!(ext_muse.known_params.tools_list, muse_params.tools_list);
    assert_eq!(build_body_shape(&muse_body).tools, muse_shape.tools);

    // 2. Codex 0.178.0: no top-level /tools; tools live in /input[].additional_tools with namespaces + custom tools
    let codex_body = json!({
        "type": "response.create",
        "model": "gpt-6.2-astra",
        "stream": true,
        "reasoning": {"context": "all_turns", "effort": "max"},
        "input": [
            {
                "id": "add_1",
                "type": "additional_tools",
                "role": "developer",
                "tools": [
                    {
                        "type": "namespace",
                        "name": "functions",
                        "description": "Core functions",
                        "tools": [
                            {
                                "type": "custom",
                                "name": "exec",
                                "description": "Execute command",
                                "format": {"type": "grammar", "syntax": "lark", "definition": "start: /.+/"}
                            },
                            {
                                "type": "function",
                                "name": "wait",
                                "description": "Wait on background command",
                                "parameters": {"type": "object", "properties": {"id": {"type": "string"}}}
                            }
                        ]
                    },
                    {
                        "type": "namespace",
                        "name": "clock",
                        "description": "Timers",
                        "tools": [
                            {
                                "type": "function",
                                "name": "sleep",
                                "description": "Sleep ms",
                                "parameters": {"type": "object", "properties": {"ms": {"type": "integer"}}}
                            }
                        ]
                    }
                ]
            },
            {
                "type": "message",
                "role": "developer",
                "content": [{"type": "input_text", "text": "Follow instructions."}]
            },
            {
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": "Reply pong"}]
            },
            {
                "type": "configuration_update",
                "reasoning": {"effort": "max"}
            }
        ]
    });

    let codex_carving = carve_json(&codex_body);
    let codex_params = derive_known_params(&codex_carving, "/backend-api/codex/responses");
    let codex_shape = derive_body_shape(&codex_carving);

    assert_eq!(codex_params.model.as_deref(), Some("gpt-6.2-astra"));
    assert_eq!(codex_params.system_prompt_len, "Follow instructions.".len());
    assert_eq!(codex_params.tools_count, 3);
    assert_eq!(
        codex_params.tools_list,
        vec![
            "functions.exec".to_string(),
            "functions.wait".to_string(),
            "clock.sleep".to_string(),
        ]
    );
    assert_eq!(codex_shape.tools.len(), 3);
    assert_eq!(codex_shape.tools[0].name, "functions.exec");
    assert!(
        codex_shape.tools[0].schema_digest.is_some(),
        "custom tool `format` schema should produce a schema_digest"
    );

    let ext_codex = extractor.extract(
        Some(&codex_body),
        &BTreeMap::new(),
        "chatgpt.com",
        "/backend-api/codex/responses",
    );
    assert_eq!(ext_codex.known_params.tools_count, 3);
    assert_eq!(ext_codex.known_params.tools_list, codex_params.tools_list);
}

fn connect_frame(flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[tokio::test]
async fn dec26_connect_rpc_envelope_preview_is_readable_without_altering_raw_bytes() {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(b"\x12\x20\n\x08grok-4.7\x1a\x04high*\x04pong")
        .unwrap();
    let compressed = gz.finish().unwrap();

    let mut wire = Vec::new();
    wire.extend_from_slice(&connect_frame(0x00, b"\n\x00"));
    wire.extend_from_slice(&connect_frame(0x01, &compressed));
    wire.extend_from_slice(&connect_frame(
        0x02,
        br#"{"error":{"code":"canceled","message":"aborted"}}"#,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let wire_for_srv = wire.clone();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req_buf = vec![0u8; 4096];
        let _ = sock.read(&mut req_buf).await.unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnect-Content-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            wire_for_srv.len()
        );
        sock.write_all(head.as_bytes()).await.unwrap();
        sock.write_all(&wire_for_srv).await.unwrap();
        let _ = sock.shutdown().await;
    });

    let pipeline = RequestPipeline::new(UpstreamClient::new(true).unwrap());
    let exchange = Exchange {
        method: "POST".to_string(),
        path: "/aiserver.v1.InferenceService/RunInferenceSSE".to_string(),
        upstream_url: format!("http://{addr}/aiserver.v1.InferenceService/RunInferenceSSE"),
        target_host: "api2.cursor.sh".to_string(),
        headers: BTreeMap::from([
            (
                "content-type".to_string(),
                "application/connect+proto".to_string(),
            ),
            ("connect-content-encoding".to_string(), "gzip".to_string()),
            ("user-agent".to_string(), "connect-es/1.6.1".to_string()),
            (
                "x-cursor-host-app-name".to_string(),
                "grok-build-headless".to_string(),
            ),
        ]),
        header_evidence: Vec::new(),
        body: connect_frame(0x00, b"\x08\x01"),
        received_head: b"POST /aiserver.v1.InferenceService/RunInferenceSSE HTTP/1.1\r\n\r\n"
            .to_vec(),
        request_chunked: false,
    };

    let mut downstream = Vec::new();
    let (record, artifacts) = pipeline.run(&mut downstream, exchange).await.unwrap();
    srv.await.unwrap();
    let artifacts = artifacts.expect("transport artifacts");

    assert_eq!(record.request.harness, "grok");
    assert_eq!(
        artifacts.raw_response_body.as_deref(),
        Some(wire.as_slice()),
        "raw wire sidecar bytes stay untouched"
    );
    assert!(
        record.response.body_preview.starts_with("<connect-rpc:"),
        "expected ConnectRPC summary preview, got: {}",
        record.response.body_preview
    );
    assert!(
        record.response.body_preview.contains("grok-4.7"),
        "preview should surface decoded frame text: {}",
        record.response.body_preview
    );
    assert!(
        record.response.body_preview.contains("canceled"),
        "preview should surface Connect end-stream trailer: {}",
        record.response.body_preview
    );
}

fn write_sidecar_ref(dir: &Path, name: &str, bytes: &[u8]) -> Value {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    json!({
        "path": path.to_string_lossy(),
        "digest": {
            "len": bytes.len(),
            "sha256": hex_sha256(bytes),
        }
    })
}

#[test]
fn dec26_tool_contract_supports_anthropic_chat_completions_and_responses_http_and_ws() {
    let dir = tempfile::tempdir().unwrap();
    let sidecars = dir.path().join("sidecars");
    std::fs::create_dir_all(&sidecars).unwrap();

    // --- Channel 1: Anthropic Messages (Claude 2.1.350) ---
    let claude_req1 = json!({
        "model": "claude-opus-5-5",
        "system": [{"type": "text", "text": "You are Claude Code."}],
        "tool_choice": {"type": "auto"},
        "tools": [
            {
                "name": "Bash",
                "description": "Execute bash command",
                "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}},
                "eager_input_streaming": true
            },
            {
                "type": "tool_search_tool_bm25_20251119",
                "name": "ToolSearch"
            }
        ],
        "messages": [
            {"role": "user", "content": "Run uname"}
        ]
    });
    let claude_res1 = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":12}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Checking kernel.\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig_abc\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_01\",\"name\":\"Bash\",\"input\":{}}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"uname -s\\\"}\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":19}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n"
    );
    let claude_req2 = json!({
        "model": "claude-opus-5-5",
        "system": [{"type": "text", "text": "You are Claude Code."}],
        "tool_choice": {"type": "auto"},
        "tools": [
            {
                "name": "Bash",
                "description": "Execute bash command",
                "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}},
                "eager_input_streaming": true
            }
        ],
        "messages": [
            {"role": "user", "content": "Run uname"},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_01", "name": "Bash", "input": {"command": "uname -s"}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_01", "content": "Linux\n"}
            ]}
        ]
    });
    let claude_res2 = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_2\",\"model\":\"claude-opus-5-5\"}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Linux\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":4}}\n\n"
    );

    // --- Channel 2: OpenAI Chat Completions (Kimi 2.10.1 via snoop-hook URL rewrite) ---
    let kimi_req1 = json!({
        "model": "kimi-for-coding",
        "stream": true,
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "ReadFile",
                    "description": "Read file",
                    "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}
                }
            }
        ],
        "messages": [
            {"role": "system", "content": "You are Kimi."},
            {"role": "user", "content": "Read a.txt"}
        ]
    });
    let kimi_res1 = concat!(
        "data: {\"id\":\"cmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"reasoning_content\":\"Need a.txt.\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"cmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_k1\",\"type\":\"function\",\"function\":{\"name\":\"ReadFile\",\"arguments\":\"{\\\"path\\\":\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"cmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"a.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"total_tokens\":42}}\n\n",
        "data: [DONE]\n\n"
    );
    let kimi_req2 = json!({
        "model": "kimi-for-coding",
        "stream": true,
        "tools": kimi_req1["tools"],
        "messages": [
            {"role": "system", "content": "You are Kimi."},
            {"role": "user", "content": "Read a.txt"},
            {"role": "assistant", "content": null, "tool_calls": [
                {"id": "call_k1", "type": "function", "function": {"name": "ReadFile", "arguments": "{\"path\":\"a.txt\"}"}}
            ]},
            {"role": "tool", "tool_call_id": "call_k1", "name": "ReadFile", "content": "hello"}
        ]
    });
    let kimi_res2 = concat!(
        "data: {\"id\":\"cmpl-2\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n"
    );

    // --- Channel 3: OpenAI Responses over WebSocket (Codex 0.178.0 via ws-raw journal) ---
    let codex_ws_req1 = json!({
        "type": "response.create",
        "model": "gpt-6.2-astra",
        "tool_choice": "auto",
        "input": [
            {
                "type": "additional_tools",
                "role": "developer",
                "tools": [
                    {
                        "type": "namespace",
                        "name": "functions",
                        "tools": [
                            {
                                "type": "custom",
                                "name": "exec",
                                "description": "Run shell",
                                "format": {"type": "grammar", "syntax": "lark", "definition": "start: /.+/"}
                            }
                        ]
                    },
                    {
                        "type": "namespace",
                        "name": "clock",
                        "tools": [
                            {
                                "type": "function",
                                "name": "sleep",
                                "description": "Sleep",
                                "parameters": {"type": "object"}
                            }
                        ]
                    }
                ]
            },
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Run pwd"}]}
        ]
    });
    let codex_ws_srv1 = json!({
        "type": "response.completed",
        "sequence_number": 1,
        "response": {
            "id": "resp_1",
            "status": "completed",
            "output": [
                {
                    "type": "reasoning",
                    "id": "rs_1",
                    "summary": [{"type": "summary_text", "text": "Running pwd."}]
                },
                {
                    "type": "custom_tool_call",
                    "id": "ctc_1",
                    "call_id": "call_cx1",
                    "name": "functions.exec",
                    "input": "pwd"
                }
            ],
            "usage": {"total_tokens": 88}
        }
    });
    let codex_ws_req2 = json!({
        "type": "response.create",
        "model": "gpt-6.2-astra",
        "tool_choice": "auto",
        "input": [
            codex_ws_req1["input"][0],
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Run pwd"}]},
            {"type": "custom_tool_call", "call_id": "call_cx1", "name": "functions.exec", "input": "pwd"},
            {"type": "custom_tool_call_output", "call_id": "call_cx1", "output": "/tmp\n"}
        ]
    });
    let codex_ws_srv2 = json!({
        "type": "response.completed",
        "sequence_number": 2,
        "response": {
            "id": "resp_2",
            "status": "completed",
            "output": [
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "/tmp"}]
                }
            ],
            "usage": {"total_tokens": 95}
        }
    });

    // Write ws-raw journal + payload sidecars for Codex WS session "ws-sess-1"
    let ws_p0 = write_sidecar_ref(
        &sidecars,
        "cx_req1.ws-payload",
        &serde_json::to_vec(&codex_ws_req1).unwrap(),
    );
    let ws_p1 = write_sidecar_ref(
        &sidecars,
        "cx_srv1.ws-payload",
        &serde_json::to_vec(&codex_ws_srv1).unwrap(),
    );
    let ws_p2 = write_sidecar_ref(
        &sidecars,
        "cx_req2.ws-payload",
        &serde_json::to_vec(&codex_ws_req2).unwrap(),
    );
    let ws_p3 = write_sidecar_ref(
        &sidecars,
        "cx_srv2.ws-payload",
        &serde_json::to_vec(&codex_ws_srv2).unwrap(),
    );
    let ws_journal_path = sidecars.join("ws-sess-1.ws.jsonl");
    let ws_journal_lines = [
        json!({"schema_version":"snoop.ws-message.v1","session_id":"ws-sess-1","sequence":0,"direction":"client","opcode":1,"payload":ws_p0}),
        json!({"schema_version":"snoop.ws-message.v1","session_id":"ws-sess-1","sequence":1,"direction":"server","opcode":1,"payload":ws_p1}),
        json!({"schema_version":"snoop.ws-message.v1","session_id":"ws-sess-1","sequence":2,"direction":"client","opcode":1,"payload":ws_p2}),
        json!({"schema_version":"snoop.ws-message.v1","session_id":"ws-sess-1","sequence":3,"direction":"server","opcode":1,"payload":ws_p3}),
    ];
    std::fs::write(
        &ws_journal_path,
        ws_journal_lines
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();

    let records_json = [
        // Claude turn 1 & 2
        json!({
            "exchange_id": "cl-1",
            "timestamp": "2026-12-17T00:00:00Z",
            "duration_ms": 10,
            "channel": "claude",
            "request": {
                "method": "POST",
                "target_url": "https://api.anthropic.com/v1/messages?beta=true",
                "target_host": "api.anthropic.com",
                "path": "/v1/messages?beta=true",
                "raw_path": "/v1/messages",
                "headers": {"content-type": "application/json", "user-agent": "claude-code/2.1.350"},
                "harness": "claude-code",
                "model": "claude-opus-5-5",
                "known_params": {},
                "unknown_params": {},
                "http_raw_body_ref": write_sidecar_ref(&sidecars, "cl1.req", &serde_json::to_vec(&claude_req1).unwrap())
            },
            "response": {
                "status": 200,
                "headers": {"content-type": "text/event-stream"},
                "body_preview": "",
                "bytes_len": claude_res1.len(),
                "sse_events_count": 10,
                "http_raw_body_ref": write_sidecar_ref(&sidecars, "cl1.res", claude_res1.as_bytes())
            }
        }),
        json!({
            "exchange_id": "cl-2",
            "timestamp": "2026-12-17T00:00:01Z",
            "duration_ms": 10,
            "channel": "claude",
            "request": {
                "method": "POST",
                "target_url": "https://api.anthropic.com/v1/messages?beta=true",
                "target_host": "api.anthropic.com",
                "path": "/v1/messages?beta=true",
                "raw_path": "/v1/messages",
                "headers": {"content-type": "application/json", "user-agent": "claude-code/2.1.350"},
                "harness": "claude-code",
                "model": "claude-opus-5-5",
                "known_params": {},
                "unknown_params": {},
                "http_raw_body_ref": write_sidecar_ref(&sidecars, "cl2.req", &serde_json::to_vec(&claude_req2).unwrap())
            },
            "response": {
                "status": 200,
                "headers": {"content-type": "text/event-stream"},
                "body_preview": "",
                "bytes_len": claude_res2.len(),
                "sse_events_count": 5,
                "http_raw_body_ref": write_sidecar_ref(&sidecars, "cl2.res", claude_res2.as_bytes())
            }
        }),
        // Kimi turn 1 & 2 (hook URL-prefixed path)
        json!({
            "exchange_id": "km-1",
            "timestamp": "2026-12-17T00:00:02Z",
            "duration_ms": 10,
            "channel": "kimi",
            "request": {
                "method": "POST",
                "target_url": "https://api.kimi.ai/coding/v1/chat/completions",
                "target_host": "api.kimi.ai",
                "path": "/https://api.kimi.ai/coding/v1/chat/completions",
                "raw_path": "/coding/v1/chat/completions",
                "headers": {"content-type": "application/json", "user-agent": "kimi-code-cli/2.10.1"},
                "harness": "kimi",
                "model": "kimi-for-coding",
                "known_params": {},
                "unknown_params": {},
                "http_raw_body_ref": write_sidecar_ref(&sidecars, "km1.req", &serde_json::to_vec(&kimi_req1).unwrap())
            },
            "response": {
                "status": 200,
                "headers": {"content-type": "text/event-stream"},
                "body_preview": "",
                "bytes_len": kimi_res1.len(),
                "sse_events_count": 4,
                "http_raw_body_ref": write_sidecar_ref(&sidecars, "km1.res", kimi_res1.as_bytes())
            }
        }),
        json!({
            "exchange_id": "km-2",
            "timestamp": "2026-12-17T00:00:03Z",
            "duration_ms": 10,
            "channel": "kimi",
            "request": {
                "method": "POST",
                "target_url": "https://api.kimi.ai/coding/v1/chat/completions",
                "target_host": "api.kimi.ai",
                "path": "/https://api.kimi.ai/coding/v1/chat/completions",
                "raw_path": "/coding/v1/chat/completions",
                "headers": {"content-type": "application/json", "user-agent": "kimi-code-cli/2.10.1"},
                "harness": "kimi",
                "model": "kimi-for-coding",
                "known_params": {},
                "unknown_params": {},
                "http_raw_body_ref": write_sidecar_ref(&sidecars, "km2.req", &serde_json::to_vec(&kimi_req2).unwrap())
            },
            "response": {
                "status": 200,
                "headers": {"content-type": "text/event-stream"},
                "body_preview": "",
                "bytes_len": kimi_res2.len(),
                "sse_events_count": 2,
                "http_raw_body_ref": write_sidecar_ref(&sidecars, "km2.res", kimi_res2.as_bytes())
            }
        }),
        // Codex WS handshake + turn 1 + turn 2
        json!({
            "exchange_id": "ws-sess-1",
            "timestamp": "2026-12-17T00:00:04Z",
            "duration_ms": 1,
            "channel": "codex",
            "ws": {"journal_path": ws_journal_path.to_string_lossy()},
            "request": {
                "method": "GET",
                "target_url": "https://chatgpt.com/backend-api/codex/responses",
                "target_host": "chatgpt.com",
                "path": "/backend-api/codex/responses",
                "raw_path": "/backend-api/codex/responses",
                "headers": {"upgrade": "websocket"},
                "harness": "codex",
                "model": "Unknown",
                "known_params": {},
                "unknown_params": {}
            },
            "response": {"status": 101, "headers": {}, "body_preview": "", "bytes_len": 0, "sse_events_count": 0}
        }),
        json!({
            "exchange_id": "cx-1",
            "timestamp": "2026-12-17T00:00:05Z",
            "duration_ms": 20,
            "channel": "codex",
            "ws": {"session_id": "ws-sess-1", "message_range": [0, 1], "server_sequences": [1]},
            "request": {
                "method": "WS",
                "target_url": "wss://chatgpt.com/backend-api/codex/responses",
                "target_host": "chatgpt.com",
                "path": "/backend-api/codex/responses",
                "raw_path": "/backend-api/codex/responses",
                "headers": {"user-agent": "codex_cli_rs/0.178.0"},
                "harness": "codex",
                "model": "gpt-6.2-astra",
                "known_params": {},
                "unknown_params": {}
            },
            "response": {"status": 101, "headers": {}, "body_preview": "", "bytes_len": 0, "sse_events_count": 1}
        }),
        json!({
            "exchange_id": "cx-2",
            "timestamp": "2026-12-17T00:00:06Z",
            "duration_ms": 15,
            "channel": "codex",
            "ws": {"session_id": "ws-sess-1", "message_range": [2, 3], "server_sequences": [3]},
            "request": {
                "method": "WS",
                "target_url": "wss://chatgpt.com/backend-api/codex/responses",
                "target_host": "chatgpt.com",
                "path": "/backend-api/codex/responses",
                "raw_path": "/backend-api/codex/responses",
                "headers": {"user-agent": "codex_cli_rs/0.178.0"},
                "harness": "codex",
                "model": "gpt-6.2-astra",
                "known_params": {},
                "unknown_params": {}
            },
            "response": {"status": 101, "headers": {}, "body_preview": "", "bytes_len": 0, "sse_events_count": 1}
        }),
    ];

    let capture = dir.path().join("capture.jsonl");
    std::fs::write(
        &capture,
        records_json
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();

    let archive = snoop::store::CaptureArchive::open(&capture).unwrap();
    let report = snoop::views::tool_contract::derive(
        &archive.records,
        &capture,
        &ProviderRegistry::embedded_default(),
    );
    assert_eq!(report.channels.len(), 3);

    // 1. Claude channel checks
    let claude_ch = report
        .channels
        .iter()
        .find(|c| c.channel == "claude")
        .unwrap();
    assert_eq!(claude_ch.exchanges.len(), 2);
    assert_eq!(claude_ch.exchanges[0].declarations.len(), 1);
    assert_eq!(
        claude_ch.exchanges[0].declarations[0].name.as_deref(),
        Some("Bash")
    );
    assert_eq!(claude_ch.exchanges[0].other_tools.len(), 1);
    assert_eq!(claude_ch.exchanges[0].calls.len(), 1);
    assert_eq!(claude_ch.exchanges[0].calls[0].call_key, "toolu_01");
    assert_eq!(
        claude_ch.exchanges[0].calls[0].args,
        Some(json!({"command": "uname -s"}))
    );
    assert!(claude_ch.exchanges[0].parts[0].thought_signature);
    assert_eq!(claude_ch.exchanges[0].parts[0].kind, "thought");
    assert!(
        claude_ch.exchanges[1].toolset_change.is_some(),
        "dropping ToolSearch other_tool should register as a toolset change"
    );
    assert_eq!(claude_ch.pairs.len(), 1);
    assert_eq!(claude_ch.pairs[0].call_key, "toolu_01");
    assert_eq!(claude_ch.pairs[0].matched_by, "id");

    // 2. Kimi channel checks
    let kimi_ch = report
        .channels
        .iter()
        .find(|c| c.channel == "kimi")
        .unwrap();
    assert_eq!(kimi_ch.routes[0].path, "/coding/v1/chat/completions");
    assert_eq!(kimi_ch.exchanges.len(), 2);
    assert!(
        kimi_ch.exchanges[0].gaps.is_empty(),
        "[DONE] should not produce an SSE JSON parse gap: {:?}",
        kimi_ch.exchanges[0].gaps
    );
    assert_eq!(kimi_ch.exchanges[0].declarations.len(), 1);
    assert_eq!(
        kimi_ch.exchanges[0].declarations[0].name.as_deref(),
        Some("ReadFile")
    );
    assert_eq!(kimi_ch.exchanges[0].calls.len(), 1);
    assert_eq!(kimi_ch.exchanges[0].calls[0].call_key, "call_k1");
    assert_eq!(
        kimi_ch.exchanges[0].calls[0].args,
        Some(json!({"path": "a.txt"}))
    );
    assert_eq!(kimi_ch.pairs.len(), 1);
    assert_eq!(kimi_ch.pairs[0].call_key, "call_k1");

    // 3. Codex WebSocket channel checks
    let codex_ch = report
        .channels
        .iter()
        .find(|c| c.channel == "codex")
        .unwrap();
    assert_eq!(
        codex_ch.exchanges.len(),
        2,
        "WS turns should be extracted while 101 handshake is skipped"
    );
    assert_eq!(
        codex_ch.exchanges[0].request_source.as_ref().unwrap().facet,
        "ws-raw"
    );
    let cx_decls: Vec<Option<&str>> = codex_ch.exchanges[0]
        .declarations
        .iter()
        .map(|d| d.name.as_deref())
        .collect();
    assert_eq!(cx_decls, vec![Some("functions.exec"), Some("clock.sleep")]);
    assert_eq!(codex_ch.exchanges[0].calls.len(), 1);
    assert_eq!(codex_ch.exchanges[0].calls[0].call_key, "call_cx1");
    assert_eq!(
        codex_ch.exchanges[0].calls[0].name.as_deref(),
        Some("functions.exec")
    );
    assert_eq!(codex_ch.exchanges[0].calls[0].args, Some(json!("pwd")));
    assert_eq!(codex_ch.pairs.len(), 1);
    assert_eq!(codex_ch.pairs[0].call_key, "call_cx1");
}

#[test]
fn dec26_grok_acp_stdio_initialize_extracts_reported_model() {
    let tmp = tempfile::tempdir().unwrap();
    let stdin_data =
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}
"#;
    let acp_server_py = r#"import json, sys
req = json.loads(sys.stdin.readline())
resp = {
    "jsonrpc": "2.0",
    "id": req["id"],
    "result": {
        "protocolVersion": 1,
        "agentInfo": {"name": "grok", "version": "2.0.21"},
        "_meta": {
            "modelState": {
                "currentModelId": "grok-4.7"
            }
        }
    }
}
sys.stdout.write(json.dumps(resp) + "\n")
sys.stdout.flush()
"#;
    let mut child = Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args([
            "capture",
            "--transport",
            "stdio",
            "--channel",
            "grok",
            "--log-dir",
            tmp.path().to_str().unwrap(),
            "--",
            "python3",
            "-c",
            acp_server_py,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn stdio capture");
    {
        let mut child_in = child.stdin.take().unwrap();
        child_in.write_all(stdin_data).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());

    let logs = snoop::log_streamer::find_inspectable_jsonl_logs(tmp.path().to_str().unwrap());
    assert_eq!(logs.len(), 1);
    let archive = snoop::store::CaptureArchive::open(&logs[0]).unwrap();
    assert_eq!(archive.records.len(), 1);
    assert!(
        archive.records[0]
            .response
            .reported_models
            .iter()
            .any(|m| m.model == "grok-4.7"),
        "expected grok-4.7 in stdio reported_models, got: {:?}",
        archive.records[0].response.reported_models
    );
}
