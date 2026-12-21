#[path = "support/port.rs"]
mod port;

use base64::Engine;
use chrono::{Duration, Utc};
use snoop::envoy_sni::{
    DEFAULT_LOCAL_SPLIT_DNS_IP, EnvoySniConfigOptions, derive_sni_hosts, desired_runtime_keys,
    ensure_host_certs, floating_egress_conflicts, render_dnsmasq_conf, render_envoy_config,
    resolved_routing_domains,
};
use snoop::envoy_tap::TapController;
use snoop::pi_store::PiStore;
use snoop::provider_matcher::ProviderRegistry;
use snoop::tls_authority::TlsAuthority;
use snoop::watch::{WatchEndpoint, WatchState};
use std::path::Path;
use std::process::Command;

// Keep the real-Envoy fixture and generated filter on the same drain window.
const OBSERVER_DRAIN: &str = "deferred_close_timeout: 2s";

fn sample_store() -> PiStore {
    PiStore::from_sources(
        Some(
            r#"{
            "anthropic": {"baseUrl": "https://api.anthropic.com", "models": []},
            "antigravity": {"baseUrl": "https://daily-cloudcode-pa.googleapis.com", "models": []},
            "google": {"baseUrl": "https://generativelanguage.googleapis.com/v1beta", "models": []},
            "google-vertex": {"baseUrl": "https://{location}-aiplatform.googleapis.com", "models": []},
            "openai-codex": {"baseUrl": "https://chatgpt.com/backend-api", "models": []},
            "openrouter": {"baseUrl": "https://openrouter.ai/api/v1", "models": []}
        }"#,
        ),
        None,
    )
}

#[test]
fn derives_pure_api_hosts_and_excludes_consumer_or_local_hosts() {
    let registry = ProviderRegistry::load_manifests_default();
    let store = sample_store();
    let specs = derive_sni_hosts(&registry, &store);
    let hosts: Vec<&str> = specs.iter().map(|s| s.host.as_str()).collect();

    for expected in [
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
        "aiplatform.googleapis.com",
        "us-central1-aiplatform.googleapis.com",
        "openrouter.ai",
        "chatgpt.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.sandbox.googleapis.com",
    ] {
        assert!(
            hosts.contains(&expected),
            "missing expected SNI host {expected}: {hosts:?}"
        );
    }

    assert!(!hosts.contains(&"localhost"));
    assert!(!hosts.contains(&"127.0.0.1"));
}

#[test]
fn runtime_keys_track_watch_window_shared_hosts_and_expiry() {
    let registry = ProviderRegistry::load_manifests_default();
    let store = sample_store();
    let specs = derive_sni_hosts(&registry, &store);
    let now = Utc::now();

    let mut state = WatchState::default();
    state.set_endpoints(
        vec![
            WatchEndpoint {
                provider: "openai".into(),
                hosts: vec!["api.openai.com".into(), "chatgpt.com".into()],
            },
            WatchEndpoint {
                provider: "google-vertex".into(),
                hosts: vec![
                    "aiplatform.googleapis.com".into(),
                    "generativelanguage.googleapis.com".into(),
                ],
            },
        ],
        now,
    );

    let keys = desired_runtime_keys(&specs, &state, now);
    assert_eq!(keys.get("tap.openai"), Some(&100));
    assert_eq!(keys.get("tap.google"), Some(&100));
    assert_eq!(keys.get("tap.anthropic"), Some(&0));
    assert_eq!(keys.get("tap.openrouter"), Some(&0));

    let expired = desired_runtime_keys(&specs, &state, now + Duration::hours(25));
    assert!(
        expired.values().all(|&v| v == 0),
        "expired window must zero all tap.<provider> keys"
    );
}

#[test]
fn single_san_certs_prevent_h2_coalescing_and_envoy_validates_config() {
    let registry = ProviderRegistry::load_manifests_default();
    let store = sample_store();
    let specs = derive_sni_hosts(&registry, &store);
    let tmp = tempfile::tempdir().unwrap();
    let certs_dir = tmp.path().join("certs");
    let ca = TlsAuthority::in_memory().unwrap();
    let ca_path = tmp.path().join("ca.crt");
    std::fs::write(&ca_path, ca.cert_pem()).unwrap();

    ensure_host_certs(&ca, &certs_dir, &specs).unwrap();

    for spec in &specs {
        let crt = certs_dir.join(format!("{}.crt", spec.cluster_name));
        let key = certs_dir.join(format!("{}.key", spec.cluster_name));
        assert!(crt.is_file(), "missing cert {}", crt.display());
        assert!(key.is_file(), "missing key {}", key.display());

        let out = Command::new("openssl")
            .args(["x509", "-in"])
            .arg(&crt)
            .args(["-noout", "-ext", "subjectAltName"])
            .output()
            .expect("openssl must inspect generated leaf cert");
        assert!(out.status.success());
        let san_text = String::from_utf8_lossy(&out.stdout);
        let dns_entries: Vec<&str> = san_text
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter_map(|tok| tok.strip_prefix("DNS:"))
            .collect();
        assert_eq!(
            dns_entries,
            vec![spec.host.as_str()],
            "leaf cert for {} must carry strictly one SAN to prevent HTTP/2 coalescing",
            spec.host
        );
    }

    let dnsmasq = render_dnsmasq_conf(
        &specs,
        "192.0.2.10",
        &["127.0.0.55".to_string(), "198.51.100.20".to_string()],
    );
    assert!(dnsmasq.contains("local=/api.openai.com/"));
    assert!(dnsmasq.contains("address=/api.openai.com/192.0.2.10"));
    assert!(dnsmasq.contains("listen-address=198.51.100.20"));
    assert!(dnsmasq.contains("except-interface=eth0"));
    assert!(dnsmasq.contains("address=/chatgpt.com/192.0.2.10"));

    let opts = EnvoySniConfigOptions {
        certs_dir: certs_dir.clone(),
        ca_cert_path: ca_path,
        access_log_path: tmp.path().join("access.jsonl"),
        tap_prefix: tmp
            .path()
            .join("tap/current/t")
            .to_string_lossy()
            .into_owned(),
        tailscale_ipv4: Some("198.51.100.20".to_string()),
        ..EnvoySniConfigOptions::default()
    };
    let yaml = render_envoy_config(&opts, &specs);
    assert!(yaml.contains("socket_address: { address: 198.51.100.20,"));
    assert!(yaml.contains("tap.openai"));
    assert!(yaml.contains("tap.anthropic"));
    assert!(yaml.contains("1.1.1.1"));
    assert!(yaml.contains("use_resolvers_as_fallback: false"));
    assert!(yaml.contains("suppress_envoy_headers: true"));
    assert!(yaml.contains(OBSERVER_DRAIN));

    if Path::new("/usr/bin/envoy").is_file() {
        let cfg_path = tmp.path().join("envoy.yaml");
        std::fs::write(&cfg_path, &yaml).unwrap();
        let val = Command::new("/usr/bin/envoy")
            .args(["--mode", "validate", "-c"])
            .arg(&cfg_path)
            .output()
            .unwrap();
        assert!(
            val.status.success(),
            "envoy --mode validate failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&val.stdout),
            String::from_utf8_lossy(&val.stderr)
        );
    }
}

#[test]
fn envoy_tap_imports_https_sni_zstd_request_and_streamed_h2_sse_response() {
    let root = tempfile::tempdir().unwrap();
    let tap_root = root.path().join("tap");
    let session = tap_root.join("sessions/tap-20261123-090000-envoy1.40.2");
    std::fs::create_dir_all(&session).unwrap();

    let raw_req_json = br#"{"model":"gpt-6.2-sol","input":"Synthetic compressed request","reasoning":{"effort":"high","summary":"detailed"}}"#;
    let compressed_req = zstd::stream::encode_all(&raw_req_json[..], 3).unwrap();
    let sse_resp = b"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"model\":\"gpt-6.2-sol\"}}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-6.2-sol\"}}\n\n";
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let seg = |v: serde_json::Value| serde_json::to_string(&v).unwrap();

    // Streamed HTTP/2 SSE response has `:scheme: https` and NO `content-length` header.
    let trace = [
        seg(serde_json::json!({"http_streamed_trace_segment": {
            "trace_id": "99",
            "request_headers": {"headers": [
                {"key": ":scheme", "value": "https"},
                {"key": ":method", "value": "POST"},
                {"key": ":path", "value": "/v1/responses"},
                {"key": ":authority", "value": "api.openai.com"},
                {"key": "content-encoding", "value": "zstd"},
                {"key": "content-type", "value": "application/json"},
                {"key": "origin", "value": "https://platform.openai.com"},
                {"key": "x-request-id", "value": "req-sni-99"}
            ]}
        }})),
        seg(serde_json::json!({"http_streamed_trace_segment": {
            "trace_id": "99",
            "request_body_chunk": {"as_bytes": b64(&compressed_req)}
        }})),
        seg(serde_json::json!({"http_streamed_trace_segment": {
            "trace_id": "99",
            "response_headers": {"headers": [
                {"key": ":status", "value": "200"},
                {"key": "content-type", "value": "text/event-stream; charset=utf-8"}
            ]}
        }})),
        seg(serde_json::json!({"http_streamed_trace_segment": {
            "trace_id": "99",
            "response_body_chunk": {"as_bytes": b64(sse_resp)}
        }})),
    ]
    .join("\n");
    std::fs::write(session.join("t_99.json"), trace).unwrap();

    let state = root.path().join("state");
    let sdir = state.join("tap-20261123-090000-envoy1.40.2");
    std::fs::create_dir_all(&sdir).unwrap();
    std::fs::write(
        sdir.join("close-journal.jsonl"),
        "{\"kind\":\"create\",\"file\":\"t_99.json\"}\n{\"kind\":\"close_write\",\"file\":\"t_99.json\"}\n",
    )
    .unwrap();

    let access_log = root.path().join("access.jsonl");
    let access_row = serde_json::json!({
        "start": "2026-11-23T09:15:00.123Z",
        "listener_port": 20443,
        "method": "POST",
        "path": "/v1/responses",
        "status": 200,
        "flags": "-",
        "duration_ms": 430,
        "bytes_rx": compressed_req.len(),
        "bytes_tx": sse_resp.len(),
        "request_id": "req-sni-99"
    });
    std::fs::write(&access_log, format!("{access_row}\n")).unwrap();

    let ctl = TapController {
        admin: "127.0.0.1:9901".to_string(),
        front: "127.0.0.1:20128".to_string(),
        tap_root,
        state_dir: state,
    };
    let report = ctl
        .import_session(Some("tap-20261123-090000-envoy1.40.2"), Some(&access_log))
        .unwrap();
    assert_eq!(report.imported.len(), 1);
    assert_eq!(
        report.imported[0].classification, "complete",
        "streamed H2 SSE exchange with matching access.jsonl bytes_rx/bytes_tx must classify complete, got gaps: {:?}",
        report.imported[0].gaps
    );

    let line = std::fs::read_to_string(&report.capture_path).unwrap();
    let rec: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(rec["timestamp"], "2026-11-23T09:15:00.123+00:00");
    assert_eq!(
        rec["request"]["target_url"],
        "https://api.openai.com/v1/responses"
    );
    assert_eq!(rec["request"]["target_host"], "api.openai.com");
    assert_eq!(rec["request"]["model"], "gpt-6.2-sol");
    assert!(
        rec["request"]["body_ref"].is_object(),
        "decompressed request sidecar must be written"
    );
    assert!(
        rec["response"]["body_ref"].is_object(),
        "response sidecar must be written"
    );
}

#[test]
fn envoy_sni_backend_bypasses_9990_mitm_without_double_capture() {
    let tmp = tempfile::tempdir().unwrap();
    let watch_file = tmp.path().join("watch.json");
    let now = Utc::now();
    let mut state = WatchState {
        backend: Some("envoy-sni".to_string()),
        ..WatchState::default()
    };
    state.set_endpoints(
        vec![WatchEndpoint {
            provider: "openai".into(),
            hosts: vec!["api.openai.com".into(), "chatgpt.com".into()],
        }],
        now,
    );
    snoop::watch::save(&watch_file, &state).unwrap();

    // `WatchState::covers` still tracks watched domains for Envoy runtime sync,
    // while `WatchFilter::captures_at` returns false on SNI hosts so `:9990`
    // blind-tunnels legacy callers to Envoy `:443` without double-MITM.
    assert!(state.covers("api.openai.com", now));
    let filter = snoop::watch::WatchFilter::new(watch_file);
    assert!(
        !filter.captures_at("api.openai.com", now),
        "SNI-handled host must blind-tunnel on :9990"
    );
    assert!(
        !filter.captures_at("chatgpt.com", now),
        "chatgpt.com is now SNI-handled so :9990 blind-tunnels it to Envoy without double-MITM"
    );
}

#[test]
fn machine_local_config_has_zero_network_listeners_and_catches_floating_egress_conflict() {
    let registry = ProviderRegistry::load_manifests_default();
    let store = sample_store();
    let specs = derive_sni_hosts(&registry, &store);

    // 1. Machine-local Envoy config binds strictly to 127.0.0.1 (never Tailscale or 0.0.0.0).
    let local_yaml = render_envoy_config(&EnvoySniConfigOptions::default(), &specs);
    assert!(
        local_yaml.contains("socket_address: { address: 127.0.0.1,")
            && !local_yaml.contains("additional_addresses:"),
        "machine-local config should bind only the loopback listener"
    );
    assert!(
        !local_yaml.contains("0.0.0.0"),
        "machine-local config must never bind 0.0.0.0"
    );
    assert!(
        !local_yaml.contains("front_lan"),
        "machine-local config needs no LAN filter chain"
    );

    // 2. Machine-local dnsmasq config binds strictly to 127.0.0.55 on lo.
    let local_dns = render_dnsmasq_conf(
        &specs,
        DEFAULT_LOCAL_SPLIT_DNS_IP,
        &[DEFAULT_LOCAL_SPLIT_DNS_IP.to_string()],
    );
    assert!(local_dns.contains("listen-address=127.0.0.55"));
    assert!(local_dns.contains("address=/daily-cloudcode-pa.googleapis.com/127.0.0.55"));
    assert!(!local_dns.contains("100."));

    // 3. systemd-resolved routing domains carry `~` prefix and never include OAuth login hosts.
    let domains = resolved_routing_domains(&specs);
    assert!(domains.contains(&"~api.openai.com".to_string()));
    assert!(domains.contains(&"~daily-cloudcode-pa.googleapis.com".to_string()));
    assert!(!domains.iter().any(|d| d.contains("oauth2.googleapis.com")));
    assert!(!domains.iter().any(|d| d.contains("accounts.google.com")));

    // 4. Detects `socket.getaddrinfo` table-105 route conflicts in `floating-egress-routes` scripts.
    let vulnerable_script = r#"
HOSTS = (
    "accounts.google.com",
    "generativelanguage.googleapis.com",
    "api.fireworks.ai",
)
for info in socket.getaddrinfo(host, 443):
    pass
"#;
    let conflicts = floating_egress_conflicts(vulnerable_script, &specs);
    assert_eq!(
        conflicts,
        vec![
            "api.fireworks.ai".to_string(),
            "generativelanguage.googleapis.com".to_string()
        ]
    );

    let safe_script = r#"
# Pinned to 1.1.1.1 / 8.8.8.8 via explicit resolver, bypassing system Split-DNS
RESOLVERS = ["1.1.1.1", "8.8.8.8"]
HOSTS = ("generativelanguage.googleapis.com",)
"#;
    assert!(floating_egress_conflicts(safe_script, &specs).is_empty());
}

#[test]
fn leaf_certs_carry_authority_key_identifier_for_strict_python_verifiers() {
    let dir = tempfile::tempdir().unwrap();
    let ca = snoop::tls_authority::TlsAuthority::load_or_generate_in_dir(dir.path()).unwrap();
    let (bundle, _key) = ca.generate_leaf_pem_bundle("api.openai.com").unwrap();
    let leaf = rustls_pemfile::certs(&mut bundle.as_bytes())
        .next()
        .expect("leaf in bundle")
        .unwrap();
    // OID 2.5.29.35 (authorityKeyIdentifier), DER-encoded.
    let aki_oid = [0x06, 0x03, 0x55, 0x1d, 0x23];
    assert!(
        leaf.as_ref().windows(aki_oid.len()).any(|w| w == aki_oid),
        "leaf must include an Authority Key Identifier extension"
    );
}

#[tokio::test]
async fn real_envoy_ext_proc_captures_sse_over_16mib_websocket_turns_and_skips_unwatched() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    if !Path::new("/usr/bin/envoy").is_file() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let ca = TlsAuthority::load_or_generate_in_dir(tmp.path()).unwrap();
    let (watched_crt, watched_key) = ca.generate_leaf_pem_bundle("watched.test").unwrap();
    let (unwatched_crt, unwatched_key) = ca.generate_leaf_pem_bundle("unwatched.test").unwrap();
    std::fs::write(tmp.path().join("watched.crt"), &watched_crt).unwrap();
    std::fs::write(tmp.path().join("watched.key"), &watched_key).unwrap();
    std::fs::write(tmp.path().join("unwatched.crt"), &unwatched_crt).unwrap();
    std::fs::write(tmp.path().join("unwatched.key"), &unwatched_key).unwrap();

    // 1. Mock plain HTTP/1.1 upstream handling /sse, /big (>16 MiB), /unwatched, and /ws (101).
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let first_line = head.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                if path == "/ws" {
                    let key = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("sec-websocket-key")
                                .then(|| v.trim())
                        })
                        .unwrap_or("");
                    use base64::Engine;
                    use sha1::{Digest, Sha1};
                    let mut hasher = Sha1::new();
                    hasher.update(key.as_bytes());
                    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                    let accept =
                        base64::engine::general_purpose::STANDARD.encode(hasher.finalize());
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;

                    // Echo 2 client turns, then close cleanly.
                    let mut left = buf[head_end..].to_vec();
                    let mut asm = snoop::websocket::MessageAssembler::default();
                    let mut turns = 0usize;
                    let mut read_buf = [0u8; 4096];
                    loop {
                        let msgs = if !left.is_empty() {
                            let d = std::mem::take(&mut left);
                            asm.push(&d)
                        } else {
                            let Ok(n) = sock.read(&mut read_buf).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            asm.push(&read_buf[..n])
                        };
                        for m in msgs {
                            match m {
                                snoop::websocket::Message::Text(p) => {
                                    turns += 1;
                                    let reply = format!(
                                        r#"{{"type":"response.completed","turn":{turns},"echo":{}}}"#,
                                        String::from_utf8_lossy(&p)
                                    );
                                    let rb = reply.as_bytes();
                                    let mut frame = vec![0x81u8];
                                    if rb.len() < 126 {
                                        frame.push(rb.len() as u8);
                                    } else {
                                        frame.push(126);
                                        frame.extend_from_slice(&(rb.len() as u16).to_be_bytes());
                                    }
                                    frame.extend_from_slice(rb);
                                    let _ = sock.write_all(&frame).await;
                                    let _ = sock.flush().await;
                                }
                                snoop::websocket::Message::Close(_) => {
                                    let _ = sock.write_all(&[0x88, 0x00]).await;
                                    return;
                                }
                                _ => {}
                            }
                        }
                    }
                    return;
                }

                // Drain request body if Content-Length present.
                let cl = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + cl {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }

                if path == "/big" {
                    let payload = vec![b'x'; 17 * 1024 * 1024];
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&payload).await;
                } else if path == "/sse" {
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    for chunk in [
                        "data: {\"type\":\"response.created\",\"response\":{\"model\":\"gpt-6-test\"}}\n\n",
                        "data: {\"type\":\"response.completed\"}\n\n",
                        "data: [DONE]\n\n",
                    ] {
                        let line = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
                        let _ = sock.write_all(line.as_bytes()).await;
                        let _ = sock.flush().await;
                        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                    }
                    let _ = sock.write_all(b"0\r\n\r\n").await;
                } else {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                }
            });
        }
    });

    // 2. Pick free ports for Envoy admin + listener, write watch.json + start snoop ext_proc UDS server.
    let (envoy_admin, _admin) = port::reserve();
    let (envoy_port, _listener) = port::reserve();
    let sock_path = tmp.path().join("ext-proc.sock");
    let watch_file = tmp.path().join("watch.json");
    let log_dir = tmp.path().join("logs");
    let mut state = WatchState::default();
    state.set_endpoints(
        vec![WatchEndpoint {
            provider: "openai".into(),
            hosts: vec!["watched.test".into()],
        }],
        Utc::now(),
    );
    snoop::watch::save(&watch_file, &state).unwrap();

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let sp = sock_path.clone();
    let wf = watch_file.clone();
    let ld = log_dir.to_string_lossy().to_string();
    let srv_handle = tokio::spawn(async move {
        snoop::envoy_ext_proc::serve_uds(&sp, &wf, ld, 443, async move {
            let _ = stop_rx.await;
        })
        .await
        .unwrap();
    });
    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(sock_path.exists());

    // 3. Render minimal Envoy 1.40.2 config using our exact ext_proc filter + clusters.
    let envoy_yaml = format!(
        "admin:\n\
         \x20 address:\n\
         \x20   socket_address: {{ address: 127.0.0.1, port_value: {envoy_admin} }}\n\
         static_resources:\n\
         \x20 listeners:\n\
         \x20   - name: test_sni\n\
         \x20     address:\n\
         \x20       socket_address: {{ address: 127.0.0.1, port_value: {envoy_port} }}\n\
         \x20     listener_filters:\n\
         \x20       - name: envoy.filters.listener.tls_inspector\n\
         \x20         typed_config:\n\
         \x20           \"@type\": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector\n\
         \x20     filter_chains:\n\
         \x20       - filter_chain_match:\n\
         \x20           server_names: [\"watched.test\"]\n\
         \x20         transport_socket:\n\
         \x20           name: envoy.transport_sockets.tls\n\
         \x20           typed_config:\n\
         \x20             \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n\
         \x20             common_tls_context:\n\
         \x20               alpn_protocols: [\"h2\", \"http/1.1\"]\n\
         \x20               tls_certificates:\n\
         \x20                 - certificate_chain: {{ filename: \"{wcrt}\" }}\n\
         \x20                   private_key: {{ filename: \"{wkey}\" }}\n\
         \x20         filters:\n\
         \x20           - name: envoy.filters.network.http_connection_manager\n\
         \x20             typed_config:\n\
         \x20               \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n\
         \x20               stat_prefix: watched\n\
         \x20               codec_type: AUTO\n\
         \x20               upgrade_configs: [{{ upgrade_type: websocket }}]\n\
         \x20               http_filters:\n\
         \x20                 - &ext\n\
         \x20                   name: envoy.filters.http.ext_proc\n\
         \x20                   typed_config:\n\
         \x20                     \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor\n\
         \x20                     observability_mode: true\n\
         \x20                     failure_mode_allow: true\n\
         \x20                     {OBSERVER_DRAIN}\n\
         \x20                     processing_mode:\n\
         \x20                       request_header_mode: SEND\n\
         \x20                       response_header_mode: SEND\n\
         \x20                       request_body_mode: STREAMED\n\
         \x20                       response_body_mode: STREAMED\n\
         \x20                       request_trailer_mode: SEND\n\
         \x20                       response_trailer_mode: SEND\n\
         \x20                     grpc_service:\n\
         \x20                       envoy_grpc:\n\
         \x20                         cluster_name: snoop_ext_proc\n\
         \x20                 - &router\n\
         \x20                   name: envoy.filters.http.router\n\
         \x20                   typed_config:\n\
         \x20                     \"@type\": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router\n\
         \x20               route_config:\n\
         \x20                 name: watched_routes\n\
         \x20                 request_headers_to_remove: [\"x-snoop-channel\", \"sec-websocket-extensions\"]\n\
         \x20                 virtual_hosts:\n\
         \x20                   - name: vh\n\
         \x20                     domains: [\"*\"]\n\
         \x20                     routes:\n\
         \x20                       - match: {{ prefix: \"/\" }}\n\
         \x20                         route: {{ cluster: upstream }}\n\
         \x20       - filter_chain_match:\n\
         \x20           server_names: [\"unwatched.test\"]\n\
         \x20         transport_socket:\n\
         \x20           name: envoy.transport_sockets.tls\n\
         \x20           typed_config:\n\
         \x20             \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n\
         \x20             common_tls_context:\n\
         \x20               alpn_protocols: [\"h2\", \"http/1.1\"]\n\
         \x20               tls_certificates:\n\
         \x20                 - certificate_chain: {{ filename: \"{ucrt}\" }}\n\
         \x20                   private_key: {{ filename: \"{ukey}\" }}\n\
         \x20         filters:\n\
         \x20           - name: envoy.filters.network.http_connection_manager\n\
         \x20             typed_config:\n\
         \x20               \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n\
         \x20               stat_prefix: unwatched\n\
         \x20               codec_type: AUTO\n\
         \x20               http_filters: [*ext, *router]\n\
         \x20               route_config:\n\
         \x20                 name: unwatched_routes\n\
         \x20                 virtual_hosts:\n\
         \x20                   - name: uvh\n\
         \x20                     domains: [\"*\"]\n\
         \x20                     routes:\n\
         \x20                       - match: {{ prefix: \"/\" }}\n\
         \x20                         route: {{ cluster: upstream }}\n\
         \x20 clusters:\n\
         \x20   - name: upstream\n\
         \x20     type: STATIC\n\
         \x20     connect_timeout: 2s\n\
         \x20     load_assignment:\n\
         \x20       cluster_name: upstream\n\
         \x20       endpoints:\n\
         \x20         - lb_endpoints:\n\
         \x20             - endpoint:\n\
         \x20                 address:\n\
         \x20                   socket_address: {{ address: 127.0.0.1, port_value: {upstream_port} }}\n\
         \x20   - name: snoop_ext_proc\n\
         \x20     type: STATIC\n\
         \x20     connect_timeout: 0.25s\n\
         \x20     typed_extension_protocol_options:\n\
         \x20       envoy.extensions.upstreams.http.v3.HttpProtocolOptions:\n\
         \x20         \"@type\": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions\n\
         \x20         explicit_http_config:\n\
         \x20           http2_protocol_options: {{}}\n\
         \x20     load_assignment:\n\
         \x20       cluster_name: snoop_ext_proc\n\
         \x20       endpoints:\n\
         \x20         - lb_endpoints:\n\
         \x20             - endpoint:\n\
         \x20                 address:\n\
         \x20                   pipe: {{ path: \"{sock}\" }}\n",
        wcrt = tmp.path().join("watched.crt").display(),
        wkey = tmp.path().join("watched.key").display(),
        ucrt = tmp.path().join("unwatched.crt").display(),
        ukey = tmp.path().join("unwatched.key").display(),
        sock = sock_path.display(),
    );
    let envoy_cfg = tmp.path().join("envoy.yaml");
    std::fs::write(&envoy_cfg, &envoy_yaml).unwrap();
    let envoy_child = Command::new("/usr/bin/envoy")
        .args([
            "-c",
            &envoy_cfg.to_string_lossy(),
            "--log-level",
            "warn",
            "--base-id",
            "41",
        ])
        .spawn()
        .unwrap();
    struct KillChild(std::process::Child);
    impl Drop for KillChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _envoy_guard = KillChild(envoy_child);

    // Wait for Envoy admin /ready.
    let admin_addr = format!("127.0.0.1:{envoy_admin}");
    for _ in 0..80 {
        if snoop::envoy_sni::envoy_admin_reachable(&admin_addr) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        snoop::envoy_sni::envoy_admin_reachable(&admin_addr),
        "envoy never became ready"
    );

    // 4. Exercise through reqwest + raw TLS WebSocket client.
    let ca_cert = reqwest::Certificate::from_pem(ca.cert_pem().as_bytes()).unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(ca_cert)
        .resolve(
            "watched.test",
            std::net::SocketAddr::from(([127, 0, 0, 1], envoy_port)),
        )
        .resolve(
            "unwatched.test",
            std::net::SocketAddr::from(([127, 0, 0, 1], envoy_port)),
        )
        .build()
        .unwrap();

    // 4a. Unwatched host -> succeeds 200, writes zero records.
    let unw = client
        .get("https://unwatched.test/ping")
        .send()
        .await
        .unwrap();
    assert_eq!(unw.status(), 200);
    assert_eq!(unw.text().await.unwrap(), "ok");

    // 4b. Watched SSE stream -> captured complete with timing chunks.
    let sse = client
        .post("https://watched.test/sse")
        .header("X-Snoop-Channel", "pi")
        .body(r#"{"model":"gpt-6-test"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(sse.status(), 200);
    let sse_text = sse.text().await.unwrap();
    assert!(sse_text.contains("[DONE]"));

    // 4c. >16 MiB response body -> captured without 16 MiB truncation.
    let big = client
        .post("https://watched.test/big")
        .header("X-Snoop-Channel", "pi")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(big.status(), 200);
    assert_eq!(big.bytes().await.unwrap().len(), 17 * 1024 * 1024);

    // 4d. WebSocket 2-turn conversation over TLS to watched.test.
    let mut root_store = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca.cert_pem().as_bytes()) {
        root_store.add(c.unwrap()).unwrap();
    }
    let tls_cfg = std::sync::Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", envoy_port))
        .await
        .unwrap();
    let sni = rustls::pki_types::ServerName::try_from("watched.test").unwrap();
    let mut tls = connector.connect(sni, tcp).await.unwrap();
    tls.write_all(
        b"GET /ws HTTP/1.1\r\nHost: watched.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\nX-Snoop-Channel: pi\r\n\r\n",
    )
    .await
    .unwrap();
    let mut rbuf = [0u8; 4096];
    let n = tls.read(&mut rbuf).await.unwrap();
    assert!(String::from_utf8_lossy(&rbuf[..n]).contains("101 Switching Protocols"));

    let mask_frame = |payload: &[u8]| {
        let mask = [1u8, 2, 3, 4];
        let mut f = vec![0x81, 0x80 | payload.len() as u8];
        f.extend_from_slice(&mask);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        f
    };
    tls.write_all(&mask_frame(br#"{"type":"response.create","n":1}"#))
        .await
        .unwrap();
    let _ = tls.read(&mut rbuf).await.unwrap();
    tls.write_all(&mask_frame(br#"{"type":"response.create","n":2}"#))
        .await
        .unwrap();
    let _ = tls.read(&mut rbuf).await.unwrap();
    // Clean WS close frame (masked).
    tls.write_all(&[0x88, 0x80, 1, 2, 3, 4]).await.unwrap();
    let _ = tls.read(&mut rbuf).await;

    // The observer drains independently of the client. Wait for two HTTP
    // exchanges, a handshake and two turns before shutting down the receiver.
    let pi_dir = log_dir.join("443/pi");
    let jsonl = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Ok(entries) = std::fs::read_dir(&pi_dir)
                && let Some(file) = entries
                    .flatten()
                    .find(|e| e.path().extension().is_some_and(|ext| ext == "jsonl"))
                && std::fs::read(file.path())
                    .unwrap()
                    .iter()
                    .filter(|&&c| c == b'\n')
                    .count()
                    >= 5
            {
                break file;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for five pi records");
    stop_tx.send(()).unwrap();
    srv_handle.await.unwrap();

    // 5. Verify recorded JSONL under <log_dir>/443/pi/.
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(jsonl.path())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        !lines
            .iter()
            .any(|r| r["request"]["target_host"] == "unwatched.test"),
        "unwatched host must not be recorded"
    );

    let sse_rec = lines
        .iter()
        .find(|r| r["request"]["path"] == "/sse")
        .expect("sse record");
    assert_eq!(sse_rec["response"]["status"], 200);
    assert_eq!(sse_rec["response"]["sse_events_count"], 3);
    assert_eq!(sse_rec["response"]["http_raw_evidence"], "complete");
    assert_eq!(sse_rec["evidence"]["response_timing"], "complete");
    assert!(sse_rec["response"]["timing_ref"].is_object());

    let big_rec = lines
        .iter()
        .find(|r| r["request"]["path"] == "/big")
        .expect(">16MiB record");
    assert_eq!(big_rec["response"]["bytes_len"], 17 * 1024 * 1024);
    assert_eq!(big_rec["response"]["http_raw_evidence"], "complete");

    let ws_handshake = lines
        .iter()
        .find(|r| r["request"]["method"] == "GET" && r["response"]["status"] == 101)
        .expect("WS 101 handshake");
    assert!(ws_handshake["ws"]["journal_path"].as_str().is_some());

    let ws_turns: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|r| r["request"]["method"] == "WS")
        .collect();
    assert_eq!(ws_turns.len(), 2, "must capture both separate WS turns");

    // 6. Fail-open: with snoop ext_proc stopped and socket removed, Envoy still forwards 200 ok.
    assert!(!sock_path.exists());
    let fail_open = client
        .get("https://watched.test/ping")
        .send()
        .await
        .unwrap();
    assert_eq!(fail_open.status(), 200);
    assert_eq!(fail_open.text().await.unwrap(), "ok");
}
