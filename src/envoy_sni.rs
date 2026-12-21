//! Split-DNS + Envoy `:443` SNI TLS listener configuration, single-SAN leaf
//! certificate materialization, and per-provider `tap.<provider>` runtime sync
//! for `snoop watch`.

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::envoy_tap::{
    find_runtime_value, http_request, import_trace_bytes, parse_access_log, trace_request_id,
};
use crate::pi_store::PiStore;
use crate::provider_matcher::ProviderRegistry;
use crate::provider_sync::is_local_host;
use crate::tls_authority::TlsAuthority;
use crate::watch::WatchState;

/// Hosts excluded from Split-DNS interception. `api.cloudflare.com` is
/// Cloudflare's general management API (Workers/DNS/Terraform), whereas
/// `gateway.ai.cloudflare.com` (`cloudflare-ai-gateway`) stays included.
pub const EXCLUDED_SPLIT_DNS_HOSTS: &[&str] = &["api.cloudflare.com"];

/// Default Envoy loopback admin endpoint.
pub const DEFAULT_ENVOY_ADMIN: &str = "127.0.0.1:9901";

/// Default local Envoy SNI listener port (reached via `:443` loopback redirect
/// and Tailscale VIP service `svc:snoop-envoy`).
pub const DEFAULT_SNI_LISTENER_PORT: u16 = 20443;

/// Canonical logical port recorded for SNI TLS captures under `watch/443/`.
pub const LOGICAL_HTTPS_PORT: u16 = 443;

/// Default machine-local Split-DNS loopback IP (never crosses LAN/Tailscale).
pub const DEFAULT_LOCAL_SPLIT_DNS_IP: &str = "127.0.0.55";

/// Detect hosts in `specs` that a `floating-egress-routes`-style script resolves
/// via system `socket.getaddrinfo` (which would conflict with policy routing tables
/// if system Split-DNS were enabled before updating the script).
pub fn floating_egress_conflicts(script_text: &str, specs: &[SniHostSpec]) -> Vec<String> {
    if !script_text.contains("getaddrinfo") {
        return Vec::new();
    }
    let mut hits = BTreeSet::new();
    for spec in specs {
        let dq = format!("\"{}\"", spec.host);
        let sq = format!("'{}'", spec.host);
        if script_text.contains(&dq) || script_text.contains(&sq) {
            hits.insert(spec.host.clone());
        }
    }
    hits.into_iter().collect()
}

/// Format `systemd-resolved` routing-only domain tokens (`~<host>`) for `snoop-dns0`.
pub fn resolved_routing_domains(specs: &[SniHostSpec]) -> Vec<String> {
    specs
        .iter()
        .filter(|s| {
            !s.host.contains("oauth2.googleapis.com") && !s.host.contains("accounts.google.com")
        })
        .map(|s| format!("~{}", s.host))
        .collect()
}

/// Watch backend identifier stored in `watch.json` when Envoy SNI is active.
pub const ENVOY_SNI_BACKEND: &str = "envoy-sni";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SniHostSpec {
    /// Exact lowercase DNS / TLS SNI hostname (e.g. `api.openai.com`).
    pub host: String,
    /// Canonical provider key used in Envoy runtime (`tap.<runtime_provider>`).
    pub runtime_provider: String,
    /// Unique Envoy cluster / cert stem for this single hostname.
    pub cluster_name: String,
}

#[derive(Debug, Clone)]
pub struct ExtraHttpsHost {
    pub server_name: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// `(path_prefix, local_port)` routes preserved on `:443` (not tapped).
    pub routes: Vec<(String, u16)>,
}

#[derive(Debug, Clone)]
pub struct EnvoySniConfigOptions {
    pub admin_addr: String,
    pub front_port: u16,
    pub tailscale_ipv4: Option<String>,
    pub sni_listener_port: u16,
    pub certs_dir: PathBuf,
    pub ca_cert_path: PathBuf,
    pub snoop_ca_cert_path: Option<PathBuf>,
    pub extra_https_host: Option<ExtraHttpsHost>,
    pub access_log_path: PathBuf,
    pub tap_prefix: String,
    pub ext_proc_socket_path: PathBuf,
    pub upstream_dns_resolvers: Vec<String>,
}

impl Default for EnvoySniConfigOptions {
    fn default() -> Self {
        Self {
            admin_addr: DEFAULT_ENVOY_ADMIN.to_string(),
            front_port: 20128,
            tailscale_ipv4: None,
            sni_listener_port: DEFAULT_SNI_LISTENER_PORT,
            certs_dir: PathBuf::from("/var/log/envoy/certs"),
            ca_cert_path: PathBuf::from("/etc/ssl/certs/ca-certificates.crt"),
            snoop_ca_cert_path: None,
            extra_https_host: None,
            access_log_path: PathBuf::from("/var/log/envoy/access.jsonl"),
            tap_prefix: "/var/log/envoy/tap/current/t".to_string(),
            ext_proc_socket_path: default_hub_state_dir()
                .join(crate::envoy_ext_proc::DEFAULT_EXT_PROC_SOCK_NAME),
            upstream_dns_resolvers: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        }
    }
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    out.trim_matches('_').to_string()
}

/// Canonical runtime provider bucket (`tap.<bucket>`) so shared API domains
/// (e.g. `google` + `google-vertex`, `openrouter` + `openrouter-us`,
/// `kimi-coding` + `moonshotai`) map to a single unambiguous Envoy runtime key.
pub fn canonical_runtime_provider(provider_id: &str, host: &str) -> String {
    let h = host.to_ascii_lowercase();
    if h.ends_with("cloudcode-pa.googleapis.com")
        || h.ends_with("cloudcode-pa.sandbox.googleapis.com")
    {
        return "antigravity".to_string();
    }
    if h == "generativelanguage.googleapis.com" || h.ends_with("aiplatform.googleapis.com") {
        return "google".to_string();
    }
    if h == "api.openai.com" {
        return "openai".to_string();
    }
    if h == "api.anthropic.com" {
        return "anthropic".to_string();
    }
    if h == "openrouter.ai" || h.ends_with(".openrouter.ai") {
        return "openrouter".to_string();
    }
    if h.ends_with("kimi.com")
        || h.ends_with("kimi.ai")
        || h.ends_with("moonshot.ai")
        || h.ends_with("moonshot.cn")
    {
        return "kimi".to_string();
    }
    if h == "cli-chat-proxy.grok.com" || h == "api2.cursor.sh" || h == "api3.cursor.sh" {
        return "grok_build".to_string();
    }
    if h == "api.x.ai" {
        return "xai".to_string();
    }
    sanitize_ident(provider_id)
}

/// Derive sorted, deduplicated SNI host specs from `snoop`'s built-in catalog,
/// provider manifests, optional `pi` model store, and any user-configured
/// `extra_hosts`, excluding local hosts and `EXCLUDED_SPLIT_DNS_HOSTS`.
pub fn derive_sni_hosts(registry: &ProviderRegistry, store: &PiStore) -> Vec<SniHostSpec> {
    derive_sni_hosts_with_extra(registry, store, &[])
}

pub fn derive_sni_hosts_with_extra(
    registry: &ProviderRegistry,
    store: &PiStore,
    extra_hosts: &[String],
) -> Vec<SniHostSpec> {
    let candidates = crate::watch::candidates(registry, store, |_| None);
    let mut by_host: BTreeMap<String, SniHostSpec> = BTreeMap::new();
    for cand in candidates {
        for raw_host in cand.hosts {
            let host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() || is_local_host(&host) {
                continue;
            }
            if EXCLUDED_SPLIT_DNS_HOSTS
                .iter()
                .any(|ex| host == *ex || host.ends_with(&format!(".{ex}")))
            {
                continue;
            }
            by_host.entry(host.clone()).or_insert_with(|| SniHostSpec {
                runtime_provider: canonical_runtime_provider(&cand.provider, &host),
                cluster_name: format!("sni_{}", sanitize_ident(&host)),
                host,
            });
        }
    }
    for raw_host in extra_hosts {
        let host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || is_local_host(&host) {
            continue;
        }
        by_host.entry(host.clone()).or_insert_with(|| SniHostSpec {
            runtime_provider: sanitize_ident(&host),
            cluster_name: format!("sni_{}", sanitize_ident(&host)),
            host,
        });
    }
    by_host.into_values().collect()
}

/// Compute desired Envoy runtime key percentages (`tap.<provider>` -> `0` or `100`)
/// from `WatchState` at `now`.
pub fn desired_runtime_keys(
    specs: &[SniHostSpec],
    state: &WatchState,
    now: DateTime<Utc>,
) -> BTreeMap<String, u32> {
    let active = state.is_active(now);
    let mut out = BTreeMap::new();
    for spec in specs {
        let key = format!("tap.{}", spec.runtime_provider);
        let entry = out.entry(key).or_insert(0u32);
        if active && state.covers(&spec.host, now) {
            *entry = 100;
        }
    }
    out
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts
        .open(&tmp)
        .with_context(|| format!("opening {}", tmp.display()))?;
    file.write_all(bytes)?;
    file.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(mode));
    }
    drop(file);
    std::fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

/// Write one single-SAN `[leaf, ca]` certificate bundle + private key per host
/// under `certs_dir` so browsers never HTTP/2-coalesce connections across hosts.
pub fn ensure_host_certs(
    authority: &TlsAuthority,
    certs_dir: &Path,
    specs: &[SniHostSpec],
) -> Result<()> {
    std::fs::create_dir_all(certs_dir)
        .with_context(|| format!("creating {}", certs_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(certs_dir, std::fs::Permissions::from_mode(0o700));
    }
    let ca_marker = certs_dir.join(".ca-sha256");
    let ca_hash = {
        use sha2::{Digest, Sha256};
        // Bump LEAF_PROFILE when leaf contents change so cached certs are reissued.
        const LEAF_PROFILE: &str = "leaf-v2-aki";
        format!(
            "{:x} {LEAF_PROFILE}",
            Sha256::digest(authority.cert_pem().as_bytes())
        )
    };
    let same_ca = std::fs::read_to_string(&ca_marker)
        .ok()
        .is_some_and(|s| s.trim() == ca_hash);

    for spec in specs {
        let crt_path = certs_dir.join(format!("{}.crt", spec.cluster_name));
        let key_path = certs_dir.join(format!("{}.key", spec.cluster_name));
        if same_ca && crt_path.is_file() && key_path.is_file() {
            continue;
        }
        let (bundle_pem, key_pem) = authority.generate_leaf_pem_bundle(&spec.host)?;
        write_atomic(&crt_path, bundle_pem.as_bytes(), 0o644)?;
        write_atomic(&key_path, key_pem.as_bytes(), 0o600)?;
    }
    write_atomic(&ca_marker, format!("{ca_hash}\n").as_bytes(), 0o600)?;
    Ok(())
}

/// Render `dnsmasq` Split-DNS configuration resolving every `SniHostSpec` to
/// `target_ipv4` with `local=/<host>/` so `AAAA` returns immediate `NODATA`
/// (preventing IPv6 bypass) and never forwards intercepted domains upstream.
pub fn render_dnsmasq_conf(
    specs: &[SniHostSpec],
    target_ipv4: &str,
    listen_addrs: &[String],
) -> String {
    let mut out = String::from(
        "# Generated by `snoop envoy enable` — Split-DNS for Envoy :443 SNI tap.\n\
         port=53\n\
         no-resolv\n\
         no-hosts\n\
         bogus-priv\n\
         bind-dynamic\n\
         except-interface=eth0\n",
    );
    for addr in listen_addrs {
        out.push_str(&format!("listen-address={addr}\n"));
    }
    out.push('\n');
    for spec in specs {
        out.push_str(&format!("local=/{}/\n", spec.host));
        out.push_str(&format!("address=/{}/{target_ipv4}\n", spec.host));
    }
    out
}

/// Render Envoy 1.40 configuration with `:20128` front door and `:443`
/// (`sni_listener_port`) SNI TLS listener, per-provider `tap.<provider>` runtime
/// keys, `OPTIONS` CORS preflight bypass, and `1.1.1.1`/`8.8.8.8` c-ares upstream DNS.
pub fn render_envoy_config(opts: &EnvoySniConfigOptions, specs: &[SniHostSpec]) -> String {
    let (admin_host, admin_port) = opts
        .admin_addr
        .rsplit_once(':')
        .and_then(|(h, p)| p.parse::<u16>().ok().map(|port| (h, port)))
        .unwrap_or(("127.0.0.1", 9901));

    let mut runtime_keys: BTreeSet<String> = BTreeSet::new();
    for spec in specs {
        runtime_keys.insert(format!("tap.{}", spec.runtime_provider));
    }

    let mut out = String::new();
    out.push_str(
        "# Generated by `snoop envoy enable` — Envoy 1.40 front door + :443 SNI TLS listener.\n",
    );
    out.push_str("node:\n  id: snoop-local\n  cluster: snoop-envoy\n\n");
    out.push_str(&format!(
        "admin:\n  address:\n    socket_address: {{ address: {admin_host}, port_value: {admin_port} }}\n\n"
    ));

    out.push_str("layered_runtime:\n  layers:\n    - name: static\n      static_layer:\n        tap_enabled: 0\n");
    for key in &runtime_keys {
        out.push_str(&format!("        \"{key}\": 0\n"));
    }
    out.push_str("    - name: admin\n      admin_layer: {}\n\n");

    let access_log_path = opts.access_log_path.display();
    let tap_prefix = &opts.tap_prefix;
    let additional_front = match &opts.tailscale_ipv4 {
        Some(ip) => format!(
            "      additional_addresses:\n        - address:\n            socket_address: {{ address: {ip}, port_value: {} }}\n      freebind: true\n",
            opts.front_port
        ),
        None => String::new(),
    };
    let ca_download_route = match &opts.snoop_ca_cert_path {
        Some(p) => format!(
            "                        - match: {{ path: \"/__snoop/ca.crt\" }}\n                          direct_response:\n                            status: 200\n                            body: {{ filename: \"{}\" }}\n                          response_headers_to_add:\n                            - header: {{ key: \"content-type\", value: \"application/x-x509-ca-cert\" }}\n",
            p.display()
        ),
        None => String::new(),
    };

    out.push_str(&format!(
        "static_resources:\n\
         \x20 listeners:\n\
         \x20   - name: front_door\n\
         \x20     address:\n\
         \x20       socket_address: {{ address: 127.0.0.1, port_value: {front_port} }}\n\
         {additional_front}\
         \x20     per_connection_buffer_limit_bytes: 16777216\n\
         \x20     filter_chains:\n\
         \x20       - name: front_loopback\n\
         \x20         filter_chain_match:\n\
         \x20           source_prefix_ranges:\n\
         \x20             - {{ address_prefix: 127.0.0.0, prefix_len: 8 }}\n\
         \x20         filters:\n\
         \x20           - name: envoy.filters.network.http_connection_manager\n\
         \x20             typed_config:\n\
         \x20               \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n\
         \x20               stat_prefix: front_loopback\n\
         \x20               upgrade_configs: [{{ upgrade_type: websocket }}]\n\
         \x20               server_header_transformation: PASS_THROUGH\n\
         \x20               generate_request_id: true\n\
         \x20               preserve_external_request_id: true\n\
         \x20               access_log: &access_log\n\
         \x20                 - name: envoy.access_loggers.file\n\
         \x20                   typed_config:\n\
         \x20                     \"@type\": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog\n\
         \x20                     path: {access_log_path}\n\
         \x20                     log_format:\n\
         \x20                       formatters:\n\
         \x20                         - name: envoy.formatter.req_without_query\n\
         \x20                           typed_config:\n\
         \x20                             \"@type\": type.googleapis.com/envoy.extensions.formatter.req_without_query.v3.ReqWithoutQuery\n\
         \x20                       json_format:\n\
         \x20                         start: \"%START_TIME%\"\n\
         \x20                         listener_port: \"%DOWNSTREAM_LOCAL_PORT%\"\n\
         \x20                         peer: \"%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%\"\n\
         \x20                         sni: \"%REQUESTED_SERVER_NAME%\"\n\
         \x20                         authority: \"%REQ(:AUTHORITY)%\"\n\
         \x20                         protocol: \"%PROTOCOL%\"\n\
         \x20                         method: \"%REQ(:METHOD)%\"\n\
         \x20                         path: \"%REQ_WITHOUT_QUERY(:PATH)%\"\n\
         \x20                         status: \"%RESPONSE_CODE%\"\n\
         \x20                         flags: \"%RESPONSE_FLAGS%\"\n\
         \x20                         duration_ms: \"%DURATION%\"\n\
         \x20                         ttfb_ms: \"%RESPONSE_DURATION%\"\n\
         \x20                         tx_ms: \"%RESPONSE_TX_DURATION%\"\n\
         \x20                         bytes_rx: \"%BYTES_RECEIVED%\"\n\
         \x20                         bytes_tx: \"%BYTES_SENT%\"\n\
         \x20                         upstream: \"%UPSTREAM_CLUSTER%\"\n\
         \x20                         request_id: \"%REQ(X-REQUEST-ID)%\"\n\
         \x20               http_filters:\n\
         \x20                 - &front_tap_filter\n\
         \x20                   name: envoy.filters.http.tap\n\
         \x20                   typed_config:\n\
         \x20                     \"@type\": type.googleapis.com/envoy.extensions.filters.http.tap.v3.Tap\n\
         \x20                     common_config:\n\
         \x20                       static_config:\n\
         \x20                         tap_enabled:\n\
         \x20                           default_value: {{ numerator: 0, denominator: HUNDRED }}\n\
         \x20                           runtime_key: tap_enabled\n\
         \x20                         match:\n\
         \x20                           or_match:\n\
         \x20                             rules:\n\
         \x20                               - http_request_headers_match:\n\
         \x20                                   headers:\n\
         \x20                                     - {{ name: \":path\", string_match: {{ prefix: \"/direct/\" }} }}\n\
         \x20                               - http_request_headers_match:\n\
         \x20                                   headers:\n\
         \x20                                     - {{ name: \":path\", string_match: {{ prefix: \"/__snoop/\" }} }}\n\
         \x20                         output_config: &tap_output\n\
         \x20                           streaming: true\n\
         \x20                           max_buffered_rx_bytes: 16777216\n\
         \x20                           max_buffered_tx_bytes: 16777216\n\
         \x20                           sinks:\n\
         \x20                             - format: JSON_BODY_AS_BYTES\n\
         \x20                               file_per_tap:\n\
         \x20                                 path_prefix: {tap_prefix}\n\
         \x20                 - &router_filter\n\
         \x20                   name: envoy.filters.http.router\n\
         \x20                   typed_config:\n\
         \x20                     \"@type\": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router\n\
         \x20                     suppress_envoy_headers: true\n\
         \x20               route_config: &front_routes\n\
         \x20                 name: front\n\
         \x20                 request_headers_to_remove: [\"x-snoop-channel\", \"x-snoop-probe-id\"]\n\
         \x20                 virtual_hosts:\n\
         \x20                   - name: front\n\
         \x20                     domains: [\"*\"]\n\
         \x20                     routes:\n\
         \x20                       - match: {{ path: \"/__snoop/tap-canary\" }}\n\
         \x20                         direct_response: {{ status: 200, body: {{ inline_string: \"tap-canary\\n\" }} }}\n\
         {ca_download_route}\
         \x20                       - match: {{ prefix: \"/\" }}\n\
         \x20                         direct_response: {{ status: 404, body: {{ inline_string: \"not found\\n\" }} }}\n",
        front_port = opts.front_port
    ));

    if opts.tailscale_ipv4.is_some() {
        out.push_str(
            "        - name: front_lan\n\
             \x20         filter_chain_match:\n\
             \x20           source_prefix_ranges:\n\
             \x20             - { address_prefix: 100.64.0.0, prefix_len: 10 }\n\
             \x20         filters:\n\
             \x20           - name: envoy.filters.network.http_connection_manager\n\
             \x20             typed_config:\n\
             \x20               \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n\
             \x20               stat_prefix: front_lan\n\
             \x20               upgrade_configs: [{ upgrade_type: websocket }]\n\
             \x20               server_header_transformation: PASS_THROUGH\n\
             \x20               generate_request_id: true\n\
             \x20               preserve_external_request_id: true\n\
             \x20               access_log: *access_log\n\
             \x20               http_filters: [*front_tap_filter, *router_filter]\n\
             \x20               route_config: *front_routes\n",
        );
    }
    out.push('\n');

    // :443 SNI TLS listener (bound to 127.0.0.1:sni_listener_port; reached via loopback redirect + Tailscale VIP).
    out.push_str(&format!(
        "    - name: sni_tls\n\
         \x20     address:\n\
         \x20       socket_address: {{ address: 127.0.0.1, port_value: {} }}\n\
         \x20     per_connection_buffer_limit_bytes: 16777216\n\
         \x20     listener_filters:\n\
         \x20       - name: envoy.filters.listener.tls_inspector\n\
         \x20         typed_config:\n\
         \x20           \"@type\": type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector\n\
         \x20     filter_chains:\n",
        opts.sni_listener_port
    ));

    if let Some(extra) = &opts.extra_https_host {
        let crt = extra.cert_path.display();
        let key = extra.key_path.display();
        out.push_str(&format!(
            "        - name: passthrough_ts_https\n\
             \x20         filter_chain_match:\n\
             \x20           server_names: [\"{host}\"]\n\
             \x20         transport_socket:\n\
             \x20           name: envoy.transport_sockets.tls\n\
             \x20           typed_config:\n\
             \x20             \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n\
             \x20             common_tls_context:\n\
             \x20               alpn_protocols: [\"h2\", \"http/1.1\"]\n\
             \x20               tls_certificates:\n\
             \x20                 - certificate_chain: {{ filename: \"{crt}\" }}\n\
             \x20                   private_key: {{ filename: \"{key}\" }}\n\
             \x20         filters:\n\
             \x20           - name: envoy.filters.network.http_connection_manager\n\
             \x20             typed_config:\n\
             \x20               \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n\
             \x20               stat_prefix: passthrough_ts_https\n\
             \x20               codec_type: AUTO\n\
             \x20               upgrade_configs: [{{ upgrade_type: websocket }}]\n\
             \x20               http_filters:\n\
             \x20                 - *router_filter\n\
             \x20               route_config:\n\
             \x20                 name: passthrough_ts_routes\n\
             \x20                 virtual_hosts:\n\
             \x20                   - name: passthrough_ts_vh\n\
             \x20                     domains: [\"*\"]\n\
             \x20                     routes:\n",
            host = extra.server_name
        ));
        for (idx, (prefix, _port)) in extra.routes.iter().enumerate() {
            out.push_str(&format!(
                "                      - match: {{ prefix: \"{prefix}\" }}\n\
                 \x20                       route: {{ cluster: local_ts_backend_{idx}, timeout: 0s, idle_timeout: 1800s }}\n"
            ));
        }
    }

    for (idx, spec) in specs.iter().enumerate() {
        let crt = opts
            .certs_dir
            .join(format!("{}.crt", spec.cluster_name))
            .display()
            .to_string();
        let key = opts
            .certs_dir
            .join(format!("{}.key", spec.cluster_name))
            .display()
            .to_string();
        // In observability mode the client can finish before the gRPC copy
        // has drained. Allow the receiver's two-second shutdown grace here too.
        let ext_proc_filter = if idx == 0 {
            "                  - &sni_ext_proc_filter\n\
             \x20                   name: envoy.filters.http.ext_proc\n\
             \x20                   typed_config:\n\
             \x20                     \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor\n\
             \x20                     observability_mode: true\n\
             \x20                     failure_mode_allow: true\n\
             \x20                     deferred_close_timeout: 2s\n\
             \x20                     processing_mode:\n\
             \x20                       request_header_mode: SEND\n\
             \x20                       response_header_mode: SEND\n\
             \x20                       request_body_mode: STREAMED\n\
             \x20                       response_body_mode: STREAMED\n\
             \x20                       request_trailer_mode: SEND\n\
             \x20                       response_trailer_mode: SEND\n\
             \x20                     grpc_service:\n\
             \x20                       envoy_grpc:\n\
             \x20                         cluster_name: snoop_ext_proc\n"
        } else {
            "                  - *sni_ext_proc_filter\n"
        };
        out.push_str(&format!(
            "        - name: {cluster}\n\
             \x20         filter_chain_match:\n\
             \x20           server_names: [\"{host}\"]\n\
             \x20         transport_socket:\n\
             \x20           name: envoy.transport_sockets.tls\n\
             \x20           typed_config:\n\
             \x20             \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n\
             \x20             common_tls_context:\n\
             \x20               alpn_protocols: [\"h2\", \"http/1.1\"]\n\
             \x20               tls_certificates:\n\
             \x20                 - certificate_chain: {{ filename: \"{crt}\" }}\n\
             \x20                   private_key: {{ filename: \"{key}\" }}\n\
             \x20         filters:\n\
             \x20           - name: envoy.filters.network.http_connection_manager\n\
             \x20             typed_config:\n\
             \x20               \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n\
             \x20               stat_prefix: {cluster}\n\
             \x20               codec_type: AUTO\n\
             \x20               stream_idle_timeout: 1800s\n\
             \x20               request_timeout: 0s\n\
             \x20               upgrade_configs: [{{ upgrade_type: websocket }}]\n\
             \x20               server_header_transformation: PASS_THROUGH\n\
             \x20               generate_request_id: true\n\
             \x20               preserve_external_request_id: true\n\
             \x20               access_log: *access_log\n\
             \x20               http_filters:\n\
             {ext_proc_filter}\
             \x20                 - *router_filter\n\
             \x20               route_config:\n\
             \x20                 name: {cluster}_routes\n\
             \x20                 request_headers_to_remove: [\"x-snoop-channel\", \"x-snoop-probe-id\", \"sec-websocket-extensions\"]\n\
             \x20                 virtual_hosts:\n\
             \x20                   - name: {cluster}_vh\n\
             \x20                     domains: [\"*\"]\n\
             \x20                     routes:\n\
             \x20                       - match: {{ path: \"/__snoop/tap-canary\" }}\n\
             \x20                         direct_response: {{ status: 200, body: {{ inline_string: \"tap-canary\\n\" }} }}\n\
             \x20                       - match: {{ prefix: \"/\" }}\n\
             \x20                         route:\n\
             \x20                           cluster: {cluster}\n\
             \x20                           auto_host_rewrite: false\n\
             \x20                           timeout: 0s\n\
             \x20                           idle_timeout: 1800s\n",
            cluster = spec.cluster_name,
            host = spec.host,
        ));
    }

    let ext_proc_sock = opts.ext_proc_socket_path.display();
    out.push_str(&format!(
        "\n  clusters:\n\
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
         \x20                   pipe:\n\
         \x20                     path: \"{ext_proc_sock}\"\n"
    ));
    if let Some(extra) = &opts.extra_https_host {
        for (idx, (_prefix, port)) in extra.routes.iter().enumerate() {
            out.push_str(&format!(
                "    - name: local_ts_backend_{idx}\n\
                 \x20     type: STATIC\n\
                 \x20     connect_timeout: 5s\n\
                 \x20     load_assignment:\n\
                 \x20       cluster_name: local_ts_backend_{idx}\n\
                 \x20       endpoints:\n\
                 \x20         - lb_endpoints:\n\
                 \x20             - endpoint:\n\
                 \x20                 address:\n\
                 \x20                   socket_address: {{ address: 127.0.0.1, port_value: {port} }}\n"
            ));
        }
    }
    let resolvers_yaml: String = opts
        .upstream_dns_resolvers
        .iter()
        .map(|ip| format!("            - socket_address: {{ address: {ip}, port_value: 53 }}\n"))
        .collect();
    let ca_cert = opts.ca_cert_path.display();

    for (idx, spec) in specs.iter().enumerate() {
        let dns_anchor = if idx == 0 {
            format!(
                "      typed_dns_resolver_config: &public_cares_dns\n\
                 \x20       name: envoy.network.dns_resolver.cares\n\
                 \x20       typed_config:\n\
                 \x20         \"@type\": type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig\n\
                 \x20         resolvers:\n\
                 {resolvers_yaml}\
                 \x20         use_resolvers_as_fallback: false\n"
            )
        } else {
            "      typed_dns_resolver_config: *public_cares_dns\n".to_string()
        };

        out.push_str(&format!(
            "    - name: {cluster}\n\
             \x20     type: LOGICAL_DNS\n\
             \x20     dns_lookup_family: V4_PREFERRED\n\
             \x20     connect_timeout: 10s\n\
             {dns_anchor}\
             \x20     upstream_connection_options:\n\
             \x20       tcp_keepalive: {{ keepalive_time: 30, keepalive_interval: 10, keepalive_probes: 3 }}\n\
             \x20     typed_extension_protocol_options:\n\
             \x20       envoy.extensions.upstreams.http.v3.HttpProtocolOptions:\n\
             \x20         \"@type\": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions\n\
             \x20         common_http_protocol_options:\n\
             \x20           idle_timeout: 60s\n\
             \x20         auto_config:\n\
             \x20           http_protocol_options: {{}}\n\
             \x20           http2_protocol_options: {{}}\n\
             \x20     load_assignment:\n\
             \x20       cluster_name: {cluster}\n\
             \x20       endpoints:\n\
             \x20         - lb_endpoints:\n\
             \x20             - endpoint:\n\
             \x20                 address:\n\
             \x20                   socket_address: {{ address: {host}, port_value: 443 }}\n\
             \x20     transport_socket:\n\
             \x20       name: envoy.transport_sockets.tls\n\
             \x20       typed_config:\n\
             \x20         \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext\n\
             \x20         sni: {host}\n\
             \x20         common_tls_context:\n\
             \x20           alpn_protocols: [\"h2\", \"http/1.1\"]\n\
             \x20           validation_context:\n\
             \x20             trusted_ca: {{ filename: \"{ca_cert}\" }}\n\
             \x20             match_typed_subject_alt_names:\n\
             \x20               - {{ san_type: DNS, matcher: {{ exact: \"{host}\" }} }}\n",
            cluster = spec.cluster_name,
            host = spec.host,
        ));
    }

    out
}

/// Fast check whether Envoy's loopback admin API is reachable.
pub fn envoy_admin_reachable(admin: &str) -> bool {
    let Ok(addr) = admin.parse::<SocketAddr>() else {
        return false;
    };
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(250))
    else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));
    if stream
        .write_all(
            format!("GET /ready HTTP/1.1\r\nHost: {admin}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 64];
    std::io::Read::read(&mut stream, &mut buf)
        .map(|n| String::from_utf8_lossy(&buf[..n]).contains(" 200 "))
        .unwrap_or(false)
}

/// Read current `tap.*` runtime values from Envoy `/runtime`.
pub fn read_envoy_runtime_keys(
    admin: &str,
    specs: &[SniHostSpec],
) -> Result<BTreeMap<String, String>> {
    let (status, body) = http_request(admin, "GET", "/runtime")?;
    if status != 200 {
        bail!("GET /runtime -> {status}");
    }
    let doc: serde_json::Value = serde_json::from_str(&body)?;
    let mut out = BTreeMap::new();
    for spec in specs {
        let key = format!("tap.{}", spec.runtime_provider);
        if out.contains_key(&key) {
            continue;
        }
        let val = find_runtime_value(&doc, &key).unwrap_or_else(|| "0".to_string());
        out.insert(key, val);
    }
    Ok(out)
}

/// Apply desired `tap.<provider>` runtime values to Envoy `/runtime_modify`.
pub fn apply_runtime_keys(admin: &str, desired: &BTreeMap<String, u32>) -> Result<()> {
    if desired.is_empty() {
        return Ok(());
    }
    let query: Vec<String> = desired.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let path = format!("/runtime_modify?{}", query.join("&"));
    let (status, _) = http_request(admin, "POST", &path)?;
    if status != 200 {
        bail!("POST {path} -> {status}");
    }
    Ok(())
}

/// Default Envoy hub state directory (`~/.local/state/envoy-llm-hub`).
pub fn default_hub_state_dir() -> PathBuf {
    dirs::state_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".local/state")))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("envoy-llm-hub")
}

/// Ensure `~/.local/state/envoy-llm-hub/tap/sessions/watch` exists (`0700`) and
/// `tap/current` points to it whenever no explicit `snoop envoy tap` session owns `current`.
pub fn ensure_watch_tap_session_dir(hub_state_dir: &Path) -> Result<PathBuf> {
    let tap_root = hub_state_dir.join("tap");
    let sessions = tap_root.join("sessions");
    let watch_dir = sessions.join("watch");
    std::fs::create_dir_all(&watch_dir)
        .with_context(|| format!("creating {}", watch_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o700));
    }
    let current = tap_root.join("current");
    let manual_tap_active = std::fs::read_link(&current)
        .ok()
        .and_then(|p| p.to_str().map(str::to_string))
        .is_some_and(|target| target.starts_with("sessions/tap-"));
    if !manual_tap_active {
        let current_ok = std::fs::read_link(&current)
            .ok()
            .and_then(|p| p.to_str().map(str::to_string))
            .is_some_and(|target| target == "sessions/watch");
        if !current_ok {
            let tmp = tap_root.join(format!("current.tmp.{}", std::process::id()));
            let _ = std::fs::remove_file(&tmp);
            #[cfg(unix)]
            std::os::unix::fs::symlink("sessions/watch", &tmp)?;
            std::fs::rename(&tmp, &current)?;
        }
    }
    Ok(watch_dir)
}

/// Synchronize Envoy with `state`. With `ext_proc`, selectivity happens
/// dynamically inside `snoop_ext_proc` via `WatchFilter` (`watch.json`), and
/// any remaining legacy `tap.*` keys are also updated best-effort.
pub fn sync_envoy_watch(admin: &str, hub_state_dir: &Path, state: &WatchState) -> Result<bool> {
    if !envoy_admin_reachable(admin) {
        return Ok(false);
    }
    let _ = ensure_watch_tap_session_dir(hub_state_dir)?;
    let store = PiStore::load_default();
    let registry = ProviderRegistry::load_manifests_default();
    let specs = derive_sni_hosts(&registry, &store);
    let desired = desired_runtime_keys(&specs, state, Utc::now());
    let _ = apply_runtime_keys(admin, &desired);
    Ok(true)
}

/// Background loop inside `snoop watch serve`: keeps Envoy `tap.<provider>` keys
/// reconciled across `watch.json` edits, window expiry, and Envoy restarts, and
/// live-imports closed tap files into `<watch_log_dir>/443/<channel>/capture_*.jsonl`.
pub async fn serve_envoy_watch_loop(
    admin: String,
    hub_state_dir: PathBuf,
    watch_file: PathBuf,
    watch_log_dir: String,
) {
    let allocations = std::sync::Arc::new(std::sync::Mutex::new(
        crate::proxy::ChannelAllocations::default(),
    ));
    let router = std::sync::Arc::new(crate::proxy::ChannelRouter::new(watch_log_dir.clone()));
    let sink = crate::capture_sink::CaptureSink::new(
        crate::capture_spec::CaptureSpec::full(),
        LOGICAL_HTTPS_PORT,
        watch_log_dir,
        allocations,
        router,
    );
    let registry = ProviderRegistry::load_manifests_default();
    let extractor = crate::shape_extractor::ShapeExtractor::with_registry(&registry);
    let access_log_path = hub_state_dir.join("access.jsonl");

    // Open non-blocking inotify on `tap/sessions/watch` so closed tap files import immediately.
    let mut watch_dir = ensure_watch_tap_session_dir(&hub_state_dir)
        .unwrap_or_else(|_| hub_state_dir.join("tap/sessions/watch"));
    #[cfg(target_os = "linux")]
    let inotify_fd = {
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd >= 0 {
            if let Ok(cpath) = std::ffi::CString::new(watch_dir.to_string_lossy().to_string()) {
                unsafe {
                    libc::inotify_add_watch(
                        fd,
                        cpath.as_ptr(),
                        libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO,
                    );
                }
            }
            Some(fd)
        } else {
            None
        }
    };

    let mut closed_queue: BTreeSet<String> = BTreeSet::new();
    // Sweep any left-over closed files from a prior daemon restart once at boot.
    if let Ok(entries) = std::fs::read_dir(&watch_dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".json") {
                closed_queue.insert(name);
            }
        }
    }

    let mut last_reconcile = Instant::now() - Duration::from_secs(60);
    loop {
        if last_reconcile.elapsed() >= Duration::from_secs(2) {
            if let Ok(dir) = ensure_watch_tap_session_dir(&hub_state_dir) {
                watch_dir = dir;
            }
            let state = crate::watch::load(&watch_file).unwrap_or_default();
            let _ = sync_envoy_watch(&admin, &hub_state_dir, &state);
            last_reconcile = Instant::now();
        }

        #[cfg(target_os = "linux")]
        if let Some(fd) = inotify_fd {
            let mut buf = [0u8; 8192];
            loop {
                let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n <= 0 {
                    break;
                }
                let total = n as usize;
                let mut off = 0usize;
                while off + 16 <= total {
                    let len =
                        u32::from_ne_bytes(buf[off + 12..off + 16].try_into().unwrap()) as usize;
                    if len > 0 && off + 16 + len <= total {
                        let raw = &buf[off + 16..off + 16 + len];
                        let name =
                            String::from_utf8_lossy(raw.split(|b| *b == 0).next().unwrap_or(&[]))
                                .to_string();
                        if name.ends_with(".json") {
                            closed_queue.insert(name);
                        }
                    }
                    off += 16 + len;
                }
            }
        }

        if !closed_queue.is_empty() {
            let batch: Vec<String> = closed_queue.iter().cloned().collect();
            for name in batch {
                let path = watch_dir.join(&name);
                let Ok(bytes) = std::fs::read(&path) else {
                    closed_queue.remove(&name);
                    continue;
                };
                // Skip internal canary probes from watch capture logs.
                if bytes
                    .windows(b"/__snoop/tap-canary".len())
                    .any(|w| w == b"/__snoop/tap-canary")
                {
                    let _ = std::fs::remove_file(&path);
                    closed_queue.remove(&name);
                    continue;
                }
                let req_id = trace_request_id(&bytes);
                let mut access = parse_access_log(&access_log_path);
                if let Some(ref id) = req_id {
                    if !access.contains_key(id) {
                        // Envoy's default file-flush interval is 1000ms; wait up to 1800ms for the terminal row.
                        let wait_until = Instant::now() + Duration::from_millis(1800);
                        while Instant::now() < wait_until && !access.contains_key(id) {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            access = parse_access_log(&access_log_path);
                        }
                    }
                }
                match import_trace_bytes(
                    &sink,
                    &extractor,
                    &bytes,
                    true,
                    &access,
                    &name,
                    "default",
                    Some(LOGICAL_HTTPS_PORT),
                ) {
                    Ok(_) => {
                        let _ = std::fs::remove_file(&path);
                        closed_queue.remove(&name);
                    }
                    Err(e) => {
                        eprintln!("[snoop watch] failed importing {name}: {e:#}");
                        closed_queue.remove(&name);
                    }
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}
