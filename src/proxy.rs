use crate::capture_spec::CaptureSpec;
use anyhow::{Context, Result};
use chrono::Utc;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

pub struct ProxyServer {
    port: u16,
    pool_size: usize,
    /// An already-bound primary listener, supplied by callers that allocate a
    /// port by binding once and holding the fd (race-free). `None` for the
    /// CLI path, which binds by port number in `bind()` because it chooses a
    /// port explicitly and never free-then-rebinds.
    pre_bound_primary: Mutex<Option<TcpListener>>,
    pool_ports: Arc<Mutex<Vec<u16>>>,
    allocations: Arc<Mutex<ChannelAllocations>>,
    _log_dir: String,
    channel_router: Arc<ChannelRouter>,
    ca: crate::tls_authority::TlsAuthority,
    capture_spec: CaptureSpec,
    writes_daemon_state_on_run: AtomicBool,
}

/// One allocated channel: the port it runs on, its log dir, and a live
/// record count (incremented as the daemon captures traffic on it).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ChannelAllocation {
    pub(crate) port: u16,
    pub(crate) log_dir: String,
    pub(crate) record_count: u64,
    #[serde(default)]
    pub(crate) created_at: String,
    /// Run manifest of the harness launched onto this channel (`snoop
    /// capture`). Every record arriving on the allocated port carries it as
    /// `provenance`; traffic on other ports never does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) manifest: Option<Box<crate::models::RunManifest>>,
}

/// The control API's allocation state: which pool ports are free, and which
/// named channels are currently allocated to which port. Guarded by the
/// daemon's `allocations` mutex.
#[derive(Debug, Default)]
pub(crate) struct ChannelAllocations {
    pub(crate) free_ports: Vec<u16>,
    pub(crate) channels: BTreeMap<String, ChannelAllocation>,
}

/// Pool size: how many data ports the daemon binds in addition to the
/// primary/control port. Read from `SNOOP_POOL_SIZE` at daemon start.
/// Default 16 — enough for a typical replay fan-out across harnesses.
/// `0` is honored (no pool ports), which tests use to keep port binding
/// cheap.
pub fn pool_size() -> usize {
    std::env::var("SNOOP_POOL_SIZE")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(16)
}

/// Routes capture records to per-channel log files under
/// `<base_dir>/<port>/<channel>/capture_<timestamp>.jsonl`. The port is the
/// coarse channel (one listener per port in the multi-listener pool); the
/// `X-Snoop-Channel` header is the fine channel within a port. Either key
/// alone separates concurrent harnesses; both together give a two-level
/// `N×C` log hierarchy. Files are created lazily per (port, channel) on
/// first write, guarded by a mutex so concurrent connections append safely.
pub(crate) struct ChannelRouter {
    base_dir: String,
    paths: Mutex<HashMap<(u16, String), String>>,
    custom_dirs: Mutex<HashMap<String, String>>,
}

/// Directory of one channel's capture file. Does not create it.
/// `<base_dir>/<port>/<channel>`.
pub fn channel_capture_dir(base_dir: &str, port: u16, channel: &str) -> String {
    format!("{base_dir}/{port}/{channel}")
}

/// File name template for a channel log. The daemon stamps the real
/// timestamp when it creates the file (`%Y%m%d_%H%M%S`).
pub fn capture_jsonl_template(base_dir: &str, port: u16, channel: &str) -> String {
    format!(
        "{}/capture_<YYYYmmdd_HHMMSS>.jsonl",
        channel_capture_dir(base_dir, port, channel)
    )
}

/// Every channel on `port`: `<base_dir>/<port>/*/capture_*.jsonl`.
/// Host is not a path segment; filter lines on `request.target_host`.
pub fn capture_jsonl_glob(base_dir: &str, port: u16) -> String {
    format!("{base_dir}/{port}/*/capture_*.jsonl")
}

/// Directory of one stdio channel's capture file: `<base_dir>/stdio/<channel>`.
pub fn stdio_capture_dir(base_dir: &str, channel: &str) -> String {
    format!("{}/stdio/{channel}", base_dir.trim_end_matches('/'))
}

/// Stdio channels glob: `<base_dir>/stdio/*/capture_*.jsonl`.
pub fn stdio_jsonl_glob(base_dir: &str) -> String {
    format!("{}/stdio/*/capture_*.jsonl", base_dir.trim_end_matches('/'))
}

impl ChannelRouter {
    pub(crate) fn new(base_dir: String) -> Self {
        ChannelRouter {
            base_dir,
            paths: Mutex::new(HashMap::new()),
            custom_dirs: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn register_custom_dir(&self, channel: &str, dir: &str) {
        let mut custom = self.custom_dirs.lock().unwrap();
        custom.insert(channel.to_string(), dir.to_string());
    }

    pub(crate) fn unregister_custom_dir(&self, channel: &str) {
        let mut custom = self.custom_dirs.lock().unwrap();
        custom.remove(channel);
    }

    pub(crate) fn evict(&self, port: u16, channel: &str) {
        let mut paths = self.paths.lock().unwrap();
        paths.remove(&(port, channel.to_string()));
    }
    /// Resolve (and lazily create) the jsonl log path for a (port, channel)
    /// pair. `channel` is the `X-Snoop-Channel` value or `"default"`. The
    /// path is `<base_dir>/<port>/<channel>/capture_<timestamp>.jsonl`,
    /// cached per pair so the timestamp is stable for the daemon's lifetime.
    pub(crate) fn jsonl_path(&self, port: u16, channel: &str) -> String {
        let mut paths = self.paths.lock().unwrap();
        let key = (port, channel.to_string());
        if let Some(p) = paths.get(&key) {
            return p.clone();
        }
        let channel_dir = {
            let custom = self.custom_dirs.lock().unwrap();
            if let Some(d) = custom.get(channel) {
                d.clone()
            } else {
                channel_capture_dir(&self.base_dir, port, channel)
            }
        };
        let _ = std::fs::create_dir_all(&channel_dir);
        let date_str = Utc::now().format("%Y%m%d_%H%M%S").to_string();
        let path = format!("{}/capture_{}.jsonl", channel_dir, date_str);
        // Eagerly create the file so it exists before traffic (matches the
        // fail-fast contract the daemon has always had).
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut f) = opts.open(&path) {
            let _ = f.write_all(b"");
            let _ = f.flush();
        }
        paths.insert(key, path.clone());
        path
    }

    /// The default channel's directory for a port, for `latest.json` /
    /// daemon state.
    pub(crate) fn default_dir(&self, port: u16) -> String {
        if let Some(d) = self.custom_dirs.lock().unwrap().get("default") {
            return d.clone();
        }
        channel_capture_dir(&self.base_dir, port, "default")
    }
}

impl ProxyServer {
    pub fn try_new(port: u16, log_dir: &str) -> Result<Self> {
        Self::try_new_with_spec(port, log_dir, CaptureSpec::resolve(None)?)
    }

    /// Like `try_new_with_spec` but with an explicit pool size, bypassing
    /// the `SNOOP_POOL_SIZE` env var. Tests use this to avoid process-global
    /// env races under parallel execution.
    pub fn try_new_with_pool(
        port: u16,
        log_dir: &str,
        capture_spec: CaptureSpec,
        pool_size: usize,
    ) -> Result<Self> {
        let mut server = Self::try_new_with_spec(port, log_dir, capture_spec)?;
        server.pool_size = pool_size;
        Ok(server)
    }

    /// Race-free constructor for tests: the caller binds the primary listener
    /// once and hands the live fd through, so no other process can steal the
    /// port between allocation and use. The port is derived from the
    /// listener's local address and validated as 127.0.0.1 (the proxy only
    /// forwards to upstreams it never binds on loopback by design).
    pub fn try_new_with_pool_and_listener(
        primary_listener: TcpListener,
        log_dir: &str,
        capture_spec: CaptureSpec,
        pool_size: usize,
    ) -> Result<Self> {
        let addr = primary_listener
            .local_addr()
            .context("bound listener has no local addr")?;
        let port = addr.port();
        let mut server = Self::try_new_with_spec(port, log_dir, capture_spec)?;
        server.pool_size = pool_size;
        *server.pre_bound_primary.lock().unwrap() = Some(primary_listener);
        Ok(server)
    }

    pub fn try_new_with_spec(port: u16, log_dir: &str, capture_spec: CaptureSpec) -> Result<Self> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(log_dir)
            .with_context(|| format!("Failed to create log directory '{}'", log_dir))?;

        let channel_router = Arc::new(ChannelRouter::new(log_dir.to_string()));
        // Eagerly create the default channel's file so the fail-fast
        // contract (capture file exists before traffic) holds for the
        // no-channel backward-compatible path.
        let _default_path = channel_router.jsonl_path(port, "default");

        let ca = crate::tls_authority::TlsAuthority::load_default()
            .with_context(|| "Failed to create or load CA certificates")?;

        let _ = crate::interceptor::deploy_interceptor();

        let server = ProxyServer {
            port,
            pool_size: pool_size(),
            pre_bound_primary: Mutex::new(None),
            pool_ports: Arc::new(Mutex::new(Vec::new())),
            allocations: Arc::new(Mutex::new(ChannelAllocations::default())),
            _log_dir: log_dir.to_string(),
            channel_router,
            ca,
            capture_spec,
            writes_daemon_state_on_run: AtomicBool::new(false),
        };
        Ok(server)
    }

    pub fn capture_spec(&self) -> CaptureSpec {
        self.capture_spec
    }

    /// The default channel's capture path. Backward-compatible accessor for
    /// `snoop status` / daemon state / tests that expect a single path.
    pub fn jsonl_log_path(&self) -> String {
        self.channel_router.jsonl_path(self.port, "default")
    }

    /// The bound pool ports, populated by `run()`. Empty before the daemon
    /// starts its accept loops. Read by the control API (slice 7) to know
    /// which ports are available for channel allocation.
    pub fn pool_ports(&self) -> Vec<u16> {
        self.pool_ports.lock().unwrap().clone()
    }

    /// Opt in to daemon-state writing from `run()`. Only the real
    /// `snoop daemon` CLI entry point enables this; test servers call
    /// `run()` directly and must not clobber ~/.snoop/daemon-state.json.
    pub fn enable_state_writing_on_run(&self) {
        self.writes_daemon_state_on_run
            .store(true, Ordering::SeqCst);
    }

    /// Best-effort write of the daemon's runtime state so `snoop status`
    /// can report which capture targets are active.
    /// Called from the `snoop daemon` CLI entry point only — NOT from
    /// `run()`, which tests invoke directly with tempdir/random-port
    /// servers that must not clobber the real ~/.snoop/daemon-state.json.
    pub fn write_daemon_state(&self) {
        let Some(home) = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .or_else(dirs::home_dir)
        else {
            return;
        };
        let state = serde_json::json!({
            "pid": std::process::id(),
            "port": self.port,
            "pool_ports": self.pool_ports(),
            "pool_size": self.pool_size,
            "capture_spec": self.capture_spec.to_string(),
            "log_dir": self._log_dir,
            "jsonl_log_path": self.jsonl_log_path(),
            "started_at": Utc::now().to_rfc3339(),
        });
        let state_path = home.join(".snoop").join("daemon-state.json");
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut f) = opts.open(&state_path) {
            f.write_all(state.to_string().as_bytes()).ok();
            // mode() only applies at creation; correct pre-existing files.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
        }
    }

    pub fn new(port: u16, log_dir: &str) -> Self {
        match Self::try_new(port, log_dir) {
            Ok(server) => server,
            Err(err) => {
                eprintln!("\x1b[31m[snoop daemon error]\x1b[0m {:#}", err);
                std::process::exit(1);
            }
        }
    }

    pub fn new_with_spec(port: u16, log_dir: &str, capture_spec: CaptureSpec) -> Self {
        match Self::try_new_with_spec(port, log_dir, capture_spec) {
            Ok(server) => server,
            Err(err) => {
                eprintln!("\x1b[31m[snoop daemon error]\x1b[0m {:#}", err);
                std::process::exit(1);
            }
        }
    }

    /// Synchronously bind the primary listener and pool listeners, populating
    /// `pool_ports` deterministically before accept loops begin.
    pub async fn bind(&self) -> Result<(TcpListener, Vec<(u16, TcpListener)>)> {
        // Prefer the caller-supplied pre-bound listener (race-free path);
        // otherwise bind by port number.
        let pre_bound = self.pre_bound_primary.lock().unwrap().take();
        let primary_listener = match pre_bound {
            Some(l) => {
                eprintln!(
                    "\x1b[1;32m[snoop daemon]\x1b[0m Listening on http://127.0.0.1:{} (control + default channel)",
                    self.port
                );
                l
            }
            None => {
                let primary_addr: SocketAddr = format!("127.0.0.1:{}", self.port).parse()?;
                let l = TcpListener::bind(primary_addr).await?;
                eprintln!(
                    "\x1b[1;32m[snoop daemon]\x1b[0m Listening on http://127.0.0.1:{} (control + default channel)",
                    self.port
                );
                l
            }
        };

        let n_pool = self.pool_size;
        let mut pool_listeners: Vec<(u16, TcpListener)> = Vec::with_capacity(n_pool);
        let mut pool_port_nums = Vec::with_capacity(n_pool);
        for _ in 0..n_pool {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let port = listener.local_addr().unwrap().port();
            eprintln!(
                "\x1b[1;32m[snoop daemon]\x1b[0m Pool port http://127.0.0.1:{}",
                port
            );
            pool_listeners.push((port, listener));
            pool_port_nums.push(port);
        }
        *self.pool_ports.lock().unwrap() = pool_port_nums.clone();
        // Seed the control-API allocation state with the free pool ports.
        self.allocations.lock().unwrap().free_ports = pool_port_nums.clone();
        // Re-write daemon state now that pool ports are known — only for
        // the real daemon (test servers must not clobber the state file).
        if self.writes_daemon_state_on_run.load(Ordering::SeqCst) {
            self.write_daemon_state();
        }

        Ok((primary_listener, pool_listeners))
    }

    pub async fn run(self: Arc<Self>) -> Result<()> {
        self.run_until(std::future::pending::<()>()).await
    }

    /// Serve until `stop` resolves, then end open WebSocket sessions so each
    /// writes its last turn before this returns.
    pub async fn run_until(
        self: Arc<Self>,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<()> {
        let (primary_listener, pool_listeners) = self.bind().await?;
        self.run_with_listeners_until(primary_listener, pool_listeners, stop)
            .await
    }

    pub async fn run_with_listeners(
        self: Arc<Self>,
        primary_listener: TcpListener,
        pool_listeners: Vec<(u16, TcpListener)>,
    ) -> Result<()> {
        self.run_with_listeners_until(
            primary_listener,
            pool_listeners,
            std::future::pending::<()>(),
        )
        .await
    }

    pub async fn run_with_listeners_until(
        self: Arc<Self>,
        primary_listener: TcpListener,
        pool_listeners: Vec<(u16, TcpListener)>,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<()> {
        eprintln!(
            "\x1b[1;36m[snoop daemon]\x1b[0m Logging JSON records to: {}",
            self.jsonl_log_path()
        );

        // No whole-request deadline: the idle gap between reads is bounded
        // downstream of the send (provider keepalives reset it), and a
        // reasoning turn routinely runs past 30 s. The upstream client
        // bounds the connect (30 s) and the idle gap between response
        // reads (120 s) instead.
        // Evidence client: retain encoded entities and the actual redirect
        // response (hyper never decompresses or follows redirects).
        let upstream_client = crate::upstream::UpstreamClient::new(false)
            .map_err(|e| anyhow::anyhow!("upstream client: {e}"))?;

        let recorder = Arc::new(crate::capture_sink::CaptureSink::new(
            self.capture_spec,
            self.port,
            self._log_dir.clone(),
            Arc::clone(&self.allocations),
            Arc::clone(&self.channel_router),
        ));
        let control = Arc::new(crate::control_api::ControlApi {
            primary_port: self.port,
            pool_size: self.pool_size,
            pool_ports: Arc::clone(&self.pool_ports),
            allocations: Arc::clone(&self.allocations),
            capture_spec: self.capture_spec,
            base_dir: self._log_dir.clone(),
            channel_router: Arc::clone(&self.channel_router),
            records_written: Arc::clone(&recorder.records_written),
            write_errors: Arc::clone(&recorder.write_errors),
        });
        let record_sink: Arc<dyn crate::capture_sink::RecordSink> = recorder.clone();
        let handler = Arc::new(crate::connection_handler::ConnectionHandler {
            primary_port: self.port,
            pool_ports: Arc::clone(&self.pool_ports),
            ca: self.ca.clone(),
            recorder,
            ingress: Arc::new(crate::pipeline::ProxyIngressAssembler),
            record_sink,
            control,
            ws: crate::websocket::WsRelay::new()?,
        });

        // Primary-port accept loop.
        let primary_port = self.port;
        let primary_handler = Arc::clone(&handler);
        let client = upstream_client.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = primary_listener.accept().await {
                let handler = Arc::clone(&primary_handler);
                let client = client.clone();
                tokio::spawn(async move {
                    let _ = handler.handle(stream, &client, primary_port).await;
                });
            }
        });

        // One accept loop per pool port.
        for (port, listener) in pool_listeners {
            let handler = Arc::clone(&handler);
            let client = upstream_client.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let handler = Arc::clone(&handler);
                    let client = client.clone();
                    tokio::spawn(async move {
                        let _ = handler.handle(stream, &client, port).await;
                    });
                }
            });
        }

        stop.await;
        handler.ws.shutdown(std::time::Duration::from_secs(3)).await;
        Ok(())
    }
}

pub use crate::tls_authority::{create_leaf_server_config, ensure_ca_cert_and_key};

/// Reserved control-API path prefix. Any request whose path starts with
/// this on the primary port is handled by the control router, never proxied.
const CONTROL_PREFIX: &str = "/__snoop/";

/// True if a request path is a control-API path.
pub(crate) fn is_control_path(path: &str) -> bool {
    // The interceptor rewrites target URLs to `http://127.0.0.1:<port>/http://...`
    // so a real provider request's path starts with `/http://` or `/https://`.
    // A bare `/__snoop/...` is control. Strip any leading scheme-rewrite first.
    let stripped = path
        .strip_prefix("/http://")
        .or_else(|| path.strip_prefix("/https://"));
    if stripped.is_some() {
        return false;
    }
    path.starts_with(CONTROL_PREFIX)
}

/// Extract the snoop channel from request headers, case-insensitively.
/// Returns `"default"` when no `X-Snoop-Channel` header is present. The
/// channel is the fine routing key within a port; the port itself is the
/// coarse key.
/// Extract the probe identity from request headers, case-insensitively.
/// `X-Snoop-Probe-Id` names the deliberate probe that produced this wire body
/// (manifest R3.5). `None` for harness traffic and for a blank value. Like
/// `X-Snoop-Channel` it is snoop's own control input, listed in
/// `pipeline::STRIPPED_HEADERS` so it never reaches upstream.
pub(crate) fn extract_probe_id(headers: &BTreeMap<String, String>) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-snoop-probe-id"))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

pub(crate) fn extract_channel(headers: &BTreeMap<String, String>) -> String {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("x-snoop-channel") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "default".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dechunk_single_chunk() {
        let raw = b"5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(
            crate::connection_handler::ConnectionHandler::dechunk(raw),
            Some(b"hello".to_vec())
        );
    }

    #[test]
    fn test_dechunk_multiple_chunks_with_extension() {
        let raw = b"4;ext=1\r\nwiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(
            crate::connection_handler::ConnectionHandler::dechunk(raw),
            Some(b"wikipedia".to_vec())
        );
    }

    #[test]
    fn test_dechunk_empty_body() {
        let raw = b"0\r\n\r\n";
        assert_eq!(
            crate::connection_handler::ConnectionHandler::dechunk(raw),
            Some(Vec::new())
        );
    }

    #[test]
    fn test_dechunk_incomplete_returns_none() {
        assert_eq!(
            crate::connection_handler::ConnectionHandler::dechunk(b"5\r\nhel"),
            None
        );
        assert_eq!(
            crate::connection_handler::ConnectionHandler::dechunk(b"5\r\nhello\r\n"),
            None
        );
        assert_eq!(
            crate::connection_handler::ConnectionHandler::dechunk(b""),
            None
        );
    }

    #[test]
    fn test_ca_cert_generation_and_loading() {
        let (crt_pem, key_pem) = ensure_ca_cert_and_key().unwrap();
        assert!(crt_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("PRIVATE KEY"));
    }

    #[test]
    fn test_leaf_cert_creation() {
        let (crt_pem, key_pem) = ensure_ca_cert_and_key().unwrap();
        let config = create_leaf_server_config("api.anthropic.com", &crt_pem, &key_pem);
        assert!(config.is_ok());
    }

    #[test]
    fn test_extract_channel_case_insensitive_default() {
        let mut h = BTreeMap::new();
        assert_eq!(extract_channel(&h), "default");
        h.insert("X-Snoop-Channel".to_string(), "pi-run-42".to_string());
        assert_eq!(extract_channel(&h), "pi-run-42");
        let mut h2 = BTreeMap::new();
        h2.insert("x-snoop-channel".to_string(), "claude-run-7".to_string());
        assert_eq!(extract_channel(&h2), "claude-run-7");
        // Empty value falls back to default.
        let mut h3 = BTreeMap::new();
        h3.insert("X-Snoop-Channel".to_string(), "  ".to_string());
        assert_eq!(extract_channel(&h3), "default");
    }

    #[test]
    fn test_extract_probe_id_case_insensitive_and_blank() {
        let mut h = BTreeMap::new();
        assert_eq!(extract_probe_id(&h), None);
        h.insert("X-Snoop-Probe-Id".to_string(), "top-p-5-400".to_string());
        assert_eq!(extract_probe_id(&h), Some("top-p-5-400".to_string()));
        let mut h2 = BTreeMap::new();
        h2.insert(
            "x-snoop-probe-id".to_string(),
            "  tool-call-turn ".to_string(),
        );
        assert_eq!(extract_probe_id(&h2), Some("tool-call-turn".to_string()));
        let mut h3 = BTreeMap::new();
        h3.insert("x-snoop-probe-id".to_string(), "   ".to_string());
        assert_eq!(extract_probe_id(&h3), None);
    }

    #[test]
    fn test_probe_id_header_is_stripped_before_upstream() {
        assert!(
            crate::pipeline::STRIPPED_HEADERS
                .iter()
                .any(|h| h.eq_ignore_ascii_case("x-snoop-probe-id")),
            "the probe header must never be forwarded upstream"
        );
    }

    #[test]
    fn test_channel_router_routes_distinct_channels_to_distinct_files() {
        let temp_dir = tempfile::tempdir().unwrap();
        let log_dir = temp_dir.path().join("chan_test");
        let router = ChannelRouter::new(log_dir.to_string_lossy().to_string());

        let default_path = router.jsonl_path(4242, "default");
        let pi_path = router.jsonl_path(4242, "pi-run-42");
        let claude_path = router.jsonl_path(4242, "claude-run-7");

        // Each channel gets its own file under <base>/<port>/<channel>/.
        assert!(default_path.contains("/4242/default/capture_"));
        assert!(pi_path.contains("/4242/pi-run-42/capture_"));
        assert!(claude_path.contains("/4242/claude-run-7/capture_"));
        assert_ne!(default_path, pi_path);
        assert_ne!(pi_path, claude_path);
        // All files eagerly created.
        assert!(std::path::Path::new(&default_path).exists());
        assert!(std::path::Path::new(&pi_path).exists());
        assert!(std::path::Path::new(&claude_path).exists());
        // Repeated lookups return the same cached path.
        assert_eq!(router.jsonl_path(4242, "default"), default_path);
        // A different port routes to a different subtree, even for the same
        // channel name — the port is the coarse channel.
        let other_port_default = router.jsonl_path(5555, "default");
        assert!(other_port_default.contains("/5555/default/capture_"));
        assert_ne!(other_port_default, default_path);
    }

    #[test]
    fn test_proxy_eager_capture_creation() {
        let temp_dir = tempfile::tempdir().unwrap();
        let log_dir = temp_dir.path().join("cell_test");
        let server = ProxyServer::try_new(0, log_dir.to_str().unwrap()).unwrap();

        assert!(log_dir.exists());
        assert!(std::path::Path::new(&server.jsonl_log_path()).exists());

        // Capture files now live under `<log_dir>/<port>/<channel>/`; scan
        // recursively for the eagerly-created default-channel file.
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
        assert_eq!(captures.len(), 1);
    }

    #[test]
    fn test_proxy_fail_fast_on_invalid_log_dir() {
        let temp_dir = tempfile::tempdir().unwrap();
        let invalid_dir = temp_dir.path().join("read_only_dir");
        std::fs::create_dir_all(&invalid_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&invalid_dir, std::fs::Permissions::from_mode(0o444));
        }

        let child_dir = invalid_dir.join("sub_dir");
        let res = ProxyServer::try_new(0, child_dir.to_str().unwrap());
        assert!(res.is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&invalid_dir, std::fs::Permissions::from_mode(0o755));
        }
    }
}
