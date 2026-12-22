//! `snoop watch`: a persistent, opt-in capture window over chosen provider
//! endpoints.
//!
//! One state file (`~/.snoop/watch.json`, or `SNOOP_WATCH_FILE`) says which
//! endpoints are watched and until when. Three readers act on it:
//!
//! - the daemon (`snoop daemon` started with `SNOOP_WATCH_FILE`) TLS-intercepts
//!   and records only watched hosts and blind-tunnels everything else;
//! - the Node hook (`snoop-hook.cjs`) rewrites only watched hosts into the
//!   daemon, rechecking the file when it changes;
//! - `snoop watch serve` (`snoop-watch.service`, socket-activated by
//!   `snoop-watch.socket`) runs the daemon on the socket systemd holds and
//!   keeps the interception environment in step with the window: exported to
//!   new fish shells (universal variables) and new systemd user units while
//!   active, cleared when it ends.
//!
//! A window ends when every endpoint is disabled or when `expires_at` passes
//! (24 h after enabling by default). The units are then disabled for future
//! logins but keep running, so processes that started during the window keep
//! a working proxy. Because systemd owns the port, a crashed or killed daemon
//! never makes it refuse connections; the next connection starts a new one.

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use crate::pi_store::PiStore;
use crate::provider_matcher::host_covers;

pub const DEFAULT_HOURS: u64 = 24;
pub const DEFAULT_PORT: u16 = 9990;
pub const UNIT_NAME: &str = "snoop-watch.service";
pub const WATCH_FILE_ENV: &str = "SNOOP_WATCH_FILE";

/// Proxy-routing variables that are never set in Envoy mode.
pub const PROXY_ONLY_ENV_NAMES: &[&str] = &[
    "NODE_OPTIONS",
    "HTTPS_PROXY",
    "WSS_PROXY",
    "NO_PROXY",
    "SNOOP_PORT",
    WATCH_FILE_ENV,
];

/// CA trust variables needed by runtimes (Node, Python certifi/httpx) that
/// ignore the OS trust store by default. Used by both proxy watch and
/// `snoop envoy on`.
pub const CA_ENV_NAMES: &[&str] = &[
    "NODE_USE_SYSTEM_CA",
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
];

/// Variables the window exports. `HTTP_PROXY` is deliberately absent: watched
/// endpoints are HTTPS, and plain-HTTP traffic (local hubs, tailnet services)
/// must never be routed through the daemon.
pub const ENV_NAMES: &[&str] = &[
    "NODE_OPTIONS",
    "HTTPS_PROXY",
    "WSS_PROXY",
    "NO_PROXY",
    "NODE_USE_SYSTEM_CA",
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "SNOOP_PORT",
    WATCH_FILE_ENV,
];

/// One watched pi provider and the hosts it was watched with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEndpoint {
    pub provider: String,
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchState {
    pub version: u32,
    #[serde(default)]
    pub endpoints: Vec<WatchEndpoint>,
    #[serde(default)]
    pub enabled_at: Option<DateTime<Utc>>,
    /// `None` = no automatic end.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Window length used when enabling or resetting; 0 = no automatic end.
    #[serde(default = "default_hours")]
    pub hours: u64,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Capture directory of the running daemon (written by `serve`).
    #[serde(default)]
    pub log_dir: Option<String>,
    /// Optional capture backend (`"envoy-sni"` when Split-DNS + Envoy `:443` SNI owns watch captures).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
}

fn default_hours() -> u64 {
    DEFAULT_HOURS
}
fn default_port() -> u16 {
    DEFAULT_PORT
}

impl Default for WatchState {
    fn default() -> Self {
        Self {
            version: 1,
            endpoints: Vec::new(),
            enabled_at: None,
            expires_at: None,
            hours: DEFAULT_HOURS,
            port: DEFAULT_PORT,
            log_dir: None,
            backend: None,
        }
    }
}

impl WatchState {
    pub fn uses_envoy_sni(&self) -> bool {
        self.backend.as_deref() == Some(crate::envoy_sni::ENVOY_SNI_BACKEND)
    }

    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        !self.endpoints.is_empty() && self.expires_at.is_none_or(|e| now < e)
    }

    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        !self.endpoints.is_empty() && self.expires_at.is_some_and(|e| now >= e)
    }

    /// True when the window is active and `host` is (a subdomain of) a
    /// watched host.
    pub fn covers(&self, host: &str, now: DateTime<Utc>) -> bool {
        self.is_active(now)
            && self
                .endpoints
                .iter()
                .any(|e| e.hosts.iter().any(|t| host_covers(t, host)))
    }

    pub fn providers(&self) -> BTreeSet<String> {
        self.endpoints.iter().map(|e| e.provider.clone()).collect()
    }

    /// Replace the watched set. Starting a window from inactive (or expired)
    /// starts a fresh countdown; changing the set of an active window keeps
    /// its end time. An empty set disables.
    pub fn set_endpoints(&mut self, endpoints: Vec<WatchEndpoint>, now: DateTime<Utc>) {
        if endpoints.is_empty() {
            self.disable_all();
            return;
        }
        let was_active = self.is_active(now);
        self.endpoints = endpoints;
        if !was_active {
            self.enabled_at = Some(now);
            self.expires_at = self.end_from(now);
        }
    }

    /// Restart the countdown from `now` (no-op when nothing is watched).
    pub fn reset_timer(&mut self, now: DateTime<Utc>) {
        if self.endpoints.is_empty() {
            return;
        }
        self.enabled_at = Some(now);
        self.expires_at = self.end_from(now);
    }

    pub fn disable_all(&mut self) {
        self.endpoints.clear();
        self.enabled_at = None;
        self.expires_at = None;
    }

    fn end_from(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        (self.hours > 0).then(|| now + ChronoDuration::hours(self.hours as i64))
    }

    /// One line for humans: `active, ends in 23h 59m` and so on.
    pub fn describe_window(&self, now: DateTime<Utc>) -> String {
        if self.endpoints.is_empty() {
            return "off".to_string();
        }
        match self.expires_at {
            None => "active, no automatic end".to_string(),
            Some(end) if now >= end => format!("expired at {}", local_time(end)),
            Some(end) => format!(
                "active, ends in {} (at {})",
                human_duration(end - now),
                local_time(end)
            ),
        }
    }
}

fn local_time(t: DateTime<Utc>) -> String {
    t.with_timezone(&chrono::Local)
        .format("%a %H:%M")
        .to_string()
}

pub fn human_duration(d: ChronoDuration) -> String {
    let mins = d.num_minutes().max(0);
    let (h, m) = (mins / 60, mins % 60);
    if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

/// Local recorder availability, not a test of client routing or inference.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingRoute {
    Off,
    TimerExpired,
    ProxyListening,
    ProxyServiceRunning,
    ProxyUnavailable,
    EnvoyRecorderAvailable,
    EnvoyUnavailable,
    EnvoyRecorderUnavailable,
}

impl RecordingRoute {
    pub fn description(self, port: u16) -> String {
        match self {
            Self::ProxyListening => return format!("Now listening on http://127.0.0.1:{port}"),
            Self::ProxyServiceRunning => {
                return format!("Watch proxy did not answer at http://127.0.0.1:{port}");
            }
            Self::Off => "Recording off",
            Self::TimerExpired => "Recording paused (timer expired)",
            Self::ProxyUnavailable => "Watch proxy not running",
            Self::EnvoyRecorderAvailable => "Envoy and recorder available",
            Self::EnvoyUnavailable => "Envoy not ready",
            Self::EnvoyRecorderUnavailable => "Envoy ready, watch recorder unavailable",
        }
        .into()
    }

    pub fn launch_hint(self) -> Option<&'static str> {
        match self {
            Self::ProxyListening => {
                Some("Launch or restart your client to pick up the proxy settings.")
            }
            _ => None,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ObservedExchange {
    pub at: DateTime<Utc>,
    pub host: String,
}

#[derive(Debug, Serialize)]
pub struct RecordingFeedback {
    pub route: RecordingRoute,
    pub last_exchanges: BTreeMap<String, ObservedExchange>,
}

impl RecordingFeedback {
    /// Sample recent saved records from the current backend and watch window.
    /// A match proves that an exchange to a watched host was saved; an absent
    /// match is not proof of a routing failure. Providers can share hosts.
    pub fn read(state: &WatchState, dir: &str, now: DateTime<Utc>, route: RecordingRoute) -> Self {
        let mut last_exchanges = BTreeMap::<String, ObservedExchange>::new();
        if !state.is_active(now) {
            return Self {
                route,
                last_exchanges,
            };
        }
        let port = if state.uses_envoy_sni() {
            crate::envoy_sni::LOGICAL_HTTPS_PORT
        } else {
            state.port
        };
        // Bound the amount of JSONL the interactive picker reads on each tick.
        for path in crate::log_streamer::find_all_jsonl_logs(&format!("{dir}/{port}"))
            .into_iter()
            .take(4)
        {
            for rec in crate::log_streamer::load_file_records(&path) {
                let Ok(at) = rec.timestamp.parse::<DateTime<Utc>>() else {
                    continue;
                };
                if at > now || state.enabled_at.is_some_and(|start| at < start) {
                    continue;
                }
                let host = &rec.request.target_host;
                for endpoint in &state.endpoints {
                    if endpoint
                        .hosts
                        .iter()
                        .any(|target| host_covers(target, host))
                        && last_exchanges
                            .get(&endpoint.provider)
                            .is_none_or(|last| at > last.at)
                    {
                        last_exchanges.insert(
                            endpoint.provider.clone(),
                            ObservedExchange {
                                at,
                                host: host.clone(),
                            },
                        );
                    }
                }
            }
        }
        Self {
            route,
            last_exchanges,
        }
    }

    pub fn provider_status(&self, provider: &str) -> String {
        if let Some(exchange) = self.last_exchanges.get(provider) {
            return format!(
                "recorded {}",
                exchange
                    .at
                    .with_timezone(&chrono::Local)
                    .format("%b %d %H:%M:%S")
            );
        }
        match self.route {
            RecordingRoute::Off | RecordingRoute::TimerExpired => "not recording",
            RecordingRoute::ProxyListening | RecordingRoute::EnvoyRecorderAvailable => "watching",
            _ => "selected",
        }
        .into()
    }
}

// ---------------------------------------------------------------------------
// State file
// ---------------------------------------------------------------------------

pub fn snoop_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".snoop")
}

/// `SNOOP_WATCH_FILE`, else `~/.snoop/watch.json`.
pub fn state_path() -> PathBuf {
    std::env::var_os(WATCH_FILE_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| snoop_dir().join("watch.json"))
}

/// Missing file = default (nothing watched). Corrupt file is an error.
pub fn load(path: &Path) -> Result<WatchState> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .with_context(|| format!("corrupt watch state {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(WatchState::default()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Atomic write (temp file + rename), mode 0600.
pub fn save(path: &Path, state: &WatchState) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(state)? + "\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Daemon-side filter
// ---------------------------------------------------------------------------

/// Watch filter for a daemon started with `SNOOP_WATCH_FILE`. Rereads the
/// file when its mtime changes; a missing or corrupt file captures nothing.
pub struct WatchFilter {
    path: PathBuf,
    cache: Mutex<(Option<SystemTime>, WatchState)>,
}

impl WatchFilter {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: Mutex::new((None, WatchState::default())),
        }
    }

    pub fn captures(&self, host: &str) -> bool {
        self.captures_at(host, Utc::now())
    }

    /// True when `watch.json` actively covers `host`, regardless of backend.
    /// Used by Envoy `ext_proc` (whereas `captures_at` suppresses SNI hosts on
    /// the `:9990` proxy to avoid double interception).
    pub fn covers_raw_at(&self, host: &str, now: DateTime<Utc>) -> bool {
        let mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if mtime.is_none() {
            *cache = (None, WatchState::default());
        } else if cache.0 != mtime {
            let state = load(&self.path).unwrap_or_default();
            *cache = (mtime, state);
        }
        cache.1.covers(host, now)
    }

    pub fn captures_at(&self, host: &str, now: DateTime<Utc>) -> bool {
        let mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if mtime.is_none() {
            *cache = (None, WatchState::default());
        } else if cache.0 != mtime {
            let state = load(&self.path).unwrap_or_default();
            *cache = (mtime, state);
        }
        if cache.1.uses_envoy_sni() {
            let h = host.to_ascii_lowercase();
            let excluded = crate::envoy_sni::EXCLUDED_SPLIT_DNS_HOSTS
                .iter()
                .any(|ex| h == *ex || h.ends_with(&format!(".{ex}")));
            if !excluded {
                // Blind-tunnel legacy HTTPS_PROXY callers through to Split-DNS -> Envoy :443
                // so Envoy taps the exchange once without double-MITM.
                return false;
            }
        }
        cache.1.covers(host, now)
    }
}

static DAEMON_FILTER: OnceLock<Option<WatchFilter>> = OnceLock::new();

/// Put this process's daemon in watch mode on `path` (no-op when already
/// decided).
pub fn init_daemon_filter(path: PathBuf) {
    let _ = DAEMON_FILTER.set(Some(WatchFilter::new(path)));
}

/// The daemon's watch filter: `Some` when the daemon runs in watch mode
/// (`init_daemon_filter`, or `SNOOP_WATCH_FILE` in its environment).
pub fn daemon_filter() -> Option<&'static WatchFilter> {
    DAEMON_FILTER
        .get_or_init(|| {
            std::env::var_os(WATCH_FILE_ENV)
                .filter(|v| !v.is_empty())
                .map(|p| WatchFilter::new(PathBuf::from(p)))
        })
        .as_ref()
}

// ---------------------------------------------------------------------------
// Candidates: providers pi is signed in to
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub provider: String,
    pub name: Option<String>,
    pub hosts: Vec<String>,
    /// pi's auth type (`oauth`, `api_key`, …).
    pub auth: String,
}

#[derive(Deserialize)]
struct BuiltinEndpointEntry {
    #[serde(rename = "baseUrl")]
    base_url: String,
}

#[derive(Deserialize)]
struct BuiltinProviderCatalog {
    provider: String,
    endpoints: Vec<BuiltinEndpointEntry>,
}

const BUILTIN_CATALOG_JSON: &str = include_str!("builtin-endpoints.json");

/// Optional local catalog override (`~/.snoop/endpoints.json`),
/// falling back to the checked-in catalog.
pub fn user_endpoints_path() -> PathBuf {
    snoop_dir().join("endpoints.json")
}

fn load_builtin_catalog() -> Vec<BuiltinProviderCatalog> {
    let custom = std::fs::read_to_string(user_endpoints_path()).ok();
    if let Some(raw) = custom {
        if let Ok(parsed) = serde_json::from_str::<Vec<BuiltinProviderCatalog>>(&raw) {
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    serde_json::from_str(BUILTIN_CATALOG_JSON).unwrap_or_default()
}

/// All known watchable providers. Reads `pi`'s store when present and merges
/// checked-in manifests plus the built-in 43-provider LLM endpoint catalog so
/// `snoop watch` and `snoop envoy` work with zero `pi` installation.
pub fn candidates<F>(
    registry: &crate::provider_matcher::ProviderRegistry,
    store: &PiStore,
    check: F,
) -> Vec<Candidate>
where
    F: Fn(&str) -> Option<String> + Sync,
{
    let reconciliation = crate::provider_sync::reconcile(registry, store);
    let providers: Vec<_> = store
        .providers
        .iter()
        .filter(|p| {
            p.hosts()
                .iter()
                .any(|h| !crate::provider_sync::is_local_host(h))
        })
        .collect();
    let results: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = providers.iter().map(|p| s.spawn(|| check(&p.id))).collect();
        handles
            .into_iter()
            .map(|h| h.join().ok().flatten())
            .collect()
    });
    let mut ready = Vec::new();
    let mut other = Vec::new();
    for (p, auth) in providers.iter().copied().zip(results) {
        let mut hosts: BTreeSet<String> = p
            .hosts()
            .into_iter()
            .filter(|h| !crate::provider_sync::is_local_host(h))
            .collect();
        let owned_by_other: BTreeSet<String> = providers
            .iter()
            .filter(|other_p| other_p.id != p.id)
            .flat_map(|other_p| other_p.hosts())
            .filter(|h| !crate::provider_sync::is_local_host(h))
            .collect();
        if let Some(manifest) = reconciliation
            .resolutions
            .iter()
            .find(|r| r.store_id == p.id)
            .and_then(|r| r.covered_by.first())
            .and_then(|id| registry.by_id(id))
        {
            hosts.extend(
                manifest
                    .matching
                    .hosts
                    .iter()
                    .filter(|h| !crate::provider_sync::is_local_host(h))
                    .filter(|h| !owned_by_other.contains(*h))
                    .cloned(),
            );
        }
        let is_ready = auth.is_some();
        let row = Candidate {
            provider: p.id.clone(),
            name: p.name.clone(),
            hosts: hosts.into_iter().collect(),
            auth: auth.unwrap_or_else(|| "signed-out".into()),
        };
        if is_ready {
            ready.push(row);
        } else {
            other.push(row);
        }
    }
    ready.extend(other);
    for manifest in &registry.providers {
        if reconciliation
            .manifests
            .iter()
            .any(|m| m.id == manifest.id && m.manual_only)
            && !ready.iter().any(|r| r.provider == manifest.id)
        {
            let hosts: BTreeSet<_> = manifest
                .matching
                .hosts
                .iter()
                .filter(|h| !crate::provider_sync::is_local_host(h))
                .cloned()
                .collect();
            if !hosts.is_empty() {
                ready.push(Candidate {
                    provider: manifest.id.clone(),
                    name: None,
                    hosts: hosts.into_iter().collect(),
                    auth: "manifest".into(),
                });
            }
        }
    }
    for entry in load_builtin_catalog() {
        if ready.iter().any(|r| r.provider == entry.provider) {
            continue;
        }
        let hosts: BTreeSet<String> = entry
            .endpoints
            .iter()
            .filter_map(|ep| crate::pi_store::split_base_url(&ep.base_url))
            .map(|b| b.host)
            .filter(|h| !crate::provider_sync::is_local_host(h))
            .collect();
        if !hosts.is_empty() {
            ready.push(Candidate {
                provider: entry.provider,
                name: None,
                hosts: hosts.into_iter().collect(),
                auth: "catalog".into(),
            });
        }
    }
    ready
}

/// True when the `pi` executable is available on `$PATH` (or `SNOOP_PI_BIN`).
pub fn pi_available() -> bool {
    let pi = std::env::var("SNOOP_PI_BIN").unwrap_or_else(|_| "pi".to_string());
    std::process::Command::new(pi)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok()
}

/// Resolve a watch id using the same host union as the picker.
pub fn resolve_watch_id(
    registry: &crate::provider_matcher::ProviderRegistry,
    store: &PiStore,
    id: &str,
) -> Option<(Vec<String>, bool)> {
    candidates(registry, store, |_| None)
        .into_iter()
        .find(|c| c.provider == id)
        .map(|c| (c.hosts, store.provider(id).is_some()))
}

/// `pi auth check --provider <id> --json --no-refresh` → auth type when ready.
/// `SNOOP_PI_BIN` overrides the pi executable.
pub fn pi_auth_check(provider: &str) -> Option<String> {
    let pi = std::env::var("SNOOP_PI_BIN").unwrap_or_else(|_| "pi".to_string());
    let out = std::process::Command::new(pi)
        .args([
            "auth",
            "check",
            "--provider",
            provider,
            "--json",
            "--no-refresh",
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    (v.get("status")?.as_str()? == "ready").then(|| {
        v.get("authType")
            .and_then(|t| t.as_str())
            .unwrap_or("ready")
            .to_string()
    })
}

// ---------------------------------------------------------------------------
// Environment export (fish universal variables + systemd user manager)
// ---------------------------------------------------------------------------

pub fn env_values(port: u16, watch_file: &Path) -> Vec<(&'static str, String)> {
    let hook = crate::interceptor::interceptor_path();
    let proxy = format!("http://127.0.0.1:{port}");
    let bundle = crate::interceptor::ca_bundle_path().display().to_string();
    vec![
        ("NODE_OPTIONS", format!("-r {}", hook.display())),
        ("HTTPS_PROXY", proxy.clone()),
        ("WSS_PROXY", proxy),
        ("NO_PROXY", "localhost,127.0.0.1,::1".to_string()),
        ("NODE_USE_SYSTEM_CA", "1".to_string()),
        (
            "NODE_EXTRA_CA_CERTS",
            crate::interceptor::ca_cert_path().display().to_string(),
        ),
        ("SSL_CERT_FILE", bundle.clone()),
        ("REQUESTS_CA_BUNDLE", bundle),
        ("SNOOP_PORT", port.to_string()),
        (WATCH_FILE_ENV, watch_file.display().to_string()),
    ]
}

fn fish_quote(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn run_quiet(cmd: &str, args: &[String]) -> bool {
    std::process::Command::new(cmd)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Export the window's variables to new fish shells and systemd user units.
pub fn export_env(vars: &[(&'static str, String)]) {
    let script: Vec<String> = vars
        .iter()
        .map(|(k, v)| format!("set -Ux {k} {}", fish_quote(v)))
        .collect();
    run_quiet("fish", &["-c".to_string(), script.join("; ")]);
    let mut args = vec!["--user".to_string(), "set-environment".to_string()];
    args.extend(vars.iter().map(|(k, v)| format!("{k}={v}")));
    run_quiet("systemctl", &args);
}

fn unset_env_list(names: &[&str]) {
    let script: Vec<String> = names.iter().map(|k| format!("set -eU {k}")).collect();
    run_quiet("fish", &["-c".to_string(), script.join("; ")]);
    let mut args = vec!["--user".to_string(), "unset-environment".to_string()];
    args.extend(names.iter().map(|k| k.to_string()));
    run_quiet("systemctl", &args);
}

/// Remove every variable the window exports.
pub fn clear_env() {
    unset_env_list(ENV_NAMES);
}

/// Remove only proxy-routing variables (`HTTPS_PROXY`, `NODE_OPTIONS`, etc.).
/// Leaves CA trust variables intact so `snoop envoy on` stays working.
pub fn clear_proxy_env() {
    unset_env_list(PROXY_ONLY_ENV_NAMES);
}

/// Export CA trust variables for `snoop envoy on` to fish universal vars and
/// systemd user units.
pub fn export_ca_env(ca_crt: &Path, ca_bundle: &Path) {
    if std::env::var("SNOOP_WATCH_NO_ENV").is_ok_and(|v| v == "1") {
        return;
    }
    let bundle = ca_bundle.display().to_string();
    let vars = [
        ("NODE_USE_SYSTEM_CA", "1".to_string()),
        ("NODE_EXTRA_CA_CERTS", ca_crt.display().to_string()),
        ("SSL_CERT_FILE", bundle.clone()),
        ("REQUESTS_CA_BUNDLE", bundle),
    ];
    export_env(&vars);
}

/// Clear CA trust variables from fish universal vars and systemd user units.
pub fn clear_ca_env() {
    if std::env::var("SNOOP_WATCH_NO_ENV").is_ok_and(|v| v == "1") {
        return;
    }
    unset_env_list(CA_ENV_NAMES);
}

/// True when the systemd user manager currently carries the window's
/// variables.
pub fn env_exported() -> bool {
    std::process::Command::new("systemctl")
        .args(["--user", "show-environment"])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.starts_with(&format!("{WATCH_FILE_ENV}=")))
        })
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// systemd user units: snoop-watch.socket owns the port, snoop-watch.service
// runs the daemon on it
// ---------------------------------------------------------------------------
//
// systemd holds the listening socket, so the port never refuses a connection
// while the socket unit is up: a crashed, killed or restarted daemon is
// started again by the next connection. That is what keeps clients alive
// whose `HTTPS_PROXY` points here (pi routes through `HTTPS_PROXY` via
// undici's EnvHttpProxyAgent, not through the hook).

pub const SOCKET_NAME: &str = "snoop-watch.socket";

fn user_unit_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| snoop_dir().join("..").join(".config"))
        .join("systemd")
        .join("user")
}

pub fn unit_path() -> PathBuf {
    user_unit_dir().join(UNIT_NAME)
}

pub fn socket_path() -> PathBuf {
    user_unit_dir().join(SOCKET_NAME)
}

pub fn socket_text(port: u16) -> String {
    format!(
        "[Unit]\n\
Description=snoop watch listening socket (127.0.0.1:{port})\n\
\n\
[Socket]\n\
ListenStream=127.0.0.1:{port}\n\
NoDelay=true\n\
\n\
[Install]\n\
WantedBy=sockets.target\n"
    )
}

pub fn unit_text(exe: &Path) -> String {
    let exe = exe.display();
    format!(
        "[Unit]\n\
Description=snoop watch: capture opted-in provider endpoints\n\
Requires={SOCKET_NAME}\n\
After={SOCKET_NAME}\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={exe} watch serve\n\
UnsetEnvironment={unset}\n\
KillSignal=SIGTERM\n\
TimeoutStopSec=30\n\
Restart=on-failure\n\
RestartSec=1\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        unset = ENV_NAMES.join(" ") + " HTTP_PROXY"
    )
}

fn systemctl(args: &[&str]) -> bool {
    let mut all = vec!["--user".to_string()];
    all.extend(args.iter().map(|a| a.to_string()));
    run_quiet("systemctl", &all)
}

fn write_if_changed(path: &Path, text: &str) -> Result<bool> {
    if std::fs::read_to_string(path).ok().as_deref() == Some(text) {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, text)?;
    Ok(true)
}

/// Install both units, enable them for future logins, and start them now.
/// A changed port rewrites and restarts the socket (the only time the port
/// briefly closes).
pub fn ensure_units_running(port: u16) -> Result<()> {
    let exe = std::env::current_exe().context("locating the snoop executable")?;
    let socket_changed = write_if_changed(&socket_path(), &socket_text(port))?;
    let unit_changed = write_if_changed(&unit_path(), &unit_text(&exe))?;
    if socket_changed || unit_changed {
        systemctl(&["daemon-reload"]);
    }
    if socket_changed && systemctl(&["is-active", "--quiet", SOCKET_NAME]) {
        systemctl(&["stop", UNIT_NAME]);
        systemctl(&["restart", SOCKET_NAME]);
    }
    if !systemctl(&["enable", "--now", SOCKET_NAME]) {
        return Err(anyhow!(
            "systemctl --user enable --now {SOCKET_NAME} failed"
        ));
    }
    if !systemctl(&["enable", "--now", UNIT_NAME]) {
        return Err(anyhow!("systemctl --user enable --now {UNIT_NAME} failed"));
    }
    Ok(())
}

/// Stop starting at login, but leave the running socket and daemon alone:
/// processes that started during the window keep a working proxy until they
/// exit or the session ends.
pub fn disable_units_keep_running() {
    systemctl(&["disable", UNIT_NAME, SOCKET_NAME]);
}

fn any_process_uses_watch_proxy(port: u16) -> bool {
    let needle = format!("127.0.0.1:{port}");
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        let Ok(raw) = std::fs::read(entry.path().join("environ")) else {
            continue;
        };
        if raw.split(|b| *b == 0).any(|kv| {
            let s = String::from_utf8_lossy(kv);
            (s.starts_with("HTTPS_PROXY=") || s.starts_with("WSS_PROXY=")) && s.contains(&needle)
        }) {
            return true;
        }
    }
    false
}

/// Stop and disable both units when no process on the machine has `:9990` in
/// its environment; otherwise only disable login start so existing clients keep
/// a working pass-through proxy.
pub fn disable_and_stop_units(port: u16) {
    if any_process_uses_watch_proxy(port) {
        disable_units_keep_running();
    } else {
        systemctl(&["disable", "--now", UNIT_NAME, SOCKET_NAME]);
    }
}

pub fn service_active() -> bool {
    systemctl(&["is-active", "--quiet", UNIT_NAME])
}

pub fn service_pid() -> Option<u64> {
    let result = std::process::Command::new("systemctl")
        .args(["--user", "show", "--property=MainPID", "--value", UNIT_NAME])
        .output()
        .ok()?;
    if !result.status.success() {
        return None;
    }
    let pid = std::str::from_utf8(&result.stdout)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    (pid != 0).then_some(pid)
}

/// Check what an ordinary new Fish would actually export, not just what
/// Snoop attempted to set in its universal scope. Only run on apply.
pub fn fish_launch_check(port: u16, watch_file: &Path) -> &'static str {
    if std::env::var("SNOOP_WATCH_NO_ENV").is_ok_and(|v| v == "1") {
        return "Automatic shell environment export is disabled.";
    }
    let output = std::process::Command::new("timeout")
        .args(["-k", "1s", "2s", "fish", "-c", "exec env -0"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    let Ok(output) = output else {
        return "Could not check a new Fish shell.";
    };
    let Ok(env) = std::str::from_utf8(&output.stdout) else {
        return "Could not check a new Fish shell.";
    };
    if !output.status.success() {
        return "Could not check a new Fish shell.";
    }
    let value = |key| {
        env.split('\0')
            .filter_map(|entry| entry.split_once('='))
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value)
    };
    for (key, expected) in env_values(port, watch_file) {
        if matches!(
            key,
            "HTTPS_PROXY" | "WSS_PROXY" | "SNOOP_PORT" | WATCH_FILE_ENV
        ) && value(key) != Some(expected.as_str())
        {
            return "New Fish shells did not get all watch proxy settings.";
        }
    }
    let hook = crate::interceptor::interceptor_path();
    let hook = hook.to_string_lossy();
    let mut args = value("NODE_OPTIONS").unwrap_or_default().split_whitespace();
    while let Some(arg) = args.next() {
        if arg.strip_prefix("--require=") == Some(hook.as_ref())
            || (matches!(arg, "-r" | "--require") && args.next() == Some(hook.as_ref()))
        {
            return "New Fish shells export the watch proxy and Node hook.";
        }
    }
    "New Fish shells export the proxy, but not Snoop’s Node hook."
}

pub fn socket_active() -> bool {
    systemctl(&["is-active", "--quiet", SOCKET_NAME])
}

/// Make the exported environment and the unit enablement match `state`.
/// `SNOOP_WATCH_NO_ENV=1` turns this off (isolated test daemons).
pub fn sync_environment(state: &WatchState, path: &Path) {
    if std::env::var("SNOOP_WATCH_NO_ENV").is_ok_and(|v| v == "1") {
        return;
    }
    if state.uses_envoy_sni() {
        // Split-DNS + Envoy :443 SNI requires zero HTTPS_PROXY or NODE_OPTIONS shims,
        // and must NOT erase the CA trust variables that Envoy relies on.
        clear_proxy_env();
        if !state.is_active(Utc::now()) {
            disable_and_stop_units(state.port);
        }
        return;
    }
    if state.is_active(Utc::now()) {
        export_env(&env_values(state.port, path));
    } else {
        clear_proxy_env();
        if !crate::envoy_sni_host::split_dns_attached()
            && !crate::envoy_sni_host::ca_env_installed()
        {
            clear_ca_env();
        }
        disable_units_keep_running();
    }
}

// ---------------------------------------------------------------------------
// Socket activation and serve
// ---------------------------------------------------------------------------

/// The listening socket systemd passed (`LISTEN_FDS`/`LISTEN_PID`, fd 3),
/// if any. The variables are removed so children never inherit them.
pub fn take_systemd_listener() -> Option<std::net::TcpListener> {
    let pid_ok = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
        .is_some_and(|p| p == std::process::id());
    let fds = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|n| n.parse::<i32>().ok())
        .unwrap_or(0);
    // SAFETY: called once at startup, before any other thread reads the
    // environment.
    unsafe {
        std::env::remove_var("LISTEN_PID");
        std::env::remove_var("LISTEN_FDS");
        std::env::remove_var("LISTEN_FDNAMES");
    }
    if !pid_ok || fds < 1 {
        return None;
    }
    use std::os::fd::FromRawFd;
    // SAFETY: systemd guarantees fd 3 is the first passed socket and that it
    // is ours (LISTEN_PID matched).
    let listener = unsafe { std::net::TcpListener::from_raw_fd(3) };
    listener.set_nonblocking(true).ok()?;
    Some(listener)
}

/// Run the watch daemon until `stop`: on the systemd socket when activated,
/// else on `state.port`. A background task keeps the environment in step
/// with the window (export while active; clear and disable the units when it
/// ends). The daemon keeps serving after a window ends, as a pass-through.
pub async fn serve(log_root: &str, stop: impl std::future::Future<Output = ()>) -> Result<()> {
    let systemd = take_systemd_listener();
    let path = state_path();
    init_daemon_filter(path.clone());
    let _ = crate::interceptor::deploy_interceptor();
    let _ = crate::interceptor::ensure_ca_bundle();

    let state = match load(&path) {
        Ok(state) => state,
        Err(e) => {
            eprintln!("[snoop watch] {e:#}; treating as nothing watched");
            WatchState::default()
        }
    };
    let listener = match systemd {
        Some(l) => tokio::net::TcpListener::from_std(l)?,
        None => tokio::net::TcpListener::bind(("127.0.0.1", state.port))
            .await
            .with_context(|| format!("binding 127.0.0.1:{}", state.port))?,
    };

    let log_dir = crate::capture_help::watch_capture_root(log_root);
    std::fs::create_dir_all(&log_dir)?;
    let mut recorded = state.clone();
    recorded.log_dir = Some(log_dir.clone());
    if recorded != state {
        let _ = save(&path, &recorded);
    }

    let proxy = std::sync::Arc::new(crate::proxy::ProxyServer::try_new_with_pool_and_listener(
        listener,
        &log_dir,
        crate::capture_spec::CaptureSpec::resolve(None)?,
        crate::proxy::pool_size(),
    )?);

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut ext_proc_stop = stop_rx.clone();
    let host_cfg = crate::envoy_sni_host::EnvoyHostConfig::load_default();
    let home = dirs::home_dir().unwrap_or_default();
    let state_dir = host_cfg.resolved_state_dir(&home);
    let ext_proc_sock = host_cfg.resolved_ext_proc_socket(&home);
    let admin_addr = host_cfg.admin_addr;
    let ext_proc_watch = path.clone();
    let ext_proc_dir = log_dir.clone();
    let ext_proc_handle = tokio::spawn(async move {
        if let Err(e) = crate::envoy_ext_proc::serve_uds(
            &ext_proc_sock,
            &ext_proc_watch,
            ext_proc_dir,
            crate::envoy_sni::LOGICAL_HTTPS_PORT,
            async move {
                let _ = ext_proc_stop.wait_for(|v| *v).await;
            },
        )
        .await
        {
            eprintln!("[snoop watch] envoy ext_proc server failed: {e:#}");
        }
    });

    tokio::spawn(crate::envoy_sni::serve_envoy_watch_loop(
        admin_addr,
        state_dir,
        path.clone(),
        log_dir.clone(),
    ));

    let sync_path = path.clone();
    let (envoy_done_tx, envoy_done_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut last: Option<(bool, bool)> = None;
        let mut envoy_done_tx = Some(envoy_done_tx);
        loop {
            let state = load(&sync_path).unwrap_or_default();
            let active = state.is_active(Utc::now());
            let envoy_sni = state.uses_envoy_sni();
            if last != Some((active, envoy_sni)) {
                sync_environment(&state, &sync_path);
                let env = if std::env::var("SNOOP_WATCH_NO_ENV").is_ok_and(|v| v == "1") {
                    "left alone (SNOOP_WATCH_NO_ENV)"
                } else if envoy_sni {
                    "envoy-sni (:443 Split-DNS; proxy env cleared)"
                } else if active {
                    "exported"
                } else {
                    "cleared; serving as pass-through"
                };
                eprintln!(
                    "[snoop watch] window {}: environment {env}",
                    if active { "active" } else { "off" }
                );
                last = Some((active, envoy_sni));
                if envoy_sni && !active {
                    if let Some(tx) = envoy_done_tx.take() {
                        let _ = tx.send(());
                    }
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });

    let res = proxy
        .run_until(async move {
            tokio::select! {
                _ = stop => {}
                _ = envoy_done_rx => {}
            }
        })
        .await;
    let _ = stop_tx.send(true);
    let _ = ext_proc_handle.await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn ep(p: &str, hosts: &[&str]) -> WatchEndpoint {
        WatchEndpoint {
            provider: p.into(),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
        }
    }

    #[test]
    fn enabling_starts_a_24h_window_and_covers_subdomains() {
        let now = t("2026-11-14T00:00:00Z");
        let mut s = WatchState::default();
        s.set_endpoints(
            vec![ep("google-vertex", &["aiplatform.googleapis.com"])],
            now,
        );
        assert_eq!(s.expires_at, Some(t("2026-11-15T00:00:00Z")));
        assert!(s.covers("us-central1-aiplatform.googleapis.com", now));
        assert!(s.covers("AIPLATFORM.googleapis.com", now));
        assert!(!s.covers("generativelanguage.googleapis.com", now));
        assert!(!s.covers("evilaiplatform.googleapis.com.example", now));
        assert!(!s.covers("notaiplatform.googleapis.com", now));
        assert!(s.covers("europe-west4-aiplatform.googleapis.com", now));
    }

    #[test]
    fn window_ends_at_expiry() {
        let now = t("2026-11-14T00:00:00Z");
        let mut s = WatchState::default();
        s.set_endpoints(
            vec![ep("google", &["generativelanguage.googleapis.com"])],
            now,
        );
        let end = t("2026-11-15T00:00:00Z");
        assert!(s.covers(
            "generativelanguage.googleapis.com",
            end - ChronoDuration::seconds(1)
        ));
        assert!(!s.covers("generativelanguage.googleapis.com", end));
        assert!(s.is_expired(end));
        assert!(!s.is_active(end));
    }

    #[test]
    fn changing_an_active_set_keeps_the_end_but_restarting_after_expiry_does_not() {
        let now = t("2026-11-14T00:00:00Z");
        let mut s = WatchState::default();
        s.set_endpoints(vec![ep("a", &["a.example"])], now);
        let first_end = s.expires_at;
        s.set_endpoints(
            vec![ep("a", &["a.example"]), ep("b", &["b.example"])],
            now + ChronoDuration::hours(5),
        );
        assert_eq!(s.expires_at, first_end);
        let later = t("2026-11-16T00:00:00Z");
        s.set_endpoints(vec![ep("b", &["b.example"])], later);
        assert_eq!(s.expires_at, Some(later + ChronoDuration::hours(24)));
    }

    #[test]
    fn reset_restarts_the_countdown_and_zero_hours_never_ends() {
        let now = t("2026-11-14T00:00:00Z");
        let mut s = WatchState::default();
        s.set_endpoints(vec![ep("a", &["a.example"])], now);
        let later = now + ChronoDuration::hours(20);
        s.reset_timer(later);
        assert_eq!(s.expires_at, Some(later + ChronoDuration::hours(24)));
        s.hours = 0;
        s.reset_timer(later);
        assert_eq!(s.expires_at, None);
        assert!(s.is_active(later + ChronoDuration::days(365)));
    }

    #[test]
    fn empty_set_disables_and_reset_does_nothing_when_off() {
        let now = t("2026-11-14T00:00:00Z");
        let mut s = WatchState::default();
        s.set_endpoints(vec![ep("a", &["a.example"])], now);
        s.set_endpoints(vec![], now);
        assert!(!s.is_active(now));
        assert_eq!(s.expires_at, None);
        s.reset_timer(now);
        assert_eq!(s.expires_at, None);
    }

    #[test]
    fn state_round_trips_and_missing_file_is_off() {
        let dir = std::env::temp_dir().join(format!("snoop-watch-test-{}", uuid::Uuid::now_v7()));
        let path = dir.join("watch.json");
        assert_eq!(load(&path).unwrap(), WatchState::default());
        let mut s = WatchState::default();
        s.set_endpoints(vec![ep("a", &["a.example"])], Utc::now());
        save(&path, &s).unwrap();
        assert_eq!(load(&path).unwrap(), s);
        std::fs::write(&path, "{not json").unwrap();
        assert!(load(&path).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn filter_follows_the_file_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!("snoop-watch-filter-{}", uuid::Uuid::now_v7()));
        let path = dir.join("watch.json");
        let f = WatchFilter::new(path.clone());
        assert!(!f.captures("a.example"));
        let mut s = WatchState::default();
        s.set_endpoints(vec![ep("a", &["a.example"])], Utc::now());
        save(&path, &s).unwrap();
        assert!(f.captures("api.a.example"));
        assert!(!f.captures("b.example"));
        std::fs::write(&path, "garbage").unwrap();
        // mtime may not change within the same second on some filesystems;
        // force a distinct one.
        let later = SystemTime::now() + std::time::Duration::from_secs(5);
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(later).unwrap();
        assert!(!f.captures("a.example"));
        std::fs::remove_file(&path).unwrap();
        assert!(!f.captures("a.example"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn candidates_include_signed_out_and_manifest_providers() {
        let store = PiStore::from_sources(
            Some(
                r#"{
                "antigravity": {"baseUrl": "https://daily-cloudcode-pa.googleapis.com", "models": []},
                "google": {"baseUrl": "https://generativelanguage.googleapis.com/v1beta", "models": []},
                "xai": {"baseUrl": "https://api.x.ai/v1", "models": []}
            }"#,
            ),
            None,
        );
        let registry = crate::provider_matcher::ProviderRegistry::load_manifests_default();
        let got = candidates(&registry, &store, |id| match id {
            "antigravity" => Some("oauth".into()),
            "google" => Some("api_key".into()),
            _ => None,
        });
        let ids: Vec<_> = got.iter().map(|c| c.provider.as_str()).collect();
        assert_eq!(&ids[..3], ["antigravity", "google", "xai"]);
        assert!(
            got[0]
                .hosts
                .contains(&"cloudcode-pa.googleapis.com".to_string())
        );
        assert_eq!(got[1].auth, "api_key");
        assert_eq!(got[2].auth, "signed-out");
        let grok = got
            .iter()
            .find(|c| c.provider == "grok_build")
            .expect("Grok Build manifest candidate");
        assert_eq!(grok.auth, "manifest");
        assert!(grok.hosts.contains(&"cli-chat-proxy.grok.com".to_string()));
        assert_eq!(
            resolve_watch_id(&registry, &store, "grok_build"),
            Some((grok.hosts.clone(), false))
        );
        let manifest = got.iter().find(|c| c.auth == "manifest").unwrap();
        assert_eq!(
            resolve_watch_id(&registry, &store, &manifest.provider),
            Some((manifest.hosts.clone(), false))
        );
    }

    #[test]
    fn units_hold_the_port_and_never_inherit_the_proxy() {
        let text = unit_text(Path::new("/x/snoop"));
        assert!(text.contains("ExecStart=/x/snoop watch serve"));
        assert!(text.contains(&format!("Requires={SOCKET_NAME}")));
        assert!(
            !text.contains("ExecStopPost"),
            "stopping the daemon must not strand clients"
        );
        for name in ENV_NAMES.iter().chain(["HTTP_PROXY"].iter()) {
            assert!(text.contains(name), "unit must unset {name}");
        }
        let sock = socket_text(9990);
        assert!(sock.contains("ListenStream=127.0.0.1:9990"));
        assert!(sock.contains("WantedBy=sockets.target"));
    }

    #[test]
    fn fish_quoting_survives_quotes_and_backslashes() {
        assert_eq!(fish_quote(r"a'b\c"), r"'a\'b\\c'");
    }

    #[test]
    fn candidates_skip_local_loopback_providers_and_avoid_duplicating_store_hosts() {
        let store = PiStore::from_sources(
            Some(
                r#"{
                "qwen-heretic": {"baseUrl": "http://127.0.0.1:8080/v1", "models": []},
                "local-llama": {"baseUrl": "http://localhost:11434/v1", "models": []},
                "openai": {"baseUrl": "https://api.openai.com/v1", "models": []},
                "openai-codex": {"baseUrl": "https://chatgpt.com/backend-api", "models": []}
            }"#,
            ),
            None,
        );
        let registry = crate::provider_matcher::ProviderRegistry::load_manifests_default();
        let got = candidates(&registry, &store, |_| Some("oauth".into()));
        assert!(!got.iter().any(|c| c.provider == "qwen-heretic"));
        assert!(!got.iter().any(|c| c.provider == "local-llama"));
        assert_eq!(resolve_watch_id(&registry, &store, "qwen-heretic"), None);

        let openai = got.iter().find(|c| c.provider == "openai").unwrap();
        assert_eq!(openai.hosts, vec!["api.openai.com".to_string()]);
        let codex = got.iter().find(|c| c.provider == "openai-codex").unwrap();
        assert_eq!(codex.hosts, vec!["chatgpt.com".to_string()]);
    }

    #[test]
    fn candidates_work_without_pi_store_via_builtin_catalog() {
        let store = PiStore::empty();
        let registry = crate::provider_matcher::ProviderRegistry::load_manifests_default();
        let got = candidates(&registry, &store, |_| None);
        assert!(got.iter().any(|c| c.provider == "openai"));
        assert!(got.iter().any(|c| c.provider == "anthropic"));
        let groq = got
            .iter()
            .find(|c| c.provider == "groq")
            .expect("groq from builtin catalog");
        assert_eq!(groq.hosts, vec!["api.groq.com".to_string()]);
        assert_eq!(groq.auth, "catalog");
        assert_eq!(
            resolve_watch_id(&registry, &store, "groq"),
            Some((vec!["api.groq.com".to_string()], false))
        );
    }
}
