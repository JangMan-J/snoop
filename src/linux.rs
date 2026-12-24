//! Linux host integration: systemd Watch and Envoy split DNS.
use super::{PROXY_PORT, get_log_dir, get_proxy_port, termination_signal, warn_on_foreign_daemon};
use anyhow::{Context, Result, bail};
use clap::Subcommand;
use snoop::proxy;
use std::io::IsTerminal;
use std::path::PathBuf;

#[derive(Subcommand, Debug, PartialEq)]
pub enum WatchAction {
    /// Add providers to the watch list
    On {
        #[arg(required = true)]
        providers: Vec<String>,
    },
    /// Remove providers from the watch list (all if omitted)
    Off { providers: Vec<String> },
    /// Reset the watch expiration timer
    Reset,
    /// Service main process (snoop-watch.service)
    #[command(hide = true)]
    Serve,
    /// Remove the exported environment (service stop hook)
    #[command(hide = true)]
    EnvOff,
}

#[derive(clap::Args, Debug, PartialEq, Clone)]
pub struct TapOpts {
    /// Envoy admin authority (host:port)
    #[arg(long, default_value = "127.0.0.1:9901")]
    admin: String,
    /// Front-door authority for canary requests (host:port)
    #[arg(long, default_value = "127.0.0.1:20128")]
    front: String,
    /// Non-loopback front authority for the LAN-chain canary (default: this host's Tailscale IPv4)
    #[arg(long)]
    lan_front: Option<String>,
    /// Tap root Envoy writes into
    #[arg(long)]
    tap_root: Option<PathBuf>,
    /// Controller state directory
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

#[derive(Subcommand, Debug, PartialEq)]
pub enum TapAction {
    /// Start a tap session (or renew the active one's lease)
    On {
        /// Lease length before auto-expiry (e.g. 30m, 2h; 0 = no lease)
        #[arg(long = "for", default_value = "1h")]
        duration: String,
        /// Stay on even if the canary exchange is not observed tapped
        #[arg(long)]
        allow_unverified: bool,
        #[command(flatten)]
        opts: TapOpts,
    },
    /// Stop the active tap session and drain it
    Off {
        #[command(flatten)]
        opts: TapOpts,
    },
    /// Show tap session state
    Status {
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        opts: TapOpts,
    },
    /// Import a closed tap session into an ordinary snoop capture
    Import {
        /// Session id (default: most recent)
        #[arg(long)]
        session: Option<String>,
        /// Access log to join on (default: beside the tap root)
        #[arg(long)]
        access_log: Option<PathBuf>,
        #[command(flatten)]
        opts: TapOpts,
    },
    /// Lease-expiry entry point (run by the systemd transient timer)
    Expire {
        #[arg(long)]
        token: String,
        #[command(flatten)]
        opts: TapOpts,
    },
    /// Internal close-watcher process
    #[command(hide = true)]
    WatchInternal {
        #[arg(long)]
        session_dir: PathBuf,
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        stop_file: PathBuf,
    },
}

#[derive(Subcommand, Debug, PartialEq)]
pub enum EnvoyAction {
    /// Legacy session tap on the :20128 front door (/direct/ routes); separate from `snoop watch`
    #[command(hide = true)]
    Tap {
        #[command(subcommand)]
        action: TapAction,
    },
    /// Enable machine-wide Split-DNS routing to Envoy :443
    #[command(alias = "enable", long_about = snoop::envoy_sni_host::ROUTING_WARNING)]
    On {
        /// Local TCP port for Envoy SNI listener (default: 20443)
        #[arg(long)]
        sni_port: Option<u16>,
        /// Loopback Split-DNS address (default: 127.0.0.55)
        #[arg(long)]
        local_ip: Option<String>,
        /// Front-door HTTP port (default: 20128)
        #[arg(long)]
        front_port: Option<u16>,
        /// Envoy admin address (default: 127.0.0.1:9901)
        #[arg(long)]
        admin_addr: Option<String>,
    },
    /// Disable Split-DNS routing (--clean stops dnsmasq and clears CA env)
    #[command(alias = "disable")]
    Off {
        /// Stop snoop-dnsmasq, delete nftables redirect and loopback IP, and clear CA env
        #[arg(long)]
        clean: bool,
    },
    /// Print Split-DNS and Envoy status
    Status,
    /// Debug: write the generated certs, Envoy config, and dnsmasq config without applying them
    #[command(hide = true)]
    SetupSni {
        /// Output path for Envoy YAML config
        #[arg(long)]
        envoy_out: Option<PathBuf>,
        /// Output path for dnsmasq Split-DNS config
        #[arg(long)]
        dnsmasq_out: Option<PathBuf>,
        /// Directory where single-SAN leaf certs are written (host view)
        #[arg(long)]
        certs_dir: Option<PathBuf>,
        /// Directory path Envoy reads certs from (default: same as --certs-dir)
        #[arg(long)]
        envoy_certs_dir: Option<PathBuf>,
        /// Target IPv4 address dnsmasq resolves intercepted API domains to (default 127.0.0.55)
        #[arg(long, default_value = snoop::envoy_sni::DEFAULT_LOCAL_SPLIT_DNS_IP)]
        target_ip: String,
        /// Addresses dnsmasq listens on (default: 127.0.0.55 loopback only)
        #[arg(long = "listen", default_values_t = vec![snoop::envoy_sni::DEFAULT_LOCAL_SPLIT_DNS_IP.to_string()])]
        listen_addrs: Vec<String>,
        /// Optional Tailscale IPv4 for Envoy front_door :20128 (omitted by default for pure machine-local mode)
        #[arg(long)]
        tailscale_ip: Option<String>,
        /// Local TCP port Envoy's SNI listener binds (default 20443)
        #[arg(long, default_value_t = snoop::envoy_sni::DEFAULT_SNI_LISTENER_PORT)]
        sni_port: u16,
        /// Check a policy-routing script (default `/usr/local/libexec/floating-egress-routes` when present) for getaddrinfo Split-DNS conflicts
        #[arg(long)]
        floating_egress_script: Option<PathBuf>,
        /// Print space-separated `~<host>` tokens for `resolvectl domain snoop-dns0` and exit
        #[arg(long)]
        print_domains: bool,
        /// Optional existing Tailscale HTTPS SNI hostname to multiplex on :443
        #[arg(long)]
        ts_https_host: Option<String>,
        #[arg(long)]
        ts_cert: Option<PathBuf>,
        #[arg(long)]
        ts_key: Option<PathBuf>,
        /// Routes `<prefix>=<local_port>` for `--ts-https-host` (repeatable, e.g. `/z=8084`, `/=9750`)
        #[arg(long = "ts-route")]
        ts_routes: Vec<String>,
    },
}

pub(super) fn handle_envoy(action: EnvoyAction) -> Result<()> {
    let action = match action {
        EnvoyAction::Tap { action } => action,
        EnvoyAction::On {
            sni_port,
            local_ip,
            front_port,
            admin_addr,
        } => {
            eprintln!("Warning: {}", snoop::envoy_sni_host::ROUTING_WARNING);
            let msg = snoop::envoy_sni_host::enable(&snoop::envoy_sni_host::EnableOptions {
                sni_port,
                local_ip,
                front_port,
                admin_addr,
            })?;
            println!("{msg}");
            return recommit_watch();
        }
        EnvoyAction::Off { clean } => {
            println!("{}", snoop::envoy_sni_host::disable(clean)?);
            return recommit_watch();
        }
        EnvoyAction::Status => {
            print!("{}", snoop::envoy_sni_host::status());
            return Ok(());
        }
        EnvoyAction::SetupSni {
            envoy_out,
            dnsmasq_out,
            certs_dir,
            envoy_certs_dir,
            target_ip,
            listen_addrs,
            tailscale_ip,
            sni_port,
            floating_egress_script,
            print_domains,
            ts_https_host,
            ts_cert,
            ts_key,
            ts_routes,
        } => {
            let _ = snoop::interceptor::deploy_interceptor();
            let store = snoop::pi_store::PiStore::load_default();
            let registry = snoop::provider_matcher::ProviderRegistry::load_manifests_default();
            let specs = snoop::envoy_sni::derive_sni_hosts(&registry, &store);

            let check_path = floating_egress_script
                .unwrap_or_else(|| PathBuf::from("/usr/local/libexec/floating-egress-routes"));
            if let Ok(script_text) = std::fs::read_to_string(&check_path) {
                let conflicts = snoop::envoy_sni::floating_egress_conflicts(&script_text, &specs);
                if !conflicts.is_empty() {
                    anyhow::bail!(
                        "{} uses socket.getaddrinfo() on configured host(s) [{}], which conflicts with policy routing when Split-DNS is enabled; resolve those hosts against 1.1.1.1/8.8.8.8 first",
                        check_path.display(),
                        conflicts.join(", ")
                    );
                }
            }

            if print_domains {
                println!(
                    "{}",
                    snoop::envoy_sni::resolved_routing_domains(&specs).join(" ")
                );
                return Ok(());
            }

            let hub_state = snoop::envoy_sni::default_hub_state_dir();
            let certs_dir = certs_dir.unwrap_or_else(|| hub_state.join("certs"));
            let envoy_out = envoy_out.ok_or_else(|| {
                anyhow::anyhow!("--envoy-out is required unless --print-domains is set")
            })?;
            let dnsmasq_out = dnsmasq_out.ok_or_else(|| {
                anyhow::anyhow!("--dnsmasq-out is required unless --print-domains is set")
            })?;

            std::fs::create_dir_all(hub_state.join("tap/sessions/watch"))?;
            let access_log_path = hub_state.join("access.jsonl");
            if !access_log_path.exists() {
                std::fs::write(&access_log_path, b"")?;
            }

            let ca = snoop::tls_authority::TlsAuthority::load_default()?;
            snoop::envoy_sni::ensure_host_certs(&ca, &certs_dir, &specs)?;

            let dnsmasq_text =
                snoop::envoy_sni::render_dnsmasq_conf(&specs, &target_ip, &listen_addrs);
            if let Some(parent) = dnsmasq_out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&dnsmasq_out, dnsmasq_text)?;

            let extra_https_host = match (ts_https_host, ts_cert, ts_key) {
                (Some(server_name), Some(cert_path), Some(key_path)) => {
                    let mut routes = Vec::new();
                    for spec in &ts_routes {
                        let (prefix, port_str) = spec.rsplit_once('=').with_context(|| {
                            format!("invalid --ts-route '{spec}', expected PREFIX=PORT")
                        })?;
                        routes.push((prefix.to_string(), port_str.parse::<u16>()?));
                    }
                    Some(snoop::envoy_sni::ExtraHttpsHost {
                        server_name,
                        cert_path,
                        key_path,
                        routes,
                    })
                }
                _ => None,
            };

            let snoop_ca = snoop::interceptor::ca_cert_path();
            let opts = snoop::envoy_sni::EnvoySniConfigOptions {
                tailscale_ipv4: tailscale_ip,
                sni_listener_port: sni_port,
                certs_dir: envoy_certs_dir.unwrap_or(certs_dir),
                snoop_ca_cert_path: snoop_ca.is_file().then_some(snoop_ca),
                extra_https_host,
                access_log_path,
                tap_prefix: hub_state
                    .join("tap/current/t")
                    .to_string_lossy()
                    .into_owned(),
                ..snoop::envoy_sni::EnvoySniConfigOptions::default()
            };
            let envoy_text = snoop::envoy_sni::render_envoy_config(&opts, &specs);
            if let Some(parent) = envoy_out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&envoy_out, envoy_text)?;

            let hosts: Vec<&str> = specs.iter().map(|s| s.host.as_str()).collect();
            println!(
                "generated {} SNI host(s) -> envoy: {} | dnsmasq: {}\nhosts: {}",
                specs.len(),
                envoy_out.display(),
                dnsmasq_out.display(),
                hosts.join(", ")
            );
            return Ok(());
        }
    };
    let make = |o: &TapOpts| {
        snoop::envoy_tap::TapController::new(
            o.admin.clone(),
            o.front.clone(),
            o.tap_root.clone(),
            o.state_dir.clone(),
        )
    };
    let message = match action {
        TapAction::On {
            duration,
            allow_unverified,
            opts,
        } => {
            let mut extra = vec![
                "--admin".to_string(),
                opts.admin.clone(),
                "--front".to_string(),
                opts.front.clone(),
            ];
            if let Some(auth) = &opts.lan_front {
                extra.push("--lan-front".to_string());
                extra.push(auth.clone());
            }
            if let Some(p) = &opts.tap_root {
                extra.push("--tap-root".to_string());
                extra.push(p.to_string_lossy().to_string());
            }
            if let Some(p) = &opts.state_dir {
                extra.push("--state-dir".to_string());
                extra.push(p.to_string_lossy().to_string());
            }
            make(&opts).on(
                snoop::envoy_tap::parse_duration(&duration)?,
                allow_unverified,
                opts.lan_front.as_deref(),
                &extra,
            )?
        }
        TapAction::Off { opts } => make(&opts).off()?,
        TapAction::Import {
            session,
            access_log,
            opts,
        } => make(&opts)
            .import_session(session.as_deref(), access_log.as_deref())?
            .to_string(),
        TapAction::Status { json, opts } => make(&opts).status(json)?,
        TapAction::Expire { token, opts } => make(&opts).expire(&token)?,
        TapAction::WatchInternal {
            session_dir,
            journal,
            stop_file,
        } => {
            snoop::envoy_tap::watch_session(&session_dir, &journal, &stop_file)?;
            return Ok(());
        }
    };
    println!("{message}");
    Ok(())
}

/// Provider identity from pi's store. The store is advisory: every path here
/// works, and exits 0, when it is missing or corrupt (except `sync --check`
/// drift, which exits 1 only when the store was readable).
fn watch_capture_dir(state: &snoop::watch::WatchState) -> String {
    state
        .log_dir
        .clone()
        .unwrap_or_else(|| snoop::capture_help::watch_capture_root(&get_log_dir()))
}

fn endpoint_capture_infos(
    state: &snoop::watch::WatchState,
    dir: &str,
    effective_port: u16,
) -> Vec<snoop::capture_help::EndpointCaptureInfo> {
    use snoop::pi_store::PiStore;
    use snoop::provider_matcher::ProviderRegistry;
    let store = PiStore::load_default();
    let registry = ProviderRegistry::load_manifests_default();
    let endpoints: Vec<(String, Vec<String>)> = state
        .endpoints
        .iter()
        .map(|e| (e.provider.clone(), e.hosts.clone()))
        .collect();
    snoop::capture_help::describe_endpoints(dir, effective_port, &endpoints, &registry, &store)
}

struct WatchRuntime {
    service_pid: Option<u64>,
    socket: bool,
    envoy_up: bool,
    ext_proc_socket: PathBuf,
}

impl WatchRuntime {
    fn read(cfg: &snoop::envoy_sni_host::EnvoyHostConfig) -> Self {
        let home = dirs::home_dir().unwrap_or_default();
        Self {
            service_pid: snoop::watch::service_pid(),
            socket: snoop::watch::socket_active(),
            envoy_up: snoop::envoy_sni::envoy_admin_reachable(&cfg.admin_addr),
            ext_proc_socket: cfg.resolved_ext_proc_socket(&home),
        }
    }

    fn feedback(
        &self,
        state: &snoop::watch::WatchState,
        now: chrono::DateTime<chrono::Utc>,
    ) -> snoop::watch::RecordingFeedback {
        use snoop::watch::RecordingRoute::*;
        let route = if state.is_expired(now) {
            TimerExpired
        } else if !state.is_active(now) {
            Off
        } else if state.uses_envoy_sni() {
            if !self.envoy_up {
                EnvoyUnavailable
            } else if self.service_pid.is_none() || !self.ext_proc_socket.exists() {
                EnvoyRecorderUnavailable
            } else {
                EnvoyRecorderAvailable
            }
        } else {
            proxy_recording_route(state.port, self.service_pid, self.socket)
        };
        snoop::watch::RecordingFeedback::read(state, &watch_capture_dir(state), now, route)
    }
}

fn proxy_recording_route(
    port: u16,
    pid: Option<u64>,
    socket: bool,
) -> snoop::watch::RecordingRoute {
    use snoop::watch::RecordingRoute::*;
    if pid.is_some_and(|pid| snoop::daemon_lifecycle::health_pid(port) == Some(pid)) {
        ProxyListening
    } else if pid.is_some() || socket {
        ProxyServiceRunning
    } else {
        ProxyUnavailable
    }
}

fn print_watch_feedback(
    state: &snoop::watch::WatchState,
    feedback: &snoop::watch::RecordingFeedback,
    now: chrono::DateTime<chrono::Utc>,
) {
    println!("{}", feedback.route.description(state.port));
    println!("Timer: {}", state.describe_window(now));
    for endpoint in &state.endpoints {
        let result = feedback.provider_status(&endpoint.provider);
        if let Some(exchange) = feedback.last_exchanges.get(&endpoint.provider) {
            println!("  {:<16} {result} ({})", endpoint.provider, exchange.host);
        } else {
            println!("  {:<16} {result}", endpoint.provider);
        }
    }
    if let Some(hint) = feedback.route.launch_hint() {
        println!("{hint}");
    }
}

fn watch_log_port(state: &snoop::watch::WatchState) -> u16 {
    if state.uses_envoy_sni() {
        snoop::envoy_sni::LOGICAL_HTTPS_PORT
    } else {
        state.port
    }
}

fn print_watch_snapshot(
    state: &snoop::watch::WatchState,
    json: bool,
    after_apply: bool,
) -> Result<()> {
    use snoop::{envoy_sni, watch};
    let now = chrono::Utc::now();
    let envoy_cfg = snoop::envoy_sni_host::EnvoyHostConfig::load_default();
    let mut runtime = WatchRuntime::read(&envoy_cfg);
    let mut feedback = runtime.feedback(state, now);
    if after_apply {
        // Starting a Type=simple service can succeed before its proxy answers.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while matches!(feedback.route, watch::RecordingRoute::ProxyServiceRunning)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(100));
            runtime.service_pid = watch::service_pid();
            feedback = runtime.feedback(state, chrono::Utc::now());
        }
    }
    let port = watch_log_port(state);
    let dir = watch_capture_dir(state);
    if !json {
        print_watch_feedback(state, &feedback, now);
        println!("captures {}", proxy::capture_jsonl_glob(&dir, port));
        if after_apply
            && matches!(
                feedback.route,
                watch::RecordingRoute::ProxyServiceRunning
                    | watch::RecordingRoute::ProxyUnavailable
            )
        {
            bail!("Selection saved, but the Watch proxy could not be confirmed");
        }
        return Ok(());
    }

    let infos = endpoint_capture_infos(state, &dir, port);
    let captures =
        snoop::capture_help::capture_status_json(&dir, port, state.log_dir.is_some(), &infos);
    let runtime_keys = if runtime.envoy_up {
        let store = snoop::pi_store::PiStore::load_default();
        let registry = snoop::provider_matcher::ProviderRegistry::load_manifests_default();
        let specs = envoy_sni::derive_sni_hosts(&registry, &store);
        envoy_sni::read_envoy_runtime_keys(&envoy_cfg.admin_addr, &specs).ok()
    } else {
        None
    };
    let v = serde_json::json!({
        "active": state.is_active(now),
        "expired": state.is_expired(now),
        "path": if state.uses_envoy_sni() { "envoy" } else { "proxy" },
        "envoy_reachable": runtime.envoy_up,
        "envoy_runtime_keys": runtime_keys,
        "state": state,
        "state_file": watch::state_path(),
        "service_active": runtime.service_pid.is_some(),
        "socket_active": runtime.socket,
        "env_exported": watch::env_exported(),
        "recording": feedback,
        "captures": captures,
    });
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

/// After `snoop envoy on|off`, sync `watch.json` onto the path now in effect.
fn recommit_watch() -> Result<()> {
    let path = snoop::watch::state_path();
    let mut state = snoop::watch::load(&path)?;
    let attached = snoop::envoy_sni_host::split_dns_attached();
    let cfg = snoop::envoy_sni_host::EnvoyHostConfig::load_default();
    let home = dirs::home_dir().unwrap_or_default();
    if state.endpoints.is_empty() {
        let envoy_synced = attached
            && snoop::envoy_sni::sync_envoy_watch(
                &cfg.admin_addr,
                &cfg.resolved_state_dir(&home),
                &state,
            )
            .unwrap_or(false);
        state.backend = envoy_synced.then(|| snoop::envoy_sni::ENVOY_SNI_BACKEND.to_string());
        snoop::watch::save(&path, &state)?;
        snoop::watch::sync_environment(&state, &path);
        if attached {
            println!(
                "watch    not logging yet; run `snoop watch` or `snoop watch on <provider>` to select providers"
            );
        }
        return Ok(());
    }
    commit_watch(&mut state)?;
    let names: Vec<&str> = state
        .endpoints
        .iter()
        .map(|e| e.provider.as_str())
        .collect();
    if state.uses_envoy_sni() {
        println!("watch    logging [{}] through envoy", names.join(", "));
    } else {
        println!(
            "watch    still active [{}] — fell back to proxy (:{}); run `snoop watch off` to stop logging",
            names.join(", "),
            state.port
        );
    }
    Ok(())
}

fn commit_watch(state: &mut snoop::watch::WatchState) -> Result<()> {
    use snoop::{envoy_sni, watch};
    let path = watch::state_path();
    let cfg = snoop::envoy_sni_host::EnvoyHostConfig::load_default();
    let home = dirs::home_dir().unwrap_or_default();
    // Envoy records only when API hosts actually route to it; Envoy merely
    // running (admin reachable) is not enough.
    let envoy_synced = snoop::envoy_sni_host::split_dns_attached()
        && envoy_sni::sync_envoy_watch(&cfg.admin_addr, &cfg.resolved_state_dir(&home), state)
            .unwrap_or(false);
    state.backend = envoy_synced.then(|| envoy_sni::ENVOY_SNI_BACKEND.to_string());
    watch::save(&path, state)?;
    let _ = snoop::interceptor::deploy_interceptor();
    if state.is_active(chrono::Utc::now()) {
        watch::ensure_units_running(state.port)?;
    }
    watch::sync_environment(state, &path);
    Ok(())
}

fn print_watch_applied(state: &snoop::watch::WatchState) -> Result<()> {
    print_watch_snapshot(state, false, true)?;
    if state.is_active(chrono::Utc::now()) && !state.uses_envoy_sni() {
        println!(
            "{}",
            snoop::watch::fish_launch_check(state.port, &snoop::watch::state_path())
        );
    }
    Ok(())
}

fn commit_and_report_watch(state: &mut snoop::watch::WatchState) -> Result<()> {
    commit_watch(state)?;
    print_watch_applied(state)
}

pub(super) async fn handle_watch(
    action: Option<WatchAction>,
    json: bool,
    hours: Option<u64>,
    port: Option<u16>,
) -> Result<()> {
    use snoop::watch::{self, WatchEndpoint};
    let path = watch::state_path();
    let mut state = watch::load(&path)?;
    if json {
        if action.is_some() {
            bail!("use `snoop watch --json` without a subcommand");
        }
        return print_watch_snapshot(&state, true, false);
    }
    if action.is_none() && (!std::io::stdin().is_terminal() || !std::io::stdout().is_terminal()) {
        if hours.is_some() || port.is_some() {
            bail!(
                "changing watch settings without a terminal requires `snoop watch on` or `snoop watch reset`"
            );
        }
        return print_watch_snapshot(&state, false, false);
    }
    if let Some(h) = hours {
        state.hours = h;
    }
    if let Some(p) = port {
        state.port = p;
    }
    let now = chrono::Utc::now();

    match action {
        Some(WatchAction::Serve) => {
            return watch::serve(&get_log_dir(), termination_signal()).await;
        }
        Some(WatchAction::EnvOff) => {
            watch::clear_env();
            return Ok(());
        }
        Some(WatchAction::Reset) => {
            if state.endpoints.is_empty() {
                anyhow::bail!("nothing is watched; nothing to reset");
            }
            state.reset_timer(now);
            return commit_and_report_watch(&mut state);
        }
        Some(WatchAction::Off { providers }) => {
            if providers.is_empty() {
                state.disable_all();
            } else {
                let keep: Vec<_> = state
                    .endpoints
                    .iter()
                    .filter(|e| !providers.contains(&e.provider))
                    .cloned()
                    .collect();
                state.set_endpoints(keep, now);
            }
            return commit_and_report_watch(&mut state);
        }
        Some(WatchAction::On { providers }) => {
            let _ = snoop::interceptor::deploy_interceptor();
            let store = snoop::pi_store::PiStore::load_default();
            let registry = snoop::provider_matcher::ProviderRegistry::load_manifests_default();
            let has_pi = watch::pi_available();
            let mut endpoints = state.endpoints.clone();
            for id in providers {
                let Some((hosts, is_store)) = watch::resolve_watch_id(&registry, &store, &id)
                else {
                    anyhow::bail!("unknown or unwatchable provider '{id}'");
                };
                if is_store && has_pi && watch::pi_auth_check(&id).is_none() {
                    eprintln!("warning: pi reports '{id}' is not signed in");
                }
                endpoints.retain(|e| e.provider != id);
                endpoints.push(WatchEndpoint {
                    provider: id,
                    hosts,
                });
            }
            state.set_endpoints(endpoints, now);
            return commit_and_report_watch(&mut state);
        }
        None => {}
    }

    let has_pi = watch::pi_available();
    eprintln!("loading known providers...");
    let store = snoop::pi_store::PiStore::load_default();
    let registry = snoop::provider_matcher::ProviderRegistry::load_manifests_default();
    let mut rows = if has_pi {
        watch::candidates(&registry, &store, watch::pi_auth_check)
    } else {
        watch::candidates(&registry, &store, |_| None)
    };
    // Keep watched providers visible even if their sign-in lapsed, so they
    // can be turned off here.
    for e in &state.endpoints {
        if !rows.iter().any(|r| r.provider == e.provider) {
            rows.push(watch::Candidate {
                provider: e.provider.clone(),
                name: None,
                hosts: e.hosts.clone(),
                auth: "signed-out".into(),
            });
        }
    }
    let mut picker = snoop::watch_picker::Picker::new(rows, &state.providers());
    let cfg = snoop::envoy_sni_host::EnvoyHostConfig::load_default();
    let applied = snoop::watch_picker::run(
        &mut picker,
        || {
            let saved = watch::load(&path)?;
            let now = chrono::Utc::now();
            let feedback = WatchRuntime::read(&cfg).feedback(&saved, now);
            Ok(snoop::watch_picker::PickerStatus::new(
                &saved,
                hours.unwrap_or(saved.hours),
                now,
                feedback,
                proxy::capture_jsonl_glob(&watch_capture_dir(&saved), watch_log_port(&saved)),
            ))
        },
        |endpoints, reset| {
            // The recorder can publish its log directory while the screen is open.
            let mut state = watch::load(&path)?;
            if let Some(h) = hours {
                state.hours = h;
            }
            if let Some(p) = port {
                state.port = p;
            }
            let now = chrono::Utc::now();
            state.set_endpoints(endpoints, now);
            if reset {
                state.reset_timer(now);
            }
            commit_watch(&mut state)
        },
    )?;
    if applied {
        print_watch_applied(&watch::load(&path)?)?;
    }
    Ok(())
}

pub(super) fn warn_if_envoy_routing() {
    if std::env::var("SNOOP_WATCH_NO_ENV").is_ok_and(|v| v == "1") {
        return;
    }
    if snoop::envoy_sni_host::split_dns_attached() {
        let watch_root = snoop::capture_help::watch_capture_root(&get_log_dir());
        eprintln!(
            "\x1b[1;33m[snoop]\x1b[0m warning: `snoop envoy` is currently on; API hosts resolve to 127.0.0.55 (Envoy) instead of direct upstreams.\n\
             [snoop] Run `snoop envoy off` first to capture via the proxy, or read Envoy captures from {watch_root}/443/<channel>/capture_*.jsonl (with `snoop watch on <provider>`)."
        );
    }
}

/// Report host services and select the standalone proxy port for status.
pub(super) fn print_host_status() -> u16 {
    let envoy_on = snoop::envoy_sni_host::split_dns_attached();
    let watch_state = snoop::watch::load(&snoop::watch::state_path()).unwrap_or_default();
    let now = chrono::Utc::now();
    println!(
        "envoy (side):   {}",
        if envoy_on {
            "on (API hosts -> 127.0.0.55 -> Envoy :443)"
        } else {
            "off"
        }
    );
    if watch_state.is_active(now) {
        let names: Vec<&str> = watch_state
            .endpoints
            .iter()
            .map(|e| e.provider.as_str())
            .collect();
        println!(
            "watch (logged): {} via {} ({})",
            names.join(", "),
            if watch_state.uses_envoy_sni() {
                "envoy"
            } else {
                "proxy"
            },
            watch_state.describe_window(now)
        );
    } else {
        println!("watch (logged): none");
    }

    let watch_owned = snoop::watch::socket_active();
    if watch_owned {
        println!(
            "watch service:  {} on 127.0.0.1:{} (snoop-watch.service; manage via `snoop watch`)",
            if snoop::watch::service_active() {
                "running"
            } else {
                "socket-ready"
            },
            watch_state.port
        );
        if snoop::watch::service_active() {
            warn_on_foreign_daemon(watch_state.port);
        }
    }

    if watch_owned && get_proxy_port() == watch_state.port {
        PROXY_PORT
    } else {
        get_proxy_port()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_confirms_only_a_proxy_reply_from_the_watch_service_pid() {
        use snoop::watch::RecordingRoute::{ProxyListening, ProxyServiceRunning};
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let replies = std::thread::spawn(move || {
            for pid in [123, 456] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(1)))
                    .unwrap();
                let count = stream.read(&mut [0; 1024]).unwrap();
                assert!(count > 0);
                write!(stream, "HTTP/1.0 200 OK\r\n\r\n{{\"pid\":{pid}}}").unwrap();
            }
        });
        assert!(matches!(
            proxy_recording_route(port, Some(123), true),
            ProxyListening
        ));
        assert!(matches!(
            proxy_recording_route(port, Some(123), true),
            ProxyServiceRunning
        ));
        replies.join().unwrap();
    }
}
