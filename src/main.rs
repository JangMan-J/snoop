#![allow(clippy::collapsible_if)]

use snoop::{corpus, db, diff, harness, live, map, provenance, proxy, replay};

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use live::live_view;
use proxy::ProxyServer;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

const PROXY_PORT: u16 = 9999;

pub fn get_proxy_port() -> u16 {
    std::env::var("SNOOP_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(PROXY_PORT)
}

#[derive(Parser, Debug)]
#[command(
    name = "snoop",
    // Tracks Cargo.toml; a hardcoded string drifts from the version
    // recorded in provenance and exports.
    version = env!("CARGO_PKG_VERSION"),
    about = "Capture and inspect LLM API traffic",
    disable_help_subcommand = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Start proxy daemon and print shell exports
    #[command(display_order = 9)]
    Start {
        /// Capture targets: full (default), redacted, shape, minimal, or comma list
        #[arg(long)]
        targets: Option<String>,
    },
    /// Stop proxy and watch daemons and print shell unsets
    #[command(display_order = 10)]
    Stop,
    /// Print envoy, watch, and proxy state
    #[command(display_order = 2)]
    Status,
    /// Inspect live capture streams in the terminal
    #[command(display_order = 5)]
    Live,
    /// Internal proxy daemon entry point
    #[command(hide = true)]
    Daemon {
        #[arg(short, long, default_value_t = PROXY_PORT)]
        port: u16,
        #[arg(long)]
        log_dir: Option<PathBuf>,
        /// Capture targets: full (default), redacted, shape, minimal, or comma list
        #[arg(long)]
        targets: Option<String>,
    },
    /// Execute command through an ephemeral HTTPS proxy
    #[command(display_order = 6)]
    Run {
        /// Capture targets: full (default), redacted, shape, minimal, or comma list
        #[arg(long)]
        targets: Option<String>,
        /// Also capture bidirectional stdin/stdout/stderr wire traffic
        #[arg(long)]
        stdio: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Execute command through proxy with run manifest provenance
    #[command(display_order = 7)]
    Capture {
        /// Capture targets: full (default), redacted, shape, minimal, or comma list
        #[arg(long)]
        targets: Option<String>,
        /// Write child stdout to FILE as NDJSON with monotonic timestamps
        #[arg(long)]
        stdout_log: Option<PathBuf>,
        /// Also capture bidirectional stdin/stdout/stderr wire traffic
        #[arg(long)]
        stdio: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Capture bidirectional stdin/stdout/stderr traffic of a child command
    #[command(display_order = 8)]
    Stdio {
        /// Channel name under <root>/stdio/<channel>/ (default: $SNOOP_CHANNEL, harness, or default)
        #[arg(long)]
        channel: Option<String>,
        /// Capture targets: full (default), redacted, shape, minimal, or comma list
        #[arg(long)]
        targets: Option<String>,
        /// Override capture root directory (default: $LOG_DIR or ~/.cache/snoop)
        #[arg(long)]
        log_dir: Option<PathBuf>,
        /// Collect and attach a RunManifest to recorded exchanges
        #[arg(long)]
        provenance: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Replay captured wire requests or prompt corpora
    #[command(display_order = 17)]
    Replay {
        #[command(subcommand)]
        mode: ReplayMode,
    },
    /// Diff two capture files
    #[command(display_order = 12)]
    Diff {
        left: String,
        right: String,
        #[arg(short, long, default_value = "default")]
        policy: String,
        /// Enable semantic diffing and structural rollup
        #[arg(short, long)]
        semantic: bool,
        /// Pairing strategy: auto, canonical, positional
        #[arg(long, default_value = "auto")]
        match_by: String,
    },
    /// Align equivalent fields across two capture files
    ///
    /// Groups exchanges by (harness, target_host, path), pairs positions within
    /// each group, and ranks recurring field mappings by support.
    #[command(display_order = 13)]
    Correspond {
        left: String,
        right: String,
        /// Minimum pairs required to rank an axis (default: 2)
        #[arg(long, default_value_t = 2)]
        min_support: usize,
        /// Pairing strategy: group, shared-blob, or positional
        #[arg(long, default_value = "group")]
        pair_by: String,
    },
    /// Print routes, tools, calls, and responses from a capture file
    ///
    /// Reads tool definitions from `http-raw` and `ws-raw` sidecars.
    #[command(display_order = 11)]
    ToolContract { capture: String },
    /// Attribute wire differences across control and treatment pairs
    #[command(display_order = 15)]
    Map {
        #[arg(short, long)]
        control: Option<String>,
        #[arg(short, long)]
        treatment: Option<String>,
        #[arg(short, long, default_value = "rulesets/v1.json")]
        rules: String,
        pos_control: Option<String>,
        pos_treatment: Option<String>,
    },
    /// Inspect and sync provider manifests with the local store
    #[command(display_order = 19)]
    Providers {
        #[command(subcommand)]
        action: ProvidersAction,
    },
    /// Select providers to log (interactive picker with no subcommand)
    ///
    /// Uses Envoy when `snoop envoy` is enabled, otherwise the :9990 HTTPS proxy.
    #[command(display_order = 4)]
    Watch {
        #[command(subcommand)]
        action: Option<WatchAction>,
        /// Window length in hours (0 = no automatic expiry)
        #[arg(long, global = true)]
        hours: Option<u64>,
        /// Proxy listen port (default: 9990)
        #[arg(long, global = true)]
        port: Option<u16>,
    },
    /// Control local Split-DNS Envoy routing
    ///
    /// Routes API hosts to local Envoy :443, installing certs, CA trust, and shell env.
    #[command(display_order = 3)]
    Envoy {
        #[command(subcommand)]
        action: EnvoyAction,
    },
    /// Import, query, and export the SQLite capture database
    #[command(display_order = 20)]
    Db {
        #[command(subcommand)]
        action: DbAction,
    },
    /// Audit wire parity against a first-party capture archive
    #[command(display_order = 14)]
    Parity {
        #[arg(value_name = "HARNESS_ARCHIVE")]
        pi_archive: String,
        first_party_archive: String,
        /// Filter to target_host + path substring
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Serve a captured cassette over local HTTP+SSE and WebSocket
    #[command(display_order = 18)]
    Stub {
        /// Address to listen on
        #[arg(long, default_value = "127.0.0.1:18400")]
        listen: std::net::SocketAddr,
        /// Capture .jsonl to replay (plus its sidecars/ and WS journals), or a
        /// v3 export bundle directory (export.ndjson + bytes/)
        #[arg(long)]
        cassette: PathBuf,
        /// Serve recorder-view `body_ref` bytes for capture-JSONL exchanges
        /// without raw wire bytes (labelled in output). Default: refuse them.
        #[arg(long)]
        allow_recorder_view_body: bool,
        /// Only apply fault-injection knobs to raw paths matching this glob
        #[arg(long)]
        only: Option<String>,
        /// Re-encode the response entity: gzip|zstd|br|identity
        #[arg(long)]
        encode: Option<String>,
        /// Replace the response status (pairs with --body)
        #[arg(long)]
        status: Option<u16>,
        /// Replace the response body with this file's bytes (pairs with --status)
        #[arg(long)]
        body: Option<PathBuf>,
        /// Close the socket after n SSE events or WS frames
        #[arg(long)]
        truncate_after: Option<usize>,
        /// Omit the final SSE event, then EOF cleanly
        #[arg(long)]
        drop_terminator: bool,
        /// Add or override a response header: name=value (repeatable)
        #[arg(long = "header")]
        headers: Vec<String>,
        /// End a WS session with a Close frame carrying this code
        #[arg(long)]
        ws_close: Option<u16>,
        /// End a WS session with a bare EOF instead of a Close frame
        #[arg(long)]
        ws_eof: bool,
        /// Echo permessage-deflate back on the WS upgrade (proves what snoop strips)
        #[arg(long)]
        accept_extensions: bool,
        /// Idle gap in ms before the first byte of a response
        #[arg(long, default_value_t = 0)]
        delay: u64,
        /// WS replay spacing scale: waits are divided by this (default 1.0)
        #[arg(long, default_value_t = 1.0)]
        speed: f64,
    },
    /// Configure Envoy, logging, and agent skill interactively
    #[command(display_order = 1)]
    Setup,
    /// Display capture modes, file layout, and subcommand help
    #[command(display_order = 21)]
    Help {
        /// Optional subcommand path (e.g. `watch`, `envoy on`)
        command: Vec<String>,
    },
}

#[derive(Subcommand, Debug, PartialEq)]
pub enum ReplayMode {
    /// Replay raw HTTP byte payloads to local echo or stub endpoint
    Wire {
        #[arg(short, long)]
        capture: String,
        #[arg(short, long)]
        target_url: String,
    },
    /// Drive prompts through target harnesses, capturing each harness's wire
    /// requests into per-harness archives for later `snoop diff`.
    /// `--source` is a capture archive or a `.txt`/`.jsonl` corpus file.
    /// `--synthetic` generates a built-in prompt corpus instead.
    /// `--harnesses` is a comma-separated list (pi,claude,codex,...).
    Prompts {
        /// Capture archive or corpus file to source prompts from.
        #[arg(short, long)]
        source: Option<String>,
        /// Use the built-in synthetic prompt corpus.
        #[arg(long)]
        synthetic: bool,
        /// Comma-separated harness names to replay through.
        #[arg(short = 'H', long)]
        harnesses: String,
        /// Output directory for per-harness capture archives.
        #[arg(short, long, default_value = "./snoop-replay-out")]
        out_dir: String,
        /// Print the plan and suggested diff commands without running.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand, Debug, PartialEq)]
pub enum WatchAction {
    /// Print watch window, providers, and capture paths
    Status {
        #[arg(long)]
        json: bool,
    },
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

#[derive(Subcommand, Debug, PartialEq)]
pub enum ProvidersAction {
    /// List store providers by how snoop recognizes them, the manifests that
    /// are manual-only, and the providers it cannot attribute
    Status {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Write a manifest for each store provider no manifest covers. With
    /// --check, change nothing and exit 1 when the files have drifted. A
    /// missing or corrupt store changes nothing and exits 0.
    Sync {
        #[arg(long)]
        check: bool,
        /// Manifest directory (default ~/.snoop/providers)
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Which provider attributes a request to HOST and PATH
    Explain {
        host: String,
        #[arg(default_value = "/")]
        path: String,
    },
}

#[derive(Subcommand, Debug, PartialEq)]
pub enum DbAction {
    /// Transactionally and idempotently import capture logs into snoop.db (<checkout>/snoop.db, or SNOOP_DB_PATH)
    Import {
        paths: Vec<String>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Query empirical observations and attribution assertions
    Query { sql: String },
    /// Export one capture file as contract-v3 interchange records (NDJSON plus a bytes/ bundle)
    ExportContract {
        /// Capture .jsonl to export
        #[arg(long)]
        capture: String,
        /// Output .ndjson path; artifacts are written to bytes/ beside it
        #[arg(long)]
        out: String,
        /// Evidence class for every row: live-observation (default) or
        /// mock-serialization for bytes a local fixture produced
        #[arg(long, default_value = snoop::contract_export::EVIDENCE_CLASS)]
        evidence_class: String,
    },
}

fn handle_envoy(action: EnvoyAction) -> Result<()> {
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

/// Fast TCP check: is *anything* listening on the proxy port?
fn ensure_proxy_running(capture_spec: Option<&str>) -> Result<()> {
    let lifecycle = snoop::daemon_lifecycle::DaemonLifecycle::new();
    lifecycle.ensure_running(capture_spec)
}

/// Stops an ephemeral daemon started by `snoop run` / `capture` / `catalog`
/// when it drops, while leaving a pre-existing `snoop start` daemon alone.
struct OwnedProxyGuard(Option<snoop::daemon_lifecycle::DaemonLifecycle>);

impl Drop for OwnedProxyGuard {
    fn drop(&mut self) {
        if let Some(lifecycle) = self.0.take() {
            let _ = lifecycle.stop();
        }
    }
}

fn ensure_ephemeral_proxy(capture_spec: Option<&str>) -> Result<OwnedProxyGuard> {
    let lifecycle = snoop::daemon_lifecycle::DaemonLifecycle::new();
    let already_running = lifecycle.is_running();
    lifecycle.ensure_running(capture_spec)?;
    Ok(OwnedProxyGuard((!already_running).then_some(lifecycle)))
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

fn watch_summary(state: &snoop::watch::WatchState) -> String {
    let now = chrono::Utc::now();
    let mut out = format!("window   {}\n", state.describe_window(now));
    if state.endpoints.is_empty() {
        out.push_str("watching nothing\n");
    }
    for e in &state.endpoints {
        out.push_str(&format!("  {:<16} {}\n", e.provider, e.hosts.join(", ")));
    }
    out
}

fn print_watch_status(state: &snoop::watch::WatchState, json: bool) -> Result<()> {
    use snoop::{envoy_sni, watch};
    let now = chrono::Utc::now();
    let service = watch::service_active();
    let env = watch::env_exported();
    let envoy_cfg = snoop::envoy_sni_host::EnvoyHostConfig::load_default();
    let home = dirs::home_dir().unwrap_or_default();
    let envoy_up = envoy_sni::envoy_admin_reachable(&envoy_cfg.admin_addr);
    let envoy_mode = state.uses_envoy_sni();
    let effective_port = if envoy_mode {
        envoy_sni::LOGICAL_HTTPS_PORT
    } else {
        state.port
    };
    let dir = watch_capture_dir(state);
    let recorded = state.log_dir.is_some();
    let infos = endpoint_capture_infos(state, &dir, effective_port);
    let captures = snoop::capture_help::capture_status_json(&dir, effective_port, recorded, &infos);
    let runtime_keys = if envoy_up {
        let store = snoop::pi_store::PiStore::load_default();
        let registry = snoop::provider_matcher::ProviderRegistry::load_manifests_default();
        let specs = envoy_sni::derive_sni_hosts(&registry, &store);
        envoy_sni::read_envoy_runtime_keys(&envoy_cfg.admin_addr, &specs).ok()
    } else {
        None
    };
    if json {
        let v = serde_json::json!({
            "active": state.is_active(now),
            "expired": state.is_expired(now),
            "path": if envoy_mode { "envoy" } else { "proxy" },
            "envoy_reachable": envoy_up,
            "envoy_runtime_keys": runtime_keys,
            "state": state,
            "state_file": watch::state_path(),
            "service_active": service,
            "socket_active": watch::socket_active(),
            "env_exported": env,
            "captures": captures,
        });
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }
    print!("{}", watch_summary(state));
    print!(
        "{}",
        snoop::capture_help::render_capture_status(&dir, recorded, &infos)
    );
    if envoy_mode {
        let ext_sock = envoy_cfg.resolved_ext_proc_socket(&home);
        println!(
            "path     envoy (side path via `snoop envoy on`; admin {} {}, ext_proc {})",
            envoy_cfg.admin_addr,
            if envoy_up { "reachable" } else { "down" },
            if ext_sock.exists() {
                "ready"
            } else {
                "stopped"
            }
        );
        let watched: Vec<&str> = state
            .endpoints
            .iter()
            .map(|e| e.provider.as_str())
            .collect();
        println!(
            "logging  {}",
            if watched.is_empty() {
                "none — run `snoop watch on <provider>` or `snoop watch` to log".to_string()
            } else {
                format!("{} (streaming ext_proc)", watched.join(", "))
            }
        );
    } else {
        println!("path     proxy (middle path on 127.0.0.1:{})", state.port);
    }
    println!(
        "socket   127.0.0.1:{} {} ({})",
        state.port,
        if watch::socket_active() {
            "listening"
        } else {
            "closed"
        },
        watch::SOCKET_NAME
    );
    println!(
        "daemon   {} ({})",
        if service { "running" } else { "idle" },
        watch::UNIT_NAME
    );
    println!(
        "env      {}",
        if env {
            "exported to fish and systemd user units"
        } else if envoy_mode {
            "no proxy env needed (Split-DNS :443)"
        } else {
            "not exported"
        }
    );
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
    let effective_port = if state.uses_envoy_sni() {
        envoy_sni::LOGICAL_HTTPS_PORT
    } else {
        state.port
    };
    eprintln!(
        "{}",
        snoop::capture_help::capture_notice(&watch_capture_dir(state), effective_port)
    );
    print!("{}", watch_summary(state));
    Ok(())
}

async fn handle_watch(
    action: Option<WatchAction>,
    hours: Option<u64>,
    port: Option<u16>,
) -> Result<()> {
    use snoop::watch::{self, WatchEndpoint};
    let path = watch::state_path();
    let mut state = watch::load(&path)?;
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
        Some(WatchAction::Status { json }) => return print_watch_status(&state, json),
        Some(WatchAction::Reset) => {
            if state.endpoints.is_empty() {
                anyhow::bail!("nothing is watched; nothing to reset");
            }
            state.reset_timer(now);
            return commit_watch(&mut state);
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
            return commit_watch(&mut state);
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
            return commit_watch(&mut state);
        }
        None => {}
    }

    // Picker.
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        anyhow::bail!("the picker needs a terminal; use `snoop watch status|on|off|reset`");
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
    let dir = watch_capture_dir(&state);
    let envoy_on = snoop::envoy_sni_host::split_dns_attached();
    let effective_port = if envoy_on {
        snoop::envoy_sni::LOGICAL_HTTPS_PORT
    } else {
        state.port
    };
    let header = format!(
        "path:   {} (:{})   window: {} (new: {})\n\
         hint:   run `snoop watch status` for per-endpoint shapes and manifests",
        if envoy_on { "envoy" } else { "proxy" },
        effective_port,
        state.describe_window(now),
        if state.hours == 0 {
            "until disabled".to_string()
        } else {
            format!("{}h", state.hours)
        }
    );
    let footer = snoop::capture_help::picker_footer(&dir, effective_port);
    use snoop::watch_picker::Outcome;
    let watched_fallback = state.endpoints.clone();
    let outcome = snoop::watch_picker::run_with_refresh(&mut picker, &header, &footer, |p| {
        let (count, _) = snoop::envoy_sni_host::refresh_endpoints()?;
        let store = snoop::pi_store::PiStore::load_default();
        let registry = snoop::provider_matcher::ProviderRegistry::load_manifests_default();
        let mut refreshed = if watch::pi_available() {
            watch::candidates(&registry, &store, watch::pi_auth_check)
        } else {
            watch::candidates(&registry, &store, |_| None)
        };
        for e in &watched_fallback {
            if !refreshed.iter().any(|r| r.provider == e.provider) {
                refreshed.push(watch::Candidate {
                    provider: e.provider.clone(),
                    name: None,
                    hosts: e.hosts.clone(),
                    auth: "signed-out".into(),
                });
            }
        }
        p.set_rows(refreshed);
        Ok(format!("refreshed {count} providers"))
    })?;
    match outcome {
        Outcome::Quit | Outcome::Continue | Outcome::Refresh => {
            println!("no changes");
            Ok(())
        }
        Outcome::DisableAll => {
            state.disable_all();
            commit_watch(&mut state)
        }
        Outcome::Apply => {
            state.set_endpoints(picker.endpoints(), now);
            commit_watch(&mut state)
        }
        Outcome::ResetTimer => {
            state.set_endpoints(picker.endpoints(), now);
            state.reset_timer(now);
            commit_watch(&mut state)
        }
    }
}

fn handle_providers(action: ProvidersAction) -> Result<()> {
    use snoop::pi_store::PiStore;
    use snoop::provider_matcher::ProviderRegistry;
    use snoop::provider_sync as sync;

    match action {
        ProvidersAction::Status { json } => {
            let store = PiStore::load_default();
            let registry = ProviderRegistry::load_manifests_default();
            let reconciliation = sync::reconcile(&registry, &store);
            if json {
                println!("{}", serde_json::to_string_pretty(&reconciliation)?);
            } else {
                print!("{}", sync::render_status(&store, &reconciliation));
            }
            Ok(())
        }
        ProvidersAction::Sync { check, dir } => {
            if !check && dir.is_none() {
                let _ = snoop::interceptor::deploy_interceptor();
            }
            let dir = dir.unwrap_or_else(snoop::interceptor::providers_dir);
            let store = PiStore::load_default();
            let plan = sync::plan(&dir, &store);
            if !plan.reconciliation.usable {
                eprintln!(
                    "[snoop providers] pi store unusable (store: {}, models.json: {}); nothing to sync, capture uses the checked-in manifests",
                    plan.reconciliation.store_state, plan.reconciliation.overrides_state
                );
                return Ok(());
            }
            for action in &plan.actions {
                println!("{}", serde_json::to_string(action)?);
            }
            let drift = plan.drift().len();
            if check {
                if drift > 0 {
                    bail!(
                        "{drift} generated manifest(s) in {} drifted from pi's store; run `snoop providers sync`",
                        dir.display()
                    );
                }
                eprintln!(
                    "[snoop providers] {} is in sync with pi's store",
                    dir.display()
                );
            } else {
                plan.apply()
                    .with_context(|| format!("writing {}", dir.display()))?;
                eprintln!(
                    "[snoop providers] {drift} change(s) applied in {}",
                    dir.display()
                );
            }
            Ok(())
        }
        ProvidersAction::Explain { host, path } => {
            let store = PiStore::load_default();
            let mut registry = ProviderRegistry::load_manifests_default();
            let reconciliation = sync::reconcile(&registry, &store);
            registry.apply(&reconciliation);
            println!(
                "{}",
                sync::explain(&registry, &reconciliation, &host, &path)
            );
            Ok(())
        }
    }
}

fn warn_if_envoy_routing() {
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

fn handle_start(targets: Option<&str>) -> Result<()> {
    warn_if_envoy_routing();
    ensure_proxy_running(targets)?;
    let port = get_proxy_port();
    eprintln!(
        "{}",
        snoop::capture_help::capture_notice(&get_log_dir(), port)
    );
    if std::io::stdout().is_terminal() {
        eprintln!("\x1b[1;32m[snoop]\x1b[0m Snoop daemon active on http://127.0.0.1:{port}");
        eprintln!("\x1b[1;36m[snoop]\x1b[0m Interactive shell snooping enabled!\n");
    }
    let int_path = snoop::interceptor::interceptor_path();
    let cur_opts = std::env::var("NODE_OPTIONS").ok();
    let node_opts = snoop::harness_runner::append_node_preload(cur_opts.as_deref(), &int_path);
    println!("export NODE_OPTIONS=\"{}\"", node_opts);

    let config = snoop::harness_runner::InterceptionConfig {
        honors_proxy_env: true,
        trust_mode: snoop::harness_runner::TrustMode::Both,
        extra_env: Default::default(),
    };
    let overlay = snoop::harness_runner::InterceptionEnv::new(port, "", &config, true);
    for export_line in overlay.shell_exports() {
        println!("{}", export_line);
    }
    println!("export NO_PROXY=\"\"");
    if let Some(spec) = targets {
        println!(
            "export {}=\"{}\"",
            snoop::capture_spec::CAPTURE_TARGETS_ENV,
            spec
        );
    }
    Ok(())
}

fn handle_stop() -> Result<()> {
    let explicit_port = std::env::var("SNOOP_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok());
    let watch_path = snoop::watch::state_path();
    let mut watch_state = snoop::watch::load(&watch_path).unwrap_or_default();

    // Explicit custom SNOOP_PORT (not default proxy or watch) stays strictly port-scoped.
    if let Some(p) = explicit_port {
        if p != PROXY_PORT && p != watch_state.port {
            let lifecycle = snoop::daemon_lifecycle::DaemonLifecycle::new();
            lifecycle.stop()?;
            if std::io::stdout().is_terminal() {
                eprintln!("\x1b[1;33m[snoop]\x1b[0m Snoop daemon stopped.");
                eprintln!("\x1b[1;36m[snoop]\x1b[0m Interactive shell environment cleared.\n");
            }
            println!(
                "unset NODE_OPTIONS HTTPS_PROXY WSS_PROXY NO_PROXY ANTHROPIC_BASE_URL OPENAI_BASE_URL GEMINI_BASE_URL OLLAMA_HOST SNOOP_PORT {} {}",
                snoop::watch::WATCH_FILE_ENV,
                snoop::capture_spec::CAPTURE_TARGETS_ENV
            );
            return Ok(());
        }
    }

    // Stop the :9999 proxy daemon (if running), plus any active watch daemon/logging,
    // while leaving `snoop envoy` routing untouched.
    let state_path = dirs::home_dir()
        .unwrap_or_default()
        .join(".snoop")
        .join("daemon-state.json");
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("snoop"));
    let proxy_lifecycle =
        snoop::daemon_lifecycle::DaemonLifecycle::with_config(PROXY_PORT, state_path, exe);
    proxy_lifecycle.stop()?;

    let now = chrono::Utc::now();
    let no_systemd = std::env::var("SNOOP_WATCH_NO_ENV").is_ok_and(|v| v == "1");
    let watch_running = !no_systemd
        && (watch_state.is_active(now)
            || snoop::watch::service_active()
            || snoop::watch::socket_active());
    if watch_running {
        watch_state.disable_all();
        commit_watch(&mut watch_state)?;
        snoop::watch::disable_and_stop_units(watch_state.port);
    }

    if std::io::stdout().is_terminal() {
        eprintln!("\x1b[1;33m[snoop]\x1b[0m Snoop daemons stopped (envoy routing left as-is).");
        eprintln!("\x1b[1;36m[snoop]\x1b[0m Interactive shell environment cleared.\n");
    }
    println!(
        "unset NODE_OPTIONS HTTPS_PROXY WSS_PROXY NO_PROXY ANTHROPIC_BASE_URL OPENAI_BASE_URL GEMINI_BASE_URL OLLAMA_HOST SNOOP_PORT {} {}",
        snoop::watch::WATCH_FILE_ENV,
        snoop::capture_spec::CAPTURE_TARGETS_ENV
    );
    Ok(())
}

/// Handle `snoop replay prompts`: build a corpus, resolve harness specs,
/// run the replay engine, and print the report + suggested diff commands.
fn handle_prompt_replay(
    source: Option<String>,
    synthetic: bool,
    harnesses: &str,
    out_dir: &str,
    dry_run: bool,
) -> Result<()> {
    use snoop::replay::{ReplayEngine, ReplayPlan, suggest_diff_commands};

    let corpus = if synthetic {
        corpus::PromptCorpus::synthetic()
    } else if let Some(src) = source {
        let path = std::path::Path::new(&src);
        // Heuristic: if it parses as a capture archive (jsonl with records
        // whose bodies yield user prompts), use from_archive; otherwise treat
        // it as a corpus file. A `.txt`/`.jsonl` corpus with plain prompts
        // will fail archive extraction and fall through to from_file.
        match corpus::PromptCorpus::from_archive(path) {
            Ok(c) => c,
            // A bundle directory is never a corpus file: surface the bundle
            // error (with its limitations), not "Is a directory".
            Err(bundle_err) if snoop::bundle::looks_like_bundle(path) => return Err(bundle_err),
            Err(_) => corpus::PromptCorpus::from_file(path)?,
        }
    } else {
        bail!("--source <file> or --synthetic is required for `snoop replay prompts`");
    };

    let registry = harness::HarnessRegistry::load()?;
    let specs = registry.resolve_many(harnesses);
    if specs.is_empty() {
        bail!("no harnesses resolved from '{harnesses}'");
    }

    // Run-scoped label for the channel header: the --out-dir basename, so
    // two runs writing to different out_dirs get distinct run cohorts even
    // on the same harness/port.
    let run_id = out_dir
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("run")
        .to_string();

    let plan = ReplayPlan {
        corpus: corpus.clone(),
        harnesses: specs.clone(),
        out_dir: PathBuf::from(out_dir),
        daemon_port: 0,
        run_id,
    };

    eprintln!(
        "\x1b[1;36m[snoop replay]\x1b[0m {} prompts × {} harnesses → {}",
        corpus.len(),
        specs
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
            .join(","),
        out_dir
    );

    if dry_run {
        eprintln!("\x1b[1;33m[dry-run]\x1b[0m Plan only, no harnesses will be invoked.");
        for entry in &corpus.prompts {
            eprintln!(
                "  [{}] {}",
                entry.index,
                entry.text.chars().take(70).collect::<String>()
            );
        }
        return Ok(());
    }
    let handle = std::thread::spawn(move || ReplayEngine::run(plan));
    let report = handle.join().expect("replay thread panicked")?;
    // Print a compact per-harness summary.
    for hr in &report.harness_results {
        eprintln!(
            "\x1b[1;32m[snoop replay]\x1b[0m {}: {}/{} ok → {}",
            hr.harness,
            hr.successes,
            hr.prompts_run,
            hr.archive_path.display()
        );
    }

    // Suggest pairwise diff commands.
    let diffs = suggest_diff_commands(&report);
    if !diffs.is_empty() {
        eprintln!("\x1b[1;36m[snoop replay]\x1b[0m Compare with:");
        for cmd in &diffs {
            eprintln!("  {cmd}");
        }
    }

    let json = serde_json::to_string_pretty(&report)?;
    print_output(&json)
}

/// Daemon-on-port identity check: fetch /__snoop/health and compare the
/// daemon's reported binary against this process's own exe. A mismatch means
/// a stale test daemon (or another snoop build) is squatting on the port —
/// `snoop start` trusts health alone and captures would silently go nowhere.
fn warn_on_foreign_daemon(port: u16) {
    let mine = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    // Plain HTTP/1.0 over std TCP: this may run inside a tokio worker
    // (CLI entry is async), where reqwest::blocking would panic.
    let body = std::net::TcpStream::connect(("127.0.0.1", port))
        .and_then(|mut s| {
            use std::io::Read;
            s.write_all(
                format!("GET /__snoop/health HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                    .as_bytes(),
            )?;
            let mut buf = String::new();
            s.read_to_string(&mut buf)?;
            Ok(buf)
        })
        .ok();
    let health: Option<serde_json::Value> = body.and_then(|b| {
        let json = b.split("\r\n\r\n").nth(1).unwrap_or("");
        serde_json::from_str(json.trim()).ok()
    });
    if let Some(h) = health {
        let theirs = h.get("binary").and_then(|b| b.as_str());
        match theirs {
            Some(t) if Some(t) != mine.as_deref() => {
                println!(
                    "  \x1b[33m\u{26a0} Daemon binary differs from this snoop ({}).\x1b[0m",
                    t
                );
            }
            Some(_) => {}
            None => println!(
                "  \x1b[33m\u{26a0} Daemon did not report its binary (pre-identity build?).\x1b[0m"
            ),
        }
    }
}

/// Resolves on SIGTERM (what `snoop stop` and `kill` send) or Ctrl-C, so the
/// daemon can write open WebSocket turns before exiting.
async fn termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn get_log_dir() -> String {
    snoop::capture_help::log_root()
}

/// Root for snoop's durable data: the checkout this binary was built from. Captures and
/// the empirical database land there no matter which directory a harness runs snoop in.
fn data_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Empirical database path: `<checkout>/snoop.db`. Override with `SNOOP_DB_PATH`.
fn db_path() -> PathBuf {
    std::env::var_os("SNOOP_DB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| data_root().join("snoop.db"))
}

fn handle_status() -> Result<()> {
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

    let check_port = if watch_owned && get_proxy_port() == watch_state.port {
        PROXY_PORT
    } else {
        get_proxy_port()
    };
    let state_path = dirs::home_dir()
        .unwrap_or_default()
        .join(".snoop")
        .join("daemon-state.json");
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("snoop"));
    let lifecycle =
        snoop::daemon_lifecycle::DaemonLifecycle::with_config(check_port, state_path, exe);
    let status = lifecycle.status();
    if status.running {
        println!(
            "\x1b[1;32m● snoop daemon is ACTIVE\x1b[0m - listening on http://127.0.0.1:{}",
            status.port
        );
        if let Some(ref state) = status.state {
            if !state.capture_spec.is_empty() {
                println!("  Capture targets: \x1b[1m{}\x1b[0m", state.capture_spec);
            }
            if !state.pool_ports.is_empty() {
                println!(
                    "  Pool ports ({}): \x1b[1m{}\x1b[0m",
                    state.pool_ports.len(),
                    state
                        .pool_ports
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                );
            }
        }
        let log_dir = get_log_dir();
        if let Ok(latest) = live::find_latest_jsonl_log(&log_dir) {
            println!("  Active log record: \x1b[1m{}\x1b[0m", latest.display());
        }
        warn_on_foreign_daemon(status.port);
    } else {
        println!("\x1b[1;30m○ snoop daemon is INACTIVE\x1b[0m - proxy is not running");
    }
    Ok(())
}

fn run_harness(cmd_args: &[String], targets: Option<&str>, stdio: bool) -> Result<()> {
    if cmd_args.is_empty() {
        bail!("No command specified for snoop run");
    }
    if !stdio {
        warn_if_envoy_routing();
    }
    let proxy_guard = ensure_ephemeral_proxy(targets)?;
    let port = get_proxy_port();

    if !stdio {
        eprintln!(
            "\x1b[1;36m[snoop]\x1b[0m Executing \x1b[1m{}\x1b[0m with HTTP request shape snooping enabled...",
            cmd_args.join(" ")
        );
        eprintln!(
            "{}",
            snoop::capture_help::capture_notice(&get_log_dir(), port)
        );
    }

    let manifest = if stdio {
        None
    } else {
        snoop::provenance::ProvenanceCollector::collect_for_command(cmd_args).ok()
    };
    if let Some(ref m) = manifest {
        eprintln!(
            "\x1b[1;32m[snoop]\x1b[0m Provenance: \x1b[1m{}\x1b[0m (run: {}, harness: {})",
            m.capture_id, m.run_id, m.harness_name
        );
    }

    let stdio_opts = if stdio {
        Some(snoop::stdio::StdioCaptureOptions {
            log_dir: PathBuf::from(get_log_dir()),
            channel: snoop::stdio::resolve_stdio_channel(None, cmd_args),
            capture_spec: snoop::capture_spec::CaptureSpec::resolve(targets)?,
            provenance: None,
            stdout_log: None,
            install_signal_handlers: true,
        })
    } else {
        None
    };

    let runner = snoop::harness_runner::HarnessRunner::new()
        .with_inherit_stdio(true)
        .with_stdio_capture(stdio_opts);
    let outcome = runner.run_command(
        cmd_args,
        port,
        "run",
        &snoop::harness_runner::InterceptionConfig::default(),
        targets,
    )?;

    drop(proxy_guard);
    if !outcome.success {
        std::process::exit(outcome.exit_code.unwrap_or(1));
    }

    Ok(())
}

/// Manifest R3.1: launch a harness on a channel pinned to its run manifest.
/// The daemon stamps that manifest as `provenance` on every record arriving
/// on the allocated port, so concurrent clients on other ports stay
/// unattributed. Refuses rather than capturing anonymously when the daemon
/// cannot pin the manifest.
async fn capture_harness(
    cmd_args: &[String],
    targets: Option<&str>,
    stdout_log: Option<PathBuf>,
    stdio: bool,
) -> Result<()> {
    if cmd_args.is_empty() {
        bail!("No command specified for snoop capture");
    }
    if !stdio {
        warn_if_envoy_routing();
    }
    let proxy_guard = ensure_ephemeral_proxy(targets)?;
    let control = format!("http://127.0.0.1:{}/__snoop/channels", get_proxy_port());
    let mut manifest = provenance::collect_run_manifest(cmd_args)?;
    let channel = manifest.run_id.clone();

    // The CLI runs inside the tokio runtime, so this is the async client.
    let client = reqwest::Client::new();
    let health = client
        .get(format!(
            "http://127.0.0.1:{}/__snoop/health",
            get_proxy_port()
        ))
        .timeout(std::time::Duration::from_secs(3))
        .send()
        .await;
    manifest.capture_spec = match health {
        Ok(response) => response
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|health| health["capture_spec"].as_str().map(str::to_string)),
        Err(_) => None,
    };
    if manifest.capture_spec.is_none() && !stdio {
        eprintln!(
            "\x1b[1;33m[snoop capture]\x1b[0m Daemon health gave no capture spec; the run manifest will not record one"
        );
    }
    let response = client
        .post(&control)
        .json(&serde_json::json!({"channel": channel, "manifest": manifest}))
        .send()
        .await
        .context("allocating a capture channel from the snoop daemon")?;
    let status = response.status();
    let allocation: serde_json::Value = response.json().await.unwrap_or_default();
    let release = || client.delete(format!("{control}/{channel}")).send();
    if !status.is_success() {
        bail!(
            "the snoop daemon refused a capture channel (HTTP {status}): {}",
            allocation["error"].as_str().unwrap_or("no reason given")
        );
    }
    if allocation["provenance"] != serde_json::json!(true) {
        let _ = release().await;
        bail!(
            "the running snoop daemon does not attach run manifests; restart it (`snoop stop && snoop start`) and retry"
        );
    }
    let port = allocation["port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .context("the daemon's channel allocation named no port")?;
    if !stdio {
        eprintln!(
            "\x1b[1;32m[snoop capture]\x1b[0m Pinned manifest \x1b[1m{}\x1b[0m (run: {}, harness: {}) for \x1b[1m{}\x1b[0m",
            manifest.capture_id,
            manifest.run_id,
            manifest.harness_name,
            cmd_args.join(" ")
        );
        eprintln!(
            "\x1b[1;32m[snoop capture]\x1b[0m Capturing on port {port} into {}",
            allocation["log_dir"]
                .as_str()
                .unwrap_or("the daemon's log directory")
        );
    }

    let stdio_opts = if stdio {
        let log_dir = allocation["log_dir"]
            .as_str()
            .and_then(|d| {
                std::path::Path::new(d)
                    .parent()
                    .and_then(|p| p.parent())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from(get_log_dir()));
        Some(snoop::stdio::StdioCaptureOptions {
            log_dir,
            channel: channel.clone(),
            capture_spec: snoop::capture_spec::CaptureSpec::resolve(targets)?,
            provenance: Some(manifest.clone()),
            stdout_log: stdout_log.clone(),
            install_signal_handlers: true,
        })
    } else {
        None
    };

    let runner = snoop::harness_runner::HarnessRunner::new()
        .with_inherit_stdio(true)
        .with_stdout_log(stdout_log)
        .with_stdio_capture(stdio_opts);
    let outcome = runner.run_command(
        cmd_args,
        port,
        &channel,
        &snoop::harness_runner::InterceptionConfig::default(),
        targets,
    );
    if let Err(err) = release().await {
        if !stdio {
            eprintln!(
                "\x1b[1;33m[snoop capture]\x1b[0m Could not release channel {channel}: {err}"
            );
        }
    }
    drop(proxy_guard);
    let outcome = outcome?;
    if !outcome.success {
        std::process::exit(outcome.exit_code.unwrap_or(1));
    }
    Ok(())
}

fn run_stdio_command(
    cmd_args: &[String],
    channel: Option<&str>,
    targets: Option<&str>,
    log_dir: Option<PathBuf>,
    collect_provenance: bool,
) -> Result<()> {
    if cmd_args.is_empty() {
        bail!("No command specified for snoop stdio");
    }
    let resolved_dir = log_dir.unwrap_or_else(|| PathBuf::from(get_log_dir()));
    let capture_spec = snoop::capture_spec::CaptureSpec::resolve(targets)?;
    let provenance = if collect_provenance {
        let mut manifest = provenance::collect_run_manifest(cmd_args)?;
        manifest.capture_spec = Some(capture_spec.to_string());
        Some(manifest)
    } else {
        None
    };
    let resolved_channel = snoop::stdio::resolve_stdio_channel(channel, cmd_args);
    let mut cmd = Command::new(&cmd_args[0]);
    cmd.args(&cmd_args[1..]);
    let outcome = snoop::stdio::capture_command(
        &mut cmd,
        cmd_args,
        snoop::stdio::StdioCaptureOptions {
            log_dir: resolved_dir,
            channel: resolved_channel,
            capture_spec,
            provenance,
            stdout_log: None,
            install_signal_handlers: true,
        },
    )?;
    if !outcome.success {
        let code = outcome
            .exit_code
            .or_else(|| outcome.signal.map(|sig| 128 + sig))
            .unwrap_or(1);
        std::process::exit(code);
    }
    Ok(())
}

fn print_output(content: &str) -> Result<()> {
    if std::io::stdout().is_terminal() {
        let pager = std::env::var("PAGER").unwrap_or_else(|_| "less -FRX".to_string());
        let mut parts = pager.split_whitespace();
        if let Some(cmd_name) = parts.next() {
            let mut cmd = Command::new(cmd_name);
            for arg in parts {
                cmd.arg(arg);
            }
            cmd.stdin(Stdio::piped());
            if let Ok(mut child) = cmd.spawn() {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(content.as_bytes());
                }
                if let Ok(status) = child.wait() {
                    if status.success() {
                        return Ok(());
                    }
                }
            }
        }
    }

    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    if let Err(e) = handle
        .write_all(content.as_bytes())
        .and_then(|_| handle.write_all(b"\n"))
    {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(e.into());
    }
    Ok(())
}

const RESERVED_SUBCOMMANDS: &[&str] = &[
    "start",
    "stop",
    "status",
    "live",
    "daemon",
    "run",
    "capture",
    "stdio",
    "replay",
    "diff",
    "correspond",
    "tool-contract",
    "map",
    "providers",
    "watch",
    "envoy",
    "setup",
    "db",
    "parity",
    "stub",
    "help",
    "--help",
    "-h",
    "version",
    "--version",
    "-V",
];

#[tokio::main]
async fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();

    // 1. Try Clap parsing first
    match (|| -> std::result::Result<Cli, clap::Error> {
        let mut cmd = Cli::command();
        snoop::capture_help::install(&mut cmd, &get_log_dir());
        Cli::from_arg_matches(&cmd.try_get_matches()?)
    })() {
        Ok(cli) => match cli.command {
            Commands::Start { targets } => handle_start(targets.as_deref()),
            Commands::Stop => handle_stop(),
            Commands::Status => handle_status(),
            Commands::Live => live_view(&get_log_dir()),
            Commands::Daemon {
                port,
                log_dir,
                targets,
            } => {
                let dir = log_dir
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(get_log_dir);
                let spec = snoop::capture_spec::CaptureSpec::resolve(targets.as_deref())?;
                let proxy = Arc::new(ProxyServer::new_with_spec(port, &dir, spec));
                proxy.enable_state_writing_on_run();
                proxy.run_until(termination_signal()).await?;
                Ok(())
            }
            Commands::Run {
                cmd,
                targets,
                stdio,
            } => run_harness(&cmd, targets.as_deref(), stdio),
            Commands::Capture {
                cmd,
                targets,
                stdout_log,
                stdio,
            } => capture_harness(&cmd, targets.as_deref(), stdout_log, stdio).await,
            Commands::Stdio {
                channel,
                targets,
                log_dir,
                provenance,
                cmd,
            } => run_stdio_command(
                &cmd,
                channel.as_deref(),
                targets.as_deref(),
                log_dir,
                provenance,
            ),
            Commands::Replay { mode } => match mode {
                ReplayMode::Wire {
                    capture,
                    target_url,
                } => {
                    let report =
                        replay::ReplayEngine::execute_wire_replay(&capture, &target_url, None)
                            .await?;
                    let json = serde_json::to_string_pretty(&report)?;
                    print_output(&json)
                }
                ReplayMode::Prompts {
                    source,
                    synthetic,
                    harnesses,
                    out_dir,
                    dry_run,
                } => handle_prompt_replay(source, synthetic, &harnesses, &out_dir, dry_run),
            },
            Commands::Diff {
                left,
                right,
                policy,
                semantic,
                match_by,
            } => {
                let diff_policy = diff::DiffPolicy {
                    name: policy,
                    ..Default::default()
                };
                let report = if semantic || match_by != "auto" {
                    let mode: snoop::semantic_diff::MatchMode = match_by.parse()?;
                    diff::DiffEngine::diff_archives_semantic(&left, &right, &diff_policy, mode)?
                } else {
                    diff::DiffEngine::diff_archives(&left, &right, &diff_policy)?
                };
                let json = serde_json::to_string_pretty(&report)?;
                print_output(&json)
            }
            Commands::Correspond {
                left,
                right,
                min_support,
                pair_by,
            } => {
                let left_archive = snoop::store::CaptureArchive::open(&left)?;
                let right_archive = snoop::store::CaptureArchive::open(&right)?;
                let mode = match pair_by.as_str() {
                    "group" => diff::PairMode::Group,
                    "shared-blob" => diff::PairMode::SharedBlob,
                    "positional" => diff::PairMode::Positional,
                    other => {
                        anyhow::bail!(
                            "unknown --pair-by {other:?} (expected group, shared-blob, or positional)"
                        )
                    }
                };
                let (pairs, pairing) =
                    diff::DiffEngine::pair_corpora_with_mode(&left_archive, &right_archive, mode);
                let views = pairs
                    .into_iter()
                    .map(|(l, r)| snoop::views::correspondence::correspond(&l, &r));
                let report = snoop::views::correspondence::aggregate(views, min_support);
                let hint = if mode == diff::PairMode::Group
                    && pairing.pairs_formed == 0
                    && pairing.shared_groups == 0
                {
                    Some(
                        "no pairs formed: the archives share no (harness, host, path) groups. \
                         For cross-dialect correspondence try --pair-by shared-blob",
                    )
                } else {
                    None
                };
                let doc = serde_json::json!({
                    "pairing": pairing,
                    "correspondence": report,
                    "hint": hint,
                });
                let json = serde_json::to_string_pretty(&doc)?;
                print_output(&json)
            }
            Commands::ToolContract { capture } => {
                // ~/.snoop/providers overrides the embedded definitions but is
                // only resynced on harness runs; sync it so this view reads
                // the wire pointers this binary ships.
                let _ = snoop::interceptor::deploy_interceptor();
                let archive = snoop::store::CaptureArchive::open(&capture)?;
                let report = snoop::views::tool_contract::derive(
                    &archive.records,
                    std::path::Path::new(&capture),
                    snoop::provider_matcher::ProviderRegistry::global(),
                );
                print_output(&serde_json::to_string_pretty(&report)?)
            }
            Commands::Map {
                control,
                treatment,
                rules,
                pos_control,
                pos_treatment,
            } => {
                let ctrl_path = control
                    .or(pos_control)
                    .context("Missing control archive path. Pass via --control <path> or positional argument.")?;
                let treat_path = treatment
                    .or(pos_treatment)
                    .context("Missing treatment archive path. Pass via --treatment <path> or positional argument.")?;

                let ruleset = map::AttributionEngine::load_ruleset(&rules)?;
                let report =
                    map::AttributionEngine::evaluate_experiment(&ctrl_path, &treat_path, &ruleset)?;
                let json = serde_json::to_string_pretty(&report)?;
                print_output(&json)
            }
            Commands::Providers { action } => handle_providers(action),
            Commands::Envoy { action } => handle_envoy(action),
            Commands::Watch {
                action,
                hours,
                port,
            } => handle_watch(action, hours, port).await,
            Commands::Db { action } => {
                // Exporting reads a capture file and writes a bundle; it never
                // touches the empirical database.
                if let DbAction::ExportContract {
                    capture,
                    out,
                    evidence_class,
                } = &action
                {
                    let class = snoop::contract_export::EvidenceClass::parse(evidence_class)?;
                    let summary = snoop::contract_export::export_capture_with(
                        std::path::Path::new(capture),
                        std::path::Path::new(out),
                        snoop::contract_export::ExportOptions::with_evidence_class(class),
                    )?;
                    eprintln!(
                        "\x1b[1;32m[snoop]\x1b[0m Exported {} exchange(s), {} record(s), {} artifact(s) as {} to {}",
                        summary.exchanges,
                        summary.records,
                        summary.artifacts,
                        class.as_str(),
                        out
                    );
                    for skipped in &summary.skipped {
                        eprintln!("\x1b[1;33m[snoop]\x1b[0m skipped {skipped}");
                    }
                    return Ok(());
                }
                let mut empirical_db = db::EmpiricalDb::open(db_path())?;

                match action {
                    DbAction::Import { paths, dry_run } => {
                        let target_paths = if paths.is_empty() {
                            let mut globbed = Vec::new();
                            let log_dir = get_log_dir();
                            if let Ok(entries) = std::fs::read_dir(&log_dir) {
                                for entry in entries.flatten() {
                                    if entry.path().extension().and_then(|s| s.to_str())
                                        == Some("jsonl")
                                    {
                                        globbed.push(entry.path());
                                    }
                                }
                            }
                            globbed
                        } else {
                            paths.iter().map(std::path::PathBuf::from).collect()
                        };

                        let report = empirical_db.import_artifacts(&target_paths, dry_run)?;
                        println!(
                            "\x1b[1;32m[snoop db import]\x1b[0m Files processed: {} (Imported: {}, Skipped: {}, Batch duplicates: {}) | Exchanges inserted: {}",
                            report.total_files,
                            report.imported_files,
                            report.skipped_files,
                            report.duplicates_in_batch,
                            report.total_exchanges_inserted
                        );
                        if !report.failures.is_empty() {
                            eprintln!("Failures encountered: {:?}", report.failures);
                            for fail in &report.failures {
                                if fail.to_lowercase().contains("permission denied")
                                    || fail.contains("os error 13")
                                {
                                    anyhow::bail!(
                                        "Permission denied accessing capture file: {}",
                                        fail
                                    );
                                }
                            }
                        }
                    }
                    DbAction::Query { sql } => {
                        let rows = empirical_db.query(&sql)?;
                        for r in rows {
                            println!("{}", r.join(" | "));
                        }
                    }
                    // Handled above, before the database is opened.
                    DbAction::ExportContract { .. } => unreachable!(),
                }
                Ok(())
            }
            Commands::Parity {
                pi_archive,
                first_party_archive,
                endpoint,
            } => {
                let report = snoop::parity_audit::ParityAuditEngine::audit_paths_with_endpoint(
                    &pi_archive,
                    &first_party_archive,
                    endpoint.as_deref(),
                )?;
                let json = serde_json::to_string_pretty(&report)?;
                print_output(&json)
            }
            Commands::Stub {
                listen,
                cassette,
                only,
                encode,
                status,
                body,
                truncate_after,
                drop_terminator,
                headers,
                ws_close,
                ws_eof,
                accept_extensions,
                delay,
                speed,
                allow_recorder_view_body,
            } => {
                let headers = headers
                    .iter()
                    .map(|raw| snoop::stub::parse_header_flag(raw))
                    .collect::<Result<Vec<_>>>()?;
                let args = snoop::stub::StubArgs {
                    listen,
                    cassette,
                    only,
                    encode,
                    status,
                    body,
                    truncate_after,
                    drop_terminator,
                    headers,
                    ws_close,
                    ws_eof,
                    accept_extensions,
                    delay_ms: delay,
                    speed,
                };
                let mut opts = snoop::stub::CassetteOptions::from_env();
                opts.allow_recorder_view_body |= allow_recorder_view_body;
                snoop::stub::run_with_options(args, opts).await
            }
            Commands::Setup => {
                let stdin = std::io::stdin();
                let mut reader = stdin.lock();
                let mut stdout = std::io::stdout();
                let home = dirs::home_dir().context("no home directory")?;
                let mut host = snoop::setup::LiveSetupHost;
                snoop::setup::run_wizard(&mut reader, &mut stdout, &home, &mut host)
            }
            Commands::Help { command } => {
                if command.is_empty() {
                    print!("{}", snoop::capture_help::after_help(&get_log_dir()));
                    Ok(())
                } else {
                    let mut cmd = Cli::command();
                    snoop::capture_help::install(&mut cmd, &get_log_dir());
                    let mut args = vec!["snoop".to_string()];
                    args.extend(command);
                    args.push("--help".to_string());
                    if let Err(err) = cmd.try_get_matches_from(args) {
                        err.exit();
                    }
                    Ok(())
                }
            }
        },
        Err(err) => {
            // `snoop <subcommand> --help` surfaces here as clap's DisplayHelp
            // "error"; print the help instead of executing the word as a
            // harness binary.
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                err.exit();
            }
            // 2. Convenience fallback: `snoop pi -p "hi"`
            if !raw_args.is_empty() {
                let first = raw_args[0].as_str();
                if !RESERVED_SUBCOMMANDS.contains(&first) && !first.starts_with('-') {
                    return run_harness(&raw_args, None, false);
                }
            }
            // Output standard Clap error / help
            err.exit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_names_the_computed_capture_root() {
        let mut cmd = Cli::command().color(clap::ColorChoice::Never);
        let root = get_log_dir();
        snoop::capture_help::install(&mut cmd, &root);
        let mut buf = Vec::new();
        cmd.write_long_help(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains(&root), "top-level --help missing {root}");
        assert!(
            text.contains("snoop help"),
            "top-level --help should point to `snoop help`"
        );
        assert!(
            !text.contains("MODES\n"),
            "long manual belongs in `snoop help`, not `--help`"
        );
        let guide = snoop::capture_help::after_help(&root);
        assert!(guide.contains(&root));
        assert!(guide.contains("capture_<YYYYmmdd_HHMMSS>.jsonl"));
        assert!(guide.contains("MODES"));
        for name in ["run", "start", "capture", "stdio", "watch"] {
            let sub = cmd.find_subcommand(name).unwrap();
            let after = sub.get_after_help().unwrap().to_string();
            assert!(after.contains(&root), "{name} help missing {root}");
        }
        let status = cmd
            .find_subcommand("watch")
            .unwrap()
            .find_subcommand("status")
            .unwrap();
        assert!(status.get_after_help().unwrap().to_string().contains(&root));
        let on = cmd
            .find_subcommand("watch")
            .unwrap()
            .find_subcommand("on")
            .unwrap();
        assert!(on.get_after_help().unwrap().to_string().contains(&root));
    }

    #[test]
    fn test_cli_subcommand_reachability() {
        let capture_cli =
            Cli::try_parse_from(["snoop", "capture", "--", "pi", "-p", "hi"]).unwrap();
        match capture_cli.command {
            Commands::Capture {
                cmd,
                targets,
                stdout_log,
                stdio,
            } => {
                assert_eq!(cmd, vec!["pi", "-p", "hi"]);
                assert_eq!(targets, None);
                assert_eq!(stdout_log, None);
                assert!(!stdio);
            }
            _ => panic!("Expected Capture subcommand"),
        }
        let logged = Cli::try_parse_from([
            "snoop",
            "capture",
            "--stdout-log",
            "run/stdout.ndjson",
            "--",
            "agy",
            "-p",
            "hi",
        ])
        .unwrap();
        match logged.command {
            Commands::Capture {
                cmd,
                stdout_log,
                stdio,
                ..
            } => {
                assert_eq!(cmd, vec!["agy", "-p", "hi"]);
                assert_eq!(stdout_log, Some(PathBuf::from("run/stdout.ndjson")));
                assert!(!stdio);
            }
            _ => panic!("Expected Capture subcommand"),
        }

        let stdio_cli = Cli::try_parse_from([
            "snoop",
            "stdio",
            "--channel",
            "agy",
            "--targets",
            "redacted",
            "--",
            "agy",
            "acp",
        ])
        .unwrap();
        match stdio_cli.command {
            Commands::Stdio {
                channel,
                targets,
                log_dir,
                provenance,
                cmd,
            } => {
                assert_eq!(channel.as_deref(), Some("agy"));
                assert_eq!(targets.as_deref(), Some("redacted"));
                assert_eq!(log_dir, None);
                assert!(!provenance);
                assert_eq!(cmd, vec!["agy", "acp"]);
            }
            _ => panic!("Expected Stdio subcommand"),
        }

        let cap_stdio_cli =
            Cli::try_parse_from(["snoop", "capture", "--stdio", "--", "agy", "acp"]).unwrap();
        match cap_stdio_cli.command {
            Commands::Capture { cmd, stdio, .. } => {
                assert_eq!(cmd, vec!["agy", "acp"]);
                assert!(stdio);
            }
            _ => panic!("Expected Capture subcommand"),
        }

        let replay_cli = Cli::try_parse_from([
            "snoop",
            "replay",
            "wire",
            "--capture",
            "cap.jsonl",
            "--target-url",
            "http://localhost:8080",
        ])
        .unwrap();
        match replay_cli.command {
            Commands::Replay { mode } => assert_eq!(
                mode,
                ReplayMode::Wire {
                    capture: "cap.jsonl".to_string(),
                    target_url: "http://localhost:8080".to_string()
                }
            ),
            _ => panic!("Expected Replay Wire subcommand"),
        }

        let prompts_cli = Cli::try_parse_from([
            "snoop",
            "replay",
            "prompts",
            "--synthetic",
            "--harnesses",
            "pi,claude",
            "--out-dir",
            "/tmp/snoop-replay-out",
        ])
        .unwrap();
        match prompts_cli.command {
            Commands::Replay { mode } => match mode {
                ReplayMode::Prompts {
                    source,
                    synthetic,
                    harnesses,
                    out_dir,
                    dry_run,
                } => {
                    assert!(source.is_none());
                    assert!(synthetic);
                    assert_eq!(harnesses, "pi,claude");
                    assert_eq!(out_dir, "/tmp/snoop-replay-out");
                    assert!(!dry_run);
                }
                _ => panic!("Expected Replay Prompts subcommand"),
            },
            _ => panic!("Expected Replay subcommand"),
        }

        let diff_cli = Cli::try_parse_from(["snoop", "diff", "left.jsonl", "right.jsonl"]).unwrap();
        match diff_cli.command {
            Commands::Diff {
                left,
                right,
                policy,
                semantic,
                match_by,
            } => {
                assert_eq!(left, "left.jsonl");
                assert_eq!(right, "right.jsonl");
                assert_eq!(policy, "default");
                assert!(!semantic);
                assert_eq!(match_by, "auto");
            }
            _ => panic!("Expected Diff subcommand"),
        }

        let diff_semantic_cli = Cli::try_parse_from([
            "snoop",
            "diff",
            "left.jsonl",
            "right.jsonl",
            "--semantic",
            "--match-by",
            "canonical",
        ])
        .unwrap();
        match diff_semantic_cli.command {
            Commands::Diff {
                left,
                right,
                policy,
                semantic,
                match_by,
            } => {
                assert_eq!(left, "left.jsonl");
                assert_eq!(right, "right.jsonl");
                assert_eq!(policy, "default");
                assert!(semantic);
                assert_eq!(match_by, "canonical");
            }
            _ => panic!("Expected Diff subcommand"),
        }

        let map_cli = Cli::try_parse_from(["snoop", "map", "ctrl.jsonl", "treat.jsonl"]).unwrap();
        match map_cli.command {
            Commands::Map {
                control,
                treatment,
                rules,
                pos_control,
                pos_treatment,
            } => {
                let ctrl = control.or(pos_control);
                let treat = treatment.or(pos_treatment);
                assert_eq!(ctrl.as_deref(), Some("ctrl.jsonl"));
                assert_eq!(treat.as_deref(), Some("treat.jsonl"));
                assert_eq!(rules, "rulesets/v1.json");
            }
            _ => panic!("Expected Map subcommand"),
        }

        let db_cli =
            Cli::try_parse_from(["snoop", "db", "import", "log1.jsonl", "log2.jsonl"]).unwrap();
        match db_cli.command {
            Commands::Db { action } => assert_eq!(
                action,
                DbAction::Import {
                    paths: vec!["log1.jsonl".to_string(), "log2.jsonl".to_string()],
                    dry_run: false
                }
            ),
            _ => panic!("Expected Db Import subcommand"),
        }

        let export_cli = Cli::try_parse_from([
            "snoop",
            "db",
            "export-contract",
            "--capture",
            "capture_1.jsonl",
            "--out",
            "bundle/export.ndjson",
        ])
        .unwrap();
        match export_cli.command {
            Commands::Db { action } => assert_eq!(
                action,
                DbAction::ExportContract {
                    capture: "capture_1.jsonl".to_string(),
                    out: "bundle/export.ndjson".to_string(),
                    // Omitting the class keeps the pre-existing behavior.
                    evidence_class: "live-observation".to_string(),
                }
            ),
            _ => panic!("Expected Db ExportContract subcommand"),
        }
        // Both flags are required: an export without an output is not a run.
        assert!(
            Cli::try_parse_from(["snoop", "db", "export-contract", "--capture", "c.jsonl"])
                .is_err()
        );

        // The class is an explicit, parsed choice; clap accepts any string and
        // the exporter rejects the ones that are not classes.
        let mock_cli = Cli::try_parse_from([
            "snoop",
            "db",
            "export-contract",
            "--capture",
            "capture_1.jsonl",
            "--out",
            "bundle/export.ndjson",
            "--evidence-class",
            "mock-serialization",
        ])
        .unwrap();
        match mock_cli.command {
            Commands::Db { action } => assert_eq!(
                action,
                DbAction::ExportContract {
                    capture: "capture_1.jsonl".to_string(),
                    out: "bundle/export.ndjson".to_string(),
                    evidence_class: "mock-serialization".to_string(),
                }
            ),
            _ => panic!("Expected Db ExportContract subcommand"),
        }
        assert!(snoop::contract_export::EvidenceClass::parse("live-observation").is_ok());
        assert!(snoop::contract_export::EvidenceClass::parse("fixture").is_err());

        let parity_cli =
            Cli::try_parse_from(["snoop", "parity", "pi.jsonl", "first-party.jsonl"]).unwrap();
        match parity_cli.command {
            Commands::Parity {
                pi_archive,
                first_party_archive,
                endpoint,
            } => {
                assert_eq!(pi_archive, "pi.jsonl");
                assert_eq!(first_party_archive, "first-party.jsonl");
                assert_eq!(endpoint, None);
            }
            _ => panic!("Expected Parity subcommand"),
        }

        for arg in ["on", "enable"] {
            let cli = Cli::try_parse_from(["snoop", "envoy", arg]).unwrap();
            assert!(matches!(
                cli.command,
                Commands::Envoy {
                    action: EnvoyAction::On { .. }
                }
            ));
        }
        for (arg, expected_clean) in [("off", false), ("disable", false)] {
            let cli = Cli::try_parse_from(["snoop", "envoy", arg]).unwrap();
            assert!(matches!(
                cli.command,
                Commands::Envoy {
                    action: EnvoyAction::Off { clean }
                } if clean == expected_clean
            ));
        }
        let clean_off = Cli::try_parse_from(["snoop", "envoy", "off", "--clean"]).unwrap();
        assert!(matches!(
            clean_off.command,
            Commands::Envoy {
                action: EnvoyAction::Off { clean: true }
            }
        ));
        let envoy_status = Cli::try_parse_from(["snoop", "envoy", "status"]).unwrap();
        assert!(matches!(
            envoy_status.command,
            Commands::Envoy {
                action: EnvoyAction::Status
            }
        ));
    }
}
