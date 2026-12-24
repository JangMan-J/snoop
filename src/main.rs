#![allow(clippy::collapsible_if)]

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::{EnvoyAction, WatchAction};

use snoop::{corpus, db, diff, harness, live, map, provenance, proxy, replay};

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use live::live_view;
use proxy::ProxyServer;
use snoop::capture_spec::CaptureSpec;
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
    #[cfg_attr(
        target_os = "linux",
        doc = "Show active proxy, background recording, and Envoy routing"
    )]
    #[cfg_attr(not(target_os = "linux"), doc = "Show active proxy status")]
    #[command(display_order = 5)]
    Status,
    /// View recorded exchanges in the terminal
    #[command(display_order = 2)]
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
    /// Record traffic from a command
    ///
    /// Use `snoop capture -- "$SHELL" -i` for a shell session. Exit the shell to stop recording.
    #[command(display_order = 1)]
    Capture {
        /// What to record
        #[arg(long, value_enum, default_value = "network")]
        transport: CaptureTransport,
        /// What to keep: full (unredacted), redacted, shape, minimal, or comma list
        #[arg(long)]
        targets: Option<String>,
        /// Write child stdout to FILE as NDJSON with monotonic timestamps
        #[arg(long)]
        stdout_log: Option<PathBuf>,
        /// Override the channel name for stdio-only capture
        #[arg(long)]
        channel: Option<String>,
        /// Override the log root for stdio-only capture (network uses $LOG_DIR)
        #[arg(long)]
        log_dir: Option<PathBuf>,
        /// Include a run manifest in stdio-only capture (included by default with network)
        #[arg(long)]
        provenance: bool,
        /// Child command and arguments
        #[arg(required = true, last = true)]
        cmd: Vec<String>,
    },
    /// Replay captured wire requests or prompt corpora
    #[command(display_order = 17)]
    Replay {
        #[command(subcommand)]
        mode: ReplayMode,
    },
    /// Compare two capture files
    #[command(display_order = 3)]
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
    #[cfg(target_os = "linux")]
    /// Select providers and monitor background recording live
    ///
    /// Uses Envoy when `snoop envoy` is enabled, otherwise the :9990 HTTPS proxy.
    #[command(display_order = 4)]
    Watch {
        #[command(subcommand)]
        action: Option<WatchAction>,
        /// Print a read-only JSON snapshot instead of opening the live screen
        #[arg(long, conflicts_with_all = ["hours", "port"])]
        json: bool,
        /// Window length in hours (0 = no automatic expiry)
        #[arg(long, global = true)]
        hours: Option<u64>,
        /// Proxy listen port (default: 9990)
        #[arg(long, global = true)]
        port: Option<u16>,
    },
    #[cfg(target_os = "linux")]
    /// Control local Split-DNS Envoy routing
    ///
    /// Routes API hosts to local Envoy :443, installing certs, CA trust, and shell env.
    #[command(display_order = 16)]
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
    #[cfg(target_os = "linux")]
    /// Configure optional Envoy routing, background recording, and the agent skill
    #[command(display_order = 22)]
    Setup,
    /// Display capture modes, file layout, and subcommand help
    #[command(display_order = 21)]
    Help {
        /// Optional subcommand path (e.g. `capture`, `db import`)
        command: Vec<String>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CaptureTransport {
    /// HTTP, SSE, and WebSocket through a local proxy
    Network,
    /// Child stdin, stdout, and stderr only; no proxy
    Stdio,
    /// Both network and child stdio
    Both,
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
pub enum DbAction {
    /// Import capture logs into snoop.db
    ///
    /// Files are matched by content digest, so re-importing the same file
    /// adds nothing. With no PATHS, imports the *.jsonl files in the log
    /// root. The database is <checkout>/snoop.db, or $SNOOP_DB_PATH if set.
    Import {
        /// Capture .jsonl files to import
        paths: Vec<String>,
        /// Report what would be imported without writing to the database
        #[arg(long)]
        dry_run: bool,
    },
    /// Run a SQL query against the capture database
    Query {
        /// SQL statement; result rows print one per line, columns joined by " | "
        sql: String,
    },
    /// Export one capture file as contract-v3 records (NDJSON plus a bytes/ bundle)
    ExportContract {
        /// Capture .jsonl to export
        #[arg(long)]
        capture: String,
        /// Output .ndjson path; artifacts are written to bytes/ beside it
        #[arg(long)]
        out: String,
        /// Evidence class for exported rows: live-observation (default) or
        /// mock-serialization for fixture-generated bytes
        #[arg(long, default_value = snoop::contract_export::EVIDENCE_CLASS)]
        evidence_class: String,
    },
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
    #[cfg(target_os = "linux")]
    linux::warn_if_envoy_routing();
    let _proxy = snoop::daemon_lifecycle::DaemonLifecycle::new().ensure_running(None)?;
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
/// a stale test daemon (or another snoop build) is squatting on the port.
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

/// Resolves on SIGTERM or Ctrl-C, so the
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
    #[cfg(target_os = "linux")]
    let check_port = linux::print_host_status();
    #[cfg(not(target_os = "linux"))]
    let check_port = get_proxy_port();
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
    #[cfg(target_os = "linux")]
    if !stdio {
        linux::warn_if_envoy_routing();
    }
    let capture_spec = CaptureSpec::resolve(targets)?;
    let proxy_guard = snoop::daemon_lifecycle::DaemonLifecycle::new().ensure_running(targets)?;
    let host = format!("http://127.0.0.1:{}", get_proxy_port());
    let control = format!("{host}/__snoop/channels");

    // This control traffic is local, not part of the recorded run.
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(3))
        .build()?;
    let health = client
        .get(format!("{host}/__snoop/health"))
        .send()
        .await
        .context("checking the proxy's capture profile")?
        .error_for_status()?
        .json::<serde_json::Value>()
        .await?;
    let active: CaptureSpec = serde_json::from_value(health["capture_facets"].clone())
        .context("the proxy did not report its active capture profile; no command launched")?;
    if active != capture_spec {
        bail!(
            "requested capture profile {capture_spec}, but the proxy is recording {active}; no command launched. Use an unused SNOOP_PORT for a separate proxy"
        );
    }

    let mut manifest = provenance::collect_run_manifest(cmd_args)?;
    let channel = manifest.run_id.clone();
    manifest.capture_spec = Some(active.to_string());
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
            "the running snoop proxy does not attach run manifests; use an unused SNOOP_PORT for a separate proxy"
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
            "\x1b[1;32m[snoop capture]\x1b[0m Recording ({active}) on port {port} into {}",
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
            capture_spec,
            provenance: Some(manifest),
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
    stdout_log: Option<PathBuf>,
) -> Result<()> {
    if cmd_args.is_empty() {
        bail!("No command specified for stdio capture");
    }
    let resolved_dir = log_dir.unwrap_or_else(|| PathBuf::from(get_log_dir()));
    let capture_spec = CaptureSpec::resolve(targets)?;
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
            stdout_log,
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

#[tokio::main]
async fn main() -> Result<()> {
    let mut cmd = Cli::command();
    snoop::capture_help::install(&mut cmd, &get_log_dir());
    let cli = Cli::from_arg_matches(&cmd.get_matches()).unwrap_or_else(|err| err.exit());
    match cli.command {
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
        Commands::Capture {
            cmd,
            transport,
            targets,
            stdout_log,
            channel,
            log_dir,
            provenance,
        } => {
            if transport == CaptureTransport::Stdio {
                run_stdio_command(
                    &cmd,
                    channel.as_deref(),
                    targets.as_deref(),
                    log_dir,
                    provenance,
                    stdout_log,
                )
            } else {
                if channel.is_some() || log_dir.is_some() || provenance {
                    bail!(
                        "--channel, --log-dir, and --provenance are only for --transport stdio; network capture uses LOG_DIR and an allocated channel with a run manifest"
                    );
                }
                capture_harness(
                    &cmd,
                    targets.as_deref(),
                    stdout_log,
                    transport == CaptureTransport::Both,
                )
                .await
            }
        }
        Commands::Replay { mode } => match mode {
            ReplayMode::Wire {
                capture,
                target_url,
            } => {
                let report =
                    replay::ReplayEngine::execute_wire_replay(&capture, &target_url, None).await?;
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
            let ctrl_path = control.or(pos_control).context(
                "Missing control archive path. Pass via --control <path> or positional argument.",
            )?;
            let treat_path = treatment
                    .or(pos_treatment)
                    .context("Missing treatment archive path. Pass via --treatment <path> or positional argument.")?;

            let ruleset = map::AttributionEngine::load_ruleset(&rules)?;
            let report =
                map::AttributionEngine::evaluate_experiment(&ctrl_path, &treat_path, &ruleset)?;
            let json = serde_json::to_string_pretty(&report)?;
            print_output(&json)
        }
        #[cfg(target_os = "linux")]
        Commands::Envoy { action } => linux::handle_envoy(action),
        #[cfg(target_os = "linux")]
        Commands::Watch {
            action,
            json,
            hours,
            port,
        } => linux::handle_watch(action, json, hours, port).await,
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
                                anyhow::bail!("Permission denied accessing capture file: {}", fail);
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
        #[cfg(target_os = "linux")]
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
        let capture = cmd.find_subcommand("capture").unwrap();
        assert!(
            capture
                .get_after_help()
                .unwrap()
                .to_string()
                .contains(&root)
        );
        #[cfg(not(target_os = "linux"))]
        for name in ["watch", "envoy", "setup"] {
            assert!(cmd.find_subcommand(name).is_none());
        }
        #[cfg(target_os = "linux")]
        {
            let watch = cmd.find_subcommand("watch").unwrap();
            assert!(watch.get_after_help().unwrap().to_string().contains(&root));
            assert!(
                watch
                    .get_arguments()
                    .any(|arg| arg.get_long() == Some("json"))
            );
            let on = watch.find_subcommand("on").unwrap();
            assert!(on.get_after_help().unwrap().to_string().contains(&root));
        }
    }

    #[test]
    fn test_cli_subcommand_reachability() {
        for (flags, expected) in [
            (&[][..], CaptureTransport::Network),
            (&["--transport", "stdio"][..], CaptureTransport::Stdio),
            (&["--transport", "both"][..], CaptureTransport::Both),
        ] {
            let mut args = vec!["snoop", "capture"];
            args.extend(flags);
            args.extend(["--stdout-log", "run/stdout.ndjson", "--", "agy", "-p", "hi"]);
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(matches!(
                cli.command,
                Commands::Capture { cmd, transport, stdout_log, .. }
                    if transport == expected && cmd == ["agy", "-p", "hi"]
                        && stdout_log == Some(PathBuf::from("run/stdout.ndjson"))
            ));
        }
        assert!(Cli::try_parse_from(["snoop", "capture", "--stdio", "--", "agy"]).is_err());
        assert!(Cli::try_parse_from(["snoop", "capture", "agy"]).is_err());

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
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn envoy_subcommands_and_aliases() {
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
