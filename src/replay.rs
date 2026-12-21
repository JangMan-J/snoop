//! Prompt-replay engine: drive a corpus of user prompts through N harnesses,
//! each building its own natural session, capturing each harness's wire
//! requests through snoop's own proxy. Produces one capture archive per
//! harness, ready for `snoop diff` / `snoop map`.
//!
//! Batch mode: each prompt is an independent non-interactive invocation of
//! the target harness. No conversational state is carried across prompts —
//! the comparison target is the *shape of the request each harness sends
//! for a given prompt*, not how shape evolves across a multi-turn session.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::archive::CaptureArchive;
use crate::bundle::{BodySource, BundleArchive, Side};
use crate::corpus::PromptCorpus;
use crate::harness::HarnessSpec;
use crate::harness_runner::{
    HarnessRunner, InterceptionConfig, InterceptionEnv, append_node_preload,
};
use crate::interceptor::interceptor_path;
use crate::redact::redact_header_value;

/// A replay plan: a corpus, a set of target harnesses, and an output
/// directory where per-harness capture archives are written.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayPlan {
    pub corpus: PromptCorpus,
    pub harnesses: Vec<HarnessSpec>,
    pub out_dir: PathBuf,
    /// The running snoop daemon's primary (control) port. Replay allocates
    /// one channel per harness via `POST /__snoop/channels` on this port.
    /// Defaults to `SNOOP_PORT` / 9999 when 0.
    #[serde(default)]
    pub daemon_port: u16,
    /// Run-scoped label identifying this replay cohort (e.g. the --out-dir
    /// basename). The channel header embeds it so captures from one logical
    /// run are tagged consistently across harnesses; the harness suffix keeps
    /// each allocation unique. Empty for callers that build a plan without one.
    #[serde(default)]
    pub run_id: String,
}

/// Result of replaying one prompt through one harness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptReplayResult {
    pub harness: String,
    pub prompt_index: usize,
    pub exit_code: Option<i32>,
    pub success: bool,
    pub error: Option<String>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub timed_out: bool,
}

/// Result of replaying a whole corpus through one harness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessReplayResult {
    pub harness: String,
    pub archive_path: PathBuf,
    pub prompts_run: usize,
    pub successes: usize,
    pub failures: usize,
    pub prompt_results: Vec<PromptReplayResult>,
    #[serde(default)]
    pub error: Option<String>,
}

/// The full replay report across all harnesses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayReport {
    pub plan: ReplayPlan,
    pub harness_results: Vec<HarnessReplayResult>,
}

pub struct ReplayEngine;

/// Inject interception environment variables into a [`Command`] based on the
/// harness's [`InterceptionConfig`].
/// Backward-compatible shim delegating to [`InterceptionEnv`].
pub fn inject_interception_env(
    cmd: &mut Command,
    port: u16,
    channel: &str,
    config: &InterceptionConfig,
) {
    let overlay = InterceptionEnv::new(port, channel, config, false);
    overlay.apply(cmd);
}

// ------------------------------------------------------------------
// Control API client: talks to the running daemon's /__snoop/ endpoints to
// allocate, list, and release channels. Replay uses one channel per harness.
// ------------------------------------------------------------------

/// A channel allocation returned by `POST /__snoop/channels`.
#[derive(Debug, Clone, Deserialize)]
pub struct ChannelAlloc {
    pub port: u16,
    pub channel: String,
    pub log_dir: String,
}

/// Client for the daemon's control API on the primary port.
pub struct ControlClient {
    base: String,
    http: reqwest::blocking::Client,
}

impl ControlClient {
    pub fn new(port: u16) -> Self {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        ControlClient {
            base: format!("http://127.0.0.1:{port}"),
            http,
        }
    }

    /// Liveness check via `GET /__snoop/health` with bounded retry.
    pub fn health(&self) -> Result<()> {
        let mut last_err = None;
        for _ in 0..20 {
            match self
                .http
                .get(format!("{}/__snoop/health", self.base))
                .send()
            {
                Ok(r) if r.status().is_success() => return Ok(()),
                Ok(r) => {
                    last_err = Some(anyhow::anyhow!(
                        "control API health check failed: HTTP {}",
                        r.status()
                    ));
                }
                Err(e) => {
                    last_err = Some(e.into());
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("control API health check failed")))
    }

    /// Allocate a channel via `POST /__snoop/channels`. `log_dir` overrides
    /// the daemon's default location.
    pub fn allocate_channel(&self, channel: &str, log_dir: Option<&str>) -> Result<ChannelAlloc> {
        let mut body = serde_json::json!({ "channel": channel });
        if let Some(d) = log_dir {
            body["log_dir"] = serde_json::Value::String(d.to_string());
        }
        let resp = self
            .http
            .post(format!("{}/__snoop/channels", self.base))
            .json(&body)
            .send()?;
        let status = resp.status();
        let parsed: ChannelAlloc = resp.json()?;
        if !status.is_success() {
            bail!("channel allocation failed: HTTP {status}");
        }
        Ok(parsed)
    }

    /// Release a channel via `DELETE /__snoop/channels/{id}`.
    pub fn release_channel(&self, channel: &str) -> Result<()> {
        let resp = self
            .http
            .delete(format!("{}/__snoop/channels/{channel}", self.base))
            .timeout(Duration::from_secs(2))
            .send();
        match resp {
            Ok(r) if r.status().is_success() || r.status().as_u16() == 404 => Ok(()),
            Ok(r) => bail!("Failed to release channel {channel}: HTTP {}", r.status()),
            Err(e) => bail!("Failed to release channel {channel}: {e}"),
        }
    }
}

/// RAII session guard that ensures allocated daemon channels are released upon drop.
pub struct ChannelSession<'a> {
    control: &'a ControlClient,
    pub alloc: ChannelAlloc,
    released: bool,
}

impl<'a> ChannelSession<'a> {
    pub fn acquire(
        control: &'a ControlClient,
        channel: &str,
        log_dir: Option<&str>,
    ) -> Result<Self> {
        let alloc = control.allocate_channel(channel, log_dir)?;
        Ok(Self {
            control,
            alloc,
            released: false,
        })
    }

    pub fn port(&self) -> u16 {
        self.alloc.port
    }

    pub fn channel(&self) -> &str {
        &self.alloc.channel
    }

    pub fn log_dir(&self) -> &str {
        &self.alloc.log_dir
    }

    pub fn release(&mut self) -> Result<()> {
        if !self.released {
            self.control.release_channel(&self.alloc.channel)?;
            self.released = true;
        }
        Ok(())
    }
}

impl<'a> Drop for ChannelSession<'a> {
    fn drop(&mut self) {
        if !self.released {
            if let Err(e) = self.control.release_channel(&self.alloc.channel) {
                eprintln!(
                    "Warning: failed to release channel {} on port {}: {}",
                    self.alloc.channel, self.alloc.port, e
                );
            }
            self.released = true;
        }
    }
}

/// Find the single `capture_*.jsonl` file under a channel's log_dir. Errors
/// if none or more than one (the daemon writes one timestamped file per
/// channel for the daemon's lifetime).
fn find_channel_archive(log_dir: &str) -> Result<PathBuf> {
    let dir = Path::new(log_dir);
    let captures: Vec<PathBuf> = walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .map(|n| n.starts_with("capture_") && n.ends_with(".jsonl"))
                .unwrap_or(false)
        })
        .map(|e| e.path().to_path_buf())
        .collect();
    match captures.len() {
        0 => bail!("no capture file found under channel log_dir {log_dir}"),
        1 => Ok(captures[0].clone()),
        _ => {
            // Multiple files (e.g. a restarted daemon wrote a second
            // timestamped file): merge them into one archive in order.
            let mut sorted = captures;
            sorted.sort();
            let merged = dir.join("archive.jsonl");
            merge_capture_files_sorted(&sorted, &merged)?;
            Ok(merged)
        }
    }
}

/// Merge an ordered list of capture files into one archive.
fn merge_capture_files_sorted(files: &[PathBuf], out: &Path) -> Result<()> {
    let mut out_file = fs::File::create(out)
        .with_context(|| format!("creating merged archive {}", out.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = out_file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    for path in files {
        if path == out {
            continue; // Prevent recursive merge
        }
        let content = fs::read_to_string(path)
            .with_context(|| format!("reading capture {}", path.display()))?;
        for line in content.lines() {
            let line = line.trim();
            if !line.is_empty() {
                writeln!(out_file, "{line}")?;
            }
        }
    }
    out_file.flush()?;
    Ok(())
}

// ------------------------------------------------------------------
// Wire replay: byte-level re-issuance of captured requests to a target URL.
// ------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireReplayExchangeResult {
    pub original_exchange_idx: usize,
    pub original_status: u16,
    pub replayed_status: u16,
    pub original_url: String,
    pub target_url: String,
    pub match_status: bool,
    /// Exchange identity. Always filled: the capture record's `exchange_id`
    /// on the capture path, the bundle exchange row id on the bundle path.
    #[serde(default)]
    pub exchange_id: String,
    /// Bundle directory this exchange was replayed from. `None` on the
    /// capture-JSONL path. Together with `exchange_id` and
    /// `request_artifact_id` this makes the result reproducible.
    #[serde(default)]
    pub bundle_path: Option<String>,
    /// The request entity artifact actually sent (bundle path), or the
    /// capture sidecar path when `body_source` is `http_raw_body_ref`.
    /// `None` when the re-serialized recorder view was sent or nothing was.
    #[serde(default)]
    pub request_artifact_id: Option<String>,
    /// Where the sent bytes came from. Bundle path: `bundle-raw` (exact
    /// authorized request entity bytes, original content-encoding intact) or
    /// `bundle-raw-from-decoded-source:<artifact_id>` (the raw source entity
    /// of a content-encoded request whose decoded view was NOT sent).
    /// Capture path: `http_raw_body_ref` (exact sidecar bytes, preferred
    /// when present) or `recorder-view raw_body_json` (today's re-serialized
    /// behavior, kept but explicitly labelled as a recorder view, never a
    /// wire-fidelity claim); `none` when the request had no body.
    #[serde(default)]
    pub body_source: String,
    /// True when the exchange was not sent (WebSocket, unavailable body).
    #[serde(default)]
    pub skipped: bool,
    #[serde(default)]
    pub skip_reason: Option<String>,
    /// Machine-readable limitations for this exchange
    /// (`kind:detail` strings; bundle-row gaps are prefixed
    /// `bundle-limitation:` with the compact JSON of the bundle limitation).
    #[serde(default)]
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireReplayReport {
    pub capture_path: String,
    pub target_url: String,
    pub total_exchanges: usize,
    pub successful_replays: usize,
    pub failed_replays: usize,
    /// WebSocket handshakes and turns are not HTTP exchanges; wire replay
    /// skips them instead of re-issuing a `WS` record as a GET.
    #[serde(default)]
    pub skipped_websocket: usize,
    /// Bundle path only: exchanges skipped because no authorized request
    /// entity exists (never re-serialized, never treated as field-absent).
    #[serde(default)]
    pub skipped_unavailable: usize,
    /// `bundle` when the input is a `snoop.contract.v3` bundle directory,
    /// `capture-jsonl` otherwise.
    #[serde(default)]
    pub input_kind: String,
    pub exchange_results: Vec<WireReplayExchangeResult>,
}

impl ReplayEngine {
    /// Replay raw HTTP byte payloads from a capture archive to a target URL.
    ///
    /// The input may be a capture JSONL file (existing behavior) or a
    /// `snoop.contract.v3` bundle directory (Work 4): a bundle is detected
    /// via `looks_like_bundle` and replayed from its authorized sources
    /// alone, with the original capture directory unavailable. No CLI change
    /// is needed: `snoop replay wire --capture <bundle-dir>` just works.
    pub async fn execute_wire_replay<P: AsRef<Path>>(
        capture_path: P,
        target_url: &str,
        custom_auth_token: Option<&str>,
    ) -> Result<WireReplayReport> {
        if crate::bundle::looks_like_bundle(capture_path.as_ref()) {
            Self::execute_wire_replay_bundle(capture_path, target_url, custom_auth_token).await
        } else {
            Self::execute_wire_replay_capture(capture_path, target_url, custom_auth_token).await
        }
    }

    /// Capture-JSONL path: today's behavior, unchanged, except the report
    /// now labels the body source per exchange. When the record carries an
    /// `http_raw_body_ref` sidecar whose bytes resolve, those exact bytes
    /// are sent (preferred: they are the lossless artifact, while
    /// `raw_body_json` is a re-serialized recorder view). Otherwise the
    /// historical re-serialization is kept but labelled
    /// `recorder-view raw_body_json` so it can never be mistaken for a
    /// wire-fidelity claim.
    async fn execute_wire_replay_capture<P: AsRef<Path>>(
        capture_path: P,
        target_url: &str,
        custom_auth_token: Option<&str>,
    ) -> Result<WireReplayReport> {
        let archive = CaptureArchive::open(&capture_path)?;
        let client = wire_client()?;

        let mut exchange_results = Vec::new();
        let mut successful_replays = 0;
        let mut failed_replays = 0;
        let mut skipped_websocket = 0;

        for (idx, record) in archive.records.iter().enumerate() {
            let req = &record.request;
            if record
                .transport_flags
                .iter()
                .any(|f| f == "websocket" || f == "websocket-upgrade")
            {
                skipped_websocket += 1;
                exchange_results.push(skipped_result(
                    idx,
                    &record.exchange_id,
                    None,
                    record.response.status,
                    &req.target_url,
                    target_url,
                    "websocket-exchange-not-http",
                    "websocket handshake/turn: not an HTTP exchange",
                ));
                continue;
            }
            let mut req_builder = method_builder(&client, target_url, &req.method);

            for (k, v) in &req.headers {
                let k_lower = k.to_lowercase();
                if k_lower == "content-length" || k_lower == "host" || k_lower == "accept-encoding"
                {
                    continue;
                }
                if k_lower == "authorization" || k_lower == "x-api-key" {
                    if let Some(token) = custom_auth_token {
                        req_builder = req_builder.header(k, token);
                    } else {
                        req_builder = req_builder.header(k, redact_header_value(k, v));
                    }
                } else {
                    req_builder = req_builder.header(k, v);
                }
            }

            // Prefer the exact sidecar bytes when they resolve; otherwise
            // keep the historical re-serialization, labelled as what it is.
            let mut body_source = "none".to_string();
            let mut request_artifact_id = None;
            let mut limitations = Vec::new();
            match resolve_capture_http_raw(&capture_path, req.http_raw_body_ref.as_ref()) {
                Some(bytes) => {
                    body_source = "http_raw_body_ref".to_string();
                    request_artifact_id = req.http_raw_body_ref.as_ref().map(|r| r.path.clone());
                    req_builder = req_builder.body(bytes);
                }
                None => {
                    if req.http_raw_body_ref.is_some() {
                        limitations.push(
                            "http_raw_body_ref-unresolvable:sidecar missing or digest mismatch, fell back to recorder view".to_string(),
                        );
                    }
                    if let Some(ref body) = req.raw_body_json {
                        body_source = "recorder-view raw_body_json".to_string();
                        req_builder = req_builder.json(body);
                    }
                }
            }

            match req_builder.send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let match_status = status == record.response.status;
                    if match_status {
                        successful_replays += 1;
                    } else {
                        failed_replays += 1;
                    }
                    exchange_results.push(WireReplayExchangeResult {
                        original_exchange_idx: idx,
                        original_status: record.response.status,
                        replayed_status: status,
                        original_url: req.target_url.clone(),
                        target_url: target_url.to_string(),
                        match_status,
                        exchange_id: record.exchange_id.clone(),
                        bundle_path: None,
                        request_artifact_id,
                        body_source,
                        skipped: false,
                        skip_reason: None,
                        limitations,
                    });
                }
                Err(err) => {
                    failed_replays += 1;
                    exchange_results.push(WireReplayExchangeResult {
                        original_exchange_idx: idx,
                        original_status: record.response.status,
                        replayed_status: 0,
                        original_url: req.target_url.clone(),
                        target_url: format!("{} (error: {})", target_url, err),
                        match_status: false,
                        exchange_id: record.exchange_id.clone(),
                        bundle_path: None,
                        request_artifact_id,
                        body_source,
                        skipped: false,
                        skip_reason: None,
                        limitations,
                    });
                }
            }
        }

        Ok(WireReplayReport {
            capture_path: capture_path.as_ref().to_string_lossy().into_owned(),
            target_url: target_url.to_string(),
            total_exchanges: archive.records.len(),
            successful_replays,
            failed_replays,
            skipped_websocket,
            skipped_unavailable: 0,
            input_kind: "capture-jsonl".to_string(),
            exchange_results,
        })
    }

    /// Bundle path: replay from a `snoop.contract.v3` bundle alone. Sends
    /// the EXACT authorized request entity bytes (`BodySource::Raw` — the
    /// original encoded bytes with their content-encoding header; when the
    /// exchange carries a decoded view, the raw *source* entity is sent,
    /// never the decoded bytes as if they were wire). Headers come from
    /// the `forwarded-request` projection when that boundary is `observed`,
    /// else the `received-request` projection. Null-valued projection slots
    /// (credentials, non-UTF-8, unsafe names) cannot be reproduced from a
    /// bundle and become explicit limitations; `authorization`/`x-api-key`
    /// may still be supplied via `custom_auth_token`. Unavailable request
    /// bodies skip the exchange with a limitation — never re-serialized.
    /// WS exchanges stay skipped with an explicit reason.
    async fn execute_wire_replay_bundle<P: AsRef<Path>>(
        bundle_dir: P,
        target_url: &str,
        custom_auth_token: Option<&str>,
    ) -> Result<WireReplayReport> {
        let bundle = BundleArchive::open(&bundle_dir)?;
        let bundle_path = bundle_dir.as_ref().to_string_lossy().into_owned();
        let client = wire_client()?;

        let mut exchange_results = Vec::new();
        let mut successful_replays = 0;
        let mut failed_replays = 0;
        let mut skipped_websocket = 0;
        let mut skipped_unavailable = 0;

        for (idx, exchange_id) in bundle.exchange_ids().to_vec().iter().enumerate() {
            let ex = bundle
                .exchange(exchange_id)
                .with_context(|| format!("unknown exchange {exchange_id}"))?
                .clone();
            // Scheme-relative: the bundle records host and port, not a scheme.
            let original_url = format!(
                "//{}{}{}{}",
                ex.target_host,
                ex.target_port.map(|p| format!(":{p}")).unwrap_or_default(),
                ex.raw_path,
                ex.raw_query
                    .as_ref()
                    .map(|q| format!("?{q}"))
                    .unwrap_or_default(),
            );
            let original_status = ex.status.unwrap_or(0);

            if ex.transport == "ws" || ex.transport == "ws-turn" {
                skipped_websocket += 1;
                exchange_results.push(skipped_result(
                    idx,
                    exchange_id,
                    Some(bundle_path.clone()),
                    original_status,
                    &original_url,
                    target_url,
                    "websocket-exchange-not-http",
                    &format!("transport {}: not an HTTP exchange", ex.transport),
                ));
                continue;
            }

            // ---- authorized request entity bytes ----------------------
            let (entity, artifact_id, body_source, mut limitations) = match bundle
                .body_source(exchange_id, Side::Request)?
            {
                BodySource::Raw { artifact_id, bytes } => (
                    Some(bytes),
                    Some(artifact_id),
                    "bundle-raw".to_string(),
                    Vec::new(),
                ),
                BodySource::Decoded {
                    artifact_id,
                    source_artifact_id,
                    derivation_version,
                    ..
                } => match bundle.artifact_bytes(&source_artifact_id) {
                    Some(raw) => (
                        Some(raw.to_vec()),
                        Some(source_artifact_id.clone()),
                        format!(
                            "bundle-raw-from-decoded-source:{source_artifact_id} (decoded view {artifact_id} derivation {derivation_version} not sent)"
                        ),
                        Vec::new(),
                    ),
                    None => (
                        None,
                        None,
                        "none".to_string(),
                        vec![format!(
                            "unavailable-request-body:decoded source artifact {source_artifact_id} missing"
                        )],
                    ),
                },
                BodySource::DerivedWsSse { .. } => (
                    None,
                    None,
                    "none".to_string(),
                    vec![
                        "unavailable-request-body:derived WS SSE view is not request wire evidence"
                            .to_string(),
                    ],
                ),
                BodySource::Unavailable {
                    evidence_state,
                    interpretation,
                } => (
                    None,
                    None,
                    "none".to_string(),
                    vec![format!(
                        "unavailable-request-body:state={evidence_state} interpretation={interpretation}"
                    )],
                ),
            };
            let Some(entity) = entity else {
                skipped_unavailable += 1;
                exchange_results.push(skipped_result_with_limitations(
                    idx,
                    exchange_id,
                    Some(bundle_path.clone()),
                    original_status,
                    &original_url,
                    target_url,
                    "unavailable-request-body",
                    limitations.first().cloned().unwrap_or_default(),
                    limitations,
                ));
                continue;
            };

            // ---- boundary-projected headers ---------------------------
            let (projection, projection_name) =
                match bundle.boundary(exchange_id, "forwarded-request") {
                    Ok(fwd) if fwd.state == crate::models::BoundaryState::Observed => {
                        (fwd.clone(), "forwarded-request")
                    }
                    _ => (
                        bundle.boundary(exchange_id, "received-request")?.clone(),
                        "received-request",
                    ),
                };
            let mut req_builder = method_builder(&client, target_url, &ex.method);
            match projection.headers.as_ref() {
                None => limitations.push(format!(
                    "headers-unavailable:boundary={projection_name} state={:?}",
                    projection.state
                )),
                Some(pairs) => {
                    for (name, value) in pairs {
                        match (name, value) {
                            (Some(n), Some(v)) => {
                                let lower = n.to_ascii_lowercase();
                                // Framing is owned by this replay client and
                                // snoop control headers must never be relayed.
                                if lower == "content-length" || lower == "host" {
                                    continue;
                                }
                                if lower == "x-snoop-channel" || lower == "x-snoop-probe-id" {
                                    continue;
                                }
                                req_builder = req_builder.header(n, v);
                            }
                            (Some(n), None) => {
                                if (n.eq_ignore_ascii_case("authorization")
                                    || n.eq_ignore_ascii_case("x-api-key"))
                                    && let Some(token) = custom_auth_token
                                {
                                    req_builder = req_builder.header(n, token);
                                    limitations.push(format!(
                                        "credential-supplied-via-replay-auth:{n}"
                                    ));
                                } else {
                                    limitations.push(format!(
                                        "header-value-unavailable:{n} (credential, non-utf8, or unsafe value not reproducible from bundle)"
                                    ));
                                }
                            }
                            (None, _) => limitations.push(
                                "header-name-unavailable:unsafe name omitted (see bundle omissions)"
                                    .to_string(),
                            ),
                        }
                    }
                }
            }
            // Every evidence gap the bundle itself exports for this
            // exchange rides along so the report is self-contained.
            for gap in bundle.limitations(exchange_id)? {
                limitations.push(format!(
                    "bundle-limitation:{}",
                    serde_json::to_string(&gap).unwrap_or_default()
                ));
            }
            req_builder = req_builder.body(entity);

            match req_builder.send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let match_status = status == original_status;
                    if match_status {
                        successful_replays += 1;
                    } else {
                        failed_replays += 1;
                    }
                    exchange_results.push(WireReplayExchangeResult {
                        original_exchange_idx: idx,
                        original_status,
                        replayed_status: status,
                        original_url,
                        target_url: target_url.to_string(),
                        match_status,
                        exchange_id: exchange_id.clone(),
                        bundle_path: Some(bundle_path.clone()),
                        request_artifact_id: artifact_id,
                        body_source,
                        skipped: false,
                        skip_reason: None,
                        limitations,
                    });
                }
                Err(err) => {
                    failed_replays += 1;
                    exchange_results.push(WireReplayExchangeResult {
                        original_exchange_idx: idx,
                        original_status,
                        replayed_status: 0,
                        original_url,
                        target_url: format!("{} (error: {})", target_url, err),
                        match_status: false,
                        exchange_id: exchange_id.clone(),
                        bundle_path: Some(bundle_path.clone()),
                        request_artifact_id: artifact_id,
                        body_source,
                        skipped: false,
                        skip_reason: None,
                        limitations,
                    });
                }
            }
        }

        Ok(WireReplayReport {
            capture_path: bundle_path,
            target_url: target_url.to_string(),
            total_exchanges: bundle.exchange_ids().len(),
            successful_replays,
            failed_replays,
            skipped_websocket,
            skipped_unavailable,
            input_kind: "bundle".to_string(),
            exchange_results,
        })
    }
}

/// Shared HTTP client for wire replay (both input kinds).
fn wire_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .danger_accept_invalid_certs(true)
        .build()?)
}

/// Historical method mapping, shared by both input kinds.
fn method_builder(
    client: &reqwest::Client,
    target_url: &str,
    method: &str,
) -> reqwest::RequestBuilder {
    match method.to_uppercase().as_str() {
        "POST" => client.post(target_url),
        "PUT" => client.put(target_url),
        "DELETE" => client.delete(target_url),
        "HEAD" => client.head(target_url),
        _ => client.get(target_url),
    }
}

/// A result row for an exchange that was never sent.
#[allow(clippy::too_many_arguments)]
fn skipped_result(
    idx: usize,
    exchange_id: &str,
    bundle_path: Option<String>,
    original_status: u16,
    original_url: &str,
    target_url: &str,
    kind: &str,
    detail: &str,
) -> WireReplayExchangeResult {
    skipped_result_with_limitations(
        idx,
        exchange_id,
        bundle_path,
        original_status,
        original_url,
        target_url,
        kind,
        detail.to_string(),
        vec![format!("skipped-{kind}:{detail}")],
    )
}

/// A result row for an exchange that was never sent, with caller-supplied
/// machine-readable limitations.
#[allow(clippy::too_many_arguments)]
fn skipped_result_with_limitations(
    idx: usize,
    exchange_id: &str,
    bundle_path: Option<String>,
    original_status: u16,
    original_url: &str,
    target_url: &str,
    kind: &str,
    detail: String,
    limitations: Vec<String>,
) -> WireReplayExchangeResult {
    WireReplayExchangeResult {
        original_exchange_idx: idx,
        original_status,
        replayed_status: 0,
        original_url: original_url.to_string(),
        target_url: target_url.to_string(),
        match_status: false,
        exchange_id: exchange_id.to_string(),
        bundle_path,
        request_artifact_id: None,
        body_source: "none".to_string(),
        skipped: true,
        skip_reason: Some(kind.to_string()),
        limitations: if limitations.is_empty() {
            vec![format!("skipped-{kind}:{detail}")]
        } else {
            limitations
        },
    }
}

/// Resolve a capture record's `http_raw_body_ref` sidecar to its exact
/// bytes, mirroring the exporter's digest-checked read: the sidecar path
/// resolves beside the capture file when relative. `None` when there is no
/// reference, the file is missing, or the digest mismatches — the caller
/// falls back to the recorder view and says so.
fn resolve_capture_http_raw<P: AsRef<Path>>(
    capture_path: P,
    body_ref: Option<&crate::models::BodyRef>,
) -> Option<Vec<u8>> {
    let reference = body_ref?;
    let direct = Path::new(&reference.path);
    let path = if direct.exists() {
        direct.to_path_buf()
    } else {
        match capture_path.as_ref().parent() {
            Some(parent) => parent.join(&reference.path),
            None => direct.to_path_buf(),
        }
    };
    let bytes = std::fs::read(&path).ok()?;
    if bytes.len() != reference.digest.len {
        return None;
    }
    use sha2::Digest;
    let digest = format!("{:x}", sha2::Sha256::digest(&bytes));
    if digest != reference.digest.sha256 {
        return None;
    }
    Some(bytes)
}

impl ReplayEngine {
    /// Execute a replay plan across target harnesses.
    pub fn run(plan: ReplayPlan) -> Result<ReplayReport> {
        ReplayOrchestrator::run(plan)
    }
}

pub struct ReplayOrchestrator;

impl ReplayOrchestrator {
    /// Execute a full replay plan.
    pub fn run(plan: ReplayPlan) -> Result<ReplayReport> {
        if plan.harnesses.is_empty() {
            bail!("replay plan has no harnesses");
        }
        if plan.corpus.is_empty() {
            bail!("replay plan corpus is empty");
        }

        fs::create_dir_all(&plan.out_dir)
            .with_context(|| format!("creating replay out_dir {}", plan.out_dir.display()))?;

        let daemon_port = resolve_daemon_port(plan.daemon_port);
        let control = ControlClient::new(daemon_port);
        control.health().with_context(|| {
            format!("snoop daemon not reachable on port {daemon_port}; run `snoop start` first")
        })?;

        let mut harness_results = Vec::new();
        for harness in &plan.harnesses {
            let result = run_one_harness(&control, harness, &plan)?;
            harness_results.push(result);
        }

        Ok(ReplayReport {
            plan,
            harness_results,
        })
    }
}

/// Run the full corpus through one harness via the control API: allocate a
/// channel, dispatch every prompt to the allocated port with the channel
/// env set, then release.
fn run_one_harness(
    control: &ControlClient,
    harness: &HarnessSpec,
    plan: &ReplayPlan,
) -> Result<HarnessReplayResult> {
    let harness_log_dir = plan.out_dir.join(&harness.name);
    let channel_name = replay_channel(&plan.run_id, &harness.name);
    let mut session = match ChannelSession::acquire(
        control,
        &channel_name,
        Some(harness_log_dir.to_string_lossy().as_ref()),
    ) {
        Ok(s) => s,
        Err(e) => {
            return Ok(HarnessReplayResult {
                harness: harness.name.clone(),
                archive_path: harness_log_dir.join("archive.jsonl"),
                prompts_run: 0,
                successes: 0,
                failures: plan.corpus.len(),
                prompt_results: Vec::new(),
                error: Some(format!("Failed to acquire channel session: {e}")),
            });
        }
    };

    let mut prompt_results = Vec::new();
    let mut successes = 0;
    let mut failures = 0;

    let runner = HarnessRunner::default();

    for entry in &plan.corpus.prompts {
        let prompt_idx = entry.index;
        let result = dispatch_prompt(
            &runner,
            harness,
            &entry.text,
            prompt_idx,
            session.port(),
            session.channel(),
        );
        if result.success {
            successes += 1;
        } else {
            failures += 1;
        }
        prompt_results.push(result);
    }

    let archive_path = find_channel_archive(session.log_dir())?;
    session.release().ok();

    Ok(HarnessReplayResult {
        harness: harness.name.clone(),
        archive_path,
        prompts_run: plan.corpus.len(),
        successes,
        failures,
        prompt_results,
        error: None,
    })
}

fn replay_channel(run_id: &str, harness: &str) -> String {
    if run_id.is_empty() {
        format!("replay-{harness}")
    } else {
        format!("replay-{run_id}-{harness}")
    }
}

fn resolve_daemon_port(plan_port: u16) -> u16 {
    if plan_port != 0 {
        return plan_port;
    }
    std::env::var("SNOOP_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(9999)
}

fn dispatch_prompt(
    runner: &HarnessRunner,
    harness: &HarnessSpec,
    prompt: &str,
    prompt_index: usize,
    port: u16,
    channel: &str,
) -> PromptReplayResult {
    let invocation = harness.resolve_invocation(prompt);
    if invocation.argv.is_empty() {
        return PromptReplayResult {
            harness: harness.name.clone(),
            prompt_index,
            exit_code: None,
            success: false,
            error: Some("empty invocation argv".to_string()),
            duration_ms: 0,
            timed_out: false,
        };
    }

    let program = &invocation.argv[0];
    let args = &invocation.argv[1..];

    let int_path = interceptor_path();
    let cur_node_opts = std::env::var("NODE_OPTIONS").ok();
    let node_options = append_node_preload(cur_node_opts.as_deref(), &int_path);

    let mut cmd = Command::new(program);
    cmd.args(args).env("NODE_OPTIONS", node_options);

    let env_overlay = InterceptionEnv::new(port, channel, &harness.interception, true);
    env_overlay.apply(&mut cmd);

    cmd.stdin(if invocation.stdin_prompt.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    if let Some(ref cwd) = harness.cwd {
        if !cwd.is_empty() {
            cmd.current_dir(cwd);
        }
    }

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return PromptReplayResult {
                harness: harness.name.clone(),
                prompt_index,
                exit_code: None,
                success: false,
                error: Some(format!("spawn failed: {e}")),
                duration_ms: 0,
                timed_out: false,
            };
        }
    };

    let outcome = runner.supervise(child, invocation.stdin_prompt.as_deref());

    PromptReplayResult {
        harness: harness.name.clone(),
        prompt_index,
        exit_code: outcome.exit_code,
        success: outcome.success,
        error: outcome.error,
        duration_ms: outcome.duration_ms,
        timed_out: outcome.timed_out,
    }
}

pub fn suggest_diff_commands(report: &ReplayReport) -> Vec<String> {
    let mut cmds = Vec::new();
    let paths: Vec<(String, String)> = report
        .harness_results
        .iter()
        .map(|h| {
            (
                h.harness.clone(),
                h.archive_path.to_string_lossy().into_owned(),
            )
        })
        .collect();
    for i in 0..paths.len() {
        for j in (i + 1)..paths.len() {
            cmds.push(format!("snoop diff {} {}", paths[i].1, paths[j].1));
        }
    }
    cmds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corpus::PromptCorpus;
    use crate::harness::HarnessSpec;
    use tempfile::tempdir;

    #[test]
    fn test_merge_capture_files_sorted_concatenates_nonempty_lines() {
        let dir = tempdir().unwrap();
        let p1 = dir.path().join("capture_a.jsonl");
        let p2 = dir.path().join("capture_b.jsonl");
        fs::write(&p1, "{\"a\":1}\n{\"a\":2}\n").unwrap();
        fs::write(&p2, "{\"b\":3}\n\n").unwrap();

        let out = dir.path().join("archive.jsonl");
        merge_capture_files_sorted(&[p1, p2], &out).unwrap();

        let merged = fs::read_to_string(&out).unwrap();
        let lines: Vec<&str> = merged.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines, vec!["{\"a\":1}", "{\"a\":2}", "{\"b\":3}"]);
    }

    #[test]
    fn test_suggest_diff_commands_pairwise() {
        let plan = ReplayPlan {
            corpus: PromptCorpus::synthetic(),
            harnesses: vec![HarnessSpec::builtin("pi").unwrap()],
            out_dir: PathBuf::from("/tmp/x"),
            daemon_port: 0,
            run_id: String::new(),
        };
        let report = ReplayReport {
            plan,
            harness_results: vec![
                HarnessReplayResult {
                    harness: "pi".to_string(),
                    archive_path: PathBuf::from("/tmp/x/pi/archive.jsonl"),
                    prompts_run: 1,
                    successes: 1,
                    failures: 0,
                    prompt_results: vec![],
                    error: None,
                },
                HarnessReplayResult {
                    harness: "claude".to_string(),
                    archive_path: PathBuf::from("/tmp/x/claude/archive.jsonl"),
                    prompts_run: 1,
                    successes: 1,
                    failures: 0,
                    prompt_results: vec![],
                    error: None,
                },
            ],
        };
        let cmds = suggest_diff_commands(&report);
        assert_eq!(cmds.len(), 1);
        assert!(cmds[0].contains("/tmp/x/pi/archive.jsonl"));
        assert!(cmds[0].contains("/tmp/x/claude/archive.jsonl"));
    }

    #[test]
    fn test_resolve_daemon_port_defaults() {
        unsafe {
            std::env::remove_var("SNOOP_PORT");
        }
        assert_eq!(resolve_daemon_port(0), 9999);
        assert_eq!(resolve_daemon_port(4242), 4242);
    }

    #[test]
    fn test_empty_corpus_or_harnesses_bails() {
        let plan = ReplayPlan {
            corpus: PromptCorpus::synthetic(),
            harnesses: vec![],
            out_dir: PathBuf::from("/tmp/x"),
            daemon_port: 0,
            run_id: String::new(),
        };
        assert!(ReplayEngine::run(plan).is_err());

        let plan2 = ReplayPlan {
            corpus: PromptCorpus {
                prompts: vec![],
                limitations: Vec::new(),
            },
            harnesses: vec![HarnessSpec::builtin("pi").unwrap()],
            out_dir: PathBuf::from("/tmp/x"),
            daemon_port: 0,
            run_id: String::new(),
        };
        assert!(ReplayEngine::run(plan2).is_err());
    }
}
