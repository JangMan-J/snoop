//! Where captures land, and the record shape an agent reads.
//!
//! Pure text. Callers pass the resolved root (`LOG_DIR` or the build
//! checkout); nothing here opens a capture file or reads `~/.snoop` / `~/.pi`.

use std::path::PathBuf;

use serde::Serialize;

use crate::capture_sink::CaptureSink;
use crate::pi_store::PiStore;
use crate::provider_matcher::{ProviderDefinition, ProviderRegistry};
use crate::provider_sync::{Reconciliation, reconcile};
use crate::proxy::{capture_jsonl_glob, capture_jsonl_template};

/// `request.target_host`. The capture path is not split by host.
pub const HOST_FILTER: &str = "request.target_host";

/// Shared with `snoop --help` and the README "Where captures go" section.
pub const LAYOUT_RULES: &str = r#"MODES
  snoop supports three capture paths:

  envoy (sidecar, :443)
    snoop envoy on|off|status
    Routes LLM API domains to 127.0.0.55 via Split-DNS (systemd-resolved +
    snoop-dnsmasq) and Envoy :443. Captures any process without HTTPS_PROXY.
    Non-LLM hosts resolve normally. Logging stays off until providers are
    selected with `snoop watch`. `snoop envoy off` detaches Split-DNS while
    leaving loopback plumbing intact (`--clean` removes everything).

  proxy (in the middle, :9999 or :9990)
    snoop run [--stdio] <cmd> | snoop capture [--stdio] -- <cmd> | eval $(snoop start)
    Captures processes honoring HTTPS_PROXY, WSS_PROXY, or NODE_OPTIONS.
    `run` and `capture` start an ephemeral :9999 proxy and stop it on exit.
    `snoop watch` uses :9990 when `snoop envoy` is off. While `snoop envoy`
    is on, Split-DNS resolves API hosts to Envoy, so run `snoop envoy off`
    before using proxy commands or read Envoy captures under watch/443/.
    Toggling `snoop envoy on|off` moves any active watch onto the new path.

  stdio (pipe wrapper, no daemon needed)
    snoop stdio [--channel <ch>] -- <cmd>
    Relays stdin, stdout, and stderr transparently without banner noise while
    recording a lossless raw frame journal and derived JSON-RPC exchanges
    (NDJSON and Content-Length framing, bidirectional requests, notifications).
    Pass `--stdio` to `snoop capture` or `snoop run` to capture both outbound
    HTTP/WS traffic and child stdio under one channel.

FILES
  Log root is $LOG_DIR if set, otherwise ~/.cache/snoop ($XDG_CACHE_HOME/snoop).

  Capture files: <root>/<port>/<channel>/capture_<YYYYmmdd_HHMMSS>.jsonl
    <channel> is X-Snoop-Channel (e.g. claude, codex, opencode), or default.
    run/capture/start: <root>/9999/<channel>/capture_*.jsonl (or $SNOOP_PORT)
    stdio:             <root>/stdio/<channel>/capture_*.jsonl
    watch (envoy):     <root>/watch/443/<channel>/capture_*.jsonl
    watch (proxy):     <root>/watch/9990/<channel>/capture_*.jsonl

  Each JSONL line is one exchange: timestamp, channel, request.harness,
  request.target_host, request.path, request.model, request.headers,
  request.known_params, request.body_ref, response.status,
  response.body_preview, response.body_ref.

  Sidecars live in <root>/sidecars (or <root>/watch/sidecars for watch):
    body      <sha256>.json (request.body_ref), <sha256>.body (response.body_ref)
    http-raw  <sha256>.http.body
    ws-raw    <exchange_id>.ws.jsonl, <sha256>.ws-payload, <sha256>.ws-frame-tail
    stdio-raw <session_id>.stdio.jsonl, <sha256>.stdio-payload
  --targets full (default) writes all four; redacted keeps body only;
  shape and minimal write none. (/tmp/snoop-bodies is legacy lookup only.)

  `snoop watch status` prints per-provider manifests, globs, and filters
  (filter on request.target_host). Read and replay captures with:
    snoop tool-contract <capture.jsonl>
    snoop diff <left.jsonl> <right.jsonl>
    snoop db import <capture.jsonl>...
    snoop stub --cassette <capture.jsonl>
"#;

/// `LOG_DIR`, else `~/.cache/snoop` (`$XDG_CACHE_HOME/snoop`).
pub fn log_root() -> String {
    std::env::var("LOG_DIR").unwrap_or_else(|_| default_log_root())
}

pub fn default_log_root() -> String {
    dirs::cache_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".cache")))
        .map(|d| d.join("snoop"))
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("model-capture-logs"))
        .to_string_lossy()
        .into_owned()
}

/// `<log_root>/watch`, the directory `snoop watch serve` passes to the proxy.
pub fn watch_capture_root(log_root: &str) -> String {
    format!("{}/watch", log_root.trim_end_matches('/'))
}

pub fn long_about(root: &str) -> String {
    format!("Capture root: {root}")
}

/// Full manual printed by `snoop help`.
pub fn after_help(root: &str) -> String {
    let watch = watch_capture_root(root);
    format!("Resolved capture root: {root}\nWatch capture root: {watch}\n\n{LAYOUT_RULES}")
}

/// Two-line footer attached to `--help`.
pub fn short_after_help(root: &str) -> String {
    format!("Capture root: {root}\nSee `snoop help` for modes, paths, and file layout.")
}

/// Attach the concise root + `snoop help` pointer to `snoop`, `start`, `run`,
/// `capture`, `watch`, `envoy`, `status`, `watch status`, and `watch on`.
pub fn install(cmd: &mut clap::Command, root: &str) {
    let owned = std::mem::replace(cmd, clap::Command::new("snoop"));
    *cmd = install_owned(owned, root);
}

fn install_owned(mut cmd: clap::Command, root: &str) -> clap::Command {
    let about = long_about(root);
    let after = short_after_help(root);
    cmd = apply(cmd, &about, &after);
    for name in [
        "start", "run", "capture", "stdio", "watch", "envoy", "status",
    ] {
        if cmd.find_subcommand(name).is_none() {
            continue;
        }
        let about = about.clone();
        let after = after.clone();
        cmd = cmd.mut_subcommand(name, |sub| {
            nest_watch(apply(sub, &about, &after), name, &about, &after)
        });
    }
    cmd
}

fn nest_watch(mut sub: clap::Command, name: &str, about: &str, after: &str) -> clap::Command {
    if name != "watch" {
        return sub;
    }
    for nested in ["status", "on"] {
        if sub.find_subcommand(nested).is_none() {
            continue;
        }
        let about = about.to_string();
        let after = after.to_string();
        sub = sub.mut_subcommand(nested, |child| apply(child, &about, &after));
    }
    sub
}

fn apply(cmd: clap::Command, about: &str, after: &str) -> clap::Command {
    let existing = cmd.get_about().map(|s| s.to_string()).unwrap_or_default();
    let long = if existing.is_empty() {
        about.to_string()
    } else {
        format!("{existing}\n\n{about}")
    };
    cmd.long_about(long).after_help(after.to_string())
}

/// Two stderr lines: the jsonl template and the sidecar directory.
pub fn capture_notice(base_dir: &str, port: u16) -> String {
    let files = capture_jsonl_template(base_dir, port, "<channel>");
    let sidecars = CaptureSink::sidecar_dir_for(base_dir);
    format!(
        "[snoop] captures: {files}\n[snoop] sidecars: {} (channel is X-Snoop-Channel or default; ws-raw writes <exchange_id>.ws.jsonl; facets body, http-raw, ws-raw)",
        sidecars.display()
    )
}

/// Wire format of one watched provider, derived from reconcile.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EndpointCaptureInfo {
    pub provider: String,
    pub hosts: Vec<String>,
    pub glob: String,
    pub filter: &'static str,
    pub manifest_id: Option<String>,
    pub attribution: String,
    pub request_shape: String,
    pub system_prompt: String,
    pub tools: String,
    pub transport: String,
}

pub fn endpoint_info(
    log_dir: &str,
    port: u16,
    provider: &str,
    hosts: &[String],
    registry: &ProviderRegistry,
    reconciliation: &Reconciliation,
) -> EndpointCaptureInfo {
    let (manifest_id, attribution, request_shape, system_prompt, tools, transport) =
        match definition_for(registry, reconciliation, provider) {
            Some((def, how)) => (
                Some(def.id.clone()),
                how,
                request_shape(def),
                system_prompt_line(def),
                def.tools.array_pointer.clone(),
                transport_line(def),
            ),
            None => (
                None,
                format!("no manifest covers {provider}"),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ),
        };
    EndpointCaptureInfo {
        provider: provider.to_string(),
        hosts: hosts.to_vec(),
        glob: capture_jsonl_glob(log_dir, port),
        filter: HOST_FILTER,
        manifest_id,
        attribution,
        request_shape,
        system_prompt,
        tools,
        transport,
    }
}

/// Manifest for a store id or a manifest id, via covered_by then derived dialect.
fn definition_for<'a>(
    registry: &'a ProviderRegistry,
    reconciliation: &'a Reconciliation,
    provider_id: &str,
) -> Option<(&'a ProviderDefinition, String)> {
    if let Some(res) = reconciliation
        .resolutions
        .iter()
        .find(|r| r.store_id == provider_id)
    {
        if let Some(id) = res.covered_by.first() {
            if let Some(def) = registry.by_id(id) {
                return Some((def, format!("store {provider_id} covered_by {id}")));
            }
        }
        if let Some(id) = res.dialect_from.as_deref() {
            if let Some(def) = registry.by_id(id) {
                let derived = res.derived_id.as_deref().unwrap_or(provider_id);
                return Some((
                    def,
                    format!("store {provider_id} dialect_from {id} (derived {derived})"),
                ));
            }
        }
        if let Some(id) = res.derived_id.as_deref() {
            if let Some(def) = reconciliation.derived.iter().find(|d| d.id == id) {
                return Some((
                    def,
                    format!("store {provider_id} derived {id} (no dialect manifest)"),
                ));
            }
        }
    }
    registry
        .by_id(provider_id)
        .map(|def| (def, format!("manifest {provider_id}")))
}

fn request_shape(def: &ProviderDefinition) -> String {
    let messages = join_pointers(&def.payload_aliases.messages);
    let model = join_pointers(&def.payload_aliases.model);
    let envelope = if def
        .payload_aliases
        .messages
        .iter()
        .any(|p| p == "/request" || p.starts_with("/request/"))
    {
        " envelope"
    } else {
        ""
    };
    format!("messages {messages}{envelope}; model {model}")
}

fn system_prompt_line(def: &ProviderDefinition) -> String {
    let mut ptrs: Vec<&str> = Vec::new();
    if let Some(p) = def.system_prompt.json_pointer.as_deref() {
        ptrs.push(p);
    }
    for p in &def.system_prompt.json_pointers {
        ptrs.push(p);
    }
    let pointers = if ptrs.is_empty() {
        "-".to_string()
    } else {
        ptrs.join(" ")
    };
    format!("{} {pointers}", def.system_prompt.shape)
}

fn transport_line(def: &ProviderDefinition) -> String {
    // Response transport is observed per exchange (the `transport` field),
    // and token deltas come from stream events and carvings. The manifest
    // carries no SSE pointers (sse_delta was deleted as dead config), so
    // there is nothing per-provider to report here beyond the WS pattern.
    let has_ws = def.matching.url_patterns.iter().any(|p| {
        let lower = p.to_ascii_lowercase();
        lower.contains("websocket") || lower.contains("/ws")
    });
    let sse = "SSE stream events are carved per exchange (see the transport field)".to_string();
    let ws = if has_ws {
        "WebSocket url pattern in the manifest"
    } else {
        "no WebSocket url pattern in the manifest (an Upgrade is still journaled when ws-raw is on)"
    };
    format!("{sse}; {ws}")
}

fn join_pointers(pointers: &[String]) -> String {
    if pointers.is_empty() {
        "-".to_string()
    } else {
        pointers.join(" ")
    }
}

pub fn render_capture_status(dir: &str, recorded: bool, infos: &[EndpointCaptureInfo]) -> String {
    let note = if recorded {
        String::new()
    } else {
        " (watch.json has no log_dir yet; the watch daemon writes this path)".to_string()
    };
    let sidecars = CaptureSink::sidecar_dir_for(dir);
    let mut out = format!("captures {dir}{note}\nsidecars {}\n", sidecars.display());
    if infos.is_empty() {
        out.push_str("endpoints (none watched)\n");
        return out;
    }
    for info in infos {
        out.push_str(&format!(
            "endpoint {}\n  hosts    {}\n  files    {}\n  filter   {}\n  manifest {}\n  request  {}\n  system   {}\n  tools    {}\n  response {}\n",
            info.provider,
            info.hosts.join(", "),
            info.glob,
            info.filter,
            match &info.manifest_id {
                Some(id) => format!("{id} ({})", info.attribution),
                None => info.attribution.clone(),
            },
            info.request_shape,
            info.system_prompt,
            info.tools,
            info.transport,
        ));
    }
    out
}

pub fn capture_status_json(
    dir: &str,
    port: u16,
    recorded: bool,
    infos: &[EndpointCaptureInfo],
) -> serde_json::Value {
    serde_json::json!({
        "dir": dir,
        "recorded_by_daemon": recorded,
        "glob": capture_jsonl_glob(dir, port),
        "filter": HOST_FILTER,
        "sidecars": CaptureSink::sidecar_dir_for(dir).display().to_string(),
        "ws_journal": format!(
            "{}/{}",
            CaptureSink::sidecar_dir_for(dir).display(),
            CaptureSink::ws_journal_file_name("<exchange_id>")
        ),
        "endpoints": infos,
    })
}

pub fn picker_header(window_line: &str, dir: &str, infos: &[EndpointCaptureInfo]) -> String {
    format!("{window_line}\n{}", render_capture_status(dir, true, infos))
}

pub fn picker_footer(dir: &str, port: u16) -> String {
    format!(
        "captures {dir}  {}  filter {HOST_FILTER} (one JSON object per line)",
        capture_jsonl_glob(dir, port)
    )
}

/// Registry + store in, per-endpoint capture lines out. `store` is whatever
/// the caller loaded (`PiStore::from_sources` in tests).
pub fn describe_endpoints(
    log_dir: &str,
    port: u16,
    endpoints: &[(String, Vec<String>)],
    registry: &ProviderRegistry,
    store: &PiStore,
) -> Vec<EndpointCaptureInfo> {
    let reconciliation = reconcile(registry, store);
    endpoints
        .iter()
        .map(|(provider, hosts)| {
            endpoint_info(log_dir, port, provider, hosts, registry, &reconciliation)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_and_notice_contain_the_computed_root() {
        let root = "/tmp/snoop-capture-help-root";
        let help = after_help(root);
        assert!(help.contains(&format!("Resolved capture root: {root}")));
        assert!(help.contains(&watch_capture_root(root)));
        assert!(help.contains(LAYOUT_RULES));
        assert!(help.contains("capture_<YYYYmmdd_HHMMSS>.jsonl"));
        assert!(help.contains("snoop tool-contract"));
        assert!(help.contains("snoop diff"));
        assert!(help.contains("snoop db import"));
        assert!(help.contains("ws-raw"));
        assert!(help.contains("stdio-raw"));
        let notice = capture_notice(root, 9999);
        assert!(notice.contains(&format!(
            "{root}/9999/<channel>/capture_<YYYYmmdd_HHMMSS>.jsonl"
        )));
        assert!(notice.contains(&format!("{root}/sidecars")));
        assert_eq!(notice.lines().count(), 2);
        let readme = include_str!("../README.md");
        assert!(
            readme.contains(LAYOUT_RULES),
            "README Where captures go must match the help rules"
        );
    }

    #[test]
    fn install_puts_the_root_on_the_named_commands() {
        let mut cmd = clap::Command::new("snoop")
            .subcommand(clap::Command::new("run"))
            .subcommand(clap::Command::new("start"))
            .subcommand(clap::Command::new("capture"))
            .subcommand(clap::Command::new("stdio"))
            .subcommand(
                clap::Command::new("watch")
                    .subcommand(clap::Command::new("status"))
                    .subcommand(clap::Command::new("on")),
            );
        let root = "/tmp/snoop-help-install";
        install(&mut cmd, root);
        for name in ["run", "start", "capture", "stdio", "watch"] {
            let sub = cmd.find_subcommand(name).unwrap();
            let after = sub.get_after_help().unwrap().to_string();
            assert!(after.contains(root), "{name} help missing {root}");
        }
        let status = cmd
            .find_subcommand("watch")
            .unwrap()
            .find_subcommand("status")
            .unwrap();
        assert!(status.get_after_help().unwrap().to_string().contains(root));
    }

    #[test]
    fn antigravity_store_reports_google_cloudcode_format() {
        let store = PiStore::from_sources(
            Some(
                r#"{"antigravity":{"api":"antigravity-api","baseUrl":"https://daily-cloudcode-pa.googleapis.com"}}"#,
            ),
            None,
        );
        let registry = ProviderRegistry::embedded_default();
        let dir = "/tmp/snoop-watch-captures/watch";
        let infos = describe_endpoints(
            dir,
            9990,
            &[(
                "antigravity".to_string(),
                vec!["daily-cloudcode-pa.googleapis.com".to_string()],
            )],
            &registry,
            &store,
        );
        let info = &infos[0];
        assert_eq!(info.manifest_id.as_deref(), Some("google_cloudcode"));
        assert!(info.attribution.contains("covered_by google_cloudcode"));
        assert!(info.request_shape.contains("/request/contents"));
        assert!(info.request_shape.contains("envelope"));
        assert!(info.system_prompt.contains("/request/systemInstruction"));
        assert!(info.tools.contains("/request/tools"));
        assert!(info.transport.starts_with("SSE"));
        assert!(info.transport.contains("WebSocket"));
        assert_eq!(info.glob, format!("{dir}/9990/*/capture_*.jsonl"));
        assert_eq!(info.filter, "request.target_host");

        let text = render_capture_status(dir, false, &infos);
        assert!(text.contains(dir));
        assert!(text.contains(&info.glob));
        assert!(text.contains("google_cloudcode"));
        assert!(text.contains("request.target_host"));
        let header = picker_header("window: active", dir, &infos);
        let footer = picker_footer(dir, 9990);
        assert!(header.contains(dir) && header.contains("google_cloudcode"));
        assert!(footer.contains(&info.glob));

        let json = capture_status_json(dir, 9990, false, &infos);
        assert_eq!(json["dir"], dir);
        assert_eq!(json["glob"], info.glob);
        assert_eq!(json["endpoints"][0]["manifest_id"], "google_cloudcode");
        assert!(json["sidecars"].as_str().unwrap().ends_with("/sidecars"));
    }
}
