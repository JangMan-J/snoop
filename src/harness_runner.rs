//! HarnessRunner — Deep module for supervised subprocess execution and environment interception.
//!
//! Encapsulates environment variable injection, NODE_OPTIONS preloading, process spawning,
//! stdin delivery, and timeout supervision behind a unified interface.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::interceptor::{ca_cert_path, deploy_interceptor, ensure_ca_bundle, interceptor_path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TrustMode {
    #[default]
    Node,
    Ssl,
    Both,
    None,
}

impl TrustMode {
    pub fn from_str_loose(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "node" => TrustMode::Node,
            "ssl" => TrustMode::Ssl,
            "both" => TrustMode::Both,
            "none" => TrustMode::None,
            _ => TrustMode::Node,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptionConfig {
    #[serde(default = "default_true")]
    pub honors_proxy_env: bool,
    #[serde(default)]
    pub trust_mode: TrustMode,
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,
}

fn default_true() -> bool {
    true
}

impl Default for InterceptionConfig {
    fn default() -> Self {
        Self {
            honors_proxy_env: true,
            trust_mode: TrustMode::Both,
            extra_env: BTreeMap::new(),
        }
    }
}

/// A computed environment overlay for child processes or shell exports.
#[derive(Debug, Clone)]
pub struct InterceptionEnv {
    pub vars: Vec<(String, String)>,
}

impl InterceptionEnv {
    pub fn new(
        port: u16,
        channel: &str,
        config: &InterceptionConfig,
        include_base_urls: bool,
    ) -> Self {
        let proxy_url = format!("http://127.0.0.1:{port}");
        let ca_path = ca_cert_path();
        let ca_str = ca_path.to_string_lossy().to_string();
        // SSL_CERT_FILE replaces the trust store wholesale; use the combined
        // system+snoop bundle so real certificates stay trusted for any
        // request that does not traverse the proxy (catalog fetch, OAuth).
        let bundle_str = ensure_ca_bundle().to_string_lossy().to_string();

        let mut vars = Vec::new();

        if config.honors_proxy_env {
            vars.push(("HTTPS_PROXY".to_string(), proxy_url.clone()));
            vars.push(("HTTP_PROXY".to_string(), proxy_url.clone()));
            // Codex 0.160 routes its Responses-WS client by WSS_PROXY, not
            // HTTPS_PROXY: without it the model turns bypass the proxy entirely
            // while the control-plane HTTP (reqwest) still goes through, so the
            // capture looks healthy and holds no model traffic. Observed
            // 2026-10-04; 0.154 had honored HTTPS_PROXY for the same client.
            vars.push(("WSS_PROXY".to_string(), proxy_url.clone()));
            vars.push(("NO_PROXY".to_string(), "".to_string()));
        }

        match config.trust_mode {
            TrustMode::Node => {
                vars.push(("NODE_EXTRA_CA_CERTS".to_string(), ca_str));
            }
            TrustMode::Ssl => {
                vars.push(("SSL_CERT_FILE".to_string(), bundle_str));
            }
            TrustMode::Both => {
                vars.push(("NODE_EXTRA_CA_CERTS".to_string(), ca_str));
                vars.push(("SSL_CERT_FILE".to_string(), bundle_str));
            }
            TrustMode::None => {}
        }

        vars.push(("SNOOP_PORT".to_string(), port.to_string()));
        // Empty channel = leave it to the hook, which derives the channel from
        // the host process (pi/claude/...). A fixed export here would pin
        // every harness in the shell to one identity.
        if !channel.is_empty() {
            vars.push(("SNOOP_CHANNEL".to_string(), channel.to_string()));
        }

        if include_base_urls {
            vars.push(("ANTHROPIC_BASE_URL".to_string(), proxy_url.clone()));
            vars.push(("OPENAI_BASE_URL".to_string(), format!("{proxy_url}/v1")));
            vars.push(("GEMINI_BASE_URL".to_string(), proxy_url.clone()));
            vars.push(("OLLAMA_HOST".to_string(), proxy_url.clone()));
        }

        for (k, v) in &config.extra_env {
            let rendered = v.replace("{port}", &port.to_string());
            vars.push((k.clone(), rendered));
        }

        Self { vars }
    }

    pub fn apply(&self, cmd: &mut Command) {
        for (k, v) in &self.vars {
            cmd.env(k, v);
        }
    }

    pub fn shell_exports(&self) -> Vec<String> {
        self.vars
            .iter()
            .map(|(k, v)| format!("export {}=\"{}\"", k, v.replace('\"', "\\\"")))
            .collect()
    }
}

/// Copy `input` to `echo` unchanged and write one NDJSON record per line to
/// `log`: `seq`, receive time `t_utc`, monotonic `since_spawn_ns`, the line
/// without its newline, and whether a newline ended it. Non-UTF-8 bytes are
/// replaced and the record marked `lossy`.
pub fn tee_lines(
    input: impl std::io::Read,
    mut echo: impl std::io::Write,
    log: impl std::io::Write,
    spawned: Instant,
) -> std::io::Result<usize> {
    use std::io::{BufRead, Write};
    let mut reader = std::io::BufReader::new(input);
    let mut log = std::io::BufWriter::new(log);
    let mut seq = 0usize;
    let mut echoing = true;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        let t_utc = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let since_spawn_ns = spawned.elapsed().as_nanos() as u64;
        // A closed terminal (`snoop capture \u{2026} | head`) stops the echo, not
        // the log or the child.
        if echoing && (echo.write_all(&buf).is_err() || echo.flush().is_err()) {
            echoing = false;
        }
        let terminated = buf.last() == Some(&b'\n');
        let body = if terminated {
            &buf[..buf.len() - 1]
        } else {
            &buf[..]
        };
        let text = String::from_utf8_lossy(body);
        let record = serde_json::json!({
            "seq": seq,
            "t_utc": t_utc,
            "since_spawn_ns": since_spawn_ns,
            "line": text,
            "terminated": terminated,
            "lossy": matches!(text, std::borrow::Cow::Owned(_)),
        });
        serde_json::to_writer(&mut log, &record)?;
        log.write_all(b"\n")?;
        log.flush()?;
        seq += 1;
    }
    Ok(seq)
}

/// Idempotently appends `-r <interceptor_path>` to NODE_OPTIONS.
pub fn append_node_preload(current: Option<&str>, path: &Path) -> String {
    let flag = format!("-r {}", path.display());
    let mut opts = current.unwrap_or_default().trim().to_string();
    if !opts.contains(&flag) {
        if !opts.is_empty() {
            opts.push(' ');
        }
        opts.push_str(&flag);
    }
    opts
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunOutcome {
    pub exit_code: Option<i32>,
    pub success: bool,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub error: Option<String>,
    pub stdout: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HarnessRunner {
    pub timeout: Duration,
    pub inherit_stdio: bool,
    /// With `inherit_stdio`, tee the child's stdout to this file as NDJSON,
    /// one record per line with its receive time.
    pub stdout_log: Option<std::path::PathBuf>,
    /// Capture bidirectional stdin/stdout/stderr frames and derived exchanges.
    pub stdio_capture: Option<crate::stdio::StdioCaptureOptions>,
}

impl Default for HarnessRunner {
    fn default() -> Self {
        let timeout_secs = std::env::var("SNOOP_REPLAY_TIMEOUT")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(60);
        Self {
            timeout: Duration::from_secs(timeout_secs),
            inherit_stdio: false,
            stdout_log: None,
            stdio_capture: None,
        }
    }
}

impl HarnessRunner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_inherit_stdio(mut self, inherit: bool) -> Self {
        self.inherit_stdio = inherit;
        self
    }

    pub fn with_stdout_log(mut self, path: Option<std::path::PathBuf>) -> Self {
        self.stdout_log = path;
        self
    }

    pub fn with_stdio_capture(mut self, opts: Option<crate::stdio::StdioCaptureOptions>) -> Self {
        self.stdio_capture = opts;
        self
    }

    /// Run an arbitrary command with snooping environment and interceptor preloaded.
    pub fn run_command(
        &self,
        argv: &[String],
        port: u16,
        channel: &str,
        config: &InterceptionConfig,
        targets: Option<&str>,
    ) -> Result<RunOutcome> {
        if argv.is_empty() {
            anyhow::bail!("No command arguments provided");
        }

        let _ = deploy_interceptor();
        let int_path = interceptor_path();

        let program = &argv[0];
        let args = &argv[1..];

        let cur_node_opts = std::env::var("NODE_OPTIONS").ok();
        let node_options = append_node_preload(cur_node_opts.as_deref(), &int_path);

        let mut cmd = Command::new(program);
        cmd.args(args).env("NODE_OPTIONS", node_options);

        let env_overlay = InterceptionEnv::new(port, channel, config, false);
        env_overlay.apply(&mut cmd);

        if let Some(spec) = targets {
            cmd.env(crate::capture_spec::CAPTURE_TARGETS_ENV, spec);
        }

        if self.inherit_stdio {
            if let Some(mut stdio_opts) = self.stdio_capture.clone() {
                if stdio_opts.stdout_log.is_none() {
                    stdio_opts.stdout_log = self.stdout_log.clone();
                }
                let outcome = crate::stdio::capture_command(&mut cmd, argv, stdio_opts)?;
                let exit_code = outcome
                    .exit_code
                    .or_else(|| outcome.signal.map(|sig| 128 + sig));
                return Ok(RunOutcome {
                    exit_code,
                    success: outcome.success,
                    timed_out: false,
                    duration_ms: 0,
                    error: None,
                    stdout: None,
                });
            }
            cmd.stdin(Stdio::inherit()).stderr(Stdio::inherit());
            let status = match &self.stdout_log {
                None => cmd
                    .stdout(Stdio::inherit())
                    .status()
                    .with_context(|| format!("Failed to execute {}", program))?,
                Some(log_path) => {
                    let log = std::fs::File::create(log_path)
                        .with_context(|| format!("creating {}", log_path.display()))?;
                    let mut child = cmd
                        .stdout(Stdio::piped())
                        .spawn()
                        .with_context(|| format!("Failed to execute {}", program))?;
                    let spawned = Instant::now();
                    let stdout = child.stdout.take().context("child stdout was not piped")?;
                    let (sender, receiver) = std::sync::mpsc::channel();
                    std::thread::spawn(move || {
                        let _ = sender.send(tee_lines(stdout, std::io::stdout(), log, spawned));
                    });
                    let status = child.wait()?;
                    // A background process the harness started can inherit the
                    // pipe and hold it open; do not wait on it forever.
                    match receiver.recv_timeout(Duration::from_secs(5)) {
                        Ok(result) => {
                            result.context("writing the stdout log")?;
                        }
                        Err(_) => eprintln!(
                            "[snoop] stdout log may be incomplete: a descendant of {program} still holds its stdout"
                        ),
                    }
                    status
                }
            };
            Ok(RunOutcome {
                exit_code: status.code(),
                success: status.success(),
                timed_out: false,
                duration_ms: 0,
                error: None,
                stdout: None,
            })
        } else {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let child = cmd
                .spawn()
                .with_context(|| format!("Failed to spawn {}", program))?;
            Ok(self.supervise(child, None))
        }
    }

    /// Supervise an already-spawned child process, delivering optional stdin payload and enforcing timeout.
    pub fn supervise(&self, mut child: Child, stdin_payload: Option<&str>) -> RunOutcome {
        let start = Instant::now();

        if let Some(payload) = stdin_payload {
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                let _ = stdin.write_all(payload.as_bytes());
                let _ = stdin.flush();
                drop(stdin); // Explicitly close stdin EOF
            }
        }

        let poll_interval = Duration::from_millis(50);
        let mut timed_out = false;

        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {
                    if start.elapsed() >= self.timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        timed_out = true;
                        break Err(anyhow::anyhow!(
                            "Harness timed out after {}s",
                            self.timeout.as_secs()
                        ));
                    }
                    std::thread::sleep(poll_interval);
                }
                Err(e) => break Err(e.into()),
            }
        };

        let duration_ms = start.elapsed().as_millis() as u64;

        match exit_status {
            Ok(status) => RunOutcome {
                exit_code: status.code(),
                success: status.success(),
                timed_out: false,
                duration_ms,
                error: if status.success() {
                    None
                } else {
                    Some(format!("Exited with status: {:?}", status.code()))
                },
                stdout: None,
            },
            Err(e) => RunOutcome {
                exit_code: None,
                success: false,
                timed_out,
                duration_ms,
                error: Some(e.to_string()),
                stdout: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_preload_idempotency() {
        let path = Path::new("/tmp/snoop-hook.cjs");
        let initial = append_node_preload(None, path);
        assert_eq!(initial, "-r /tmp/snoop-hook.cjs");

        let second = append_node_preload(Some(&initial), path);
        assert_eq!(second, "-r /tmp/snoop-hook.cjs");

        let existing = "--max-old-space-size=4096";
        let merged = append_node_preload(Some(existing), path);
        assert_eq!(merged, "--max-old-space-size=4096 -r /tmp/snoop-hook.cjs");
    }

    #[test]
    fn test_interception_env_matrix() {
        let mut config = InterceptionConfig {
            trust_mode: TrustMode::Both,
            ..Default::default()
        };
        config
            .extra_env
            .insert("CUSTOM_PORT".to_string(), "port-{port}".to_string());

        let env = InterceptionEnv::new(9999, "test-channel", &config, true);
        let map: BTreeMap<_, _> = env.vars.into_iter().collect();

        assert_eq!(map.get("HTTPS_PROXY").unwrap(), "http://127.0.0.1:9999");
        // Codex's WS client reads WSS_PROXY; without it model turns bypass capture.
        assert_eq!(map.get("WSS_PROXY").unwrap(), "http://127.0.0.1:9999");
        assert_eq!(map.get("SNOOP_PORT").unwrap(), "9999");
        assert_eq!(map.get("SNOOP_CHANNEL").unwrap(), "test-channel");
        assert_eq!(map.get("CUSTOM_PORT").unwrap(), "port-9999");
        assert!(map.contains_key("NODE_EXTRA_CA_CERTS"));
        assert!(map.contains_key("SSL_CERT_FILE"));
        assert_eq!(
            map.get("ANTHROPIC_BASE_URL").unwrap(),
            "http://127.0.0.1:9999"
        );
    }

    #[test]
    fn stdout_tee_keeps_bytes_order_and_receive_times() {
        // A real child process, so the timings come from pipe delivery.
        let mut child = Command::new("sh")
            .args([
                "-c",
                r#"echo '{"type":"init"}'; sleep 0.3; echo second; printf tail"#,
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let spawned = Instant::now();
        let mut echo = Vec::new();
        let mut log = Vec::new();
        let lines = tee_lines(child.stdout.take().unwrap(), &mut echo, &mut log, spawned).unwrap();
        child.wait().unwrap();

        assert_eq!(lines, 3);
        assert_eq!(echo, b"{\"type\":\"init\"}\nsecond\ntail");
        let records: Vec<serde_json::Value> = String::from_utf8(log)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let seqs: Vec<u64> = records.iter().map(|r| r["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, [0, 1, 2]);
        assert_eq!(records[0]["line"], r#"{"type":"init"}"#);
        assert_eq!(records[2]["line"], "tail");
        assert_eq!(records[2]["terminated"], false);
        let ns: Vec<u64> = records
            .iter()
            .map(|r| r["since_spawn_ns"].as_u64().unwrap())
            .collect();
        assert!(
            ns[1] - ns[0] >= 250_000_000,
            "sleep gap not reflected: {ns:?}"
        );
        assert!(records[0]["t_utc"].as_str().unwrap() < records[1]["t_utc"].as_str().unwrap());
    }
}
