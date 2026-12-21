//! `snoop envoy tap` controller (envoy plan sections 3.4-3.6, slice P4
//! controller half; the importer is a later slice).
//!
//! One active tap session at a time, serialized by an flock. ON arms the
//! close watcher and lease *before* retargeting the `current` symlink
//! and raising the `tap_enabled` runtime key, then requires the canary
//! exchange to appear as a tap file. OFF zeroes the key and drains:
//! `current` stays on the session until every created file has a
//! positive close event and the `rq_tapped` delta accounts for every
//! created file. Session dirs are version-stamped with the running
//! Envoy's version, so captured evidence stays interpretable after the
//! hub binary changes.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct TapController {
    /// Envoy admin authority, `host:port`.
    pub admin: String,
    /// Front-door authority for canary requests, `host:port`.
    pub front: String,
    /// Tap root Envoy writes into (bind-mounted as `/var/log/envoy/tap`
    /// semantics: `path_prefix` is `<tap_root>/current/t` on the Envoy side).
    pub tap_root: PathBuf,
    /// Controller-owned state outside the Envoy-writable tree.
    pub state_dir: PathBuf,
}

impl TapController {
    pub fn new(
        admin: String,
        front: String,
        tap_root: Option<PathBuf>,
        state_dir: Option<PathBuf>,
    ) -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("~"));
        Self {
            admin,
            front,
            tap_root: tap_root.unwrap_or_else(|| home.join(".local/state/envoy-llm-hub/tap")),
            state_dir: state_dir.unwrap_or_else(|| home.join(".local/state/snoop/envoy")),
        }
    }

    fn sessions_dir(&self) -> PathBuf {
        self.tap_root.join("sessions")
    }

    fn current_link(&self) -> PathBuf {
        self.tap_root.join("current")
    }

    fn session_state_dir(&self, session_id: &str) -> PathBuf {
        self.state_dir.join(session_id)
    }

    fn lock(&self) -> Result<TapLock> {
        std::fs::create_dir_all(&self.tap_root)?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(self.tap_root.join("lock"))?;
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            bail!(
                "another tap controller holds {}",
                self.tap_root.join("lock").display()
            );
        }
        Ok(TapLock { _file: file })
    }

    fn load_active_manifest(&self) -> Result<Option<Manifest>> {
        let mut active = None;
        let entries = match std::fs::read_dir(&self.state_dir) {
            Ok(e) => e,
            Err(_) => return Ok(None),
        };
        for entry in entries.flatten() {
            let path = entry.path().join("manifest.json");
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(m) = serde_json::from_str::<Manifest>(&text) else {
                continue;
            };
            if m.state == "active" || m.state == "draining" {
                if active.replace(m).is_some() {
                    bail!(
                        "more than one active tap session in {}",
                        self.state_dir.display()
                    );
                }
            }
        }
        Ok(active)
    }

    fn save_manifest(&self, manifest: &Manifest) -> Result<()> {
        let dir = self.session_state_dir(&manifest.session_id);
        std::fs::create_dir_all(&dir)?;
        let tmp = dir.join("manifest.json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(manifest)?)?;
        std::fs::rename(&tmp, dir.join("manifest.json"))?;
        Ok(())
    }

    fn retarget_current(&self, session_rel: &str) -> Result<()> {
        let tmp = self.tap_root.join(".current.tmp");
        let _ = std::fs::remove_file(&tmp);
        std::os::unix::fs::symlink(session_rel, &tmp)?;
        std::fs::rename(&tmp, self.current_link())?;
        Ok(())
    }
}

/// Held for one controller operation; released on drop.
struct TapLock {
    _file: std::fs::File,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    pub session_id: String,
    pub token: String,
    pub state: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub envoy_version: Option<String>,
    pub run: serde_json::Value,
    pub predicate: String,
    pub limits: serde_json::Value,
    pub rq_tapped_baseline: u64,
    #[serde(default)]
    pub lease_unit: Option<String>,
    #[serde(default)]
    pub gaps: Vec<String>,
}

/// Session id with the Envoy version stamped in, e.g.
/// `tap-20261119-090501-envoy1.40.2`. The version travels with the
/// evidence directory name; the manifest carries it as a field too.
pub fn session_id(now: &chrono::DateTime<chrono::Utc>, envoy_version: &str) -> String {
    let clean: String = envoy_version
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("tap-{}-envoy{}", now.format("%Y%m%d-%H%M%S"), clean)
}

/// Drain is complete only when every created file has a close event and
/// the tapped-stream delta accounts for exactly the created files.
/// Byte stability is never evidence (plan 3.6).
pub fn drain_complete(
    created: &BTreeSet<String>,
    closed: &BTreeSet<String>,
    tapped_delta: u64,
) -> bool {
    created.is_subset(closed) && tapped_delta == created.len() as u64
}

/// Expiry is a no-op unless the presented token is the manifest's.
pub fn token_authorizes(manifest_token: &str, presented: &str) -> bool {
    !manifest_token.is_empty() && manifest_token == presented
}

/// `/runtime` reports each key as `{final_value, layer_values}`; the
/// effective value is `final_value`, not the whole entry object.
pub fn find_runtime_value(doc: &serde_json::Value, key: &str) -> Option<String> {
    fn find(v: &serde_json::Value, key: &str) -> Option<String> {
        match v {
            serde_json::Value::Object(map) => {
                if let Some(found) = map.get(key) {
                    return Some(match found {
                        serde_json::Value::String(s) => s.clone(),
                        serde_json::Value::Object(inner) => inner
                            .get("final_value")
                            .map(|f| match f {
                                serde_json::Value::String(s) => s.clone(),
                                other => other.to_string(),
                            })
                            .unwrap_or_else(|| found.to_string()),
                        other => other.to_string(),
                    });
                }
                map.values().find_map(|child| find(child, key))
            }
            serde_json::Value::Array(items) => items.iter().find_map(|child| find(child, key)),
            _ => None,
        }
    }
    find(doc, key)
}

/// Front-door authority on a non-loopback local address: same port as
/// the loopback front authority (default 80 when it carries none).
pub fn lan_authority(front: &str, ip: &str) -> Option<String> {
    let port = front
        .rsplit(':')
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(80);
    ip.parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|addr| format!("{addr}:{port}"))
}

/// First IPv4 line of `tailscale ip -4` output.
pub fn parse_tailscale_ipv4(output: &str) -> Option<String> {
    output
        .lines()
        .map(str::trim)
        .find(|line| line.parse::<std::net::Ipv4Addr>().is_ok())
        .map(str::to_string)
}

pub fn parse_duration(text: &str) -> Result<Duration> {
    let text = text.trim();
    let (num, mult) = if let Some(n) = text.strip_suffix('h') {
        (n, 3600)
    } else if let Some(n) = text.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = text.strip_suffix('s') {
        (n, 1)
    } else {
        (text, 1)
    };
    let n: u64 = num
        .parse()
        .with_context(|| format!("invalid duration {text:?} (use e.g. 90s, 30m, 2h)"))?;
    Ok(Duration::from_secs(n * mult))
}

// ---------------------------------------------------------------------------
// Loopback admin/front HTTP over plain std sockets. The CLI entry is
// async, where reqwest::blocking would panic; these calls are short.
// ---------------------------------------------------------------------------

pub(crate) fn http_request(authority: &str, method: &str, path: &str) -> Result<(u16, String)> {
    let mut stream =
        TcpStream::connect(authority).with_context(|| format!("connect to {authority}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    // HTTP/1.1 is required (Envoy admin answers HTTP/1.0 with 426).
    stream.write_all(
        format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .context("unparseable HTTP response")?;
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("HTTP response has no head/body split")?;
    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
    let mut body = &raw[head_end + 4..];
    let dechunked;
    if head.contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        let mut rest = body;
        while let Some(nl) = rest.windows(2).position(|w| w == b"\r\n") {
            let size_text = String::from_utf8_lossy(&rest[..nl]);
            let size = usize::from_str_radix(size_text.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            rest = &rest[nl + 2..];
            if size == 0 {
                break;
            }
            let take = size.min(rest.len());
            out.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if rest.starts_with(b"\r\n") {
                rest = &rest[2..];
            }
        }
        dechunked = out;
        body = &dechunked;
    }
    Ok((status, String::from_utf8_lossy(body).to_string()))
}

impl TapController {
    fn admin_get(&self, path: &str) -> Result<String> {
        let (status, body) = http_request(&self.admin, "GET", path)?;
        if status != 200 {
            bail!("GET {path} -> {status}");
        }
        Ok(body)
    }

    fn runtime_set(&self, value: u32) -> Result<()> {
        let (status, _) = http_request(
            &self.admin,
            "POST",
            &format!("/runtime_modify?tap_enabled={value}"),
        )?;
        if status != 200 {
            bail!("runtime_modify tap_enabled={value} -> {status}");
        }
        Ok(())
    }

    /// Effective tap_enabled as Envoy reports it (`100%`/`0%` flattened
    /// to the numerator), searched recursively in the /runtime document.
    fn runtime_read(&self) -> Result<Option<String>> {
        let body = self.admin_get("/runtime")?;
        let doc: serde_json::Value = serde_json::from_str(&body)?;
        Ok(find_runtime_value(&doc, "tap_enabled"))
    }

    fn server_info(&self) -> Result<serde_json::Value> {
        Ok(serde_json::from_str(&self.admin_get("/server_info")?)?)
    }

    fn envoy_version(&self) -> Result<String> {
        let info = self.server_info()?;
        let version = info
            .get("version")
            .and_then(|v| v.as_str())
            .context("server_info has no version")?;
        Ok(version.split('/').nth(1).unwrap_or(version).to_string())
    }

    fn rq_tapped(&self) -> Result<u64> {
        let body = self.admin_get("/stats?filter=rq_tapped")?;
        let mut total = 0u64;
        for line in body.lines() {
            if let Some((_, value)) = line.rsplit_once(':') {
                if line.contains("rq_tapped") {
                    total += value.trim().parse::<u64>().unwrap_or(0);
                }
            }
        }
        Ok(total)
    }

    fn front_get(&self, path: &str) -> Result<(u16, String)> {
        http_request(&self.front, "GET", path)
    }
}

// ---------------------------------------------------------------------------
// Controller operations
// ---------------------------------------------------------------------------

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn mkdir_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .with_context(|| format!("create {}", path.display()))
}

fn journal_sets(path: &Path) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut created = BTreeSet::new();
    let mut closed = BTreeSet::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            let Ok(entry) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let Some(file) = entry.get("file").and_then(|f| f.as_str()) else {
                continue;
            };
            match entry.get("kind").and_then(|k| k.as_str()) {
                Some("create") => {
                    created.insert(file.to_string());
                }
                Some("close_write") => {
                    closed.insert(file.to_string());
                }
                _ => {}
            }
        }
    }
    (created, closed)
}

impl TapController {
    fn journal_path(&self, session_id: &str) -> PathBuf {
        self.session_state_dir(session_id)
            .join("close-journal.jsonl")
    }

    fn stop_path(&self, session_id: &str) -> PathBuf {
        self.session_state_dir(session_id).join("watcher.stop")
    }

    fn invocation_id(&self) -> Option<String> {
        let out = std::process::Command::new("systemctl")
            .args([
                "--user",
                "show",
                "envoy-llm-hub.service",
                "-p",
                "InvocationID",
                "--value",
            ])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!text.is_empty()).then_some(text)
    }

    fn arm_lease(&self, token: &str, lease: Duration, extra_args: &[String]) -> Result<String> {
        let unit = format!("snoop-tap-expire-{}", &token[..8.min(token.len())]);
        let exe = std::env::current_exe()?;
        let secs = lease.as_secs().max(1);
        let mut cmd = std::process::Command::new("systemd-run");
        cmd.args([
            "--user",
            &format!("--on-active={secs}"),
            &format!("--unit={unit}"),
            "--collect",
        ])
        .arg(exe)
        .args(["envoy", "tap", "expire", "--token", token])
        .args(extra_args);
        let out = cmd.output()?;
        if !out.status.success() {
            bail!(
                "arming lease timer {unit} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let check = std::process::Command::new("systemctl")
            .args([
                "--user",
                "show",
                &format!("{unit}.timer"),
                "-p",
                "ActiveState",
                "--value",
            ])
            .output()?;
        let state = String::from_utf8_lossy(&check.stdout).trim().to_string();
        if state != "active" {
            bail!("lease timer {unit} not active (state={state})");
        }
        Ok(unit)
    }

    fn cancel_lease(&self, manifest: &Manifest) {
        if let Some(unit) = &manifest.lease_unit {
            let _ = std::process::Command::new("systemctl")
                .args(["--user", "stop", &format!("{unit}.timer")])
                .output();
        }
    }

    fn spawn_watcher(&self, session_id: &str) -> Result<()> {
        let exe = std::env::current_exe()?;
        let log = std::fs::File::create(self.session_state_dir(session_id).join("watcher.log"))?;
        std::process::Command::new(exe)
            .args([
                "envoy",
                "tap",
                "watch-internal",
                "--session-dir",
                &self.sessions_dir().join(session_id).to_string_lossy(),
                "--journal",
                &self.journal_path(session_id).to_string_lossy(),
                "--stop-file",
                &self.stop_path(session_id).to_string_lossy(),
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(log)
            .spawn()
            .context("spawn close watcher")?;
        let journal = self.journal_path(session_id);
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(text) = std::fs::read_to_string(&journal) {
                if text.contains("\"ready\"") {
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        bail!("close watcher did not become ready")
    }

    fn stop_watcher(&self, session_id: &str) {
        let _ = std::fs::write(self.stop_path(session_id), b"stop\n");
    }

    fn canary_file_count(&self, session_id: &str) -> usize {
        let dir = self.sessions_dir().join(session_id);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return 0;
        };
        entries
            .flatten()
            .filter(|entry| {
                std::fs::read(entry.path())
                    .map(|bytes| {
                        bytes
                            .windows(b"/__snoop/tap-canary".len())
                            .any(|w| w == b"/__snoop/tap-canary")
                    })
                    .unwrap_or(false)
            })
            .count()
    }

    /// LAN front authority: explicit override, else this host's
    /// Tailscale IPv4 (addressing own tailnet IP selects the LAN filter
    /// chain, verified live 2026-11-19). None when neither exists.
    fn resolve_lan_front(&self, explicit: Option<&str>) -> Option<String> {
        if let Some(auth) = explicit {
            return Some(auth.to_string());
        }
        let out = std::process::Command::new("tailscale")
            .args(["ip", "-4"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let ip = parse_tailscale_ipv4(&String::from_utf8_lossy(&out.stdout))?;
        lan_authority(&self.front, &ip)
    }

    fn canary_observed(&self, session_id: &str) -> bool {
        let dir = self.sessions_dir().join(session_id);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return false;
        };
        for entry in entries.flatten() {
            if let Ok(bytes) = std::fs::read(entry.path()) {
                if bytes
                    .windows(b"/__snoop/tap-canary".len())
                    .any(|w| w == b"/__snoop/tap-canary")
                {
                    return true;
                }
            }
        }
        false
    }

    pub fn on(
        &self,
        lease: Duration,
        allow_unverified: bool,
        lan_front: Option<&str>,
        extra_args: &[String],
    ) -> Result<String> {
        let _lock = self.lock()?;
        std::fs::create_dir_all(self.sessions_dir())?;
        std::fs::create_dir_all(&self.state_dir)?;
        let idle = self.sessions_dir().join("_idle");
        if !idle.exists() {
            mkdir_0700(&idle)?;
        }

        if let Some(mut manifest) = self.load_active_manifest()? {
            if manifest.state == "draining" {
                bail!(
                    "session {} is drain-incomplete; refusing a new session",
                    manifest.session_id
                );
            }
            // Renewal: same session, new lease token armed before the swap.
            let new_token = uuid::Uuid::now_v7().to_string();
            let old_unit = manifest.lease_unit.clone();
            let new_unit = if lease.is_zero() {
                None
            } else {
                Some(self.arm_lease(&new_token, lease, extra_args)?)
            };
            manifest.token = new_token;
            manifest.lease_unit = new_unit;
            self.save_manifest(&manifest)?;
            if let Some(unit) = old_unit {
                let _ = std::process::Command::new("systemctl")
                    .args(["--user", "stop", &format!("{unit}.timer")])
                    .output();
            }
            return Ok(format!("renewed session {}", manifest.session_id));
        }

        let info = self.server_info()?;
        let version = self.envoy_version()?;
        let now = chrono::Utc::now();
        let session_id = session_id(&now, &version);
        let session_dir = self.sessions_dir().join(&session_id);
        mkdir_0700(&session_dir)?;
        let token = uuid::Uuid::now_v7().to_string();
        let mut manifest = Manifest {
            session_id: session_id.clone(),
            token,
            state: "active".to_string(),
            started_at: now.to_rfc3339(),
            ended_at: None,
            envoy_version: Some(version.clone()),
            run: serde_json::json!({
                "uptime_current_epoch": info.get("uptime_current_epoch"),
                "uptime_all_epochs": info.get("uptime_all_epochs"),
                "hot_restart_version": info.get("hot_restart_version"),
                "node": {
                    "id": info.get("node").and_then(|n| n.get("id")),
                    "cluster": info.get("node").and_then(|n| n.get("cluster")),
                },
                "invocation_id": self.invocation_id(),
                "observed_at": now_rfc3339(),
            }),
            predicate: "front-door :path prefixes (plan 3.7)".to_string(),
            limits: serde_json::json!({"max_buffered_rx_bytes": 65536, "max_buffered_tx_bytes": 65536}),
            rq_tapped_baseline: self.rq_tapped()?,
            lease_unit: None,
            gaps: vec!["lan-canary-unverified".to_string()],
        };
        self.save_manifest(&manifest)?;

        let attempt = (|| -> Result<()> {
            self.spawn_watcher(&session_id)?;
            if !lease.is_zero() {
                manifest.lease_unit =
                    Some(self.arm_lease(&manifest.token.clone(), lease, extra_args)?);
                self.save_manifest(&manifest)?;
            }
            self.retarget_current(&format!("sessions/{session_id}"))?;
            self.runtime_set(100)?;
            let readback = self.runtime_read()?;
            if readback.as_deref() != Some("100%") && readback.as_deref() != Some("100") {
                bail!("tap_enabled read-back is {readback:?}, expected 100%");
            }
            let (status, body) = self.front_get("/__snoop/tap-canary")?;
            if status != 200 || !body.contains("tap-canary") {
                bail!("canary request failed: status={status}");
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline && !self.canary_observed(&session_id) {
                std::thread::sleep(Duration::from_millis(100));
            }
            if !self.canary_observed(&session_id) {
                if allow_unverified {
                    manifest.gaps.push("canary-unverified".to_string());
                    self.save_manifest(&manifest)?;
                    return Ok(());
                }
                bail!("canary was served but no tap file observed it");
            }
            // LAN chain: same canary via a non-loopback authority. A new
            // trace file proves that filter chain taps too; loopback alone
            // cannot (source-prefix chain selection).
            if let Some(lan) = self.resolve_lan_front(lan_front) {
                let before = self.canary_file_count(&session_id);
                let (status, _) = http_request(&lan, "GET", "/__snoop/tap-canary")?;
                if status != 200 {
                    bail!("LAN canary request to {lan} returned {status}");
                }
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline && self.canary_file_count(&session_id) <= before {
                    std::thread::sleep(Duration::from_millis(100));
                }
                if self.canary_file_count(&session_id) > before {
                    manifest.gaps.retain(|g| g != "lan-canary-unverified");
                    self.save_manifest(&manifest)?;
                } else if !allow_unverified {
                    bail!("LAN canary was served but no new tap file observed it");
                }
            }
            Ok(())
        })();
        if let Err(err) = attempt {
            let _ = self.runtime_set(0);
            let _ = self.off_locked(&mut manifest);
            manifest.state = "ended".to_string();
            manifest.ended_at = Some(now_rfc3339());
            manifest.gaps.push("readiness-failed".to_string());
            let _ = self.save_manifest(&manifest);
            self.stop_watcher(&session_id);
            return Err(err.context(format!("tap session {session_id} failed readiness")));
        }
        Ok(format!(
            "on: session {session_id} (envoy {version}) dir {}",
            session_dir.display()
        ))
    }

    fn off_locked(&self, manifest: &mut Manifest) -> Result<()> {
        manifest.state = "draining".to_string();
        self.save_manifest(manifest)?;
        self.runtime_set(0)?;
        let session_dir = self.sessions_dir().join(&manifest.session_id);
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let (mut created, closed) = journal_sets(&self.journal_path(&manifest.session_id));
            if let Ok(entries) = std::fs::read_dir(&session_dir) {
                for e in entries.flatten() {
                    created.insert(e.file_name().to_string_lossy().to_string());
                }
            }
            let delta = self
                .rq_tapped()?
                .saturating_sub(manifest.rq_tapped_baseline);
            if drain_complete(&created, &closed, delta) {
                break;
            }
            if Instant::now() > deadline {
                manifest.gaps.push("drain-incomplete".to_string());
                self.save_manifest(manifest)?;
                bail!(
                    "drain-incomplete: created={} closed={} rq_tapped_delta={}",
                    created.len(),
                    closed.len(),
                    delta
                );
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        self.retarget_current("sessions/_idle")?;
        self.cancel_lease(manifest);
        self.stop_watcher(&manifest.session_id);
        manifest.state = "ended".to_string();
        manifest.ended_at = Some(now_rfc3339());
        manifest.lease_unit = None;
        self.save_manifest(manifest)?;
        Ok(())
    }

    pub fn off(&self) -> Result<String> {
        let _lock = self.lock()?;
        let Some(mut manifest) = self.load_active_manifest()? else {
            return Ok("off: no active tap session".to_string());
        };
        let id = manifest.session_id.clone();
        self.off_locked(&mut manifest)?;
        let base = format!("off: session {id} drained and ended");
        match self.import_session(Some(&id), None) {
            Ok(report) => Ok(format!("{base}\n{report}")),
            Err(err) => Ok(format!(
                "{base}\nimport failed (retry with `snoop envoy tap import`): {err:#}"
            )),
        }
    }

    pub fn expire(&self, token: &str) -> Result<String> {
        let _lock = self.lock()?;
        let Some(mut manifest) = self.load_active_manifest()? else {
            return Ok("expire: no active session (no-op)".to_string());
        };
        if !token_authorizes(&manifest.token, token) {
            return Ok("expire: stale token (no-op)".to_string());
        }
        let id = manifest.session_id.clone();
        self.off_locked(&mut manifest)?;
        Ok(format!("expire: session {id} drained and ended"))
    }

    pub fn status(&self, json: bool) -> Result<String> {
        let manifest = self.load_active_manifest()?;
        let runtime = self.runtime_read().ok().flatten();
        let (created, closed, delta) = match &manifest {
            Some(m) => {
                let (mut c, cl) = journal_sets(&self.journal_path(&m.session_id));
                if let Ok(entries) = std::fs::read_dir(self.sessions_dir().join(&m.session_id)) {
                    for e in entries.flatten() {
                        c.insert(e.file_name().to_string_lossy().to_string());
                    }
                }
                let d = self
                    .rq_tapped()
                    .unwrap_or(0)
                    .saturating_sub(m.rq_tapped_baseline);
                (c.len(), cl.len(), d)
            }
            None => (0, 0, 0),
        };
        if json {
            return Ok(serde_json::to_string_pretty(&serde_json::json!({
                "runtime_tap_enabled": runtime,
                "manifest": manifest,
                "files_created": created,
                "files_closed": closed,
                "rq_tapped_delta": delta,
            }))?);
        }
        Ok(match (&manifest, &runtime) {
            (Some(m), r) => format!(
                "session {} state={} envoy={:?} runtime_tap_enabled={:?} files created={} closed={} rq_tapped_delta={}",
                m.session_id, m.state, m.envoy_version, r, created, closed, delta
            ),
            (None, r) => format!("no active tap session (runtime_tap_enabled={r:?})"),
        })
    }
}

// ---------------------------------------------------------------------------
// Importer: closed tap files -> ordinary capture records (P4 reader half).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AccessRow {
    pub status: u16,
    pub flags: String,
    pub duration_ms: u64,
    pub listener_port: Option<u16>,
    pub start: Option<String>,
    pub bytes_rx: Option<usize>,
    pub bytes_tx: Option<usize>,
}

pub fn trace_request_id(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let decoder = serde_json::Deserializer::from_str(&text).into_iter::<serde_json::Value>();
    for obj in decoder {
        let Ok(obj) = obj else { continue };
        let seg = obj
            .get("http_streamed_trace_segment")
            .cloned()
            .unwrap_or(obj);
        let Some(headers) = seg
            .get("request_headers")
            .and_then(|v| v.get("headers"))
            .and_then(|h| h.as_array())
        else {
            continue;
        };
        for h in headers {
            if h.get("key").and_then(|k| k.as_str()) == Some("x-request-id") {
                return h.get("value").and_then(|v| v.as_str()).map(str::to_string);
            }
        }
    }
    None
}

pub fn parse_access_log(path: &Path) -> std::collections::HashMap<String, AccessRow> {
    let mut by_id = std::collections::HashMap::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return by_id;
    };
    let parse_usize = |v: Option<&serde_json::Value>| -> Option<usize> {
        match v {
            Some(serde_json::Value::Number(n)) => n.as_u64().map(|x| x as usize),
            Some(serde_json::Value::String(s)) => s.parse::<usize>().ok(),
            _ => None,
        }
    };
    for line in text.lines() {
        let Ok(row) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(id) = row.get("request_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let status = match row.get("status") {
            Some(serde_json::Value::String(s)) => s.parse().unwrap_or(0),
            Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0) as u16,
            _ => 0,
        };
        by_id.insert(
            id.to_string(),
            AccessRow {
                status,
                flags: row
                    .get("flags")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                duration_ms: row.get("duration_ms").and_then(|v| v.as_u64()).unwrap_or(0),
                listener_port: row
                    .get("listener_port")
                    .and_then(|v| v.as_u64())
                    .map(|p| p as u16),
                start: row
                    .get("start")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                bytes_rx: parse_usize(row.get("bytes_rx")),
                bytes_tx: parse_usize(row.get("bytes_tx")),
            },
        );
    }
    by_id
}

/// Completeness classification (plan section 6): `complete` needs close
/// evidence, a clean terminal access row, no truncation, and validated
/// byte counts; anything missing is a named gap on an `unknown`, never a
/// guess. Returns (classification, gaps).
pub fn classify_exchange(
    has_close: bool,
    access: Option<&AccessRow>,
    truncated: bool,
    byte_match: Option<bool>,
) -> (String, Vec<String>) {
    let mut gaps = Vec::new();
    if !has_close {
        gaps.push("no-close-evidence".to_string());
    }
    if truncated {
        gaps.push("truncated-chunk".to_string());
    }
    match byte_match {
        None => gaps.push("not-comparable".to_string()),
        Some(false) => gaps.push("byte-count-mismatch".to_string()),
        Some(true) => {}
    }
    let interrupted = truncated
        || matches!(access, Some(row) if row.status == 0 || !(row.flags.is_empty() || row.flags == "-"));
    if access.is_none() {
        gaps.push("no-terminal-log-row".to_string());
    }
    let class = if interrupted {
        "interrupted"
    } else if gaps.is_empty() {
        "complete"
    } else {
        "unknown"
    };
    (class.to_string(), gaps)
}

#[derive(Debug, Clone)]
pub struct ImportEntry {
    pub file: String,
    pub trace_id: String,
    pub exchange_id: String,
    pub classification: String,
    pub gaps: Vec<String>,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub model: String,
    pub port: u16,
    pub channel: String,
}

#[derive(Debug)]
pub struct ImportReport {
    pub capture_path: PathBuf,
    pub imported: Vec<ImportEntry>,
    pub skipped: Vec<String>,
}

impl std::fmt::Display for ImportReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "imported {} exchange(s) -> {}",
            self.imported.len(),
            self.capture_path.display()
        )?;
        for e in &self.imported {
            writeln!(
                f,
                "  {} {} -> {} {}",
                e.method, e.path, e.status, e.classification
            )?;
        }
        if !self.skipped.is_empty() {
            writeln!(f, "skipped {} already-imported file(s)", self.skipped.len())?;
        }
        Ok(())
    }
}

fn header_map(headers: &[(String, String)]) -> std::collections::BTreeMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect()
}

fn body_bytes(value: &serde_json::Value) -> (Vec<u8>, bool) {
    use base64::Engine;
    if let Some(b64) = value.get("as_bytes").and_then(|v| v.as_str()) {
        (
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap_or_default(),
            value
                .get("truncated")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        )
    } else if let Some(s) = value.get("as_string").and_then(|v| v.as_str()) {
        (s.as_bytes().to_vec(), false)
    } else {
        (Vec::new(), false)
    }
}

impl TapController {
    /// Default access-log path: beside the tap root in the hub state dir.
    fn default_access_log(&self) -> Option<PathBuf> {
        let candidate = self.tap_root.parent()?.join("access.jsonl");
        candidate.exists().then_some(candidate)
    }

    fn resolve_session(&self, session: Option<&str>) -> Result<(String, PathBuf)> {
        if let Some(id) = session {
            return Ok((id.to_string(), self.sessions_dir().join(id)));
        }
        let mut best: Option<(String, PathBuf)> = None;
        if let Ok(entries) = std::fs::read_dir(&self.state_dir) {
            for entry in entries.flatten() {
                let manifest_path = entry.path().join("manifest.json");
                let Ok(text) = std::fs::read_to_string(&manifest_path) else {
                    continue;
                };
                let Ok(m) = serde_json::from_str::<Manifest>(&text) else {
                    continue;
                };
                let replace = match &best {
                    None => true,
                    Some((id, _)) => m.session_id.as_str() > id.as_str(),
                };
                if replace {
                    best = Some((
                        m.session_id.clone(),
                        self.sessions_dir().join(&m.session_id),
                    ));
                }
            }
        }
        best.context("no tap sessions to import")
    }

    /// Import every closed tap file of one session into an ordinary
    /// capture under `<state_dir>/imports`, through the disk sink.
    /// Idempotent per file digest via the session's `import.json` ledger.
    pub fn import_session(
        &self,
        session: Option<&str>,
        access_log: Option<&Path>,
    ) -> Result<ImportReport> {
        use sha2::{Digest, Sha256};
        let (session_id, session_dir) = self.resolve_session(session)?;
        let state_dir = self.session_state_dir(&session_id);
        let (_, closed) = journal_sets(&self.journal_path(&session_id));
        // Envoy flushes the access log lazily, and auto-import at `off`
        // races it: wait (bounded) until this session's request ids have
        // terminal rows, else every exchange lands as no-terminal-log-row.
        let access = match access_log
            .map(Path::to_path_buf)
            .or_else(|| self.default_access_log())
        {
            Some(path) => {
                let mut needed = std::collections::HashSet::new();
                if let Ok(entries) = std::fs::read_dir(&session_dir) {
                    for entry in entries.flatten() {
                        if let Ok(bytes) = std::fs::read(entry.path()) {
                            if let Some(id) = trace_request_id(&bytes) {
                                needed.insert(id);
                            }
                        }
                    }
                }
                let deadline = Instant::now() + Duration::from_secs(12);
                loop {
                    let parsed = parse_access_log(&path);
                    if needed.is_empty()
                        || needed.iter().all(|id| parsed.contains_key(id))
                        || Instant::now() > deadline
                    {
                        break parsed;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
            None => std::collections::HashMap::new(),
        };
        let ledger_path = state_dir.join("import.json");
        let mut ledger: serde_json::Value = std::fs::read_to_string(&ledger_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| serde_json::json!({"files": {}}));

        let base_dir = self.state_dir.join("imports");
        std::fs::create_dir_all(&base_dir)?;
        let allocations = std::sync::Arc::new(std::sync::Mutex::new(
            crate::proxy::ChannelAllocations::default(),
        ));
        let router = std::sync::Arc::new(crate::proxy::ChannelRouter::new(
            base_dir.to_string_lossy().to_string(),
        ));
        let sink = crate::capture_sink::CaptureSink::new(
            crate::capture_spec::CaptureSpec::full(),
            20128,
            base_dir.to_string_lossy().to_string(),
            allocations,
            router.clone(),
        );
        let mut last_target: Option<(u16, String)> = None;
        let registry = crate::provider_matcher::ProviderRegistry::load_manifests_default();
        let extractor = crate::shape_extractor::ShapeExtractor::with_registry(&registry);

        let mut files: Vec<PathBuf> = std::fs::read_dir(&session_dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        files.sort();

        let mut imported = Vec::new();
        let mut skipped = Vec::new();
        for file in files {
            let name = file
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let bytes = std::fs::read(&file)?;
            let digest = format!("{:x}", Sha256::digest(&bytes));
            if let Some(prev) = ledger["files"].get(&name) {
                if prev.get("sha256").and_then(|v| v.as_str()) == Some(digest.as_str()) {
                    if let (Some(p), Some(ch)) = (
                        prev.get("port").and_then(|v| v.as_u64()).map(|n| n as u16),
                        prev.get("channel").and_then(|v| v.as_str()),
                    ) {
                        last_target = Some((p, ch.to_string()));
                    }
                    skipped.push(name);
                    continue;
                }
            }
            let entry = self.import_one(&sink, &extractor, &bytes, &closed, &access, &name)?;
            last_target = Some((entry.port, entry.channel.clone()));
            ledger["files"][&name] = serde_json::json!({
                "sha256": digest,
                "exchange_id": entry.exchange_id,
                "port": entry.port,
                "channel": entry.channel,
            });
            std::fs::write(&ledger_path, serde_json::to_string_pretty(&ledger)?)?;
            imported.push(entry);
        }
        let (rep_port, rep_channel) = last_target.unwrap_or((20128, "envoy".to_string()));
        let capture_path = PathBuf::from(router.jsonl_path(rep_port, &rep_channel));
        Ok(ImportReport {
            capture_path,
            imported,
            skipped,
        })
    }

    fn import_one(
        &self,
        sink: &crate::capture_sink::CaptureSink,
        extractor: &crate::shape_extractor::ShapeExtractor,
        bytes: &[u8],
        closed_files: &BTreeSet<String>,
        access: &std::collections::HashMap<String, AccessRow>,
        file_name: &str,
    ) -> Result<ImportEntry> {
        import_trace_bytes(
            sink,
            extractor,
            bytes,
            closed_files.contains(file_name),
            access,
            file_name,
            "envoy",
            None,
        )
    }
}

/// Shared importer converting one closed Envoy `JSON_BODY_AS_BYTES` tap trace
/// into a lossless `CaptureRecord` + content-addressed sidecars.
#[allow(clippy::too_many_arguments)]
pub fn import_trace_bytes(
    sink: &crate::capture_sink::CaptureSink,
    extractor: &crate::shape_extractor::ShapeExtractor,
    bytes: &[u8],
    has_close: bool,
    access: &std::collections::HashMap<String, AccessRow>,
    file_name: &str,
    default_channel: &str,
    forced_port: Option<u16>,
) -> Result<ImportEntry> {
    use crate::models::{
        CaptureRecord, EvidenceState, HeaderEvidence, RecordEvidence, RequestLogRecord,
        ResponseLogRecord,
    };
    let text = String::from_utf8_lossy(bytes);
    let decoder = serde_json::Deserializer::from_str(&text).into_iter::<serde_json::Value>();
    let mut req_headers: Vec<(String, String)> = Vec::new();
    let mut resp_headers: Vec<(String, String)> = Vec::new();
    let mut req_body = Vec::new();
    let mut resp_body = Vec::new();
    let mut truncated = false;
    let mut trace_id = String::new();
    for obj in decoder {
        let obj = obj.context("tap trace JSON")?;
        let seg = obj
            .get("http_streamed_trace_segment")
            .cloned()
            .unwrap_or(obj);
        if let Some(id) = seg.get("trace_id").and_then(|v| v.as_str()) {
            trace_id = id.to_string();
        }
        let headers_of = |v: &serde_json::Value| -> Vec<(String, String)> {
            v.get("headers")
                .and_then(|h| h.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|h| {
                            Some((
                                h.get("key")?.as_str()?.to_ascii_lowercase(),
                                h.get("value")?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        if let Some(v) = seg.get("request_headers") {
            req_headers = headers_of(v);
        }
        if let Some(v) = seg.get("response_headers") {
            resp_headers = headers_of(v);
        }
        if let Some(v) = seg.get("request_body_chunk") {
            let (b, t) = body_bytes(v);
            req_body.extend_from_slice(&b);
            truncated |= t;
        }
        if let Some(v) = seg.get("response_body_chunk") {
            let (b, t) = body_bytes(v);
            resp_body.extend_from_slice(&b);
            truncated |= t;
        }
        if let Some(v) = seg.get("request_body") {
            let (b, t) = body_bytes(v);
            req_body = b;
            truncated |= t;
        }
        if let Some(v) = seg.get("response_body") {
            let (b, t) = body_bytes(v);
            resp_body = b;
            truncated |= t;
        }
    }
    let req_map = header_map(&req_headers);
    let resp_map = header_map(&resp_headers);
    let method = req_map
        .get(":method")
        .cloned()
        .unwrap_or_else(|| "GET".into());
    let full_path = req_map.get(":path").cloned().unwrap_or_else(|| "/".into());
    let (raw_path, raw_query) = match full_path.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (full_path.clone(), None),
    };
    let authority = req_map
        .get(":authority")
        .or_else(|| req_map.get("host"))
        .cloned()
        .unwrap_or_default();
    let (host, target_port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse::<u16>().ok()),
        _ => (authority.clone(), None),
    };
    let request_id = req_map.get("x-request-id").cloned().unwrap_or_default();
    let access_row = access.get(&request_id);

    let req_encoding = req_map.get("content-encoding").cloned();
    let (decoded_req, decoded_req_encoding, req_derivation) =
        crate::pipeline::decode_content_encoded_entity(req_encoding.as_deref(), &req_body);
    let req_json: Option<serde_json::Value> = serde_json::from_slice(&decoded_req).ok();
    let extracted = extractor.extract(req_json.as_ref(), &req_map, &host, &full_path);

    let status: u16 = resp_map
        .get(":status")
        .and_then(|s| s.parse().ok())
        .or_else(|| access_row.map(|r| r.status))
        .unwrap_or(0);
    let content_encoding = resp_map.get("content-encoding").cloned();
    let (decoded, decoded_encoding, derivation) =
        crate::pipeline::decode_content_encoded_entity(content_encoding.as_deref(), &resp_body);
    let is_sse = resp_map
        .get("content-type")
        .map(|v| v.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);
    let blocks = if is_sse {
        crate::carver::parse_sse_events(&decoded)
    } else {
        Vec::new()
    };
    let mut sse_event_counts = std::collections::BTreeMap::new();
    for block in &blocks {
        let kind = serde_json::from_str::<serde_json::Value>(&block.data)
            .ok()
            .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(str::to_string))
            .unwrap_or_else(|| block.event.clone());
        *sse_event_counts.entry(kind).or_insert(0u64) += 1;
    }
    let sse_events_count = blocks.len();
    let reported_models = if is_sse {
        crate::reported_model::reported_models_from_events(&resp_map, &blocks)
    } else {
        crate::reported_model::reported_models(&resp_map, Some(&decoded), false)
    };
    let resp_carving = if is_sse {
        Some(crate::carver::carve_sse_blocks(&decoded, blocks))
    } else if !decoded.is_empty() {
        Some(crate::carver::carve_bytes(&decoded))
    } else {
        None
    };
    let stream_terminator = resp_carving
        .as_ref()
        .and_then(crate::terminator::stream_terminator);

    let byte_match = {
        let parse_len = |m: &std::collections::BTreeMap<String, String>| {
            m.get("content-length")
                .and_then(|v| v.parse::<usize>().ok())
        };
        let mut checks = Vec::new();
        if let Some(n) = parse_len(&req_map).or_else(|| access_row.and_then(|r| r.bytes_rx)) {
            checks.push(n == req_body.len());
        }
        if let Some(n) = parse_len(&resp_map).or_else(|| access_row.and_then(|r| r.bytes_tx)) {
            checks.push(n == resp_body.len());
        }
        if checks.is_empty() {
            None
        } else {
            Some(checks.iter().all(|c| *c))
        }
    };
    let (classification, gaps) = classify_exchange(has_close, access_row, truncated, byte_match);

    let exchange_id = format!("envoy-tap-{trace_id}");
    let model = extracted
        .known_params
        .model
        .clone()
        .unwrap_or_else(|| "Unknown".to_string());
    let mut transport_flags = vec!["envoy-http-tap".to_string()];
    if is_sse {
        transport_flags.push("sse".to_string());
    }
    for gap in &gaps {
        transport_flags.push(format!("gap:{gap}"));
    }
    let timestamp = access_row
        .and_then(|r| r.start.as_deref())
        .and_then(|s| {
            chrono::DateTime::parse_from_rfc3339(s)
                .or_else(|_| chrono::DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z"))
                .ok()
                .map(|d| d.with_timezone(&chrono::Utc).to_rfc3339())
        })
        .unwrap_or_else(now_rfc3339);

    let raw_listener_port = access_row.and_then(|r| r.listener_port).unwrap_or(20128);
    let is_https = req_map
        .get(":scheme")
        .is_some_and(|s| s.eq_ignore_ascii_case("https"))
        || matches!(
            raw_listener_port,
            crate::envoy_sni::LOGICAL_HTTPS_PORT | crate::envoy_sni::DEFAULT_SNI_LISTENER_PORT
        );
    let scheme = if is_https { "https" } else { "http" };
    let evidence_state = match classification.as_str() {
        "complete" => EvidenceState::Complete,
        "interrupted" => EvidenceState::Interrupted,
        _ => EvidenceState::Unknown,
    };

    let req_body_ref = (!decoded_req.is_empty())
        .then(|| {
            sink.write_bytes_sidecar(&decoded_req, "json", &exchange_id)
                .ok()
        })
        .flatten();
    let req_raw_ref = (!req_body.is_empty())
        .then(|| {
            sink.write_bytes_sidecar(&req_body, "http.body", &exchange_id)
                .ok()
        })
        .flatten();
    let resp_body_ref = (!decoded.is_empty())
        .then(|| {
            sink.write_bytes_sidecar(&decoded, "body", &exchange_id)
                .ok()
        })
        .flatten();
    let resp_raw_ref = (!resp_body.is_empty())
        .then(|| {
            sink.write_bytes_sidecar(&resp_body, "http.body", &exchange_id)
                .ok()
        })
        .flatten();

    let channel = req_map
        .get("x-snoop-channel")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| default_channel.to_string());

    let mut record = CaptureRecord {
        evidence: RecordEvidence::default(),
        exchange_id: exchange_id.clone(),
        timestamp,
        duration_ms: access_row.map(|r| r.duration_ms).unwrap_or(0),
        request: RequestLogRecord {
            method: method.clone(),
            target_url: format!("{scheme}://{authority}{full_path}"),
            target_host: host.clone(),
            path: full_path.clone(),
            headers: req_map.clone(),
            header_evidence: req_headers
                .iter()
                .map(|(k, v)| HeaderEvidence {
                    name: k.clone(),
                    value: crate::redact::redact_header_value(k, v),
                })
                .collect(),
            client_target: Some(full_path.clone()),
            target_port: target_port.or(is_https.then_some(443)),
            raw_path,
            raw_query,
            harness: extracted.harness.clone(),
            model: model.clone(),
            known_params: extracted.known_params.clone(),
            unknown_params: extracted.unknown_params.clone(),
            raw_body_json: req_json.clone(),
            body_ref: req_body_ref,
            http_raw_body_ref: req_raw_ref,
            decoded_body_encoding: decoded_req_encoding,
            decoded_body_derivation: req_derivation,
            body_shape: extracted.body_shape.clone(),
            carving: (!decoded_req.is_empty()).then(|| crate::carver::carve_bytes(&decoded_req)),
            http_raw_evidence: evidence_state,
        },
        response: ResponseLogRecord {
            status,
            headers: resp_map.clone(),
            header_evidence: resp_headers
                .iter()
                .map(|(k, v)| HeaderEvidence {
                    name: k.clone(),
                    value: crate::redact::redact_header_value(k, v),
                })
                .collect(),
            content_encoding: content_encoding.clone(),
            decoded_body_encoding: decoded_encoding,
            decoded_body_derivation: derivation,
            body_preview: crate::pipeline::body_preview_from_bytes(&decoded),
            bytes_len: resp_body.len(),
            sse_events_count,
            sse_event_counts,
            body_ref: resp_body_ref,
            http_raw_body_ref: resp_raw_ref,
            http_raw_evidence: evidence_state,
            carving: resp_carving,
            stream_terminator,
            reported_models,
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: channel.clone(),
        probe_id: req_map.get("x-snoop-probe-id").cloned(),
        transport_flags,
    };
    record.evidence.response_timing = EvidenceState::Unknown;
    let port = forced_port.unwrap_or(match raw_listener_port {
        crate::envoy_sni::DEFAULT_SNI_LISTENER_PORT => crate::envoy_sni::LOGICAL_HTTPS_PORT,
        other => other,
    });
    sink.record(record, port, &channel)?;
    Ok(ImportEntry {
        file: file_name.to_string(),
        trace_id,
        exchange_id,
        classification,
        gaps,
        method,
        path: full_path,
        status,
        model,
        port,
        channel,
    })
}

// ---------------------------------------------------------------------------
// Close watcher: inotify IN_CREATE/IN_CLOSE_WRITE journal for one session.
// ---------------------------------------------------------------------------

fn journal_append(path: &Path, entry: serde_json::Value) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(serde_json::to_string(&entry)?.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()
}

#[cfg(target_os = "linux")]
pub fn watch_session(session_dir: &Path, journal: &Path, stop_file: &Path) -> Result<()> {
    use std::os::unix::io::RawFd;
    let start = Instant::now();
    let fd: RawFd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
    if fd < 0 {
        bail!("inotify_init1 failed: {}", std::io::Error::last_os_error());
    }
    let cpath = std::ffi::CString::new(session_dir.to_string_lossy().to_string())?;
    let wd = unsafe {
        libc::inotify_add_watch(
            fd,
            cpath.as_ptr(),
            libc::IN_CREATE | libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO,
        )
    };
    if wd < 0 {
        bail!(
            "inotify_add_watch failed: {}",
            std::io::Error::last_os_error()
        );
    }
    journal_append(
        journal,
        serde_json::json!({"kind": "ready", "offset_ms": 0}),
    )?;
    let mut buf = vec![0u8; 8192];
    loop {
        if stop_file.exists() {
            break;
        }
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            std::thread::sleep(Duration::from_millis(100));
            if start.elapsed() > Duration::from_secs(24 * 3600) {
                break;
            }
            continue;
        }
        let total = n as usize;
        let mut off = 0usize;
        while off + 16 <= total {
            let mask = u32::from_ne_bytes(buf[off + 4..off + 8].try_into().unwrap());
            let len = u32::from_ne_bytes(buf[off + 12..off + 16].try_into().unwrap()) as usize;
            let name = if len > 0 && off + 16 + len <= total {
                let raw = &buf[off + 16..off + 16 + len];
                String::from_utf8_lossy(raw.split(|b| *b == 0).next().unwrap_or(&[])).to_string()
            } else {
                String::new()
            };
            let kind = if mask & libc::IN_CLOSE_WRITE != 0 {
                Some("close_write")
            } else if mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 {
                Some("create")
            } else if mask & libc::IN_Q_OVERFLOW != 0 {
                Some("overflow")
            } else {
                None
            };
            if let Some(kind) = kind {
                let _ = journal_append(
                    journal,
                    serde_json::json!({
                        "kind": kind,
                        "file": name,
                        "offset_ms": start.elapsed().as_millis() as u64,
                    }),
                );
            }
            off += 16 + len;
        }
    }
    unsafe { libc::close(fd) };
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn watch_session(_session_dir: &Path, _journal: &Path, _stop_file: &Path) -> Result<()> {
    bail!("the tap close watcher requires Linux inotify")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn session_id_stamps_the_envoy_version() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-19T09:05:01Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(
            session_id(&now, "1.40.2"),
            "tap-20261119-090501-envoy1.40.2"
        );
        assert_eq!(
            session_id(&now, "1.40.x/dev"),
            "tap-20261119-090501-envoy1.40.x-dev"
        );
    }

    #[test]
    fn drain_needs_every_created_file_closed_and_accounted() {
        let created: BTreeSet<String> = ["t_1.json".into(), "t_2.json".into()].into();
        let mut closed = created.clone();
        assert!(drain_complete(&created, &closed, 2));
        closed.remove("t_2.json");
        assert!(!drain_complete(&created, &closed, 2));
        closed.insert("t_2.json".into());
        assert!(
            !drain_complete(&created, &closed, 1),
            "unaccounted tapped stream"
        );
        assert!(
            !drain_complete(&created, &closed, 3),
            "tapped stream with no file"
        );
        assert!(drain_complete(&BTreeSet::new(), &BTreeSet::new(), 0));
    }

    #[test]
    fn stale_tokens_never_authorize_expiry() {
        assert!(token_authorizes("tok-current", "tok-current"));
        assert!(!token_authorizes("tok-current", "tok-stale"));
        assert!(!token_authorizes("", ""));
    }

    #[test]
    fn durations_parse_with_units() {
        assert_eq!(parse_duration("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_duration("45").unwrap(), Duration::from_secs(45));
        assert!(parse_duration("soon").is_err());
    }

    #[test]
    fn runtime_value_unwraps_final_value() {
        let doc = serde_json::json!({
            "entries": {
                "tap_enabled": {"final_value": "100", "layer_values": ["0", "100"]}
            }
        });
        assert_eq!(
            find_runtime_value(&doc, "tap_enabled").as_deref(),
            Some("100")
        );
        assert_eq!(find_runtime_value(&doc, "missing"), None);
    }

    #[test]
    fn lan_authority_keeps_the_front_port() {
        assert_eq!(
            lan_authority("127.0.0.1:20128", "192.0.2.42").as_deref(),
            Some("192.0.2.42:20128")
        );
        assert_eq!(
            lan_authority("127.0.0.1", "192.0.2.42").as_deref(),
            Some("192.0.2.42:80")
        );
    }

    #[test]
    fn tailscale_output_yields_first_ipv4() {
        assert_eq!(
            parse_tailscale_ipv4("192.0.2.42\n2001:db8::1\n").as_deref(),
            Some("192.0.2.42")
        );
        assert_eq!(parse_tailscale_ipv4("no address\n"), None);
    }

    #[test]
    fn manifest_round_trips() {
        let manifest = Manifest {
            session_id: "tap-20261119-000000-envoy1.40.2".to_string(),
            token: "tok".to_string(),
            state: "active".to_string(),
            started_at: "2026-11-19T00:00:00Z".to_string(),
            ended_at: None,
            envoy_version: Some("1.40.2".to_string()),
            run: json!({}),
            predicate: "front".to_string(),
            limits: json!({}),
            rq_tapped_baseline: 7,
            lease_unit: None,
            gaps: Vec::new(),
        };
        let back: Manifest =
            serde_json::from_str(&serde_json::to_string(&manifest).unwrap()).unwrap();
        assert_eq!(back, manifest);
    }
}

#[cfg(test)]
mod import_tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn classify_requires_close_terminal_row_and_no_truncation() {
        let clean = AccessRow {
            status: 200,
            flags: "-".to_string(),
            duration_ms: 12,
            listener_port: Some(20128),
            start: None,
            bytes_rx: None,
            bytes_tx: None,
        };
        let (class, gaps) = classify_exchange(true, Some(&clean), false, Some(true));
        assert_eq!(class, "complete");
        assert!(gaps.is_empty());
        let (class, gaps) = classify_exchange(false, Some(&clean), false, Some(true));
        assert_eq!(class, "unknown");
        assert!(gaps.contains(&"no-close-evidence".to_string()));
        let (class, _) = classify_exchange(true, Some(&clean), true, Some(true));
        assert_eq!(class, "interrupted");
        let (class, gaps) = classify_exchange(true, None, false, None);
        assert_eq!(class, "unknown");
        assert!(gaps.contains(&"no-terminal-log-row".to_string()));
        assert!(gaps.contains(&"not-comparable".to_string()));
    }

    fn seg(obj: serde_json::Value) -> String {
        serde_json::to_string(&obj).unwrap()
    }

    #[test]
    fn import_lands_records_once_and_reports_simply() {
        let root = tempfile::tempdir().unwrap();
        let tap_root = root.path().join("tap");
        let session = tap_root.join("sessions/tap-test-envoy1.40.2");
        std::fs::create_dir_all(&session).unwrap();
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let trace = [
            seg(serde_json::json!({"http_streamed_trace_segment": {
                "trace_id": "42",
                "request_headers": {"headers": [
                    {"key": ":method", "value": "POST"},
                    {"key": ":path", "value": "/v1/responses"},
                    {"key": ":authority", "value": "cli-chat-proxy.grok.com"},
                    {"key": "x-request-id", "value": "req-1"},
                    {"key": "content-length", "value": "44"},
                    {"key": "user-agent", "value": "grok-shell/1.0.89"}
                ]}
            }})),
            seg(serde_json::json!({"http_streamed_trace_segment": {
                "trace_id": "42",
                "request_body_chunk": {"as_bytes": b64(br#"{"model":"grok-4.7-build-fast","input":"hi"}"#)}
            }})),
            seg(serde_json::json!({"http_streamed_trace_segment": {
                "trace_id": "42",
                "response_headers": {"headers": [
                    {"key": ":status", "value": "200"},
                    {"key": "content-type", "value": "text/event-stream"},
                    {"key": "content-length", "value": "58"}
                ]}
            }})),
            seg(serde_json::json!({"http_streamed_trace_segment": {
                "trace_id": "42",
                "response_body_chunk": {"as_bytes": b64(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\n")}
            }})),
        ]
        .join("\n");
        std::fs::write(session.join("t_42.json"), trace).unwrap();

        let state = root.path().join("state");
        let sdir = state.join("tap-test-envoy1.40.2");
        std::fs::create_dir_all(&sdir).unwrap();
        std::fs::write(
            sdir.join("close-journal.jsonl"),
            "{\"kind\":\"create\",\"file\":\"t_42.json\"}\n{\"kind\":\"close_write\",\"file\":\"t_42.json\"}\n",
        )
        .unwrap();
        let access_log = root.path().join("access.jsonl");
        std::fs::write(
            &access_log,
            "{\"method\":\"POST\",\"path\":\"/v1/responses\",\"status\":\"200\",\"flags\":\"-\",\"duration_ms\":12,\"listener_port\":20128,\"request_id\":\"req-1\"}\n",
        )
        .unwrap();

        let ctl = TapController {
            admin: "127.0.0.1:9901".to_string(),
            front: "127.0.0.1:20128".to_string(),
            tap_root: tap_root.clone(),
            state_dir: state.clone(),
        };
        let report = ctl
            .import_session(Some("tap-test-envoy1.40.2"), Some(&access_log))
            .unwrap();
        assert_eq!(report.imported.len(), 1);
        assert_eq!(report.imported[0].classification, "complete");
        let lines = std::fs::read_to_string(&report.capture_path).unwrap();
        assert_eq!(lines.lines().count(), 1);
        let record: serde_json::Value = serde_json::from_str(lines.trim()).unwrap();
        assert_eq!(record["request"]["model"], "grok-4.7-build-fast");
        assert_eq!(record["request"]["harness"], "grok");
        assert_eq!(record["response"]["status"], 200);
        assert!(record["response"]["body_ref"].is_object());
        assert!(
            report
                .to_string()
                .contains("POST /v1/responses -> 200 complete")
        );

        // Idempotent: a second import writes nothing new.
        let again = ctl
            .import_session(Some("tap-test-envoy1.40.2"), Some(&access_log))
            .unwrap();
        assert_eq!(again.imported.len(), 0);
        assert_eq!(again.skipped.len(), 1);
        assert_eq!(
            std::fs::read_to_string(&report.capture_path)
                .unwrap()
                .lines()
                .count(),
            1
        );
    }
}
