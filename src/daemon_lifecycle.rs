//! DaemonLifecycle — deep module for daemon process management.
//!
//! Owns pid/port/state-file management, liveness checks, daemon spawning,
//! and shutdown. The single cohesive boundary for "is the daemon running,
//! start it, stop it, tell me its status."

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Typed representation of ~/.snoop/daemon-state.json.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonState {
    pub pid: u64,
    pub port: u16,
    #[serde(default)]
    pub pool_ports: Vec<u16>,
    #[serde(default)]
    pub pool_size: usize,
    #[serde(default)]
    pub capture_spec: String,
    #[serde(default)]
    pub log_dir: String,
    #[serde(default)]
    pub jsonl_log_path: String,
    #[serde(default)]
    pub started_at: String,
}

/// Snapshot of daemon status for CLI rendering.
pub struct DaemonStatus {
    pub running: bool,
    pub port: u16,
    pub state: Option<DaemonState>,
}

enum PortState {
    Free,
    BoundUnhealthy,
    Healthy,
}

/// RAII guard for a daemon this process did not spawn itself — for example one
/// a CLI invocation started indirectly, which would otherwise be reparented
/// and leak past the test that caused it.
///
/// On drop it kills the pid recorded in the state file (validated as a snoop
/// daemon), waits for that port to be released, and removes the state file. It
/// deliberately never falls back to a global `pkill`, so tests running in
/// parallel cannot kill each other's daemons.
pub struct DaemonGuard {
    state_path: PathBuf,
}

impl DaemonGuard {
    pub fn new(state_path: PathBuf) -> Self {
        Self { state_path }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let Ok(Some(state)) = read_state_at(&self.state_path) else {
            return;
        };
        if !kill_daemon_pid(state.pid) {
            return;
        }
        wait_for_port_release(state.port, Duration::from_secs(5));
        let _ = std::fs::remove_file(&self.state_path);
    }
}

/// Read a daemon state file at an explicit path. Ok(None) if absent.
fn read_state_at(path: &Path) -> Result<Option<DaemonState>> {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow::anyhow!("reading state file: {e}")),
    };
    let state: DaemonState =
        serde_json::from_str(&content).with_context(|| "parsing daemon-state.json")?;
    Ok(Some(state))
}

/// Quick TCP probe: is anything listening on the port?
fn port_is_listening(port: u16) -> bool {
    TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(200),
    )
    .is_ok()
}

/// Kill the recorded pid, but only after /proc confirms it is a snoop daemon.
/// Returns whether a process was signalled.
fn kill_daemon_pid(pid: u64) -> bool {
    #[cfg(unix)]
    {
        let cmdline = std::fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        if !(cmdline.contains("snoop") && cmdline.contains("daemon")) {
            return false;
        }
        let _ = Command::new("kill").arg(pid.to_string()).output();
        true
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Pid reported by the snoop daemon answering `/__snoop/health` on `port`.
fn health_pid(port: u16) -> Option<u64> {
    let addr = format!("127.0.0.1:{port}").parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(200)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(400)))
        .ok()?;
    stream
        .write_all(
            format!("GET /__snoop/health HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
        )
        .ok()?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf).ok()?;
    let body = buf.split("\r\n\r\n").nth(1)?;
    let health: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    health.get("pid")?.as_u64()
}

/// Pids of processes whose command line is `<...snoop> daemon --port <port>`.
fn daemon_pids_by_cmdline(port: u16) -> Vec<u64> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let port = port.to_string();
    entries
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u64>().ok())
        .filter(|pid| {
            let raw = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let args: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
            args.first().is_some_and(|a| a.ends_with(b"snoop"))
                && args
                    .windows(3)
                    .any(|w| w[0] == b"daemon" && w[1] == b"--port" && w[2] == port.as_bytes())
        })
        .collect()
}

/// Block until nothing listens on the port, or the timeout elapses.
fn wait_for_port_release(port: u16, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !port_is_listening(port) {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Deep module: one interface for daemon lifecycle. Methods return
/// data/errors, never print — CLI presentation stays in main.rs.
pub struct DaemonLifecycle {
    port: u16,
    state_path: PathBuf,
    exe: PathBuf,
}

impl DaemonLifecycle {
    /// Production constructor — derives port from SNOOP_PORT env (default
    /// 9999), state path from $HOME/.snoop/daemon-state.json, exe from
    /// current_exe.
    pub fn new() -> Self {
        let port = std::env::var("SNOOP_PORT")
            .ok()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(9999);
        let state_path = dirs::home_dir()
            .unwrap_or_default()
            .join(".snoop")
            .join("daemon-state.json");
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("snoop"));
        Self {
            port,
            state_path,
            exe,
        }
    }

    /// Test/configurable constructor — allows fixture exe and temp state path.
    pub fn with_config(port: u16, state_path: PathBuf, exe: PathBuf) -> Self {
        Self {
            port,
            state_path,
            exe,
        }
    }

    /// True liveness: the daemon answers its control endpoint over HTTP.
    pub fn is_running(&self) -> bool {
        matches!(self.probe_port(), PortState::Healthy)
    }

    /// Ensure the daemon is running; spawn if not. Bails clearly if the
    /// port is bound but unhealthy.
    pub fn ensure_running(&self, capture_spec: Option<&str>) -> Result<()> {
        if self.is_running() {
            if let Some(spec) = capture_spec {
                let active = self
                    .read_state()
                    .ok()
                    .flatten()
                    .map(|s| s.capture_spec)
                    .unwrap_or_else(|| "unknown".to_string());
                eprintln!(
                    "\x1b[1;33m[snoop]\x1b[0m Daemon already running with capture targets \x1b[1m{}\x1b[0m; ignoring --targets '{}'. Run `snoop stop` first to change targets.",
                    active, spec
                );
            }
            return Ok(());
        }

        match self.probe_port() {
            PortState::BoundUnhealthy => {
                bail!(
                    "port {} is bound but no healthy snoop daemon answers /__snoop/channels; \
                     run `snoop stop` and retry",
                    self.port
                );
            }
            PortState::Healthy => return Ok(()),
            PortState::Free => {}
        }

        let mut daemon_cmd = Command::new(&self.exe);
        daemon_cmd
            .arg("daemon")
            .arg("--port")
            .arg(self.port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(spec) = capture_spec {
            daemon_cmd.env(crate::capture_spec::CAPTURE_TARGETS_ENV, spec);
        }
        let mut child = daemon_cmd
            .spawn()
            .with_context(|| "Failed to spawn snoop daemon")?;

        for _ in 0..30 {
            thread::sleep(Duration::from_millis(100));
            if self.is_running() {
                return Ok(());
            }
        }

        if let Ok(Some(status)) = child.try_wait() {
            bail!("snoop daemon exited immediately with status: {}", status);
        }

        // Timed out without becoming healthy: kill the child we spawned so it
        // cannot finish binding later as an orphan.
        let _ = child.kill();
        let _ = child.wait();
        bail!("snoop daemon failed to bind port {}", self.port);
    }

    /// Stop the daemon on this lifecycle's port and no other. The pid comes
    /// from the daemon's own health endpoint, then from a state file that
    /// names this port, then from a `/proc` scan for `snoop daemon --port
    /// <port>`. Other daemons keep running; their state file is left alone.
    pub fn stop(&self) -> Result<()> {
        let state = self.read_state().ok().flatten();
        let own_state = state.as_ref().is_some_and(|s| s.port == self.port);

        let mut pids: Vec<u64> = health_pid(self.port).into_iter().collect();
        if pids.is_empty() && own_state {
            pids.extend(state.as_ref().map(|s| s.pid));
        }
        if pids.is_empty() {
            pids = daemon_pids_by_cmdline(self.port);
        }
        let killed = pids.into_iter().filter(|pid| kill_daemon_pid(*pid)).count() > 0;

        // Wait until the daemon actually exits and releases the port.
        if killed {
            wait_for_port_release(self.port, Duration::from_secs(5));
        }

        // Drop this port's state so nothing reports a dead daemon's metadata.
        if own_state {
            let _ = std::fs::remove_file(&self.state_path);
        }

        if !killed && self.is_port_listening() {
            bail!(
                "port {} is bound, but no snoop daemon was found for it; nothing was stopped",
                self.port
            );
        }
        Ok(())
    }

    /// Snapshot the daemon's current status for CLI rendering.
    pub fn status(&self) -> DaemonStatus {
        let running = self.is_running();
        let state = if running {
            self.read_state()
                .ok()
                .flatten()
                .filter(|s| s.port == self.port)
        } else {
            None
        };
        DaemonStatus {
            running,
            port: self.port,
            state,
        }
    }

    /// Read the daemon state file. Returns Ok(None) if the file is absent
    /// (normal), Ok(Some) if parsed, Err if present but malformed.
    pub fn read_state(&self) -> Result<Option<DaemonState>> {
        read_state_at(&self.state_path)
    }

    // -- internal --

    /// Quick TCP probe: is anything listening on the port?
    fn is_port_listening(&self) -> bool {
        port_is_listening(self.port)
    }

    /// Full port state: free, bound-but-unhealthy, or healthy (daemon
    /// responds to the control endpoint).
    fn probe_port(&self) -> PortState {
        if !self.is_port_listening() {
            return PortState::Free;
        }
        // HTTP health probe via plain std sockets (reqwest::blocking
        // pananges in async contexts).
        let Ok(mut stream) = TcpStream::connect_timeout(
            &format!("127.0.0.1:{}", self.port).parse().unwrap(),
            Duration::from_millis(200),
        ) else {
            return PortState::BoundUnhealthy;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
        let request = format!(
            "GET /__snoop/channels HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            self.port
        );
        if stream.write_all(request.as_bytes()).is_err() {
            return PortState::BoundUnhealthy;
        }
        let mut buf = Vec::new();
        if stream.read_to_end(&mut buf).is_err() {
            return PortState::BoundUnhealthy;
        }
        if String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200") {
            PortState::Healthy
        } else {
            PortState::BoundUnhealthy
        }
    }
}

impl Default for DaemonLifecycle {
    fn default() -> Self {
        Self::new()
    }
}
