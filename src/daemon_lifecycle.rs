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
use std::process::{Child, Command, Stdio};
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
pub fn health_pid(port: u16) -> Option<u64> {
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
    let (head, body) = buf.split_once("\r\n\r\n")?;
    if head.split_whitespace().nth(1) != Some("200") {
        return None;
    }
    let health: serde_json::Value = serde_json::from_str(body.trim()).ok()?;
    health.get("pid")?.as_u64()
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

/// Owns just the daemon spawned for this invocation, not other listeners
/// on the same port. Graceful shutdown lets open exchanges flush their logs.
pub struct DaemonProcess {
    child: Child,
    state_path: PathBuf,
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        let pid = self.child.id();
        if self.child.try_wait().is_ok_and(|status| status.is_none()) {
            #[cfg(unix)]
            let _ = Command::new("kill").arg(pid.to_string()).output();
            #[cfg(not(unix))]
            let _ = self.child.kill();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !self.child.try_wait().is_ok_and(|status| status.is_some()) {
                if Instant::now() >= deadline {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
        if read_state_at(&self.state_path)
            .is_ok_and(|state| state.is_some_and(|state| state.pid == u64::from(pid)))
        {
            let _ = std::fs::remove_file(&self.state_path);
        }
    }
}

/// Start a proxy when needed and report its status. Presentation stays in the CLI.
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

    /// Return a guard only when this call spawns a daemon. A caller reusing
    /// an existing daemon has nothing to stop.
    pub fn ensure_running(&self, capture_spec: Option<&str>) -> Result<Option<DaemonProcess>> {
        match self.probe_port() {
            PortState::BoundUnhealthy => {
                bail!(
                    "port {} is in use but does not answer as a snoop proxy; choose an unused SNOOP_PORT",
                    self.port
                );
            }
            PortState::Healthy => return Ok(None),
            PortState::Free => {}
        }

        let mut daemon_cmd = Command::new(&self.exe);
        daemon_cmd
            .args(["daemon", "--port", &self.port.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(spec) = capture_spec {
            daemon_cmd.env(crate::capture_spec::CAPTURE_TARGETS_ENV, spec);
        }
        let mut daemon = DaemonProcess {
            child: daemon_cmd.spawn().context("Failed to spawn snoop daemon")?,
            state_path: self.state_path.clone(),
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = daemon.child.try_wait()? {
                bail!("snoop daemon exited during startup: {status}");
            }
            if health_pid(self.port) == Some(u64::from(daemon.child.id())) {
                return Ok(Some(daemon));
            }
            if Instant::now() >= deadline {
                bail!("snoop daemon failed to bind port {}", self.port);
            }
            thread::sleep(Duration::from_millis(20));
        }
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

    /// Full port state: free, bound-but-unhealthy, or healthy (daemon
    /// responds to the control endpoint).
    fn probe_port(&self) -> PortState {
        if !port_is_listening(self.port) {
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
