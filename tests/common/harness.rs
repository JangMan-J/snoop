#![allow(dead_code)]

use anyhow::{Context, Result};
use snoop::daemon_lifecycle::{DaemonGuard, DaemonState};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

#[path = "../support/port.rs"]
mod port;

pub struct SnoopTestHarness {
    /// Declared before `temp_dir` so it drops first: it reads the daemon state
    /// file from inside the temp directory and must run while that directory
    /// still exists.
    daemon_guard: DaemonGuard,
    pub temp_dir: TempDir,
    pub log_dir: PathBuf,
    pub db_path: PathBuf,
    pub home_dir: PathBuf,
    pub bin_path: PathBuf,
    pub daemons: Vec<Child>,
    pub active_port: u16,
    _reservation: tokio::net::TcpSocket,
}

impl SnoopTestHarness {
    pub fn new() -> Result<Self> {
        let temp_dir = TempDir::new()?;
        let root = temp_dir.path();

        let log_dir = root.join("logs");
        let home_dir = root.join("home");
        let db_dir = home_dir.join(".snoop");
        let db_path = db_dir.join("snoop.db");

        fs::create_dir_all(&log_dir)?;
        fs::create_dir_all(&db_dir)?;
        fs::create_dir_all(&home_dir)?;

        let bin_path = if let Ok(bin) = std::env::var("CARGO_BIN_EXE_snoop") {
            PathBuf::from(bin)
        } else {
            let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
            let target_bin = PathBuf::from(manifest_dir).join("target/debug/snoop");
            if target_bin.exists() {
                target_bin
            } else {
                PathBuf::from("snoop")
            }
        };

        // The CLI can start a daemon indirectly (`snoop run`/`start` call
        // DaemonLifecycle::ensure_running). That daemon is a grandchild of the
        // test process, so a Child handle cannot reach it; the guard kills it
        // by the pid it records in the temp HOME.
        let daemon_guard = DaemonGuard::new(db_dir.join("daemon-state.json"));

        let (active_port, reservation) = port::reserve();
        Ok(Self {
            daemon_guard,
            temp_dir,
            log_dir,
            db_path,
            home_dir,
            bin_path,
            daemons: Vec::new(),
            active_port,
            _reservation: reservation,
        })
    }

    pub fn run_cli(&self, args: &[&str]) -> Output {
        self.run_cli_with_env(args, &[])
    }

    pub fn run_cli_with_env(&self, args: &[&str], extra_envs: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(&self.bin_path);
        cmd.args(args)
            .env("HOME", &self.home_dir)
            .env("LOG_DIR", &self.log_dir)
            .env("SNOOP_DB_PATH", &self.db_path)
            .env("SNOOP_PORT", self.active_port.to_string())
            .current_dir(self.temp_dir.path());

        for (k, v) in extra_envs {
            cmd.env(k, v);
        }

        cmd.output().expect("Failed to execute snoop binary")
    }

    pub fn spawn_daemon(&mut self) -> Result<u16> {
        let port = self.active_port;
        let mut child = Command::new(&self.bin_path)
            .args(["daemon", "--port", &port.to_string()])
            .env("HOME", &self.home_dir)
            .env("LOG_DIR", &self.log_dir)
            .env("SNOOP_DB_PATH", &self.db_path)
            .env("SNOOP_PORT", port.to_string())
            .env("SNOOP_POOL_SIZE", "0")
            .current_dir(self.temp_dir.path())
            .stdout(Stdio::null())
            .spawn()
            .context("Failed to spawn snoop daemon")?;

        // The daemon writes state after binding. A TCP connection alone
        // could succeed against an unrelated listener.
        let state_path = self.home_dir.join(".snoop/daemon-state.json");
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                anyhow::bail!("daemon on port {port} exited during startup: {status}");
            }
            if fs::read(&state_path)
                .ok()
                .and_then(|data| serde_json::from_slice::<DaemonState>(&data).ok())
                .is_some_and(|state| state.pid == u64::from(child.id()) && state.port == port)
            {
                self.daemons.push(child);
                return Ok(port);
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
        anyhow::bail!("timed out waiting for daemon on port {port}")
    }

    pub fn create_file(&self, rel_path: &str, content: &str) -> PathBuf {
        let path = self.temp_dir.path().join(rel_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).ok();
        }
        fs::write(&path, content).expect("Failed to write test file");
        path
    }

    pub fn create_bytes_file(&self, rel_path: &str, bytes: &[u8]) -> PathBuf {
        let path = self.temp_dir.path().join(rel_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).ok();
        }
        fs::write(&path, bytes).expect("Failed to write bytes test file");
        path
    }

    pub fn log_dir(&self) -> &Path {
        &self.log_dir
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    pub fn temp_dir_path(&self) -> &Path {
        self.temp_dir.path()
    }
}

impl Drop for SnoopTestHarness {
    fn drop(&mut self) {
        for mut child in self.daemons.drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
