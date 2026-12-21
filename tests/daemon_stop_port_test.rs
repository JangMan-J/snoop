//! `snoop stop` must stop only the daemon on `SNOOP_PORT`.
//!
//! Regression: stop killed the pid in the single global state file (the last
//! daemon started, on any port) and fell back to `pkill -f "snoop daemon"`, so
//! parallel captures on different ports killed each other.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

#[path = "support/port.rs"]
mod port;

fn snoop(home: &Path, port: u16, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(args)
        .env("HOME", home)
        .env("SNOOP_PORT", port.to_string())
        .env("LOG_DIR", home.join(format!("logs-{port}")))
        .output()
        .unwrap()
}

fn health_pid(port: u16) -> Option<u64> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    s.write_all(
        format!("GET /__snoop/health HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
    )
    .ok()?;
    let mut buf = String::new();
    s.read_to_string(&mut buf).ok()?;
    let v: serde_json::Value = serde_json::from_str(buf.split("\r\n\r\n").nth(1)?.trim()).ok()?;
    v.get("pid")?.as_u64()
}

fn listening(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}

/// Kills leftover daemons even when an assertion fails.
struct Cleanup(Vec<u64>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for pid in &self.0 {
            let _ = Command::new("kill").arg(pid.to_string()).output();
        }
    }
}

#[test]
fn stop_targets_only_the_daemon_on_snoop_port() {
    let home = tempfile::tempdir().unwrap();
    let (a, _a) = port::reserve();
    let (b, _b) = port::reserve();

    assert!(snoop(home.path(), a, &["start"]).status.success());
    assert!(snoop(home.path(), b, &["start"]).status.success());
    let pid_a = health_pid(a).expect("daemon A healthy");
    let pid_b = health_pid(b).expect("daemon B healthy");
    let _cleanup = Cleanup(vec![pid_a, pid_b]);
    assert_ne!(pid_a, pid_b);

    // The global state file now describes B, the daemon started last.
    let state_path = home.path().join(".snoop/daemon-state.json");
    let state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(state["port"].as_u64(), Some(b as u64));

    let out = snoop(home.path(), a, &["stop"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(!listening(a), "daemon A should be stopped");
    assert_eq!(
        health_pid(b),
        Some(pid_b),
        "daemon B must survive stopping A"
    );
    assert!(
        state_path.exists(),
        "B's state file must survive stopping A"
    );

    assert!(snoop(home.path(), b, &["stop"]).status.success());
    assert!(!listening(b), "daemon B should be stopped");
    assert!(!state_path.exists(), "stopping B clears its own state");
}

#[test]
fn stop_refuses_a_port_held_by_something_other_than_snoop() {
    let home = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let out = snoop(home.path(), port, &["stop"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no snoop daemon was found"));
    assert!(listening(port), "a foreign listener is never killed");
}

#[test]
fn run_stops_ephemeral_daemon_it_started_but_preserves_existing_start_daemon() {
    let home = tempfile::tempdir().unwrap();
    let (port_ephemeral, _ephemeral) = port::reserve();
    let out = snoop(home.path(), port_ephemeral, &["run", "true"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !listening(port_ephemeral),
        "snoop run must not leave an orphan daemon behind when none was running"
    );

    let (port_persistent, _persistent) = port::reserve();
    assert!(
        snoop(home.path(), port_persistent, &["start"])
            .status
            .success()
    );
    let pid = health_pid(port_persistent).expect("start daemon healthy");
    let _cleanup = Cleanup(vec![pid]);

    let out2 = snoop(home.path(), port_persistent, &["run", "true"]);
    assert!(out2.status.success());
    assert_eq!(
        health_pid(port_persistent),
        Some(pid),
        "snoop run must preserve an existing `snoop start` daemon"
    );
    assert!(
        snoop(home.path(), port_persistent, &["stop"])
            .status
            .success()
    );
}
