//! Capture owns the lifetime of the daemon it starts, not other daemons.
use std::net::{TcpListener, TcpStream};

#[path = "support/capture_process.rs"]
mod capture_process;
#[path = "support/port.rs"]
mod port;
use capture_process::{CaptureProcess, snoop};

fn listening(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}

#[test]
fn closing_one_capture_leaves_another_port_and_its_state_alone() {
    let home = tempfile::tempdir().unwrap();
    let (a, _a) = port::reserve();
    let (b, _b) = port::reserve();
    let first = CaptureProcess::start(home.path(), a, &home.path().join("logs-a"));
    let second = CaptureProcess::start(home.path(), b, &home.path().join("logs-b"));
    let state_file = home.path().join(".snoop/daemon-state.json");
    let state_b = std::fs::read(&state_file).unwrap();

    assert!(first.finish().success());
    assert!(!listening(a));
    assert!(listening(b));
    assert_eq!(std::fs::read(&state_file).unwrap(), state_b);
    assert!(second.finish().success());
    assert!(!listening(b));
    assert!(!state_file.exists());
}

#[test]
fn capture_refuses_a_port_held_by_something_other_than_snoop() {
    let home = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let out = snoop(home.path(), port, &home.path().join("logs"))
        .args(["capture", "--", "/bin/echo", "child should not run"])
        .output()
        .unwrap();

    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("choose an unused SNOOP_PORT"));
    assert!(listening(port));
}

#[test]
fn capture_leaves_a_reused_proxy_running_and_rejects_a_profile_mismatch() {
    let home = tempfile::tempdir().unwrap();
    let logs = home.path().join("logs");
    let (port, _reservation) = port::reserve();
    let owner = CaptureProcess::start(home.path(), port, &logs);
    let matching = snoop(home.path(), port, &logs)
        .args(["capture", "--targets", "full", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(
        matching.status.success(),
        "{}",
        String::from_utf8_lossy(&matching.stderr)
    );
    assert!(
        listening(port),
        "a reused daemon is not owned by the second capture"
    );

    let mismatch = snoop(home.path(), port, &logs)
        .args([
            "capture",
            "--targets",
            "shape",
            "--",
            "/bin/echo",
            "child should not run",
        ])
        .output()
        .unwrap();
    assert!(!mismatch.status.success());
    assert!(mismatch.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("proxy is recording full"),
        "{}",
        String::from_utf8_lossy(&mismatch.stderr)
    );
    assert!(listening(port));
    assert!(owner.finish().success());
    assert!(!listening(port));
}
