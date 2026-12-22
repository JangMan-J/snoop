use std::net::{TcpListener, TcpStream};

#[path = "support/port.rs"]
mod port;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Output};

fn snoop(home: &Path, port: u16, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(args)
        .env("HOME", home)
        .env("LOG_DIR", home.join("logs"))
        .env("SNOOP_PORT", port.to_string())
        .env_remove("SNOOP_TARGETS")
        .output()
        .unwrap()
}

#[test]
fn removed_entry_points_and_typos_do_not_dispatch_commands() {
    let home = tempfile::tempdir().unwrap();
    let (port, _reservation) = port::reserve();
    let typo = home.path().join("caputre");
    symlink("/bin/true", &typo).unwrap();
    for old in ["run", "start", "stop", "stdio", typo.to_str().unwrap()] {
        let out = snoop(home.path(), port, &[old, "--", "/bin/true"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("unrecognized subcommand"),
            "{old}: {stderr}"
        );
    }
    assert!(!home.path().join("logs").exists());
}

#[test]
fn stdio_only_capture_can_run_with_the_proxy_port_unavailable() {
    let home = tempfile::tempdir().unwrap();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let out = snoop(
        home.path(),
        occupied.local_addr().unwrap().port(),
        &[
            "capture",
            "--transport",
            "stdio",
            "--",
            "/bin/echo",
            "child output",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"child output\n");
    assert!(home.path().join("logs/sidecars").is_dir());
    assert!(!home.path().join(".snoop/daemon-state.json").exists());
}

#[test]
fn prompt_replay_starts_and_stops_its_own_proxy() {
    let home = tempfile::tempdir().unwrap();
    let (port, _reservation) = port::reserve();
    std::fs::create_dir(home.path().join(".snoop")).unwrap();
    std::fs::write(
        home.path().join(".snoop/harnesses.json"),
        r#"[{"name":"echo-test","invoke":["/bin/echo","{prompt}"]}]"#,
    )
    .unwrap();
    let corpus = home.path().join("prompt.txt");
    std::fs::write(&corpus, "one local test prompt\n").unwrap();
    let out_dir = home.path().join("replay");
    let out = snoop(
        home.path(),
        port,
        &[
            "replay",
            "prompts",
            "--source",
            corpus.to_str().unwrap(),
            "--harnesses",
            "echo-test",
            "--out-dir",
            out_dir.to_str().unwrap(),
        ],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stderr.contains("echo-test: 1/1 ok"),
        "{stderr}"
    );
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    assert!(!home.path().join(".snoop/daemon-state.json").exists());
}
