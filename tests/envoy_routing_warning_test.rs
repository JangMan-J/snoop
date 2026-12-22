use std::io::Write;
use std::process::{Command, Stdio};

fn assert_routing_warning(output: &str) {
    assert!(
        output.contains("even when recording is off")
            && output.contains("interrupt inference")
            && output.contains("snoop envoy off"),
        "expected a warning about the scope, inference risk, and recovery command:\n{output}"
    );
}

#[test]
fn envoy_on_help_warns_about_routing_risk_and_recovery() {
    let out = Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(["envoy", "on", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_routing_warning(&String::from_utf8(out.stdout).unwrap());
}

#[test]
fn setup_warns_before_asking_to_enable_envoy() {
    let home = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_snoop"))
        .arg("setup")
        .env("HOME", home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // Decline Envoy, watch, and the agent skill. No host settings are changed.
    child.stdin.take().unwrap().write_all(b"n\nn\nn\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let (before_choice, _) = stdout.split_once("Install/enable Envoy").unwrap();
    assert_routing_warning(before_choice);
}
