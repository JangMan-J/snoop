//! One host rule, two implementations. `src/pi_store.rs` (Rust, used by the
//! daemon) and `snoop-hook.cjs` (JavaScript, injected into harness processes)
//! must derive the same capture hosts from pi's store. Each directory under
//! `tests/fixtures/pi-store/` is an agent dir (`models-store.json`,
//! `models.json`, either may be absent or corrupt) plus `expected-hosts.json`;
//! both implementations must reproduce it exactly.

use snoop::pi_store::PiStore;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("pi-store")
}

fn cases() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(fixtures_dir())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs
}

fn expected(case: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(case.join("expected-hosts.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn node_hosts(case: &Path, home: &Path) -> Vec<String> {
    let hook = Path::new(env!("CARGO_MANIFEST_DIR")).join("snoop-hook.cjs");
    let script = format!(
        "const h = require({hook:?}); console.log(JSON.stringify([...h.readStoreHosts()].sort()));",
        hook = hook.to_str().unwrap()
    );
    let out = Command::new("node")
        .arg("-e")
        .arg(script)
        .env("PI_CODING_AGENT_DIR", case)
        .env("HOME", home)
        .env_remove("SNOOP_WATCH_FILE")
        .env_remove("NODE_OPTIONS")
        .output()
        .expect("node must be installed to check the interceptor");
    assert!(
        out.status.success(),
        "node failed on {}: {}",
        case.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{}: node printed {:?}: {e}",
            case.display(),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

#[test]
fn fixtures_exist_for_every_store_condition() {
    let names: Vec<String> = cases()
        .iter()
        .map(|c| c.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    for want in [
        "valid",
        "custom_baseurl",
        "duplicate_host",
        "corrupt_store",
        "corrupt_both",
        "missing",
    ] {
        assert!(names.iter().any(|n| n == want), "missing fixture {want}");
    }
}

#[test]
fn rust_derives_the_expected_hosts_from_every_fixture() {
    for case in cases() {
        let store = PiStore::load(&case);
        let got: Vec<String> = store.hosts().into_iter().collect();
        assert_eq!(got, expected(&case), "{}", case.display());
    }
}

#[test]
fn the_interceptor_derives_the_same_hosts_as_rust() {
    let home = tempfile::tempdir().unwrap();
    for case in cases() {
        let rust: Vec<String> = PiStore::load(&case).hosts().into_iter().collect();
        let node = node_hosts(&case, home.path());
        assert_eq!(node, expected(&case), "node on {}", case.display());
        assert_eq!(node, rust, "node and rust disagree on {}", case.display());
    }
}

#[test]
fn the_interceptor_finds_the_store_under_home_when_no_dir_is_set() {
    let home = tempfile::tempdir().unwrap();
    let agent = home.path().join(".pi").join("agent");
    std::fs::create_dir_all(&agent).unwrap();
    std::fs::write(
        agent.join("models-store.json"),
        r#"{"p": {"baseUrl": "https://under-home.example.com/v1"}}"#,
    )
    .unwrap();
    let hook = Path::new(env!("CARGO_MANIFEST_DIR")).join("snoop-hook.cjs");
    let script = format!(
        "const h = require({:?}); console.log(JSON.stringify([...h.readStoreHosts()]));",
        hook.to_str().unwrap()
    );
    let out = Command::new("node")
        .arg("-e")
        .arg(script)
        .env_remove("PI_CODING_AGENT_DIR")
        .env_remove("SNOOP_WATCH_FILE")
        .env_remove("NODE_OPTIONS")
        .env("HOME", home.path())
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        r#"["under-home.example.com"]"#
    );
}
