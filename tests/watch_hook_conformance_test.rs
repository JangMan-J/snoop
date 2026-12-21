//! `snoop watch` has two readers of one state file: the daemon
//! (`WatchState::covers`, Rust) and the Node hook (`watchCovers`,
//! `snoop-hook.cjs`). They must agree on every host, active or expired.

use chrono::{Duration, Utc};
use snoop::watch::{WatchEndpoint, WatchState, save};
use std::path::Path;
use std::process::Command;

const HOSTS: &[&str] = &[
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aiplatform.googleapis.com",
    "us-central1-aiplatform.googleapis.com",
    "AIPLATFORM.GOOGLEAPIS.COM",
    "generativelanguage.googleapis.com",
    "api.anthropic.com",
    "evil-aiplatform.googleapis.com.example",
    "googleapis.com",
    "notaiplatform.googleapis.com",
    "europe-west4-aiplatform.googleapis.com",
];

fn node_covers(file: &Path) -> Vec<bool> {
    let hook = Path::new(env!("CARGO_MANIFEST_DIR")).join("snoop-hook.cjs");
    let script = format!(
        "const h = require({hook:?}); console.log(JSON.stringify({hosts}.map(x => h.watchCovers(x, {file:?}))));",
        hook = hook.to_str().unwrap(),
        hosts = serde_json::to_string(HOSTS).unwrap(),
        file = file.to_str().unwrap(),
    );
    let out = Command::new("node")
        .arg("-e")
        .arg(script)
        .env_remove("SNOOP_WATCH_FILE")
        .env_remove("NODE_OPTIONS")
        .output()
        .expect("node must be installed to check the interceptor");
    assert!(
        out.status.success(),
        "node failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn check(name: &str, state: &WatchState) {
    let dir = tempfile_dir(name);
    let file = dir.join("watch.json");
    save(&file, state).unwrap();
    let now = Utc::now();
    let rust: Vec<bool> = HOSTS.iter().map(|h| state.covers(h, now)).collect();
    assert_eq!(node_covers(&file), rust, "{name}");
    let _ = std::fs::remove_dir_all(dir);
}

fn tempfile_dir(name: &str) -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("snoop-watch-conf-{name}-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn endpoints() -> Vec<WatchEndpoint> {
    vec![
        WatchEndpoint {
            provider: "antigravity".into(),
            hosts: vec!["daily-cloudcode-pa.googleapis.com".into()],
        },
        WatchEndpoint {
            provider: "google-vertex".into(),
            hosts: vec!["aiplatform.googleapis.com".into()],
        },
    ]
}

#[test]
fn active_window_agrees() {
    let mut s = WatchState::default();
    s.set_endpoints(endpoints(), Utc::now());
    check("active", &s);
    assert!(s.covers("us-central1-aiplatform.googleapis.com", Utc::now()));
}

#[test]
fn expired_window_agrees() {
    let mut s = WatchState::default();
    s.set_endpoints(endpoints(), Utc::now() - Duration::hours(25));
    check("expired", &s);
    assert!(!s.covers("aiplatform.googleapis.com", Utc::now()));
}

#[test]
fn unlimited_and_empty_windows_agree() {
    let mut s = WatchState {
        hours: 0,
        ..WatchState::default()
    };
    s.set_endpoints(endpoints(), Utc::now());
    check("unlimited", &s);
    check("empty", &WatchState::default());
}

#[test]
fn missing_file_covers_nothing_in_node() {
    let dir = tempfile_dir("missing");
    assert!(node_covers(&dir.join("absent.json")).iter().all(|c| !c));
    let _ = std::fs::remove_dir_all(dir);
}

/// The general host rule (`host_covers` / `hostCovers`) agrees too.
#[test]
fn host_rule_agrees() {
    let cases: &[(&str, &str)] = &[
        ("aiplatform.googleapis.com", "aiplatform.googleapis.com"),
        (
            "aiplatform.googleapis.com",
            "us-central1-aiplatform.googleapis.com",
        ),
        ("aiplatform.googleapis.com", "x.aiplatform.googleapis.com"),
        ("aiplatform.googleapis.com", "notaiplatform.googleapis.com"),
        ("aiplatform.googleapis.com", "googleapis.com"),
        ("openai.com", "evil-openai.com"),
        ("openai.com", "api.openai.com"),
        ("api.openai.com", "x-api.openai.com"),
        ("API.OpenAI.com", "api.openai.COM"),
        (
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
        ),
    ];
    let hook = Path::new(env!("CARGO_MANIFEST_DIR")).join("snoop-hook.cjs");
    let script = format!(
        "const h = require({hook:?}); console.log(JSON.stringify({cases}.map(([t, x]) => h.hostCovers(t, x))));",
        hook = hook.to_str().unwrap(),
        cases = serde_json::to_string(cases).unwrap(),
    );
    let out = Command::new("node")
        .arg("-e")
        .arg(script)
        .env_remove("SNOOP_WATCH_FILE")
        .env_remove("NODE_OPTIONS")
        .output()
        .expect("node must be installed to check the interceptor");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let node: Vec<bool> = serde_json::from_slice(&out.stdout).unwrap();
    let rust: Vec<bool> = cases
        .iter()
        .map(|(t, h)| snoop::provider_matcher::host_covers(t, h))
        .collect();
    assert_eq!(node, rust);
}
