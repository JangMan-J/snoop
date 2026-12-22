use std::path::Path;
use std::process::Command;

use chrono::{Duration, Utc};
use serde_json::Value;
use snoop::models::{CaptureRecord, RequestLogRecord};
use snoop::watch::{RecordingFeedback, RecordingRoute, WatchEndpoint, WatchState};

#[test]
fn a_ready_recorder_shows_watching_before_the_first_exchange() {
    let feedback = RecordingFeedback {
        route: RecordingRoute::ProxyListening,
        last_exchanges: Default::default(),
    };
    assert_eq!(feedback.provider_status("demo"), "watching");
}

fn append(dir: &Path, port: u16, host: &str, timestamp: chrono::DateTime<Utc>) {
    use std::io::Write;
    let channel = dir.join(port.to_string()).join("default");
    std::fs::create_dir_all(&channel).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(channel.join("capture_20260101_120000.jsonl"))
        .unwrap();
    let record = CaptureRecord {
        timestamp: timestamp.to_rfc3339(),
        request: RequestLogRecord {
            target_host: host.to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    writeln!(file, "{}", serde_json::to_string(&record).unwrap()).unwrap();
}

#[test]
fn watch_json_reports_only_matching_exchanges_in_the_current_window_and_route() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("watch.json");
    let logs = home.path().join("watch-logs");
    let now = Utc::now();
    let seen_at = now - Duration::minutes(1);
    let mut state = WatchState {
        log_dir: Some(logs.to_string_lossy().into_owned()),
        ..Default::default()
    };
    state.set_endpoints(
        [("seen", "api.example"), ("idle", "other.example")]
            .map(|(provider, host)| WatchEndpoint {
                provider: provider.into(),
                hosts: vec![host.into()],
            })
            .into(),
        now - Duration::hours(1),
    );
    snoop::watch::save(&path, &state).unwrap();
    append(&logs, state.port, "api.example", seen_at);
    append(&logs, state.port, "other.example", now - Duration::hours(2));
    append(&logs, 443, "other.example", seen_at);
    append(&logs, state.port, "unrelated.example", now);
    let status = || {
        let output = Command::new(env!("CARGO_BIN_EXE_snoop"))
            .args(["watch", "--json"])
            .env("HOME", home.path())
            .env("SNOOP_WATCH_FILE", &path)
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env("XDG_RUNTIME_DIR", home.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let saved = std::fs::read(&path).unwrap();
    let result = status();
    assert_eq!(std::fs::read(&path).unwrap(), saved);
    assert_eq!(result["captures"]["dir"], logs.to_str().unwrap());
    assert_eq!(
        result["recording"]["last_exchanges"]["seen"]["host"],
        "api.example"
    );
    assert_eq!(
        result["recording"]["last_exchanges"]["seen"]["at"],
        serde_json::to_value(seen_at).unwrap()
    );
    assert!(result["recording"]["last_exchanges"].get("idle").is_none());
    state.reset_timer(now);
    snoop::watch::save(&path, &state).unwrap();
    assert_eq!(
        status()["recording"]["last_exchanges"],
        serde_json::json!({})
    );
}

#[test]
fn watch_status_is_not_a_separate_command() {
    let output = Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(["watch", "status"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unrecognized subcommand 'status'"));
}
