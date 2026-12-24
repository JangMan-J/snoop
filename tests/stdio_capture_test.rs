use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use snoop::archive::CaptureArchive;
use snoop::log_streamer::{find_inspectable_jsonl_logs, load_file_records};
use snoop::redact::scrub_existing_corpus;
use snoop::semantic_diff::{DiffEngine, DiffPolicy, MatchMode};
use snoop::store::EmpiricalDb;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
#[path = "support/port.rs"]
mod port;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use walkdir::WalkDir;

const PYTHON: &str = if cfg!(windows) { "python" } else { "python3" };

fn snoop_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_snoop"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn find_stdio_captures(log_dir: &Path, channel: &str) -> Vec<PathBuf> {
    let dir = log_dir.join("stdio").join(channel);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("capture_") && n.ends_with(".jsonl"))
                .unwrap_or(false)
        })
        .collect();
    files.sort();
    files
}

fn read_journal_entries(path: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(path).expect("read stdio journal");
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid journal JSON line"))
        .collect()
}

fn concat_journal_wire(entries: &[Value], stream: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        if entry["schema_version"] == "snoop.stdio-message.v1" && entry["stream"] == stream {
            let wire_path = entry["wire"]["path"]
                .as_str()
                .expect("wire sidecar path present");
            let bytes = std::fs::read(wire_path).expect("read wire sidecar");
            assert_eq!(
                bytes.len(),
                entry["wire"]["digest"]["len"].as_u64().unwrap() as usize
            );
            out.extend_from_slice(&bytes);
        }
    }
    out
}

#[test]
fn mcp_ndjson_roundtrip_is_byte_transparent_and_pairs_exchanges() {
    let tmp = tempfile::tempdir().unwrap();
    let server = repo_root().join("tests/support/mcp_server.py");

    let wire_input = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "pi", "version": "1.0.0"}}})
            .to_string(),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lookup_shelf", "arguments": {"colour": "JADE"}}})
            .to_string(),
        json!({"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "shelf://missing"}})
            .to_string(),
        "{".to_string(),
    ]
    .join("\n")
        + "\n";

    // Baseline direct execution without snoop
    let mut direct = Command::new(PYTHON)
        .arg(&server)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    direct
        .stdin
        .take()
        .unwrap()
        .write_all(wire_input.as_bytes())
        .unwrap();
    let direct_out = direct.wait_with_output().unwrap();
    assert!(direct_out.status.success());

    // Wrapped execution through `snoop capture --transport stdio`
    let mut wrapped = Command::new(snoop_bin())
        .args([
            "capture",
            "--transport",
            "stdio",
            "--log-dir",
            tmp.path().to_str().unwrap(),
            "--channel",
            "shelf-mcp",
            "--",
            PYTHON,
            server.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wrapped
        .stdin
        .take()
        .unwrap()
        .write_all(wire_input.as_bytes())
        .unwrap();
    let wrapped_out = wrapped.wait_with_output().unwrap();
    assert!(wrapped_out.status.success());

    // Byte-for-byte transparency on stdout and stderr
    assert_eq!(wrapped_out.stdout, direct_out.stdout);
    assert_eq!(wrapped_out.stderr, b"");

    let captures = find_stdio_captures(tmp.path(), "shelf-mcp");
    assert_eq!(
        captures.len(),
        1,
        "expected one capture_*.jsonl under stdio/shelf-mcp"
    );
    let capture_path = &captures[0];

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(capture_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "capture jsonl should use mode 0600");
    }

    let archive = CaptureArchive::open(capture_path).unwrap();
    assert_eq!(
        archive.records.len(),
        6,
        "expected 6 derived exchanges (4 RPCs + 1 notification + 1 parse-error reply)"
    );

    let init = &archive.records[0];
    assert_eq!(init.channel, "shelf-mcp");
    assert_eq!(init.request.method, "STDIO");
    assert_eq!(init.request.target_host, "stdio");
    assert_eq!(init.request.path, "/initialize");
    assert_eq!(init.request.target_url, "stdio://stdio/initialize");
    assert_eq!(init.response.status, 200);
    assert_eq!(
        init.response.raw_body_json.as_ref().unwrap()["result"]["protocolVersion"],
        "2025-06-18"
    );

    let notif = &archive.records[1];
    assert_eq!(notif.request.path, "/notifications/initialized");
    assert_eq!(notif.response.status, 204);
    assert!(
        notif
            .transport_flags
            .iter()
            .any(|f| f == "stdio-notification")
    );

    let list = &archive.records[2];
    assert_eq!(list.request.path, "/tools/list");
    assert_eq!(list.response.status, 200);
    assert_eq!(
        list.response.raw_body_json.as_ref().unwrap()["result"]["tools"][0]["name"],
        "lookup_shelf"
    );

    let call = &archive.records[3];
    assert_eq!(call.request.path, "/tools/call");
    assert_eq!(call.response.status, 200);
    assert_eq!(
        call.response.raw_body_json.as_ref().unwrap()["result"]["content"][0]["text"],
        "The jade lamp is on shelf 5."
    );

    let missing = &archive.records[4];
    assert_eq!(missing.request.path, "/resources/read");
    assert_eq!(missing.response.status, 404);
    assert_eq!(
        missing.response.raw_body_json.as_ref().unwrap()["error"]["code"],
        -32002
    );

    let parse_err = &archive.records[5];
    assert_eq!(parse_err.response.status, 400);
    assert_eq!(
        parse_err.response.raw_body_json.as_ref().unwrap()["error"]["code"],
        -32700
    );

    let stdio_link = init.stdio.as_ref().expect("stdio linkage present");
    assert_eq!(stdio_link.rpc_id, Some(json!(1)));
    assert_eq!(stdio_link.direction.as_deref(), Some("client-to-server"));
    let journal_path = PathBuf::from(
        stdio_link
            .journal_path
            .as_ref()
            .expect("journal_path present"),
    );
    assert!(journal_path.exists(), "raw stdio journal exists on disk");

    let entries = read_journal_entries(&journal_path);
    assert_eq!(
        entries.first().unwrap()["schema_version"],
        "snoop.stdio-session-start.v1"
    );
    let last = entries.last().unwrap();
    assert_eq!(last["schema_version"], "snoop.stdio-session-end.v1");
    assert_eq!(last["exit_code"], 0);
    assert_eq!(last["reason"], "child-exit");

    assert_eq!(
        concat_journal_wire(&entries, "stdin"),
        wire_input.as_bytes()
    );
    assert_eq!(concat_journal_wire(&entries, "stdout"), wrapped_out.stdout);
}

#[test]
fn acp_bidirectional_reverse_requests_and_streaming_notifications() {
    let tmp = tempfile::tempdir().unwrap();
    let acp_script = r#"
import json, sys

for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {
                "protocolVersion": 1,
                "agentInfo": {"name": "Antigravity ACP Server", "version": "1.5.32"}
            }
        }) + "\n")
        sys.stdout.flush()
    elif m == "session/new":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {
                "sessionId": "sess-1",
                "configOptions": [{"id": "model", "currentValue": "gemini-4-neon"}]
            }
        }) + "\n")
        sys.stdout.flush()
    elif m == "session/prompt":
        sys.stderr.write("agy stderr diagnostic\n")
        sys.stderr.flush()
        for chunk in ("thinking...", "asking user..."):
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {"sessionId": "sess-1", "update": {"sessionUpdate": "agent_message_chunk", "text": chunk}}
            }) + "\n")
            sys.stdout.flush()
        # Reverse server->client request mid-turn!
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": "srv-1",
            "method": "elicitation/create",
            "params": {"message": "Choose seat"}
        }) + "\n")
        sys.stdout.flush()
        reply = json.loads(sys.stdin.readline())
        assert reply["id"] == "srv-1"
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {"sessionId": "sess-1", "update": {"sessionUpdate": "agent_message_chunk", "text": "confirmed " + reply["result"]["seat"]}}
        }) + "\n")
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"stopReason": "end_turn"}
        }) + "\n")
        sys.stdout.flush()
        break
"#;

    let mut child = Command::new(snoop_bin())
        .args([
            "capture",
            "--transport",
            "stdio",
            "--log-dir",
            tmp.path().to_str().unwrap(),
            "--channel",
            "agy",
            "--",
            PYTHON,
            "-u",
            "-c",
            acp_script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut stderr_pipe = child.stderr.take().unwrap();

    // 1. initialize
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1, "clientInfo": {"name": "roger", "version": "0.1"}}})
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], 1);

    // 2. session/new
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {"cwd": "/tmp"}})
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], 2);

    // 3. session/prompt with nested reverse elicitation/create
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 3, "method": "session/prompt", "params": {"sessionId": "sess-1", "prompt": "book flight"}})
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut saw_reverse_req = false;
    let mut saw_final_resp = false;
    loop {
        line.clear();
        let n = stdout.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        let msg: Value = serde_json::from_str(&line).unwrap();
        if msg.get("method").and_then(Value::as_str) == Some("elicitation/create") {
            saw_reverse_req = true;
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc": "2.0", "id": "srv-1", "result": {"action": "accept", "seat": "aisle"}})
            )
            .unwrap();
            stdin.flush().unwrap();
        } else if msg.get("id") == Some(&json!(3)) {
            saw_final_resp = true;
            break;
        }
    }
    drop(stdin);
    assert!(saw_reverse_req && saw_final_resp);

    let mut stderr_bytes = Vec::new();
    stderr_pipe.read_to_end(&mut stderr_bytes).unwrap();
    let status = child.wait().unwrap();
    assert!(status.success());
    assert_eq!(stderr_bytes, b"agy stderr diagnostic\n");

    let captures = find_stdio_captures(tmp.path(), "agy");
    assert_eq!(captures.len(), 1);
    let archive = CaptureArchive::open(&captures[0]).unwrap();
    assert_eq!(archive.records.len(), 4);

    let sess_new = archive
        .records
        .iter()
        .find(|r| r.request.path == "/session/new")
        .expect("session/new exchange");
    assert!(
        sess_new
            .response
            .reported_models
            .iter()
            .any(|m| m.model == "gemini-4-neon"),
        "expected reported_models to extract gemini-4-neon, got {:?}",
        sess_new.response.reported_models
    );

    let elicit = archive
        .records
        .iter()
        .find(|r| r.request.path == "/elicitation/create")
        .expect("reverse elicitation/create exchange");
    assert_eq!(elicit.request.target_host, "stdio.client");
    assert_eq!(
        elicit.request.target_url,
        "stdio://stdio.client/elicitation/create"
    );
    assert_eq!(
        elicit.stdio.as_ref().unwrap().direction.as_deref(),
        Some("server-to-client")
    );
    assert_eq!(elicit.stdio.as_ref().unwrap().rpc_id, Some(json!("srv-1")));
    assert_eq!(elicit.response.status, 200);
    assert_eq!(
        elicit.response.raw_body_json.as_ref().unwrap()["result"]["seat"],
        "aisle"
    );

    let prompt = archive
        .records
        .iter()
        .find(|r| r.request.path == "/session/prompt")
        .expect("session/prompt exchange");
    assert_eq!(prompt.request.target_host, "stdio");
    assert_eq!(prompt.stdio.as_ref().unwrap().rpc_id, Some(json!(3)));
    assert_eq!(prompt.response.status, 200);
    assert_eq!(prompt.response.sse_events_count, 4);
    assert_eq!(
        prompt.response.sse_event_counts.get("session/update"),
        Some(&3)
    );
    assert!(prompt.response.carving.is_some());

    let journal_path = PathBuf::from(
        prompt
            .stdio
            .as_ref()
            .unwrap()
            .journal_path
            .as_ref()
            .unwrap(),
    );
    let entries = read_journal_entries(&journal_path);
    assert_eq!(
        concat_journal_wire(&entries, "stderr"),
        b"agy stderr diagnostic\n"
    );
}

#[test]
fn content_length_framing_and_binary_chunks_preserved_losslessly() {
    let tmp = tempfile::tempdir().unwrap();
    let cl_server = r#"
import json, sys

buf = b""
while True:
    chunk = sys.stdin.buffer.read(1)
    if not chunk:
        break
    buf += chunk
    if b"\r\n\r\n" in buf:
        head, rest = buf.split(b"\r\n\r\n", 1)
        length = int(head.decode().split(":")[1].strip())
        body = rest + sys.stdin.buffer.read(length - len(rest))
        buf = b""
        msg = json.loads(body.decode("utf-8"))
        reply = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"echo": msg["params"]["text"]}}, ensure_ascii=False).encode("utf-8")
        sys.stderr.buffer.write(b"\xff\x00\xfe\n")
        sys.stderr.buffer.flush()
        sys.stdout.buffer.write(f"Content-Length: {len(reply)}\r\n\r\n".encode("ascii") + reply)
        sys.stdout.buffer.flush()
"#;

    let mut child = Command::new(snoop_bin())
        .args([
            "capture",
            "--transport",
            "stdio",
            "--log-dir",
            tmp.path().to_str().unwrap(),
            "--channel",
            "lsp-mcp",
            "--",
            PYTHON,
            "-u",
            "-c",
            cl_server,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let payload = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"text": "こんにちは 🦀 café"}
    })
    .to_string();
    let frame = format!("Content-Length: {}\r\n\r\n{}", payload.len(), payload);

    {
        let mut stdin = child.stdin.take().unwrap();
        for piece in frame.as_bytes().chunks(7) {
            stdin.write_all(piece).unwrap();
            stdin.flush().unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stderr, b"\xff\x00\xfe\n");

    let captures = find_stdio_captures(tmp.path(), "lsp-mcp");
    assert_eq!(captures.len(), 1);
    let archive = CaptureArchive::open(&captures[0]).unwrap();
    assert_eq!(archive.records.len(), 1);
    let rec = &archive.records[0];
    assert_eq!(rec.request.path, "/tools/call");
    assert!(
        rec.transport_flags
            .iter()
            .any(|f| f == "stdio-content-length")
    );
    assert_eq!(
        rec.response.raw_body_json.as_ref().unwrap()["result"]["echo"],
        "こんにちは 🦀 café"
    );

    let journal_path = PathBuf::from(rec.stdio.as_ref().unwrap().journal_path.as_ref().unwrap());
    let entries = read_journal_entries(&journal_path);
    assert_eq!(concat_journal_wire(&entries, "stdin"), frame.as_bytes());
    assert_eq!(concat_journal_wire(&entries, "stdout"), out.stdout);
    assert_eq!(concat_journal_wire(&entries, "stderr"), b"\xff\x00\xfe\n");
}

#[test]
fn child_exit_with_open_parent_stdin_does_not_hang_and_unanswered_rpc_is_flagged() {
    let tmp = tempfile::tempdir().unwrap();

    // Case A: Parent keeps stdin pipe open while child prints and exits immediately.
    let mut child = Command::new(snoop_bin())
        .args([
            "capture",
            "--transport",
            "stdio",
            "--log-dir",
            tmp.path().to_str().unwrap(),
            "--channel",
            "quick-exit",
            "--",
            PYTHON,
            "-c",
            "import sys; sys.stdout.buffer.write(b'hello open stdin\\n'); sys.stdout.flush()",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Deliberately hold `_held_stdin` open across child exit!
    let _held_stdin = child.stdin.take().unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "stdio capture hung waiting on open parent stdin after child exited"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success());
    let mut stdout_buf = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout_buf)
        .unwrap();
    assert_eq!(stdout_buf, "hello open stdin\n");

    let quick_captures = find_stdio_captures(tmp.path(), "quick-exit");
    assert_eq!(quick_captures.len(), 1);
    let quick_archive = CaptureArchive::open(&quick_captures[0]).unwrap();
    assert_eq!(quick_archive.records.len(), 1);
    assert!(
        quick_archive.records[0]
            .response
            .body_preview
            .contains("hello open stdin")
    );

    // Case B: Child crashes mid-request (exit 7) without answering RPC id 99.
    let mut crash_child = Command::new(snoop_bin())
        .args([
            "capture",
            "--transport",
            "stdio",
            "--log-dir",
            tmp.path().to_str().unwrap(),
            "--channel",
            "crash-rpc",
            "--",
            PYTHON,
            "-c",
            "import sys; sys.stdin.readline(); raise SystemExit(7)",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    writeln!(
        crash_child.stdin.take().unwrap(),
        "{}",
        json!({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "boom"}})
    )
    .unwrap();
    let crash_out = crash_child.wait_with_output().unwrap();
    assert_eq!(crash_out.status.code(), Some(7));

    let crash_captures = find_stdio_captures(tmp.path(), "crash-rpc");
    assert_eq!(crash_captures.len(), 1);
    let crash_archive = CaptureArchive::open(&crash_captures[0]).unwrap();
    assert_eq!(crash_archive.records.len(), 1);
    let unanswered = &crash_archive.records[0];
    assert_eq!(unanswered.request.path, "/tools/call");
    assert!(
        unanswered
            .transport_flags
            .iter()
            .any(|f| f == "stdio-unanswered")
    );
    assert!(
        unanswered
            .transport_flags
            .iter()
            .any(|f| f == "stream-truncated-by-transport-error")
    );
    let journal_path = PathBuf::from(
        unanswered
            .stdio
            .as_ref()
            .unwrap()
            .journal_path
            .as_ref()
            .unwrap(),
    );
    let entries = read_journal_entries(&journal_path);
    assert_eq!(entries.last().unwrap()["exit_code"], 7);
}

#[cfg(unix)]
#[test]
fn sigterm_forwards_to_child_and_flushes_open_exchange_and_journal_end() {
    let tmp = tempfile::tempdir().unwrap();
    let marker = tmp.path().join("child_got_sigterm");
    let script = format!(
        r#"
import json, signal, sys, time
from pathlib import Path

def on_term(signum, frame):
    Path({marker:?}).write_text("terminated")
    sys.exit(0)

signal.signal(signal.SIGTERM, on_term)
line = sys.stdin.readline()
msg = json.loads(line)
sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "method": "notifications/progress", "params": {{"step": 1}}}}) + "\n")
sys.stdout.flush()
while True:
    time.sleep(0.05)
"#,
        marker = marker.to_str().unwrap()
    );

    let mut child = Command::new(snoop_bin())
        .args([
            "capture",
            "--transport",
            "stdio",
            "--log-dir",
            tmp.path().to_str().unwrap(),
            "--channel",
            "sigterm-ch",
            "--",
            PYTHON,
            "-u",
            "-c",
            &script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 42, "method": "session/prompt", "params": {"prompt": "hold"}})
    )
    .unwrap();
    stdin.flush().unwrap();

    // Wait for child's progress notification to prove request id 42 is in flight.
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut ready_line = String::new();
    stdout.read_line(&mut ready_line).unwrap();
    assert!(ready_line.contains("notifications/progress"));

    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "stdio capture did not exit on SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        marker.exists(),
        "SIGTERM should be forwarded to the wrapped child process"
    );

    let captures = find_stdio_captures(tmp.path(), "sigterm-ch");
    assert_eq!(captures.len(), 1);
    let archive = CaptureArchive::open(&captures[0]).unwrap();
    assert_eq!(archive.records.len(), 1);
    let rec = &archive.records[0];
    assert_eq!(rec.request.path, "/session/prompt");
    assert!(
        rec.transport_flags
            .iter()
            .any(|f| f == "stream-truncated-by-capture-stop")
    );
    assert!(
        rec.transport_flags
            .iter()
            .any(|f| f == "stdio-signal-shutdown")
    );

    let journal_path = PathBuf::from(rec.stdio.as_ref().unwrap().journal_path.as_ref().unwrap());
    let entries = read_journal_entries(&journal_path);
    assert_eq!(
        entries.last().unwrap()["schema_version"],
        "snoop.stdio-session-end.v1"
    );
    assert_eq!(entries.last().unwrap()["reason"], "signal");
}

#[test]
fn bodyless_stdio_profiles_do_not_copy_rpc_payloads_to_disk() {
    for profile in ["shape", "minimal"] {
        let tmp = tempfile::tempdir().unwrap();
        let mut child = Command::new(snoop_bin())
            .args(["capture", "--transport", "stdio", "--log-dir"])
            .arg(tmp.path())
            .args(["--channel", "demo", "--targets", profile, "--", PYTHON])
            .arg(repo_root().join("tests/support/mcp_server.py"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(
            child.stdin.take().unwrap(),
            "{}",
            json!({
                "jsonrpc": "2.0", "id": 41, "method": "ping",
                "params": {
                    "authorization": "Bearer private-token",
                    "text": "private-message",
                    "arguments": {"pin": 56824816481561_u64}
                }
            })
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap()["id"],
            41
        );
        let path = find_stdio_captures(tmp.path(), "demo").pop().unwrap();
        let record = &load_file_records(&path)[0];
        assert_eq!(record.request.path, "/ping");
        assert_eq!(record.request.body_shape.is_some(), profile == "shape");
        for entry in WalkDir::new(tmp.path()) {
            let entry = entry.unwrap();
            if entry.file_type().is_file() {
                let bytes = std::fs::read(entry.path()).unwrap();
                let stored = String::from_utf8_lossy(&bytes);
                assert!(
                    !stored.contains("private-") && !stored.contains("56824816481561"),
                    "{profile} leaked a parameter to {}",
                    entry.path().display()
                );
            }
        }
    }
}

#[test]
fn ecosystem_integration_diff_db_live_redacted_and_capture_stdio() {
    let tmp = tempfile::tempdir().unwrap();
    let run_stdio_probe = |channel: &str, targets: Option<&str>, extra_tool: bool| -> PathBuf {
        let script = format!(
            r#"
import json, sys
for raw in sys.stdin:
    msg = json.loads(raw)
    tools = [{{"name": "read_file"}}]
    if {extra}:
        tools.append({{"name": "write_file"}})
    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"tools": tools}}}}) + "\n")
    sys.stdout.flush()
"#,
            extra = if extra_tool { "True" } else { "False" }
        );
        let mut cmd = Command::new(snoop_bin());
        cmd.args([
            "capture",
            "--transport",
            "stdio",
            "--log-dir",
            tmp.path().to_str().unwrap(),
            "--channel",
            channel,
        ]);
        if let Some(t) = targets {
            cmd.args(["--targets", t]);
        }
        cmd.args(["--", PYTHON, "-u", "-c", &script]);
        let mut proc = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(
            proc.stdin.take().unwrap(),
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {"authorization": "Bearer sk-secret-stdio-token-12345"}
            })
        )
        .unwrap();
        let out = proc.wait_with_output().unwrap();
        assert!(out.status.success());
        find_stdio_captures(tmp.path(), channel).pop().unwrap()
    };

    let cap_a = run_stdio_probe("run-a", None, false);
    let cap_b = run_stdio_probe("run-b", None, false);
    let cap_c = run_stdio_probe("run-c", None, true);
    let cap_redacted = run_stdio_probe("run-redacted", Some("redacted"), false);

    // 1. LogStreamer (`snoop live`) discovers and reads stdio capture files
    let inspectable = find_inspectable_jsonl_logs(tmp.path().to_str().unwrap());
    assert!(inspectable.contains(&cap_a));
    assert_eq!(load_file_records(&cap_a).len(), 1);

    // 2. DiffEngine (`snoop diff --semantic`): identical runs produce no deltas;
    // modified tools/list response surfaces exact tool delta.
    let same_diff =
        DiffEngine::diff_archives_semantic(&cap_a, &cap_b, &DiffPolicy::default(), MatchMode::Auto)
            .unwrap();
    assert!(
        same_diff.deltas.is_empty(),
        "identical stdio runs should produce no diff deltas, got: {:?}",
        same_diff.deltas
    );

    let changed_diff =
        DiffEngine::diff_archives_semantic(&cap_a, &cap_c, &DiffPolicy::default(), MatchMode::Auto)
            .unwrap();
    assert!(
        changed_diff
            .deltas
            .iter()
            .any(|d| d.pointer.contains("/response/raw_body_json/result/tools")),
        "expected tool delta in diff, got: {:?}",
        changed_diff.deltas
    );

    // 3. EmpiricalDb (`snoop db import`) ingests stdio captures cleanly
    let db_path = tmp.path().join("snoop.db");
    let mut db = EmpiricalDb::open(&db_path).unwrap();
    let archive_a = CaptureArchive::open(&cap_a).unwrap();
    let bytes_a = std::fs::read(&cap_a).unwrap();
    let inserted = db
        .import_archive(
            &archive_a,
            cap_a.to_str().unwrap(),
            "digest-run-a",
            bytes_a.len() as u64,
        )
        .unwrap();
    assert_eq!(inserted, Some(1));
    let (method, url): (String, String) = db
        .conn
        .query_row("SELECT method, url FROM exchanges LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(method, "STDIO");
    assert_eq!(url, "stdio://stdio/tools/list");

    // 4. `--targets redacted` omits raw stdio journal and redacts request secret
    let archive_red = CaptureArchive::open(&cap_redacted).unwrap();
    let rec_red = &archive_red.records[0];
    assert!(
        rec_red
            .stdio
            .as_ref()
            .and_then(|s| s.journal_path.as_ref())
            .is_none(),
        "redacted profile should not write an unredacted stdio journal"
    );
    let red_serialized = serde_json::to_string(&rec_red.request.raw_body_json).unwrap();
    assert!(
        !red_serialized.contains("sk-secret-stdio-token-12345"),
        "secret should be redacted in request body: {red_serialized}"
    );

    // 5. `snoop capture --transport both` records stdio JSON-RPC and outbound HTTP
    // under the same run_<uuid> channel and pinned RunManifest!
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let upstream_thread = std::thread::spawn(move || {
        if let Ok((mut sock, _)) = upstream_listener.accept() {
            let mut req_buf = [0u8; 4096];
            let _ = sock.read(&mut req_buf);
            let body =
                r#"{"id":"msg_1","model":"mock-1","content":[{"type":"text","text":"pong"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });

    let (proxy_port, _reservation) = port::reserve();

    let combined_dir = tmp.path().join("combined");
    std::fs::create_dir_all(&combined_dir).unwrap();
    let dual_script = format!(
        r#"
import json, os, sys, urllib.request

line = sys.stdin.readline()
msg = json.loads(line)
proxy = os.environ["HTTP_PROXY"]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{"http": proxy}}))
req = urllib.request.Request(
    "http://127.0.0.1:{upstream_port}/v1/messages",
    data=b'{{"model":"mock-1","messages":[{{"role":"user","content":"hi"}}]}}',
    headers={{"Content-Type": "application/json", "X-Snoop-Channel": os.environ.get("SNOOP_CHANNEL", "")}},
    method="POST",
)
with opener.open(req, timeout=5) as resp:
    http_data = json.loads(resp.read().decode())

sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": {{"backendModel": http_data["model"]}}}}) + "\n")
sys.stdout.flush()
"#
    );

    let mut combined = Command::new(snoop_bin())
        .env("LOG_DIR", &combined_dir)
        .env("SNOOP_PORT", proxy_port.to_string())
        .env("SNOOP_POOL_SIZE", "2")
        .args([
            "capture",
            "--transport",
            "both",
            "--",
            PYTHON,
            "-u",
            "-c",
            &dual_script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        combined.stdin.take().unwrap(),
        "{}",
        json!({"jsonrpc": "2.0", "id": 10, "method": "session/prompt", "params": {"prompt": "hi"}})
    )
    .unwrap();
    let combined_out = combined.wait_with_output().unwrap();
    upstream_thread.join().unwrap();
    assert!(
        combined_out.status.success(),
        "combined stderr: {}",
        String::from_utf8_lossy(&combined_out.stderr)
    );
    assert_eq!(combined_out.stderr, b"");

    let all_logs = find_inspectable_jsonl_logs(combined_dir.to_str().unwrap());
    let stdio_log = all_logs
        .iter()
        .find(|p| p.to_string_lossy().contains("/stdio/"))
        .expect("stdio capture log written");
    let http_log = all_logs
        .iter()
        .find(|p| !p.to_string_lossy().contains("/stdio/"))
        .expect("http proxy capture log written");

    let stdio_rec = &CaptureArchive::open(stdio_log).unwrap().records[0];
    let http_rec = &CaptureArchive::open(http_log).unwrap().records[0];
    assert!(!stdio_rec.channel.is_empty());
    assert_eq!(stdio_rec.channel, http_rec.channel);
    assert!(stdio_rec.provenance.is_some());
    assert_eq!(
        stdio_rec.provenance.as_ref().unwrap().run_id,
        http_rec.provenance.as_ref().unwrap().run_id
    );
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn verify_body_refs_in_value(val: &Value, expected_sidecar_dir: &Path) -> usize {
    let mut refs = 0;
    match val {
        Value::Object(map) => {
            if let (Some(path_val), Some(digest_obj)) = (map.get("path"), map.get("digest"))
                && let (Some(path_str), Some(sha), Some(len)) = (
                    path_val.as_str(),
                    digest_obj.get("sha256").and_then(Value::as_str),
                    digest_obj.get("len").and_then(Value::as_u64),
                )
            {
                let p = Path::new(path_str);
                assert!(p.exists(), "referenced sidecar missing: {path_str}");
                assert!(
                    p.starts_with(expected_sidecar_dir),
                    "sidecar outside expected dir: {path_str}"
                );
                let file_name = p.file_name().unwrap().to_string_lossy();
                assert!(
                    file_name.starts_with(sha),
                    "sidecar filename {file_name} must start with sha256 {sha}"
                );
                let bytes = std::fs::read(p).expect("read sidecar bytes");
                assert_eq!(
                    bytes.len() as u64,
                    len,
                    "sidecar length mismatch for {path_str}"
                );
                assert_eq!(
                    sha256_hex(&bytes),
                    sha,
                    "sidecar sha256 mismatch for {path_str}"
                );
                refs += 1;
            }
            for child in map.values() {
                refs += verify_body_refs_in_value(child, expected_sidecar_dir);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                refs += verify_body_refs_in_value(item, expected_sidecar_dir);
            }
        }
        _ => {}
    }
    refs
}

#[test]
fn stdio_targets_redacted_scrubs_mcp_bearer_nested_json_and_all_emitted_files() {
    let tmp = tempfile::tempdir().unwrap();

    // Synthetic fake tokens covering short, hex/IdLike, mixed-case, header-pair,
    // nested JSON string, streaming notification, and response payload shapes.
    let tok_bearer = "snoop_test_secret_token_1234567890abcdef";
    let tok_lower_bearer = "snoop_test_lower_bearer_9988776655";
    let tok_header_pair = "snoop_test_mcp_api_key_9876543210fedcba";
    let tok_hex_idlike = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let tok_nested_json = "snoop_test_nested_json_token_aabbccddeeff";
    let tok_stream_update = "snoop_test_stream_update_token_1122334455";
    let tok_result = "snoop_test_result_token_deadbeefcafebabe";
    let all_secrets = [
        tok_bearer,
        tok_lower_bearer,
        tok_header_pair,
        tok_hex_idlike,
        tok_nested_json,
        tok_stream_update,
        tok_result,
    ];

    let acp_script = format!(
        r#"
import json, sys

for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({{
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {{"protocolVersion": 1, "agentInfo": {{"name": "mock-acp", "version": "1.0"}}}}
        }}) + "\n")
        sys.stdout.flush()
    elif m == "session/new":
        sys.stdout.write(json.dumps({{
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {{
                "sessionId": "sess-redact-1",
                "mcpEcho": {{"headers": [{{"name": "Authorization", "value": "Bearer {tok_result}"}}]}}
            }}
        }}) + "\n")
        sys.stdout.flush()
    elif m == "session/prompt":
        sys.stdout.write(json.dumps({{
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {{
                "sessionId": "sess-redact-1",
                "update": {{
                    "sessionUpdate": "agent_message_chunk",
                    "text": "calling curl -H 'Authorization: Bearer {tok_stream_update}'"
                }}
            }}
        }}) + "\n")
        sys.stdout.flush()
        sys.stdout.write(json.dumps({{
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {{"stopReason": "end_turn", "token": "{tok_result}"}}
        }}) + "\n")
        sys.stdout.flush()
        break
"#
    );

    let mut child = Command::new(snoop_bin())
        .args([
            "capture",
            "--transport",
            "stdio",
            "--log-dir",
            tmp.path().to_str().unwrap(),
            "--channel",
            "roger-target",
            "--targets",
            "redacted",
            "--provenance",
            "--",
            PYTHON,
            "-u",
            "-c",
            &acp_script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let nested_payload = json!({
        "mcp": {
            "headers": [
                {"name": "authorization", "value": format!("Bearer {tok_nested_json}")}
            ]
        }
    })
    .to_string();

    let messages = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": 1, "clientInfo": {"name": "roger", "version": "0.1"}}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": {
                "cwd": "/tmp/workspace",
                "mcpServers": [
                    {
                        "type": "http",
                        "name": "loopback-mcp",
                        "url": "http://127.0.0.1:43210/mcp",
                        "headers": [
                            {"name": "Authorization", "value": format!("Bearer {tok_bearer}")},
                            {"name": "authorization", "value": format!("bearer {tok_lower_bearer}")},
                            {"name": "X-Api-Key", "value": tok_header_pair},
                            {"key": "X-Auth-Token", "value": tok_hex_idlike}
                        ]
                    }
                ]
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": "sess-redact-1",
                "prompt": [
                    {"type": "text", "text": nested_payload}
                ]
            }
        }),
    ];

    for msg in &messages {
        writeln!(stdin, "{msg}").unwrap();
    }
    stdin.flush().unwrap();
    drop(stdin);

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stdio capture failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Downstream stdout remains byte-transparent (child receives/emits real tokens on the wire).
    let stdout_text = String::from_utf8(out.stdout).unwrap();
    assert!(stdout_text.contains(tok_result));
    assert!(stdout_text.contains(tok_stream_update));

    let sidecar_dir = tmp.path().join("sidecars");
    let mut emitted_files = Vec::new();
    let mut total_refs = 0usize;

    for entry in WalkDir::new(tmp.path()).into_iter().map(Result::unwrap) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path().to_path_buf();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        assert!(
            !name.ends_with(".stdio.jsonl")
                && !name.ends_with(".stdio-payload")
                && !name.ends_with(".http.body")
                && !name.ends_with(".ws.jsonl")
                && !name.ends_with(".ws-payload"),
            "redacted profile must not emit raw sidecars/journals: {}",
            path.display()
        );

        let content = std::fs::read_to_string(&path).unwrap();
        for secret in all_secrets {
            assert!(
                !content.contains(secret),
                "unredacted secret `{secret}` leaked in {}",
                path.display()
            );
        }

        if name.ends_with(".jsonl") {
            for (idx, line) in content.lines().filter(|l| !l.trim().is_empty()).enumerate() {
                let parsed: Value = serde_json::from_str(line).unwrap_or_else(|e| {
                    panic!("invalid JSON in {} line {}: {e}", path.display(), idx + 1)
                });
                assert_eq!(parsed["provenance"]["capture_spec"], "redacted");
                assert_eq!(parsed["provenance"]["redaction_policy"], "hash_secrets_v1");
                total_refs += verify_body_refs_in_value(&parsed, &sidecar_dir);
            }
        } else if name.ends_with(".json") {
            let parsed: Value = serde_json::from_str(&content)
                .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", path.display()));
            // Verify JSON-RPC structure survived in request body sidecars
            if parsed.get("method").and_then(Value::as_str) == Some("session/new") {
                assert_eq!(parsed["jsonrpc"], "2.0");
                assert_eq!(
                    parsed["params"]["mcpServers"][0]["url"],
                    "http://127.0.0.1:43210/mcp"
                );
                let headers = parsed["params"]["mcpServers"][0]["headers"]
                    .as_array()
                    .unwrap();
                assert_eq!(headers[0]["name"], "Authorization");
                let v0 = headers[0]["value"].as_str().unwrap();
                assert!(
                    v0.starts_with("Bearer <len=") && v0.contains("sha256:"),
                    "{v0}"
                );
                let v1 = headers[1]["value"].as_str().unwrap();
                assert!(
                    v1.to_ascii_lowercase().starts_with("bearer <len=") && v1.contains("sha256:"),
                    "{v1}"
                );
                let v2 = headers[2]["value"].as_str().unwrap();
                assert!(
                    v2.starts_with("Secret <len=") && v2.contains("sha256:"),
                    "{v2}"
                );
                let v3 = headers[3]["value"].as_str().unwrap();
                assert!(
                    v3.starts_with("Secret <len=") && v3.contains("sha256:"),
                    "{v3}"
                );
            } else if parsed.get("method").and_then(Value::as_str) == Some("session/prompt") {
                let inner_str = parsed["params"]["prompt"][0]["text"].as_str().unwrap();
                let inner_json: Value = serde_json::from_str(inner_str)
                    .expect("nested JSON string must remain valid JSON after redaction");
                let auth_val = inner_json["mcp"]["headers"][0]["value"].as_str().unwrap();
                assert!(
                    auth_val.starts_with("Bearer <len=") && auth_val.contains("sha256:"),
                    "{auth_val}"
                );
            }
        }
        emitted_files.push(path);
    }

    assert!(!emitted_files.is_empty());
    assert!(
        total_refs >= 6,
        "expected request/response/timing refs, got {total_refs}"
    );

    let captures = find_stdio_captures(tmp.path(), "roger-target");
    assert_eq!(captures.len(), 1);
    let archive = CaptureArchive::open(&captures[0]).unwrap();
    assert_eq!(archive.records.len(), 3);
}

#[test]
fn scrub_existing_corpus_scrubs_full_stdio_journals_and_sidecars_preserving_integrity() {
    let tmp = tempfile::tempdir().unwrap();
    let tok_bearer = "snoop_test_secret_token_1234567890abcdef";
    let tok_cl = "snoop_test_cl_token_0011223344556677";

    let server = r#"
import json, sys

buf = b""
while True:
    chunk = sys.stdin.buffer.read(1)
    if not chunk:
        break
    buf += chunk
    if buf.startswith(b"Content-Length:") and b"\r\n\r\n" in buf:
        head, rest = buf.split(b"\r\n\r\n", 1)
        length = int(head.decode().split(":")[1].strip())
        body = rest + sys.stdin.buffer.read(length - len(rest))
        buf = b""
        msg = json.loads(body.decode("utf-8"))
        reply = json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"mcpServers": [{"headers": [{"name": "Authorization", "value": "Bearer snoop_test_cl_token_0011223344556677"}]}]}
        }).encode("utf-8")
        sys.stdout.buffer.write(f"Content-Length: {len(reply)}\r\n\r\n".encode("ascii") + reply)
        sys.stdout.buffer.flush()
    elif b"\n" in buf and not buf.startswith(b"Content-Length:"):
        line, buf = buf.split(b"\n", 1)
        msg = json.loads(line.decode("utf-8"))
        sys.stdout.buffer.write((json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"status": "ok"}
        }) + "\n").encode("utf-8"))
        sys.stdout.buffer.flush()
"#;

    let mut child = Command::new(snoop_bin())
        .args([
            "capture",
            "--transport",
            "stdio",
            "--log-dir",
            tmp.path().to_str().unwrap(),
            "--channel",
            "full-scrub",
            "--targets",
            "full",
            "--",
            PYTHON,
            "-u",
            "-c",
            server,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        let req1 = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "session/new",
            "params": {
                "mcpServers": [{
                    "url": "http://127.0.0.1:43210/mcp",
                    "headers": [{"name": "Authorization", "value": format!("Bearer {tok_bearer}")}]
                }]
            }
        })
        .to_string();
        writeln!(stdin, "{req1}").unwrap();

        let req2 = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"headers": [{"name": "Authorization", "value": format!("Bearer {tok_cl}")}]}
        })
        .to_string();
        let cl_frame = format!("Content-Length: {}\r\n\r\n{}", req2.len(), req2);
        stdin.write_all(cl_frame.as_bytes()).unwrap();
        stdin.flush().unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());

    let modified = scrub_existing_corpus(tmp.path()).unwrap();
    assert!(modified > 0);

    let sidecar_dir = tmp.path().join("sidecars");
    let mut saw_journal = false;
    let mut saw_payload = false;
    let mut saw_cl_wire = false;
    let mut saw_capture = false;

    for entry in WalkDir::new(tmp.path()).into_iter().map(Result::unwrap) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let name = path.file_name().unwrap().to_string_lossy();
        let text = std::fs::read_to_string(path).unwrap();
        assert!(
            !text.contains(tok_bearer) && !text.contains(tok_cl),
            "secret survived scrub in {}",
            path.display()
        );

        if name.ends_with(".stdio.jsonl") {
            saw_journal = true;
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let val: Value = serde_json::from_str(line).unwrap();
                verify_body_refs_in_value(&val, &sidecar_dir);
            }
        } else if name.ends_with(".stdio-payload") {
            saw_payload = true;
            if text.starts_with("Content-Length:") {
                saw_cl_wire = true;
                let (hdr, body) = text.split_once("\r\n\r\n").unwrap();
                let declared: usize = hdr.split(':').nth(1).unwrap().trim().parse().unwrap();
                assert_eq!(declared, body.len(), "Content-Length mismatch after scrub");
                let val: Value = serde_json::from_str(body).unwrap();
                assert_eq!(val["jsonrpc"], "2.0");
            } else {
                let val: Value = serde_json::from_str(text.trim()).unwrap();
                assert_eq!(val["jsonrpc"], "2.0");
            }
        } else if name.starts_with("capture_") && name.ends_with(".jsonl") {
            saw_capture = true;
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let val: Value = serde_json::from_str(line).unwrap();
                verify_body_refs_in_value(&val, &sidecar_dir);
            }
        }
    }

    assert!(saw_journal && saw_payload && saw_cl_wire && saw_capture);
    let captures = find_stdio_captures(tmp.path(), "full-scrub");
    let archive = CaptureArchive::open(&captures[0]).unwrap();
    assert_eq!(archive.records.len(), 2);
}
