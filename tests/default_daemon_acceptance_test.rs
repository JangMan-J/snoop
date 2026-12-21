//! The *default* daemon profile preserves raw evidence.
//!
//! Runs the real `snoop daemon` executable with no capture override
//! (`SNOOP_TARGETS`, `--targets`, and `LOG_DIR` removed; `HOME` isolated so the
//! global daemon state file is never touched), sends known bytes through the
//! plain `/http://host/path` proxy form to a scripted local upstream, then
//! exports with the same executable and imports the bundle with the reference
//! importer after the capture directory has been moved away.
//!
//! Set `SNOOP_ACCEPTANCE_BIN` to test another executable (for example the
//! installed release binary) and `SNOOP_ACCEPTANCE_OUT` to retain the daemon
//! logs, capture directories, bundles, and a `receipt.json`.

#[path = "support/contract_import.rs"]
mod contract_import;

use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SCHEMA: &str = include_str!("fixtures/contract-v3/schema.sql");

const REQ_JSON: &[u8] = b"{ \"model\" : \"acc-a\",\n  \"model\":\"acc-b\", \"stream\" : false }";
const RESP_JSON: &[u8] = b"{\"id\" : \"r1\",\n \"model\":\"up-1\", \"model\":\"up-2\"}";
const REQ_BINARY: &[u8] = &[0xff, 0x00, 0xfe, b'\r', b'\n', 0x80, b'{'];
const RESP_BINARY: &[u8] = &[0x00, 0xc3, 0x28, 0xff, b'\n', 0x7f];
const SSE_CHUNKS: &[&[u8]] = &[
    b"event: a\ndata: {\"type\":\"x\"}\n\n",
    b"data: {\"type\":\"y\"}\n\n",
    b"data: [DONE]\n\n",
];
const INTERRUPT_PREFIX: &[u8] = b"{\"partial\":tr";

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

// ── scripted upstream ─────────────────────────────────────────────

#[derive(Clone, Debug)]
struct Observed {
    head: String,
    /// Exact head bytes the upstream received, through CRLFCRLF.
    raw_head: Vec<u8>,
    body: Vec<u8>,
}

type Seen = Arc<Mutex<HashMap<String, Observed>>>;

async fn read_head(sock: &mut TcpStream) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        match sock.read_u8().await {
            Ok(b) => bytes.push(b),
            Err(_) => return None,
        }
    }
    Some(bytes)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

async fn read_body(sock: &mut TcpStream, head: &str) -> Vec<u8> {
    if let Some(len) = header(head, "content-length") {
        let mut body = vec![0; len.parse().unwrap()];
        sock.read_exact(&mut body).await.unwrap();
        return body;
    }
    if header(head, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        let mut body = Vec::new();
        loop {
            let mut line = Vec::new();
            while !line.ends_with(b"\r\n") {
                line.push(sock.read_u8().await.unwrap());
            }
            let size = usize::from_str_radix(
                std::str::from_utf8(&line[..line.len() - 2])
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap(),
                16,
            )
            .unwrap();
            let mut chunk = vec![0; size + 2];
            sock.read_exact(&mut chunk).await.unwrap();
            if size == 0 {
                return body;
            }
            body.extend_from_slice(&chunk[..size]);
        }
    }
    Vec::new()
}

fn ws_frame(fin: bool, opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mut bytes = vec![if fin { 0x80 } else { 0 } | opcode];
    let bit = if masked { 0x80 } else { 0 };
    assert!(payload.len() < 126);
    bytes.push(bit | payload.len() as u8);
    if masked {
        bytes.extend_from_slice(&[0; 4]);
    }
    bytes.extend_from_slice(payload);
    bytes
}

async fn spawn_upstream(seen: Seen) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let Some(head) = read_head(&mut sock).await else {
                    return;
                };
                let raw_head = head.clone();
                let head = String::from_utf8_lossy(&head).to_string();
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                let body = read_body(&mut sock, &head).await;
                seen.lock().unwrap().insert(
                    path.clone(),
                    Observed {
                        head,
                        raw_head,
                        body,
                    },
                );
                serve(&mut sock, &path).await;
            });
        }
    });
    port
}

fn fixed(content_type: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
}

async fn chunked_sse(sock: &mut TcpStream, chunks: &[&[u8]], gap: Duration) {
    sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
    for chunk in chunks {
        let framed = [
            format!("{:x}\r\n", chunk.len()).as_bytes(),
            chunk,
            b"\r\n".as_slice(),
        ]
        .concat();
        if sock.write_all(&framed).await.is_err() {
            return;
        }
        tokio::time::sleep(gap).await;
    }
    let _ = sock.write_all(b"0\r\n\r\n").await;
}

async fn serve(sock: &mut TcpStream, path: &str) {
    match path {
        "/json" => {
            // A non-UTF-8 header value: kept in the raw artifact, omitted from
            // the safe projection, dropped by the relay (recorded).
            let mut wire = fixed("application/json", "", RESP_JSON);
            let at = wire.windows(2).position(|w| w == b"\r\n").unwrap() + 2;
            wire.splice(at..at, b"X-Acc-Bin: \xff\xfeok\r\n".iter().copied());
            sock.write_all(&wire).await.unwrap()
        }
        "/gzip" => sock
            .write_all(&fixed(
                "application/json",
                "Content-Encoding: gzip\r\n",
                &gzip(RESP_JSON),
            ))
            .await
            .unwrap(),
        "/binary" => sock
            .write_all(&fixed("application/octet-stream", "", RESP_BINARY))
            .await
            .unwrap(),
        "/sse" => chunked_sse(sock, SSE_CHUNKS, Duration::from_millis(20)).await,
        "/gzip-sse" => {
            let body = gzip(&SSE_CHUNKS.concat());
            let (a, b) = body.split_at(body.len() / 2);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            for part in [a, b] {
                let framed = [format!("{:x}\r\n", part.len()).as_bytes(), part, b"\r\n"].concat();
                sock.write_all(&framed).await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            sock.write_all(b"0\r\n\r\n").await.unwrap();
        }
        "/slow-sse" => {
            let many: Vec<&[u8]> = std::iter::repeat_n(SSE_CHUNKS[1], 20)
                .chain([SSE_CHUNKS[2]])
                .collect();
            chunked_sse(sock, &many, Duration::from_millis(50)).await;
        }
        "/interrupt" => {
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n").await.unwrap();
            sock.write_all(INTERRUPT_PREFIX).await.unwrap();
            sock.flush().await.unwrap();
            // Drop without the declared remainder.
        }
        "/ws" | "/ws-drop" => ws_echo(sock).await,
        _ => {}
    }
    let _ = sock.shutdown().await;
}

async fn ws_echo(sock: &mut TcpStream) {
    sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").await.unwrap();
    let mut assembler = snoop::websocket::MessageAssembler::default();
    let mut buf = [0; 4096];
    loop {
        let n = match sock.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        for message in assembler.push(&buf[..n]) {
            use snoop::websocket::Message;
            let (opcode, payload) = match message {
                Message::Text(p) => (1, p),
                Message::Binary(p) => (2, p),
                Message::Close(p) => (8, p),
                Message::Ping(p) => (9, p),
                Message::Pong(p) => (10, p),
            };
            if sock
                .write_all(&ws_frame(true, opcode, &payload, false))
                .await
                .is_err()
            {
                return;
            }
            if opcode == 8 {
                return;
            }
        }
    }
}

// ── daemon ────────────────────────────────────────────────────────

struct Daemon {
    child: Child,
    port: u16,
    log_dir: PathBuf,
    root: PathBuf,
}

fn binary() -> PathBuf {
    std::env::var_os("SNOOP_ACCEPTANCE_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_snoop")))
}

#[path = "support/port.rs"]
mod port;

impl Daemon {
    /// `prepare` runs on the empty log directory before the daemon starts.
    async fn start(root: &Path, prepare: impl FnOnce(&Path)) -> Self {
        Self::start_with(root, prepare, None).await
    }

    /// `targets` is an explicit `--targets` profile; `None` is the default.
    async fn start_with(root: &Path, prepare: impl FnOnce(&Path), targets: Option<&str>) -> Self {
        let log_dir = root.join("capture");
        let home = root.join("home");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        prepare(&log_dir);
        let (port, _reservation) = port::reserve();
        let log = std::fs::File::create(root.join("daemon.log")).unwrap();
        let mut command = Command::new(binary());
        command
            .args(["daemon", "--port", &port.to_string(), "--log-dir"])
            .arg(&log_dir)
            .args(targets.map(|t| vec!["--targets", t]).unwrap_or_default())
            .env("HOME", &home)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        // No capture override and no environment proxy for the daemon's own
        // upstream client.
        for var in [
            "SNOOP_WATCH_FILE",
            "SNOOP_TARGETS",
            "LOG_DIR",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ] {
            command.env_remove(var);
        }
        let child = command.spawn().unwrap();
        let daemon = Self {
            child,
            port,
            log_dir,
            root: root.to_path_buf(),
        };
        for _ in 0..200 {
            if daemon
                .try_health()
                .await
                .is_some_and(|h| h["pid"] == daemon.child.id())
            {
                return daemon;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("daemon on {port} never became healthy");
    }

    async fn try_health(&self) -> Option<Value> {
        let mut sock = TcpStream::connect(("127.0.0.1", self.port)).await.ok()?;
        sock.write_all(
            b"GET /__snoop/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .ok()?;
        let mut response = Vec::new();
        sock.read_to_end(&mut response).await.ok()?;
        let split = response.windows(4).position(|w| w == b"\r\n\r\n")?;
        serde_json::from_slice(&response[split + 4..]).ok()
    }

    async fn health(&self) -> Value {
        self.try_health().await.expect("health")
    }

    /// Wait until `records_written` reaches `at_least` and stops moving.
    async fn settle(&self, at_least: u64) -> Value {
        let mut last = u64::MAX;
        let mut stable = 0;
        for _ in 0..200 {
            let health = self.health().await;
            let written = health["records_written"].as_u64().unwrap();
            if written >= at_least && written == last {
                stable += 1;
                if stable >= 3 {
                    return health;
                }
            } else {
                stable = 0;
            }
            last = written;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("records_written never settled at >= {at_least} (last {last})");
    }

    fn stop(mut self) {
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        for _ in 0..200 {
            if self.child.try_wait().unwrap().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        panic!("daemon ignored SIGTERM");
    }
}

// ── client ────────────────────────────────────────────────────────

fn dechunk(mut bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let line_end = bytes.windows(2).position(|w| w == b"\r\n").unwrap();
        let size =
            usize::from_str_radix(std::str::from_utf8(&bytes[..line_end]).unwrap().trim(), 16)
                .unwrap();
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&bytes[line_end + 2..line_end + 2 + size]);
        bytes = &bytes[line_end + 2 + size + 2..];
    }
}

/// Exact bytes of one proxied exchange as the client saw them.
struct Sent {
    /// Request head the client wrote, through the terminating CRLFCRLF.
    request_head: Vec<u8>,
    /// Response head the client read, through the terminating CRLFCRLF.
    response_head: Vec<u8>,
}

/// Sends one request through the proxy; returns (response head, entity).
async fn send(
    port: u16,
    upstream: u16,
    path: &str,
    probe: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (String, Vec<u8>) {
    let (head, entity, _) = send_full(port, upstream, path, probe, headers, body).await;
    (head, entity)
}

async fn send_full(
    port: u16,
    upstream: u16,
    path: &str,
    probe: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (String, Vec<u8>, Sent) {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut head = format!(
        "POST /http://127.0.0.1:{upstream}{path} HTTP/1.1\r\nHost: 127.0.0.1:{upstream}\r\nContent-Length: {}\r\nConnection: close\r\nX-Snoop-Channel: acceptance\r\nX-Snoop-Probe-Id: {probe}\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let head_bytes_sent = head.clone().into_bytes();
    sock.write_all(head.as_bytes()).await.unwrap();
    sock.write_all(body).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), sock.read_to_end(&mut response)).await;
    let split = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response head");
    let sent = Sent {
        request_head: head_bytes_sent.clone(),
        response_head: response[..split + 4].to_vec(),
    };
    let head = String::from_utf8_lossy(&response[..split]).to_string();
    let raw = &response[split + 4..];
    let entity = if header(&head, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        dechunk(raw)
    } else {
        raw.to_vec()
    };
    (head, entity, sent)
}

/// Client reads the first SSE bytes and then drops the connection.
async fn send_and_abandon(port: u16, upstream: u16, probe: &str) {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!(
        "POST /http://127.0.0.1:{upstream}/slow-sse HTTP/1.1\r\nHost: 127.0.0.1:{upstream}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Snoop-Channel: acceptance\r\nX-Snoop-Probe-Id: {probe}\r\n\r\n",
        REQ_JSON.len()
    );
    sock.write_all(head.as_bytes()).await.unwrap();
    sock.write_all(REQ_JSON).await.unwrap();
    let mut buf = [0; 256];
    let _ = sock.read(&mut buf).await.unwrap();
    drop(sock);
}

async fn ws_connect(port: u16, upstream: u16, path: &str, probe: &str) -> TcpStream {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    sock.write_all(format!("GET /http://127.0.0.1:{upstream}{path} HTTP/1.1\r\nHost: 127.0.0.1:{upstream}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Snoop-Channel: acceptance\r\nX-Snoop-Probe-Id: {probe}\r\n\r\n").as_bytes()).await.unwrap();
    let head = tokio::time::timeout(Duration::from_secs(5), read_head(&mut sock))
        .await
        .unwrap()
        .unwrap();
    assert!(head.starts_with(b"HTTP/1.1 101"));
    sock
}

/// Complete messages sent by the client in the full WS session.
const WS_MESSAGES: &[(u8, &[u8])] = &[
    (1, b"{\"type\":\"hello\"}"),
    (2, &[0xff, 0x00, 0xfe, 0x0d, 0x0a]),
    (9, b"ping-bytes"),
    (10, b"pong-bytes"),
    (8, &[0x03, 0xe8]),
];

async fn ws_full_session(port: u16, upstream: u16) {
    let mut sock = ws_connect(port, upstream, "/ws", "acc-ws").await;
    for (opcode, payload) in WS_MESSAGES {
        sock.write_all(&ws_frame(true, *opcode, payload, true))
            .await
            .unwrap();
        let expected = ws_frame(true, *opcode, payload, false);
        let mut echoed = vec![0; expected.len()];
        tokio::time::timeout(Duration::from_secs(5), sock.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, expected, "relay changed a WS frame");
    }
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), sock.read_to_end(&mut rest)).await;
}

async fn ws_dropped_session(port: u16, upstream: u16) {
    let mut sock = ws_connect(port, upstream, "/ws-drop", "acc-ws-drop").await;
    sock.write_all(&ws_frame(true, 1, b"first", true))
        .await
        .unwrap();
    let mut echoed = vec![0; ws_frame(true, 1, b"first", false).len()];
    sock.read_exact(&mut echoed).await.unwrap();
    // A fragment without FIN, then the client vanishes.
    sock.write_all(&ws_frame(false, 1, b"par", true))
        .await
        .unwrap();
    sock.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(sock);
}

// ── capture, export, import ───────────────────────────────────────

fn capture_file(log_dir: &Path) -> PathBuf {
    let files: Vec<PathBuf> = walkdir::WalkDir::new(log_dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name().to_string_lossy();
            // An explicit channel outranks peer-process identity, which would
            // otherwise attribute this test's sockets to its parent harness.
            e.path().parent().is_some_and(|p| p.ends_with("acceptance"))
                && name.starts_with("capture_")
                && name.ends_with(".jsonl")
        })
        .map(|e| e.path().to_path_buf())
        .collect();
    assert_eq!(
        files.len(),
        1,
        "one acceptance-channel capture file: {files:?}"
    );
    files[0].clone()
}

fn records(capture: &Path) -> Vec<Value> {
    std::fs::read_to_string(capture)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn by_probe<'a>(records: &'a [Value], probe: &str) -> &'a Value {
    records
        .iter()
        .find(|r| r["probe_id"] == probe && r["request"]["method"] != "WS")
        .unwrap_or_else(|| panic!("no record for probe {probe}"))
}

fn sidecar(reference: &Value) -> Vec<u8> {
    std::fs::read(reference["path"].as_str().expect("sidecar path")).unwrap()
}

struct Bundle {
    rows: Vec<Value>,
    root: PathBuf,
    artifacts: HashMap<String, PathBuf>,
    export_stderr: String,
}

impl Bundle {
    fn bytes(&self, id: &Value) -> Vec<u8> {
        let id = id.as_str().expect("artifact id");
        let bytes = std::fs::read(&self.artifacts[id]).unwrap();
        assert_eq!(sha256(&bytes), id, "artifact digest");
        bytes
    }
    fn exchange(&self, probe: &str) -> &Value {
        self.rows
            .iter()
            .find(|r| r["kind"] == "exchange" && r["probe_id"] == probe && r["method"] != "WS")
            .unwrap_or_else(|| panic!("no exported exchange for {probe}"))
    }
    fn of_kind<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
        self.rows.iter().filter(move |r| r["kind"] == kind)
    }
    fn timing(&self, exchange: &Value, side: &str) -> &Value {
        self.rows
            .iter()
            .find(|r| {
                r["kind"] == "exchange_timing"
                    && r["exchange_id"] == exchange["exchange_id"]
                    && r["side"] == side
            })
            .unwrap()
    }
    fn boundary(&self, exchange: &Value, name: &str) -> &Value {
        self.rows
            .iter()
            .find(|r| {
                r["kind"] == "exchange_boundary"
                    && r["exchange_id"] == exchange["exchange_id"]
                    && r["boundary"] == name
            })
            .unwrap()
    }
    /// Every exchange: native microsecond duration from the v3 recorder.
    fn assert_v3_durations(&self) {
        for exchange in self.of_kind("exchange") {
            assert_eq!(exchange["duration_resolution"], "microsecond", "{exchange}");
            assert_ne!(exchange["duration_basis"], "unknown", "{exchange}");
        }
    }
}

/// Header names in a raw HTTP head, lowercased, in order.
fn head_names(head: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(head)
        .lines()
        .skip(1)
        .filter_map(|l| {
            l.split_once(':')
                .map(|(n, _)| n.trim().to_ascii_lowercase())
        })
        .collect()
}

/// Export with the daemon's executable, move the capture directory away,
/// then verify and import the bundle alone.
fn export_detached(daemon_root: &Path, log_dir: &Path, capture: &Path) -> Bundle {
    let bundle = daemon_root.join("bundle");
    std::fs::create_dir_all(&bundle).unwrap();
    let out = bundle.join("export.ndjson");
    // The daemon path is real, but a local fixture produced the upstream
    // bytes, so these rows must never enter live-observation queries.
    let output = Command::new(binary())
        .args([
            "db",
            "export-contract",
            "--evidence-class",
            "mock-serialization",
            "--capture",
        ])
        .arg(capture)
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    let export_stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(output.status.success(), "export failed: {export_stderr}");
    std::fs::rename(log_dir, daemon_root.join("capture.moved-before-import")).unwrap();
    let rows: Vec<Value> = std::fs::read_to_string(&out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let artifacts = rows
        .iter()
        .filter(|r| r["kind"] == "artifact")
        .map(|r| {
            (
                r["artifact_id"].as_str().unwrap().to_string(),
                bundle.join(r["path"].as_str().unwrap()),
            )
        })
        .collect();
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    contract_import::import(&mut db, &bundle, &rows).expect("reference import of detached bundle");
    Bundle {
        rows,
        root: bundle,
        artifacts,
        export_stderr,
    }
}

fn journal(record: &Value) -> Vec<Value> {
    let path = record["ws"]["journal_path"]
        .as_str()
        .expect("handshake names its journal");
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn out_root() -> (PathBuf, Option<tempfile::TempDir>) {
    match std::env::var_os("SNOOP_ACCEPTANCE_OUT") {
        Some(dir) => {
            let dir = PathBuf::from(dir);
            assert!(
                !dir.exists() || std::fs::read_dir(&dir).unwrap().next().is_none(),
                "SNOOP_ACCEPTANCE_OUT must be empty or absent"
            );
            std::fs::create_dir_all(&dir).unwrap();
            (dir, None)
        }
        None => {
            let temp = tempfile::tempdir().unwrap();
            (temp.path().to_path_buf(), Some(temp))
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_daemon_preserves_raw_evidence_end_to_end() {
    let (out, _temp) = out_root();
    let mut receipt = json!({
        "binary": binary(),
        "binary_sha256": sha256(&std::fs::read(binary()).unwrap()),
    });

    // ── Daemon A: normal operation ──
    let seen: Seen = Arc::default();
    let upstream = spawn_upstream(Arc::clone(&seen)).await;
    let a = Daemon::start(&out.join("daemon-a"), |_| {}).await;
    let health = a.health().await;
    assert_eq!(health["capture_spec"], "full");
    assert_eq!(health["capture_facets"]["http_raw"], true);
    assert_eq!(health["capture_facets"]["ws_raw"], true);
    assert_eq!(health["evidence_limits"], json!([]));
    assert_eq!(health["capture_write_errors"], 0);
    receipt["daemon_a_health_at_start"] = health;

    let zstd_request = zstd::encode_all(REQ_JSON, 0).unwrap();
    let json_ct = ("Content-Type", "application/json");
    /// (upstream path, probe id, request headers, request entity)
    type Case<'a> = (&'a str, &'a str, Vec<(&'a str, &'a str)>, Vec<u8>);
    let cases: Vec<Case> = vec![
        (
            "/json",
            "acc-json",
            vec![
                json_ct,
                ("Authorization", "Bearer acc-fixture-secret"),
                ("X-Acc-Repeat", "one"),
                ("X-Acc-Repeat", "two"),
            ],
            REQ_JSON.to_vec(),
        ),
        (
            "/gzip",
            "acc-encoded",
            vec![json_ct, ("Content-Encoding", "zstd")],
            zstd_request.clone(),
        ),
        (
            "/binary",
            "acc-binary",
            vec![("Content-Type", "application/octet-stream")],
            REQ_BINARY.to_vec(),
        ),
        ("/sse", "acc-sse", vec![json_ct], REQ_JSON.to_vec()),
        (
            "/gzip-sse",
            "acc-gzip-sse",
            vec![json_ct],
            REQ_JSON.to_vec(),
        ),
        (
            "/interrupt",
            "acc-interrupt",
            vec![json_ct],
            REQ_JSON.to_vec(),
        ),
    ];
    let mut client_seen = HashMap::new();
    let mut client_heads: HashMap<&str, Sent> = HashMap::new();
    for (path, probe, headers, body) in &cases {
        let (head, entity, sent) = send_full(a.port, upstream, path, probe, headers, body).await;
        client_seen.insert(*probe, (head, entity));
        client_heads.insert(*probe, sent);
    }
    send_and_abandon(a.port, upstream, "acc-abandon").await;
    ws_full_session(a.port, upstream).await;
    ws_dropped_session(a.port, upstream).await;
    // 6 HTTP + abandoned SSE + WS handshake/2 turns + dropped handshake/turn.
    let health = a.settle(12).await;
    assert_eq!(health["capture_write_errors"], 0);
    receipt["daemon_a_health_before_stop"] = health;
    let capture = capture_file(&a.log_dir);
    let log_dir = a.log_dir.clone();
    let root_a = a.root.clone();
    a.stop();

    let recs = records(&capture);
    let upstream_seen = seen.lock().unwrap().clone();
    let mut checks = Vec::new();

    // Request and response entities: client ↔ capture ↔ upstream, both ways.
    let upstream_sent: HashMap<&str, Vec<u8>> = HashMap::from([
        ("acc-json", RESP_JSON.to_vec()),
        ("acc-encoded", gzip(RESP_JSON)),
        ("acc-binary", RESP_BINARY.to_vec()),
        ("acc-sse", SSE_CHUNKS.concat()),
        ("acc-gzip-sse", gzip(&SSE_CHUNKS.concat())),
    ]);
    for (path, probe, _, sent) in &cases {
        let record = by_probe(&recs, probe);
        let raw_request = sidecar(&record["request"]["http_raw_body_ref"]);
        assert_eq!(
            record["request"]["http_raw_evidence"], "complete",
            "{probe}"
        );
        assert_eq!(
            &raw_request, sent,
            "{probe}: retained request != client bytes"
        );
        assert_eq!(
            &upstream_seen[*path].body, sent,
            "{probe}: upstream received different request bytes"
        );
        if let Some(expected) = upstream_sent.get(probe) {
            assert_eq!(
                record["response"]["http_raw_evidence"], "complete",
                "{probe}"
            );
            let raw_response = sidecar(&record["response"]["http_raw_body_ref"]);
            assert_eq!(
                &raw_response, expected,
                "{probe}: retained response != upstream bytes"
            );
            assert_eq!(
                &client_seen[probe].1, expected,
                "{probe}: client received different response bytes"
            );
        }
        checks.push(format!(
            "{probe}: request {} bytes identical client/capture/upstream",
            sent.len()
        ));
    }
    // Interrupted upstream entity: retained prefix, never complete.
    let interrupted = by_probe(&recs, "acc-interrupt");
    assert_eq!(interrupted["response"]["http_raw_evidence"], "interrupted");
    assert_eq!(
        sidecar(&interrupted["response"]["http_raw_body_ref"]),
        INTERRUPT_PREFIX
    );
    // Client abandoned the stream mid-way.
    let abandoned = by_probe(&recs, "acc-abandon");
    let abandoned_flags: Vec<&str> = abandoned["transport_flags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    receipt["abandoned_stream"] = json!({
        "response_http_raw_evidence": abandoned["response"]["http_raw_evidence"],
        "transport_flags": abandoned_flags,
    });

    // WS journal: every client message and its echo, exact bytes and opcode.
    let handshake = by_probe(&recs, "acc-ws");
    let entries = journal(handshake);
    let messages: Vec<&Value> = entries
        .iter()
        .filter(|e| e["schema_version"] == "snoop.ws-message.v1")
        .collect();
    assert_eq!(messages.len(), 2 * WS_MESSAGES.len());
    for (index, (opcode, payload)) in WS_MESSAGES.iter().enumerate() {
        for (offset, direction) in [(0, "client"), (1, "server")] {
            let entry = messages[2 * index + offset];
            assert_eq!(entry["direction"], direction);
            assert_eq!(entry["opcode"], *opcode);
            assert_eq!(sidecar(&entry["payload"]), *payload);
        }
    }
    let end = entries.last().unwrap();
    assert_eq!(end["schema_version"], "snoop.ws-session-end.v1");
    assert_eq!(end["reason"], "close-handshake");
    let dropped = journal(by_probe(&recs, "acc-ws-drop"));
    let incomplete: Vec<&Value> = dropped
        .iter()
        .filter(|e| e["schema_version"] == "snoop.ws-incomplete.v1")
        .collect();
    assert_eq!(incomplete.len(), 1, "unfinished fragment is recorded");
    let dropped_end = dropped.last().unwrap();
    assert_eq!(dropped_end["schema_version"], "snoop.ws-session-end.v1");
    assert_ne!(dropped_end["reason"], "close-handshake");
    receipt["ws_dropped_end_reason"] = dropped_end["reason"].clone();

    // Export with the same executable; import with the capture dir gone.
    let bundle = export_detached(&root_a, &log_dir, &capture);
    assert!(!log_dir.exists());
    for (_, probe, _, sent) in &cases {
        let exchange = bundle.exchange(probe);
        assert_eq!(
            &bundle.bytes(&exchange["request_artifact_id"]),
            sent,
            "{probe}"
        );
        if let Some(expected) = upstream_sent.get(probe) {
            assert_eq!(exchange["response_evidence"], "complete", "{probe}");
            assert_eq!(
                &bundle.bytes(&exchange["response_artifact_id"]),
                expected,
                "{probe}"
            );
        }
    }
    let encoded = bundle.exchange("acc-encoded");
    assert_eq!(encoded["request_decoding"]["content_encoding"], "zstd");
    assert_eq!(encoded["request_decoding"]["state"], "decoded");
    assert_eq!(
        bundle.bytes(&encoded["request_decoding"]["artifact_id"]),
        REQ_JSON
    );
    assert_eq!(encoded["response_decoding"]["content_encoding"], "gzip");
    assert_eq!(
        bundle.bytes(&encoded["response_decoding"]["artifact_id"]),
        RESP_JSON
    );
    assert_eq!(encoded["request_interpretation"], "json");
    assert_eq!(encoded["response_interpretation"], "json");
    let binary_exchange = bundle.exchange("acc-binary");
    assert_eq!(binary_exchange["request_interpretation"], "unsupported");
    assert_eq!(binary_exchange["response_interpretation"], "unsupported");
    assert_eq!(bundle.exchange("acc-sse")["transport"], "sse");
    assert_eq!(
        bundle.exchange("acc-sse")["response_interpretation"],
        "stream"
    );
    let exported_interrupt = bundle.exchange("acc-interrupt");
    assert_eq!(exported_interrupt["response_evidence"], "interrupted");
    assert_eq!(
        bundle.bytes(&exported_interrupt["response_artifact_id"]),
        INTERRUPT_PREFIX
    );
    let exported_abandon = bundle.exchange("acc-abandon");
    assert_ne!(
        exported_abandon["terminal"]["transport_outcome"],
        "clean-eof"
    );
    receipt["abandoned_stream"]["export_response_evidence"] =
        exported_abandon["response_evidence"].clone();
    receipt["abandoned_stream"]["export_transport_outcome"] =
        exported_abandon["terminal"]["transport_outcome"].clone();

    let ws_exchange = bundle.exchange("acc-ws");
    assert!(ws_exchange["ws_journal_artifact_id"].is_string());
    assert_eq!(ws_exchange["ws_end"]["reason"], "close-handshake");
    let ws_rows: Vec<&Value> = bundle
        .of_kind("ws_message")
        .filter(|r| r["exchange_id"] == ws_exchange["exchange_id"])
        .collect();
    assert_eq!(ws_rows.len(), 2 * WS_MESSAGES.len());
    for (index, (opcode, payload)) in WS_MESSAGES.iter().enumerate() {
        for offset in [0, 1] {
            let row = ws_rows[2 * index + offset];
            assert_eq!(row["opcode"], *opcode);
            assert_eq!(row["completeness"], "complete");
            assert_eq!(bundle.bytes(&row["raw_artifact_id"]), *payload);
        }
    }
    let drop_exchange = bundle.exchange("acc-ws-drop");
    assert_ne!(drop_exchange["ws_end"]["reason"], "close-handshake");
    let truncated: Vec<&Value> = bundle
        .of_kind("ws_message")
        .filter(|r| {
            r["exchange_id"] == drop_exchange["exchange_id"] && r["completeness"] == "truncated"
        })
        .collect();
    assert_eq!(truncated.len(), 1);
    assert_eq!(bundle.bytes(&truncated[0]["raw_artifact_id"]), b"par");
    // ── v3 timing and boundary evidence on the genuine daemon bundle ──
    bundle.assert_v3_durations();
    let mut v3 = Vec::new();
    for (path, probe, _, _) in &cases {
        let exchange = bundle.exchange(probe);
        let sent = &client_heads[probe];
        let received = bundle.boundary(exchange, "received-request");
        assert_eq!(received["state"], "observed", "{probe}");
        assert_eq!(received["order"], "wire-order");
        assert_eq!(
            bundle.bytes(&received["head_artifact_id"]),
            sent.request_head,
            "{probe}: received-request head != bytes the client sent"
        );
        let relayed = bundle.boundary(exchange, "relayed-response");
        assert_eq!(relayed["state"], "observed", "{probe}");
        assert_eq!(relayed["transformations_state"], "complete");
        assert_eq!(
            bundle.bytes(&relayed["head_artifact_id"]),
            sent.response_head,
            "{probe}: relayed-response head != bytes the client received"
        );
        let upstream_row = bundle.boundary(exchange, "upstream-response");
        assert_eq!(upstream_row["state"], "observed", "{probe}");
        assert_eq!(upstream_row["order"], "library-map-order");
        assert_eq!(upstream_row["http_version"], "HTTP/1.1");
        // The forwarded head is observed at the upstream socket and
        // is byte-equal to what the controlled upstream received.
        let forwarded = bundle.boundary(exchange, "forwarded-request");
        assert_eq!(forwarded["state"], "observed", "{probe}");
        assert_eq!(forwarded["observation_point"], "upstream-socket-head");
        assert_eq!(forwarded["order"], "wire-order");
        assert_eq!(forwarded["transformations_state"], "complete");
        assert_eq!(
            bundle.bytes(&forwarded["head_artifact_id"]),
            upstream_seen[*path].raw_head,
            "{probe}: forwarded head != bytes the upstream received"
        );
        let codes: Vec<(String, String)> = forwarded["transformations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t["code"].as_str().unwrap().to_string(),
                    t["header_name"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        let on_wire = head_names(&upstream_seen[*path].raw_head);
        let library_added: Vec<&str> = codes
            .iter()
            .filter(|(c, _)| c == "library-added")
            .map(|(_, n)| n.as_str())
            .collect();
        // Library additions are observed on the wire, never inferred.
        assert!(!library_added.is_empty(), "{probe}: {codes:?}");
        for name in &library_added {
            assert!(
                on_wire.iter().any(|n| n == name),
                "{probe}: {name} not on wire"
            );
        }
        assert!(
            codes.contains(&("removed-proxy-control".into(), "x-snoop-probe-id".into())),
            "{probe}: {codes:?}"
        );
        let timing = bundle.timing(exchange, "response");
        assert_eq!(bundle.timing(exchange, "request")["state"], "not-recorded");
        let expected_state = if *probe == "acc-interrupt" {
            "interrupted"
        } else {
            "complete"
        };
        assert_eq!(timing["state"], expected_state, "{probe}");
        let streamed = matches!(*probe, "acc-sse" | "acc-gzip-sse");
        assert_eq!(
            timing["empty_reads"],
            if streamed { "dropped" } else { "recorded" },
            "{probe}"
        );
        let entity = bundle.bytes(&exchange["response_artifact_id"]);
        assert_eq!(timing["bytes_total"], entity.len(), "{probe}: rule G");
        match *probe {
            "acc-sse" => {
                assert_eq!(timing["event_mapping"], "identity");
                assert!(
                    bundle
                        .of_kind("stream_event")
                        .filter(|e| e["exchange_id"] == exchange["exchange_id"])
                        .all(|e| e["arrival_read_index"].is_u64())
                );
            }
            "acc-gzip-sse" => {
                assert_eq!(timing["event_mapping"], "unavailable");
                assert_eq!(timing["event_mapping_reason"], "content-encoded");
                assert!(
                    bundle
                        .of_kind("stream_event")
                        .filter(|e| e["exchange_id"] == exchange["exchange_id"])
                        .all(|e| e["arrival_read_index"].is_null())
                );
            }
            _ => assert!(timing["event_mapping"].is_null(), "{probe}"),
        }
        v3.push(json!({
            "probe": probe,
            "timing": {"state": timing["state"], "reads": timing["reads"], "bytes_total": timing["bytes_total"], "empty_reads": timing["empty_reads"], "event_mapping": timing["event_mapping"]},
            "forwarded_state": forwarded["state"],
            "forwarded_head_sha256": forwarded["head_artifact_id"],
            "library_added": library_added,
            "received_head_sha256": received["head_artifact_id"],
            "relayed_head_sha256": relayed["head_artifact_id"],
        }));
    }
    // Omission coverage on genuine evidence: a credential, a repeated
    // header, and a non-UTF-8 upstream value.
    let json_exchange = bundle.exchange("acc-json");
    for name in ["received-request", "forwarded-request"] {
        let row = bundle.boundary(json_exchange, name);
        let headers = row["headers"].as_array().unwrap();
        let auth = headers
            .iter()
            .position(|p| p[0] == "authorization")
            .unwrap_or_else(|| panic!("{name}: authorization slot"));
        assert!(
            headers[auth][1].is_null(),
            "{name}: credential value leaked"
        );
        assert!(
            row["omissions"].as_array().unwrap().contains(
                &json!({"pointer": format!("/headers/{auth}/1"), "reason": "unsafe-value"})
            )
        );
        assert_eq!(
            headers.iter().filter(|p| p[0] == "x-acc-repeat").count(),
            2,
            "{name}: repeated header preserved"
        );
    }
    let upstream_json = bundle.boundary(json_exchange, "upstream-response");
    let up_headers = upstream_json["headers"].as_array().unwrap();
    let bin = up_headers.iter().position(|p| p[0] == "x-acc-bin").unwrap();
    assert!(up_headers[bin][1].is_null());
    assert!(
        upstream_json["omissions"]
            .as_array()
            .unwrap()
            .contains(&json!({"pointer": format!("/headers/{bin}/1"), "reason": "non-utf8-value"}))
    );
    assert!(
        bundle.boundary(json_exchange, "relayed-response")["transformations"]
            .as_array()
            .unwrap()
            .contains(&json!({"code": "non-utf8-value-dropped", "header_name": "x-acc-bin"}))
    );
    let ws_exchange = bundle.exchange("acc-ws");
    for side in ["request", "response"] {
        assert_eq!(bundle.timing(ws_exchange, side)["state"], "not-applicable");
    }
    assert_eq!(
        bundle.boundary(ws_exchange, "received-request")["state"],
        "observed"
    );
    assert_eq!(
        bundle.boundary(ws_exchange, "relayed-response")["status"],
        101
    );
    receipt["daemon_a_v3"] = json!(v3);

    receipt["daemon_a_bundle"] = json!({
        "path": bundle.root,
        "records": bundle.rows.len(),
        "exchanges": bundle.of_kind("exchange").count(),
        "artifacts": bundle.artifacts.len(),
        "ws_messages": bundle.of_kind("ws_message").count(),
        "export_stderr": bundle.export_stderr,
    });

    // ── Daemon B: persistence failure ──
    let b = Daemon::start(&out.join("daemon-b"), |log_dir| {
        // Sidecar storage is a regular file, so every raw write fails.
        std::fs::write(log_dir.join("sidecars"), b"not a directory").unwrap();
    })
    .await;
    let health = b.health().await;
    assert_eq!(health["capture_facets"]["http_raw"], true);
    let _ = send(
        b.port,
        upstream,
        "/json",
        "acc-pf-json",
        &[json_ct],
        REQ_JSON,
    )
    .await;
    let mut sock = ws_connect(b.port, upstream, "/ws", "acc-pf-ws").await;
    let _ = sock.write_all(&ws_frame(true, 1, b"x", true)).await;
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), sock.read_to_end(&mut rest)).await;
    drop(sock);
    let health = b.settle(2).await;
    assert!(health["capture_write_errors"].as_u64().unwrap() >= 3);
    // The capture log itself becomes unwritable: nothing can be recorded, and
    // health keeps the failure visible.
    let capture_b = capture_file(&b.log_dir);
    let written_before = health["records_written"].as_u64().unwrap();
    let errors_before = health["capture_write_errors"].as_u64().unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&capture_b, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    let _ = send(
        b.port,
        upstream,
        "/json",
        "acc-pf-log",
        &[json_ct],
        REQ_JSON,
    )
    .await;
    let mut health_after = b.health().await;
    for _ in 0..50 {
        if health_after["capture_write_errors"].as_u64().unwrap() > errors_before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        health_after = b.health().await;
    }
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&capture_b, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(health_after["records_written"], written_before);
    assert!(health_after["capture_write_errors"].as_u64().unwrap() > errors_before);
    receipt["daemon_b_health_after_log_failure"] = health_after;
    let log_dir_b = b.log_dir.clone();
    let root_b = b.root.clone();
    b.stop();

    let recs_b = records(&capture_b);
    assert!(
        recs_b.iter().all(|r| r["probe_id"] != "acc-pf-log"),
        "an unwritable log cannot hold the record"
    );
    let pf = by_probe(&recs_b, "acc-pf-json");
    for side in ["request", "response"] {
        assert_eq!(pf[side]["http_raw_evidence"], "persistence-failed");
        assert!(pf[side]["http_raw_body_ref"].is_null());
    }
    let pf_ws = by_probe(&recs_b, "acc-pf-ws");
    let pf_ws_flags = pf_ws["transport_flags"].to_string();
    assert!(
        pf_ws_flags.contains("websocket-journal-error"),
        "{pf_ws_flags}"
    );
    assert!(pf_ws["ws"].is_null() || pf_ws["ws"]["journal_path"].is_null());
    let bundle_b = export_detached(&root_b, &log_dir_b, &capture_b);
    bundle_b.assert_v3_durations();
    let pf_exchange = bundle_b.exchange("acc-pf-json");
    // Every raw sidecar write fails: timing and all four heads say so, and
    // no count is claimed for an artifact that does not exist.
    assert_eq!(
        bundle_b.timing(pf_exchange, "response")["state"],
        "persistence-failed"
    );
    for name in [
        "received-request",
        "forwarded-request",
        "upstream-response",
        "relayed-response",
    ] {
        let row = bundle_b.boundary(pf_exchange, name);
        assert_eq!(row["state"], "persistence-failed", "{name}");
        assert!(
            row["head_artifact_id"].is_null() && row["header_count"].is_null(),
            "{name}"
        );
        assert!(
            row["headers"].is_array(),
            "{name}: redacted projection survives"
        );
    }
    assert_eq!(pf_exchange["request_evidence"], "persistence-failed");
    assert_eq!(pf_exchange["response_evidence"], "persistence-failed");
    assert!(pf_exchange["request_artifact_id"].is_null());
    assert!(pf_exchange["response_artifact_id"].is_null());
    let pf_ws_exchange = bundle_b.exchange("acc-pf-ws");
    assert!(pf_ws_exchange["ws_journal_artifact_id"].is_null());
    assert_eq!(
        pf_ws_exchange["terminal"]["transport_outcome"],
        "persistence-failure"
    );
    receipt["daemon_b_bundle"] = json!({
        "path": bundle_b.root,
        "records": bundle_b.rows.len(),
        "exchanges": bundle_b.of_kind("exchange").count(),
        "artifacts": bundle_b.artifacts.len(),
        "export_stderr": bundle_b.export_stderr,
    });
    // ── Daemon C: capture interrupted by SIGTERM mid-stream ──
    let c = Daemon::start(&out.join("daemon-c"), |_| {}).await;
    let mut sock = TcpStream::connect(("127.0.0.1", c.port)).await.unwrap();
    let head = format!(
        "POST /http://127.0.0.1:{upstream}/slow-sse HTTP/1.1\r\nHost: 127.0.0.1:{upstream}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Snoop-Channel: acceptance\r\nX-Snoop-Probe-Id: acc-stop\r\n\r\n",
        REQ_JSON.len()
    );
    sock.write_all(head.as_bytes()).await.unwrap();
    sock.write_all(REQ_JSON).await.unwrap();
    let mut buf = [0; 256];
    let _ = sock.read(&mut buf).await.unwrap();
    let log_dir_c = c.log_dir.clone();
    let root_c = c.root.clone();
    let started = std::time::Instant::now();
    c.stop();
    let stop_ms = started.elapsed().as_millis();
    let mut client_rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), sock.read_to_end(&mut client_rest)).await;
    let capture_c = capture_file(&log_dir_c);
    let recs_c = records(&capture_c);
    receipt["daemon_c_stop"] = json!({
        "stop_ms": stop_ms,
        "records": recs_c.iter().map(|r| json!({
            "probe": r["probe_id"],
            "flags": r["transport_flags"],
            "response_http_raw_evidence": r["response"]["http_raw_evidence"],
        })).collect::<Vec<_>>(),
    });
    let stopped = by_probe(&recs_c, "acc-stop");
    assert_eq!(stopped["response"]["http_raw_evidence"], "interrupted");
    assert!(
        stopped["transport_flags"]
            .to_string()
            .contains("stream-truncated-by-capture-stop")
    );
    let bundle_c = export_detached(&root_c, &log_dir_c, &capture_c);
    let exported_stop = bundle_c.exchange("acc-stop");
    let stop_timing = bundle_c.timing(exported_stop, "response");
    assert_eq!(stop_timing["state"], "interrupted");
    assert_eq!(
        stop_timing["bytes_total"],
        bundle_c.bytes(&exported_stop["response_artifact_id"]).len()
    );
    assert_eq!(exported_stop["response_evidence"], "interrupted");
    assert_eq!(exported_stop["terminal"]["transport_outcome"], "unknown");
    receipt["daemon_c_bundle"] = json!({
        "path": bundle_c.root,
        "records": bundle_c.rows.len(),
        "artifacts": bundle_c.artifacts.len(),
    });
    // ── Daemons D/E: reduced profiles ──
    for (label, targets) in [
        ("daemon-d-redacted", "redacted"),
        ("daemon-e-shape", "shape"),
    ] {
        let d = Daemon::start_with(&out.join(label), |_| {}, Some(targets)).await;
        assert_eq!(d.health().await["capture_spec"], targets);
        let _ = send(
            d.port,
            upstream,
            "/json",
            "acc-profile-json",
            &[json_ct],
            REQ_JSON,
        )
        .await;
        let _ = send(
            d.port,
            upstream,
            "/sse",
            "acc-profile-sse",
            &[json_ct],
            REQ_JSON,
        )
        .await;
        d.settle(2).await;
        let (log_dir_d, root_d) = (d.log_dir.clone(), d.root.clone());
        let capture_d = capture_file(&log_dir_d);
        d.stop();
        let bundle_d = export_detached(&root_d, &log_dir_d, &capture_d);
        bundle_d.assert_v3_durations();
        let mut rows = Vec::new();
        for probe in ["acc-profile-json", "acc-profile-sse"] {
            let exchange = bundle_d.exchange(probe);
            let timing = bundle_d.timing(exchange, "response");
            assert_eq!(
                exchange["response_evidence"], "capture-disabled",
                "{label} {probe}"
            );
            if targets == "redacted" {
                // body on, http-raw off: timing persists, entity does not.
                assert_eq!(timing["state"], "complete", "{label} {probe}");
                assert!(timing["entity_artifact_id"].is_null());
                if probe == "acc-profile-sse" {
                    assert_eq!(timing["event_mapping_reason"], "entity-unavailable");
                }
            } else {
                assert_eq!(timing["state"], "capture-disabled", "{label} {probe}");
                if probe == "acc-profile-sse" {
                    assert_eq!(timing["event_mapping_reason"], "timing-unavailable");
                }
            }
            for name in [
                "received-request",
                "forwarded-request",
                "upstream-response",
                "relayed-response",
            ] {
                let row = bundle_d.boundary(exchange, name);
                assert_eq!(row["state"], "capture-disabled", "{label} {probe} {name}");
                assert!(row["head_artifact_id"].is_null() && row["header_count"].is_null());
            }
            rows.push(json!({"probe": probe, "timing_state": timing["state"], "event_mapping_reason": timing["event_mapping_reason"]}));
        }
        receipt[label] = json!({"path": bundle_d.root, "records": bundle_d.rows.len(), "artifacts": bundle_d.artifacts.len(), "exchanges": rows});
    }
    receipt["checks"] = json!(checks);
    receipt["upstream_request_heads"] = json!(
        upstream_seen
            .iter()
            .map(|(path, o)| (path.clone(), o.head.clone()))
            .collect::<HashMap<_, _>>()
    );
    std::fs::write(
        out.join("receipt.json"),
        serde_json::to_vec_pretty(&receipt).unwrap(),
    )
    .unwrap();
}
