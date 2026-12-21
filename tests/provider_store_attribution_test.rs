//! The real daemon takes its capture hosts from pi's store.
//!
//! Spawns `snoop daemon` (cwd and HOME isolated, so only the embedded
//! manifests and the store under test exist) and asks it to open a tunnel with
//! `CONNECT`. A host snoop recognizes is TLS-intercepted and answered `200`
//! at once; any other host is blind-tunneled, which here means a connect to a
//! closed port and a `502`. So the status line shows whether the daemon
//! treated the host as a provider's. A plain-HTTP exchange confirms that a
//! corrupt store never blocks capture.
//!
//! (Capture records carry no provider id: known and unknown parameters are
//! derived structurally, ADR 0009. Provider identity decides *which hosts are
//! captured* and how read-time views interpret an exchange; the latter is
//! covered by `provider_sync`'s unit tests.)

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[path = "support/port.rs"]
mod port;

async fn spawn_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if sock.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    buf.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&buf).to_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; len];
                let _ = sock.read_exact(&mut body).await;
                let reply =
                    br#"{"id":"r1","choices":[{"message":{"role":"assistant","content":"ok"}}]}"#;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(reply).await;
            });
        }
    });
    port
}

struct Daemon {
    child: Child,
    port: u16,
    log_dir: PathBuf,
}

impl Daemon {
    async fn start(root: &Path, agent_dir: &Path) -> Self {
        let home = root.join("home");
        let cwd = root.join("cwd");
        let log_dir = root.join("capture");
        for d in [&home, &cwd, &log_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        let (port, _reservation) = port::reserve();
        let log = std::fs::File::create(root.join("daemon.log")).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_snoop"));
        command
            .args(["daemon", "--port", &port.to_string(), "--log-dir"])
            .arg(&log_dir)
            .current_dir(&cwd)
            .env("HOME", &home)
            .env("PI_CODING_AGENT_DIR", agent_dir)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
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
        };
        for _ in 0..200 {
            if daemon.healthy().await {
                return daemon;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("daemon on {port} never became healthy");
    }

    async fn healthy(&self) -> bool {
        let Ok(mut sock) = TcpStream::connect(("127.0.0.1", self.port)).await else {
            return false;
        };
        let _ = sock
            .write_all(
                b"GET /__snoop/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await;
        let mut out = Vec::new();
        let _ = sock.read_to_end(&mut out).await;
        out.windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .and_then(|end| serde_json::from_slice::<Value>(&out[end + 4..]).ok())
            .is_some_and(|health| health["pid"] == self.child.id())
    }

    async fn send(&self, upstream: u16) -> String {
        let body = serde_json::json!({
            "model": "model-only-the-store-knows",
            "messages": [
                {"role": "user", "content": "hi"}
            ],
                        "stream": false
        })
        .to_string();
        let mut sock = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        let head = format!(
            "POST /http://127.0.0.1:{upstream}/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{upstream}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Snoop-Channel: attribution\r\n\r\n",
            body.len()
        );
        sock.write_all(head.as_bytes()).await.unwrap();
        sock.write_all(body.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(10), sock.read_to_end(&mut response)).await;
        String::from_utf8_lossy(&response).into_owned()
    }

    /// The one capture record, once written.
    async fn record(&self) -> Value {
        for _ in 0..100 {
            let found: Vec<PathBuf> = walkdir::WalkDir::new(&self.log_dir)
                .into_iter()
                .filter_map(Result::ok)
                .filter(|e| {
                    e.path()
                        .parent()
                        .is_some_and(|p| p.ends_with("attribution"))
                        && e.file_name().to_string_lossy().starts_with("capture_")
                        && e.file_name().to_string_lossy().ends_with(".jsonl")
                })
                .map(|e| e.path().to_path_buf())
                .collect();
            if let Some(path) = found.first()
                && let Some(line) = std::fs::read_to_string(path)
                    .unwrap_or_default()
                    .lines()
                    .find(|l| !l.trim().is_empty())
            {
                return serde_json::from_str(line).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no capture record under {}", self.log_dir.display());
    }

    fn stop(mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status();
        for _ in 0..200 {
            if self.child.try_wait().unwrap().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
    }
}

async fn capture(store_json: Option<&str>, upstream: u16) -> Value {
    let root = tempfile::tempdir().unwrap();
    let agent = root.path().join("agent");
    std::fs::create_dir_all(&agent).unwrap();
    if let Some(json) = store_json {
        std::fs::write(agent.join("models-store.json"), json).unwrap();
    }
    let daemon = Daemon::start(root.path(), &agent).await;
    let response = daemon.send(upstream).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let record = daemon.record().await;
    daemon.stop();
    record
}

/// The status line the daemon answers a `CONNECT host:port` with.
async fn connect_status(agent_json: Option<&str>, host: &str, port: u16) -> String {
    let root = tempfile::tempdir().unwrap();
    let agent = root.path().join("agent");
    std::fs::create_dir_all(&agent).unwrap();
    if let Some(json) = agent_json {
        std::fs::write(agent.join("models-store.json"), json).unwrap();
    }
    let daemon = Daemon::start(root.path(), &agent).await;
    let mut sock = TcpStream::connect(("127.0.0.1", daemon.port))
        .await
        .unwrap();
    sock.write_all(
        format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf))
        .await
        .expect("daemon answered the CONNECT")
        .unwrap();
    daemon.stop();
    String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

#[tokio::test]
async fn a_host_only_the_store_names_is_intercepted_not_tunneled() {
    // 127.0.0.2 is on no manifest; nothing listens on the port, so a tunnel
    // attempt fails with 502 while interception answers 200 immediately.
    let (dead, _reservation) = port::reserve();
    let store = format!(
        r#"{{"selfhosted": {{"models": [{{"id": "m", "baseUrl": "https://127.0.0.2:{dead}/v1", "api": "openai-completions"}}]}}}}"#
    );
    assert_eq!(
        connect_status(Some(&store), "127.0.0.2", dead).await,
        "HTTP/1.1 200 Connection Established",
        "store-named host must be captured"
    );
    assert!(
        connect_status(None, "127.0.0.2", dead)
            .await
            .contains("502"),
        "without the store the same host is tunneled (and the dead port fails)"
    );
}

#[tokio::test]
async fn a_corrupt_store_never_blocks_capture() {
    // Manifest hosts are still intercepted.
    assert_eq!(
        connect_status(Some("{ invalid_json_syntax: [ "), "api.anthropic.com", 443).await,
        "HTTP/1.1 200 Connection Established"
    );
    // And a plain-HTTP exchange is recorded and answered.
    let upstream = spawn_upstream().await;
    let record = capture(Some("{ invalid_json_syntax: [ "), upstream).await;
    assert_eq!(record["response"]["status"].as_u64(), Some(200));
}
