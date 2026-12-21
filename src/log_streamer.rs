//! LogStreamer — Incremental tailing and discovery for snoop JSONL capture logs.
//!
//! Owns log file discovery, rotation detection, and incremental byte offset
//! parsing without full-file re-reading. Zero terminal or UI dependencies.

use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::models::CaptureRecord;

#[derive(Debug, Clone)]
pub enum StreamEvent {
    NoChange,
    NewRecord(Box<CaptureRecord>),
    Rotated { path: PathBuf },
    Standby { path: Option<PathBuf> },
}

pub struct LogStreamer {
    log_dir: PathBuf,
    pinned_path: Option<PathBuf>,
    skip_empty: bool,
    current_path: Option<PathBuf>,
    last_scan: Option<Instant>,
    offset: u64,
    partial: String,
    last_timestamp: Option<String>,
    last_record: Option<CaptureRecord>,
}

/// Return all `capture_*.jsonl` files under `log_dir`, newest first (by mtime,
/// then filename timestamp, then path).
pub fn find_all_jsonl_logs(log_dir: &str) -> Vec<PathBuf> {
    let dir = Path::new(log_dir);
    if !dir.exists() {
        return Vec::new();
    }
    let mut entries: Vec<(std::time::SystemTime, String, PathBuf)> = walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .map(|n| n.starts_with("capture_") && n.ends_with(".jsonl"))
                .unwrap_or(false)
        })
        .map(|e| {
            let mtime = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            let name = e.file_name().to_string_lossy().into_owned();
            (mtime, name, e.into_path())
        })
        .collect();
    entries.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
    });
    entries.into_iter().map(|(_, _, p)| p).collect()
}

const RECENT_TAIL_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RECENT_RECORDS: usize = 200;

/// Read valid [`CaptureRecord`] entries from the tail of a JSONL capture file
/// (bounded to the last 2 MiB / `max_records` so 100+ MB logs stay instant).
pub fn load_recent_records(path: &Path, max_records: usize) -> Vec<CaptureRecord> {
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    if len == 0 {
        return Vec::new();
    }
    let skip_first_partial = len > RECENT_TAIL_BYTES;
    if skip_first_partial && file.seek(SeekFrom::Start(len - RECENT_TAIL_BYTES)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    if skip_first_partial {
        // Tail slice may start mid-line.
        lines.next();
    }
    let mut recs: Vec<CaptureRecord> = lines
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<CaptureRecord>(l).ok())
        .collect();
    if recs.len() > max_records {
        recs.drain(..recs.len() - max_records);
    }
    recs
}

/// Read all valid [`CaptureRecord`] entries from a JSONL capture file (tail-bounded).
pub fn load_file_records(path: &Path) -> Vec<CaptureRecord> {
    load_recent_records(path, MAX_RECENT_RECORDS)
}

/// True when `path` is non-empty and contains at least one parseable [`CaptureRecord`].
/// Reads sequentially with a buffered reader and returns as soon as one line parses,
/// bounded to the first 64 lines so large logs are checked in microseconds.
pub fn is_inspectable_log(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    if file.metadata().map(|m| m.len()).unwrap_or(0) == 0 {
        return false;
    }
    let reader = BufReader::new(file);
    for line in reader.lines().take(64).flatten() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && serde_json::from_str::<CaptureRecord>(trimmed).is_ok() {
            return true;
        }
    }
    false
}

/// Like [`find_all_jsonl_logs`], but skips 0-byte files and files containing no
/// valid `CaptureRecord` lines.
pub fn find_inspectable_jsonl_logs(log_dir: &str) -> Vec<PathBuf> {
    find_all_jsonl_logs(log_dir)
        .into_iter()
        .filter(|p| is_inspectable_log(p))
        .collect()
}

/// Find the latest `capture_*.jsonl` file in `log_dir`.
pub fn find_latest_jsonl_log(log_dir: &str) -> Result<PathBuf> {
    let dir = Path::new(log_dir);
    if !dir.exists() {
        bail!("log directory does not exist: {log_dir}");
    }
    find_all_jsonl_logs(log_dir)
        .into_iter()
        .next()
        .with_context(|| format!("no capture_*.jsonl files found in {log_dir}"))
}

impl LogStreamer {
    pub fn new(log_dir: impl Into<PathBuf>) -> Self {
        Self {
            log_dir: log_dir.into(),
            pinned_path: None,
            skip_empty: false,
            current_path: None,
            last_scan: None,
            offset: 0,
            partial: String::new(),
            last_timestamp: None,
            last_record: None,
        }
    }

    pub fn new_inspectable(log_dir: impl Into<PathBuf>) -> Self {
        let mut s = Self::new(log_dir);
        s.skip_empty = true;
        s
    }

    pub fn set_pinned_path(&mut self, path: Option<PathBuf>) {
        if self.pinned_path != path {
            self.pinned_path = path;
            self.current_path = None;
            self.last_scan = None;
            self.offset = 0;
            self.partial.clear();
            self.last_timestamp = None;
            self.last_record = None;
        }
    }

    pub fn last_record(&self) -> Option<&CaptureRecord> {
        self.last_record.as_ref()
    }

    pub fn current_path(&self) -> Option<&Path> {
        self.current_path.as_deref()
    }

    pub fn last_timestamp(&self) -> Option<&str> {
        self.last_timestamp.as_deref()
    }

    /// Poll for new records or file rotations.
    pub fn poll(&mut self) -> Result<StreamEvent> {
        let target_path = if let Some(pinned) = &self.pinned_path {
            Some(pinned.clone())
        } else {
            let need_scan = self.current_path.is_none()
                || self
                    .last_scan
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(1));
            if !need_scan {
                self.current_path.clone()
            } else {
                self.last_scan = Some(Instant::now());
                if self.skip_empty {
                    find_inspectable_jsonl_logs(self.log_dir.to_str().unwrap_or_default())
                        .into_iter()
                        .next()
                } else {
                    find_latest_jsonl_log(self.log_dir.to_str().unwrap_or_default()).ok()
                }
            }
        };

        let path = match target_path {
            Some(p) => p,
            None => {
                self.current_path = None;
                self.offset = 0;
                self.partial.clear();
                return Ok(StreamEvent::Standby { path: None });
            }
        };

        let is_rotated = self.current_path.as_ref() != Some(&path);

        if is_rotated {
            self.current_path = Some(path.clone());
            self.offset = 0;
            self.partial.clear();
        }

        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(_) => {
                return Ok(StreamEvent::Standby {
                    path: Some(path.clone()),
                });
            }
        };

        let file_len = match file.metadata() {
            Ok(m) => m.len(),
            Err(_) => {
                return Ok(StreamEvent::Standby {
                    path: Some(path.clone()),
                });
            }
        };

        if file_len < self.offset {
            // File shrank / truncated
            self.offset = 0;
            self.partial.clear();
        }

        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return Ok(StreamEvent::NoChange);
        }

        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_err() {
            return Ok(StreamEvent::NoChange);
        }

        self.offset = file_len;

        if buf.is_empty() && !is_rotated {
            return Ok(StreamEvent::NoChange);
        }

        let text = String::from_utf8_lossy(&buf);
        let combined = format!("{}{}", self.partial, text);

        let lines: Vec<&str> = combined.lines().collect();
        let ends_with_newline = combined.ends_with('\n');

        let mut latest_record: Option<CaptureRecord> = None;

        let num_complete = if ends_with_newline {
            self.partial.clear();
            lines.len()
        } else if !lines.is_empty() {
            self.partial = lines.last().unwrap_or(&"").to_string();
            lines.len() - 1
        } else {
            self.partial.clear();
            0
        };

        for &line in &lines[..num_complete] {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(rec) = serde_json::from_str::<CaptureRecord>(line) {
                latest_record = Some(rec);
            }
        }

        if let Some(rec) = latest_record {
            let ts_changed = self.last_timestamp.as_deref() != Some(&rec.timestamp);
            self.last_timestamp = Some(rec.timestamp.clone());
            self.last_record = Some(rec.clone());

            if is_rotated {
                return Ok(StreamEvent::Rotated { path });
            } else if ts_changed {
                return Ok(StreamEvent::NewRecord(Box::new(rec)));
            }
        }

        if is_rotated {
            Ok(StreamEvent::Rotated { path })
        } else {
            Ok(StreamEvent::NoChange)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn test_log_streamer_incremental_append() {
        let dir = tempdir().unwrap();
        let log_file = dir.path().join("capture_20260101_000000.jsonl");

        let mut streamer = LogStreamer::new(dir.path());
        assert!(matches!(
            streamer.poll().unwrap(),
            StreamEvent::Standby { .. }
        ));

        // Write first record
        let rec1 = r#"{"timestamp":"2026-01-01T00:00:01Z","duration_ms":100,"request":{"method":"POST","target_url":"https://api.openai.com/v1/chat/completions","target_host":"api.openai.com","path":"/v1/chat/completions","headers":{},"harness":"test","model":"gpt-4","known_params":{"system_prompt_len":0,"messages_count":0,"tools_count":0,"max_tokens":null,"temperature":null,"thinking":null,"tools_list":[]},"unknown_params":{},"raw_body_json":null,"body_ref":null,"body_shape":null},"response":{"status":200,"headers":{},"body_preview":"","bytes_len":0,"sse_events_count":0,"sse_event_counts":{}}}"#;
        fs::write(&log_file, format!("{rec1}\n")).unwrap();

        let event = streamer.poll().unwrap();
        assert!(matches!(event, StreamEvent::Rotated { .. }));

        // Write second record incrementally
        let rec2 = r#"{"timestamp":"2026-01-01T00:00:02Z","duration_ms":120,"request":{"method":"POST","target_url":"https://api.anthropic.com/v1/messages","target_host":"api.anthropic.com","path":"/v1/messages","headers":{},"harness":"test","model":"claude-3","known_params":{"system_prompt_len":0,"messages_count":0,"tools_count":0,"max_tokens":null,"temperature":null,"thinking":null,"tools_list":[]},"unknown_params":{},"raw_body_json":null,"body_ref":null,"body_shape":null},"response":{"status":200,"headers":{},"body_preview":"","bytes_len":0,"sse_events_count":0,"sse_event_counts":{}}}"#;
        let mut f = fs::OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(f, "{rec2}").unwrap();

        let event2 = streamer.poll().unwrap();
        match event2 {
            StreamEvent::NewRecord(rec) => {
                assert_eq!(rec.timestamp, "2026-01-01T00:00:02Z");
                assert_eq!(
                    rec.request.target_url,
                    "https://api.anthropic.com/v1/messages"
                );
            }
            other => panic!("expected NewRecord, got {:?}", other),
        }

        // Poll again with no new data
        assert!(matches!(streamer.poll().unwrap(), StreamEvent::NoChange));
    }

    #[test]
    fn find_all_jsonl_logs_prefers_newest_mtime_across_ports() {
        let dir = tempdir().unwrap();
        let old_dir = dir.path().join("9990/default");
        let new_dir = dir.path().join("443/antigravity");
        fs::create_dir_all(&old_dir).unwrap();
        fs::create_dir_all(&new_dir).unwrap();
        let old_file = old_dir.join("capture_20261123_000001.jsonl");
        let new_file = new_dir.join("capture_20261123_000002.jsonl");
        fs::write(&old_file, "").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        fs::write(&new_file, "").unwrap();

        let logs = find_all_jsonl_logs(dir.path().to_str().unwrap());
        assert_eq!(logs, vec![new_file, old_file]);
    }

    #[test]
    fn find_inspectable_jsonl_logs_skips_empty_and_unparseable_files() {
        let dir = tempdir().unwrap();
        let empty = dir.path().join("capture_20261123_000001.jsonl");
        let junk = dir.path().join("capture_20261123_000002.jsonl");
        let partial = dir.path().join("capture_20261123_000003.jsonl");
        let sidecar = dir.path().join("abc.ws.jsonl");
        let valid = dir.path().join("capture_20261123_000004.jsonl");
        fs::write(&empty, "").unwrap();
        fs::write(&junk, "{}\nnot json\n").unwrap();
        fs::write(&partial, "{\"incomplete\":true}\n").unwrap();
        fs::write(&sidecar, "{\"schema_version\":\"snoop.ws-message.v1\"}\n").unwrap();
        let rec = r#"{"timestamp":"2026-01-01T00:00:01Z","duration_ms":100,"request":{"method":"POST","target_url":"https://api.openai.com/v1/chat/completions","target_host":"api.openai.com","path":"/v1/chat/completions","headers":{},"harness":"codex","model":"gpt-4","known_params":{"system_prompt_len":0,"messages_count":0,"tools_count":0,"max_tokens":null,"temperature":null,"thinking":null,"tools_list":[]},"unknown_params":{},"raw_body_json":null,"body_ref":null,"body_shape":null},"response":{"status":200,"headers":{},"body_preview":"","bytes_len":0,"sse_events_count":0,"sse_event_counts":{}}}"#;
        fs::write(&valid, format!("{rec}\n")).unwrap();

        let logs = find_inspectable_jsonl_logs(dir.path().to_str().unwrap());
        assert_eq!(logs, vec![valid]);
    }
}
