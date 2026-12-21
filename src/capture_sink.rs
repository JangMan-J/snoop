//! CaptureSink — deep module for persistent empirical wire captures.
//!
//! Owns capture specification shaping, atomic sidecar body offloading,
//! O_APPEND JSONL record logging, atomic JSON/latest.json snapshots,
//! and live channel allocation metrics.

use crate::capture_spec::CaptureSpec;
use crate::models::{BodyRef, CaptureRecord, ContentDigest, TimingLog};
use crate::pipeline::TransportArtifacts;
use crate::proxy::{ChannelAllocations, ChannelRouter};
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Legacy lookup location for captures written before sidecars became capture-local.
pub const BODY_SIDECAR_DIR: &str = "/tmp/snoop-bodies";

/// Authoritative capture persistence engine.
#[derive(Clone)]
pub struct CaptureSink {
    pub(crate) capture_spec: CaptureSpec,
    pub(crate) primary_port: u16,
    pub(crate) base_dir: String,
    pub(crate) sidecar_dir: PathBuf,
    pub(crate) allocations: Arc<Mutex<ChannelAllocations>>,
    pub(crate) channel_router: Arc<ChannelRouter>,
    pub(crate) write_errors: Arc<AtomicU64>,
    pub(crate) records_written: Arc<AtomicU64>,
}

/// Append-only source evidence for complete WebSocket messages. SSE turn
/// records remain derived views. Payload blobs are committed before entries.
pub(crate) struct WebSocketJournal<'a> {
    sink: &'a CaptureSink,
    file: std::fs::File,
    path: PathBuf,
    session_id: String,
    sequence: u64,
    start: std::time::Instant,
}

impl WebSocketJournal<'_> {
    /// Journal file this session appends to. The handshake record names it so
    /// a later reader finds the raw messages without guessing a layout.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the sequence this message was recorded under, so a caller
    /// assembling a derived view can state which messages it used.
    pub(crate) fn record(&mut self, direction: &str, opcode: u8, payload: &[u8]) -> Result<u64> {
        let timestamp = chrono::Utc::now().to_rfc3339();
        let offset_us = self.start.elapsed().as_micros() as u64;
        let assigned = self.sequence;
        let result = (|| -> Result<()> {
            let payload = self.sink.write_bytes_sidecar(
                payload,
                "ws-payload",
                &CaptureSink::unique_tmp_tag(),
            )?;
            let entry = serde_json::json!({
                "schema_version": "snoop.ws-message.v1",
                "session_id": self.session_id,
                "sequence": self.sequence,
                "direction": direction,
                "opcode": opcode,
                "timestamp": timestamp,
                "offset_us": offset_us,
                "payload": payload,
            });
            self.append_entry(entry)
        })();
        if let Err(ref error) = result {
            self.sink.write_errors.fetch_add(1, Ordering::Relaxed);
            eprintln!("[snoop websocket] raw message persistence failed: {error}");
        }
        result.map(|()| assigned)
    }

    fn append_entry(&mut self, mut entry: serde_json::Value) -> Result<()> {
        entry["session_id"] = self.session_id.clone().into();
        entry["sequence"] = self.sequence.into();
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.flush()?;
        self.sequence += 1;
        Ok(())
    }

    /// Decoded complete fragments and the unfinished frame bytes are separate:
    /// the latter still include any header/mask and are not a complete payload.
    pub(crate) fn incomplete(
        &mut self,
        direction: &str,
        opcode: Option<u8>,
        payload_prefix: &[u8],
        frame_tail: &[u8],
    ) -> Result<()> {
        let timestamp = chrono::Utc::now().to_rfc3339();
        let offset_us = self.start.elapsed().as_micros() as u64;
        let payload_prefix = self.sink.write_bytes_sidecar(
            payload_prefix,
            "ws-payload",
            &CaptureSink::unique_tmp_tag(),
        )?;
        let frame_tail = self.sink.write_bytes_sidecar(
            frame_tail,
            "ws-frame-tail",
            &CaptureSink::unique_tmp_tag(),
        )?;
        self.append_entry(serde_json::json!({
            "schema_version": "snoop.ws-incomplete.v1",
            "direction": direction,
            "opcode": opcode,
            "payload_prefix": payload_prefix,
            "frame_tail": frame_tail,
            "timestamp": timestamp,
            "offset_us": offset_us,
        }))
    }

    pub(crate) fn end(
        &mut self,
        reason: &str,
        client_close: bool,
        server_close: bool,
    ) -> Result<()> {
        self.append_entry(serde_json::json!({
            "schema_version": "snoop.ws-session-end.v1",
            "reason": reason,
            "client_close": client_close,
            "server_close": server_close,
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "offset_us": self.start.elapsed().as_micros() as u64,
        }))
    }
}

/// Append-only raw journal for bidirectional stdio frames (`stdin`, `stdout`,
/// `stderr`). Wire sidecars store exact contiguous pipe slices so concatenating
/// `wire` entries for one stream reconstructs that stream byte-for-byte.
pub(crate) struct StdioJournal<'a> {
    sink: &'a CaptureSink,
    file: std::fs::File,
    path: PathBuf,
    session_id: String,
    sequence: u64,
    start: std::time::Instant,
}

impl StdioJournal<'_> {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn start_session(
        &mut self,
        argv: &[String],
        channel: &str,
        child_pid: Option<u32>,
    ) -> Result<u64> {
        let assigned = self.sequence;
        let result = self.append_entry(serde_json::json!({
            "schema_version": "snoop.stdio-session-start.v1",
            "argv": argv,
            "channel": channel,
            "child_pid": child_pid,
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "offset_us": self.start.elapsed().as_micros() as u64,
        }));
        if result.is_err() {
            self.sink.write_errors.fetch_add(1, Ordering::Relaxed);
        }
        result.map(|()| assigned)
    }

    pub(crate) fn record(
        &mut self,
        stream: &str,
        direction: &str,
        framing: &str,
        payload: &[u8],
        wire: &[u8],
    ) -> Result<u64> {
        let timestamp = chrono::Utc::now().to_rfc3339();
        let offset_us = self.start.elapsed().as_micros() as u64;
        let assigned = self.sequence;
        let result = (|| -> Result<()> {
            let wire_ref = self.sink.write_bytes_sidecar(
                wire,
                "stdio-payload",
                &CaptureSink::unique_tmp_tag(),
            )?;
            let payload_ref = if payload == wire {
                wire_ref.clone()
            } else {
                self.sink.write_bytes_sidecar(
                    payload,
                    "stdio-payload",
                    &CaptureSink::unique_tmp_tag(),
                )?
            };
            self.append_entry(serde_json::json!({
                "schema_version": "snoop.stdio-message.v1",
                "stream": stream,
                "direction": direction,
                "framing": framing,
                "timestamp": timestamp,
                "offset_us": offset_us,
                "payload": payload_ref,
                "wire": wire_ref,
            }))
        })();
        if result.is_err() {
            self.sink.write_errors.fetch_add(1, Ordering::Relaxed);
        }
        result.map(|()| assigned)
    }

    pub(crate) fn end_session(
        &mut self,
        reason: &str,
        exit_code: Option<i32>,
        signal: Option<i32>,
        stdin_eof: bool,
        stdout_eof: bool,
        stderr_eof: bool,
    ) -> Result<u64> {
        let assigned = self.sequence;
        let result = self.append_entry(serde_json::json!({
            "schema_version": "snoop.stdio-session-end.v1",
            "reason": reason,
            "exit_code": exit_code,
            "signal": signal,
            "stdin_eof": stdin_eof,
            "stdout_eof": stdout_eof,
            "stderr_eof": stderr_eof,
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "offset_us": self.start.elapsed().as_micros() as u64,
        }));
        if result.is_err() {
            self.sink.write_errors.fetch_add(1, Ordering::Relaxed);
        }
        result.map(|()| assigned)
    }

    fn append_entry(&mut self, mut entry: serde_json::Value) -> Result<()> {
        entry["session_id"] = self.session_id.clone().into();
        entry["sequence"] = self.sequence.into();
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.flush()?;
        self.sequence += 1;
        Ok(())
    }
}

/// S5 record-sink seam (ADR 0012): persist one finalized capture record
/// plus the transport artifacts kept outside the JSONL line. HTTP and
/// WebSocket record writes cross this trait; `CaptureSink` is the disk
/// implementation. WebSocket journal/sidecar writes stay on the concrete
/// sink for now: they are the persistence substrate a journal borrows,
/// not record writes.
pub trait RecordSink: Send + Sync {
    fn write_with_artifacts(
        &self,
        record: &CaptureRecord,
        artifacts: Option<&TransportArtifacts>,
        port: u16,
        channel: &str,
    );
}

impl RecordSink for CaptureSink {
    fn write_with_artifacts(
        &self,
        record: &CaptureRecord,
        artifacts: Option<&TransportArtifacts>,
        port: u16,
        channel: &str,
    ) {
        CaptureSink::write_with_artifacts(self, record, artifacts, port, channel)
    }
}

impl CaptureSink {
    /// `<base_dir>/sidecars`, where body, http-raw, and ws-raw artifacts go.
    pub fn sidecar_dir_for(base_dir: &str) -> PathBuf {
        Path::new(base_dir).join("sidecars")
    }

    /// WebSocket journal file name inside [`Self::sidecar_dir_for`].
    /// `session_id` is the handshake `exchange_id`.
    pub fn ws_journal_file_name(session_id: &str) -> String {
        format!("{session_id}.ws.jsonl")
    }

    /// Stdio journal file name inside [`Self::sidecar_dir_for`].
    pub fn stdio_journal_file_name(session_id: &str) -> String {
        format!("{session_id}.stdio.jsonl")
    }

    /// Construct a standalone sink routing records to `<base_dir>/stdio/<channel>/capture_*.jsonl`
    /// and sidecars/journals to `<base_dir>/sidecars/`.
    pub fn for_stdio(capture_spec: CaptureSpec, base_dir: String, channel: &str) -> Self {
        let router = Arc::new(ChannelRouter::new(base_dir.clone()));
        router.register_custom_dir(
            channel,
            &crate::proxy::stdio_capture_dir(&base_dir, channel),
        );
        router.register_custom_dir(
            "default",
            &crate::proxy::stdio_capture_dir(&base_dir, "default"),
        );
        let _ = router.jsonl_path(0, channel);
        Self::new(
            capture_spec,
            0,
            base_dir,
            Arc::new(Mutex::new(ChannelAllocations::default())),
            router,
        )
    }

    pub fn stdio_jsonl_path(&self, channel: &str) -> PathBuf {
        PathBuf::from(self.channel_router.jsonl_path(0, channel))
    }

    pub(crate) fn new(
        capture_spec: CaptureSpec,
        primary_port: u16,
        base_dir: String,
        allocations: Arc<Mutex<ChannelAllocations>>,
        channel_router: Arc<ChannelRouter>,
    ) -> Self {
        let sidecar_dir = Self::sidecar_dir_for(&base_dir);
        Self {
            capture_spec,
            primary_port,
            base_dir,
            sidecar_dir,
            allocations,
            channel_router,
            write_errors: Arc::new(AtomicU64::new(0)),
            records_written: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_sidecar_dir(mut self, sidecar_dir: PathBuf) -> Self {
        self.sidecar_dir = sidecar_dir;
        self
    }

    pub fn base_dir(&self) -> &str {
        &self.base_dir
    }

    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }

    pub fn records_written(&self) -> u64 {
        self.records_written.load(Ordering::Relaxed)
    }

    fn ensure_sidecar_dir(&self) -> Result<()> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&self.sidecar_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.sidecar_dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    /// A process-unique temp-file tag: pid + a process-wide counter. Used
    /// when no per-exchange id is available (e.g. request-body offload),
    /// so concurrent writers of identical content cannot interleave on one
    /// temp file before rename.
    fn unique_tmp_tag() -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        format!(
            "{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// Persist arbitrary raw bytes to a content-addressed sidecar with the
    /// given extension (e.g. "body"). `unique_tag` (the per-exchange id)
    /// uniquifies the temp filename so concurrent writers of identical
    /// content cannot interleave on one temp file before rename.
    pub fn write_bytes_sidecar(
        &self,
        bytes: &[u8],
        ext: &str,
        unique_tag: &str,
    ) -> Result<BodyRef> {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let full_hex = format!("{:x}", hasher.finalize());

        self.ensure_sidecar_dir()?;
        let path = self.sidecar_dir.join(format!("{}.{}", full_hex, ext));

        if !path.exists() {
            let tmp_path = self
                .sidecar_dir
                .join(format!(".tmp.{}.{}.{}", unique_tag, full_hex, ext));
            let mut opts = OpenOptions::new();
            opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(bytes)?;
            f.flush()?;
            drop(f);
            std::fs::rename(&tmp_path, &path)?;
        }

        Ok(BodyRef {
            path: path.to_string_lossy().to_string(),
            digest: ContentDigest {
                len: bytes.len(),
                sha256: full_hex,
            },
        })
    }

    /// Start a lossless message journal, linked by the handshake exchange ID.
    /// Unlike ordinary body capture, this explicitly preserves body secrets.
    pub(crate) fn websocket_journal(
        &self,
        session_id: &str,
        start: std::time::Instant,
    ) -> Result<Option<WebSocketJournal<'_>>> {
        if !self.capture_spec.ws_raw {
            return Ok(None);
        }
        self.ensure_sidecar_dir()?;
        let mut options = OpenOptions::new();
        options.create_new(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let path = self
            .sidecar_dir
            .join(Self::ws_journal_file_name(session_id));
        let file = options.open(&path)?;
        Ok(Some(WebSocketJournal {
            sink: self,
            file,
            path,
            session_id: session_id.to_string(),
            sequence: 0,
            start,
        }))
    }

    /// Start a lossless stdio frame journal inside `<base_dir>/sidecars/`.
    pub(crate) fn stdio_journal(
        &self,
        session_id: &str,
        start: std::time::Instant,
    ) -> Result<Option<StdioJournal<'_>>> {
        if !self.capture_spec.stdio_raw {
            return Ok(None);
        }
        self.ensure_sidecar_dir()?;
        let mut options = OpenOptions::new();
        options.create_new(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let path = self
            .sidecar_dir
            .join(Self::stdio_journal_file_name(session_id));
        let file = options.open(&path)?;
        Ok(Some(StdioJournal {
            sink: self,
            file,
            path,
            session_id: session_id.to_string(),
            sequence: 0,
            start,
        }))
    }

    /// Persist a per-exchange arrival-timing log, keyed by `exchange_id` (not
    /// content hash — identical bodies from different exchanges have different
    /// timings). Returns a `BodyRef` whose digest is the sha256 of the
    /// serialized timing JSON (an integrity check, not the addressing key).
    pub fn write_timing_sidecar(&self, timing: &TimingLog, exchange_id: &str) -> Result<BodyRef> {
        Self::test_inject_timing_fault()?;
        let serialized = serde_json::to_vec(timing)?;
        let mut hasher = Sha256::new();
        hasher.update(&serialized);
        let full_hex = format!("{:x}", hasher.finalize());

        self.ensure_sidecar_dir()?;
        let path = self
            .sidecar_dir
            .join(format!("{}.timing.json", exchange_id));
        let tmp_path = self
            .sidecar_dir
            .join(format!(".tmp.{}.timing.json", exchange_id));

        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&serialized)?;
        f.flush()?;
        drop(f);
        std::fs::rename(&tmp_path, &path)?;

        Ok(BodyRef {
            path: path.to_string_lossy().to_string(),
            digest: ContentDigest {
                len: serialized.len(),
                sha256: full_hex,
            },
        })
    }

    /// Persist a Phase 1 HTTP timing artifact. Unlike the legacy timing
    /// filename, this is content-addressed and embeds the exchange ID so the
    /// reference remains self-describing after copies or exports.
    pub fn write_http_timing_sidecar(
        &self,
        timing: &TimingLog,
        exchange_id: &str,
    ) -> Result<BodyRef> {
        // Keep TimingLog's established root shape so legacy direct readers
        // still find `version`, `granularity`, and `chunks`; exchange_id is an
        // additive root key for the content-addressed HTTP artifact.
        let mut payload = serde_json::to_value(timing)?;
        payload
            .as_object_mut()
            .expect("TimingLog always serializes as an object")
            .insert(
                "exchange_id".to_string(),
                serde_json::Value::String(exchange_id.to_string()),
            );
        Self::test_inject_timing_fault()?;
        let bytes = serde_json::to_vec(&payload)?;
        self.write_bytes_sidecar(&bytes, "http.timing.json", &Self::unique_tmp_tag())
    }

    /// Test-only fault injection for the timing sidecar write, isolated from
    /// every other sidecar (entity, boundary, body). Acceptance for contract
    /// v3 `response_timing: persistence-failed` needs "the entity persists,
    /// timing fails" as a case distinct from the corrupted-sidecar-dir case
    /// (where every sidecar fails together); there is no other seam that
    /// reaches a single sidecar write from an external integration test
    /// binary. Gated by an env var, same convention as `SNOOP_MITM_ALL`; a
    /// no-op unless a test explicitly sets it.
    fn test_inject_timing_fault() -> Result<()> {
        if std::env::var("SNOOP_TEST_FAIL_TIMING_SIDECAR").is_ok() {
            anyhow::bail!("test-injected timing sidecar failure");
        }
        Ok(())
    }

    /// Record one exchange: apply capture-spec shaping, offload sidecars,
    /// write JSONL and atomic JSON snapshots, and update allocation counters.
    pub fn record(&self, mut record: CaptureRecord, port: u16, channel: &str) -> Result<()> {
        // Out-of-band identity: which channel the operator routed this to.
        // "default" carries no identity, so it stays empty.
        if channel != "default" {
            record.channel = channel.to_string();
        }
        // Recorder self-description (manifest R3.2). Stamped here because this
        // is the one choke point every transport reaches, and only when the
        // record does not already carry one, so a caller that knows better
        // keeps its own. This says what wrote the record, never who sent it:
        // harness identity stays in `provenance`, which needs a launched
        // process to be honest about.
        if record.recorder.is_none() {
            record.recorder = Some(crate::provenance::recorder_info());
        }
        // Harness provenance (manifest R3.1): only for a record that arrived on
        // the port allocated to a launched run. A header naming the channel
        // from another port cannot borrow the run's identity.
        if record.provenance.is_none() && channel != "default" {
            let allocations = self.allocations.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(allocation) = allocations.channels.get(channel) {
                if allocation.port == port {
                    record.provenance = allocation.manifest.as_deref().cloned();
                }
            }
        }
        // Apply capture spec (pure shaping: redaction, projection, digests).
        self.capture_spec.apply(&mut record);

        // Offload the (already-redacted) request body to a content-addressed
        // sidecar. The sidecar is written BEFORE the inline body is dropped:
        // on write failure the body stays inline in the JSONL, so a failed
        // sidecar write never silently loses wire data.
        if self.capture_spec.body {
            if let Some(body) = record.request.raw_body_json.take() {
                match serde_json::to_vec(&body)
                    .map_err(anyhow::Error::from)
                    .and_then(|bytes| {
                        self.write_bytes_sidecar(&bytes, "json", &Self::unique_tmp_tag())
                    }) {
                    Ok(br) => record.request.body_ref = Some(br),
                    Err(_) => record.request.raw_body_json = Some(body),
                }
            }
        }

        let jsonl_path = self.channel_router.jsonl_path(port, channel);
        let jsonl_file_path = Path::new(&jsonl_path);

        if let Some(parent) = jsonl_file_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let json_line =
            serde_json::to_string(&record).context("Failed to serialize CaptureRecord")?;
        let full_line = format!("{}\n", json_line);

        // Atomic append to jsonl
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&jsonl_path) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(full_line.as_bytes()) {
                    self.write_errors.fetch_add(1, Ordering::Relaxed);
                    return Err(e.into());
                }
                let _ = f.flush();
            }
            Err(e) => {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
                return Err(e.into());
            }
        }

        // Increment channel allocation record counter only after successful write
        if channel != "default" {
            if let Some(a) = self.allocations.lock().unwrap().channels.get_mut(channel) {
                a.record_count += 1;
            }
        }
        self.records_written.fetch_add(1, Ordering::Relaxed);

        // Write pretty .json and latest.json atomically via temp file + rename
        if let Ok(pretty_json) = serde_json::to_string_pretty(&record) {
            let json_path = jsonl_path.replace(".jsonl", ".json");
            let _ = Self::write_atomic_file(&json_path, pretty_json.as_bytes());

            let latest_path = format!(
                "{}/latest.json",
                self.channel_router.default_dir(self.primary_port)
            );
            let _ = Self::write_atomic_file(&latest_path, pretty_json.as_bytes());
        }

        Ok(())
    }

    /// Compatibility write method taking borrowed record.
    pub fn write(&self, record: &CaptureRecord, port: u16, channel: &str) {
        let _ = self.record(record.clone(), port, channel);
    }

    /// Persist one `exchange_boundary` raw artifact, gated behind `http-raw`.
    /// Leaves `not-applicable`/`unavailable` boundaries untouched (there is
    /// nothing to persist \u2014 no upstream response, no connector tap).
    fn finalize_boundary_artifact(
        &self,
        boundary: &mut crate::models::Boundary,
        raw: Option<&[u8]>,
        ext: &str,
    ) {
        use crate::models::BoundaryState;
        if matches!(
            boundary.state,
            BoundaryState::NotApplicable | BoundaryState::Unavailable
        ) {
            return;
        }
        if !self.capture_spec.http_raw {
            boundary.state = BoundaryState::CaptureDisabled;
            boundary.artifact = None;
            return;
        }
        let Some(bytes) = raw else {
            // No upstream response despite an `observed`/`reconstructed`
            // boundary state should not happen; stay conservative rather
            // than fabricate an artifact.
            boundary.state = BoundaryState::CaptureDisabled;
            boundary.artifact = None;
            return;
        };
        match self.write_bytes_sidecar(bytes, ext, &Self::unique_tmp_tag()) {
            Ok(reference) => boundary.artifact = Some(reference),
            Err(_) => {
                self.write_errors.fetch_add(1, Ordering::Relaxed);
                boundary.state = BoundaryState::PersistenceFailed;
                boundary.artifact = None;
            }
        }
    }

    /// Persist a capture record plus its raw transport artifacts (response
    /// body + per-chunk timing), writing lossless sidecars when the capture
    /// spec includes `body`. The sidecars are content- or exchange-addressed
    /// and referenced from the record via `body_ref` / `timing_ref`.
    pub fn write_with_artifacts(
        &self,
        record: &CaptureRecord,
        artifacts: Option<&TransportArtifacts>,
        port: u16,
        channel: &str,
    ) {
        let mut record = record.clone();
        // Contract v3 `response_timing`: independent of body/entity evidence
        // (docs/behavior-evidence-v3.md). `CaptureDisabled`
        // when neither `body` nor `http-raw` persists timing; `NoEntity` when
        // there is no response entity to time; otherwise the READ outcome
        // (`TransportArtifacts::response_evidence`), downgraded to
        // `PersistenceFailed` only if the timing sidecar write itself fails.
        let entity_capture_enabled = self.capture_spec.body || self.capture_spec.http_raw;
        record.evidence.response_timing = if !entity_capture_enabled {
            crate::models::EvidenceState::CaptureDisabled
        } else {
            match artifacts.map(|a| a.response_evidence) {
                Some(crate::models::EvidenceState::NoEntity) => {
                    crate::models::EvidenceState::NoEntity
                }
                Some(
                    state @ (crate::models::EvidenceState::Complete
                    | crate::models::EvidenceState::Interrupted),
                ) => state,
                Some(other) => other,
                None => crate::models::EvidenceState::Unknown,
            }
        };
        if let Some(a) = artifacts {
            if self.capture_spec.body {
                let redacted = self
                    .capture_spec
                    .redact_bodies
                    .then(|| crate::redact::redact_body_bytes(&a.body))
                    .flatten();
                let body_bytes = redacted.as_deref().unwrap_or(&a.body);
                record.response.body_ref = self
                    .write_bytes_sidecar(body_bytes, "body", &Self::unique_tmp_tag())
                    .ok();
            }
            // HTTP timing is a new evidence artifact: it is content addressed
            // and carries its exchange ID inside the serialized payload. Keep
            // the legacy exchange-named timing format for WebSocket readers.
            if (self.capture_spec.body || self.capture_spec.http_raw)
                && !record.exchange_id.is_empty()
            {
                let timing = if a.timing.granularity == "ws-message" {
                    self.write_timing_sidecar(&a.timing, &record.exchange_id)
                } else {
                    self.write_http_timing_sidecar(&a.timing, &record.exchange_id)
                };
                record.response.timing_ref = match timing {
                    Ok(reference) => Some(reference),
                    Err(_) => {
                        record
                            .transport_flags
                            .push("timing-persistence-failed".to_string());
                        self.write_errors.fetch_add(1, Ordering::Relaxed);
                        // A timing write failure never overrides `NoEntity`
                        // (there was nothing to time in the first place).
                        if record.evidence.response_timing != crate::models::EvidenceState::NoEntity
                        {
                            record.evidence.response_timing =
                                crate::models::EvidenceState::PersistenceFailed;
                        }
                        None
                    }
                };
            }
        }
        // `empty_reads` is present only when a timing artifact carries
        // meaningful reads (`complete`/`interrupted`/`persistence-failed`):
        // the SSE relay path drops zero-length reads before recording
        // (`pipeline.rs`'s SSE loop), the buffered path records them.
        record.evidence.response_timing_empty_reads = match record.evidence.response_timing {
            crate::models::EvidenceState::Complete
            | crate::models::EvidenceState::Interrupted
            | crate::models::EvidenceState::PersistenceFailed => {
                // SSE inferred from an absent content-type is read by the
                // buffered loop, which records zero-length reads.
                let flags = &record.transport_flags;
                let streamed_sse = flags.iter().any(|flag| flag == "sse")
                    && !flags
                        .iter()
                        .any(|flag| flag == "sse-inferred-absent-content-type");
                Some(if streamed_sse {
                    crate::models::EmptyReads::Dropped
                } else {
                    crate::models::EmptyReads::Recorded
                })
            }
            _ => None,
        };

        // Boundary artifacts (contract v3): raw bytes persist only under
        // `http-raw`. Off => `capture-disabled`, artifact stays `None`, but
        // `observation_point`/`http_version`/`status`/`headers`/`order`/
        // transformations survive (the recorder still made these
        // observations; only the raw sidecar is gated). A write failure =>
        // `persistence-failed`, artifact `None`, `headers` kept.
        if let (Some(boundaries), Some(raw)) = (
            record.evidence.boundaries.as_mut(),
            artifacts.and_then(|a| a.boundary_artifacts.as_ref()),
        ) {
            self.finalize_boundary_artifact(
                &mut boundaries.received_request,
                Some(raw.received_head.as_slice()),
                "http-head",
            );
            // Observed forwarded heads persist as `message/http-head`
            // bytes; the reconstructed fallback keeps the occurrence-list
            // JSON. The boundary state decides which one is the artifact
            // of record.
            if matches!(
                boundaries.forwarded_request.state,
                crate::models::BoundaryState::Observed
            ) {
                self.finalize_boundary_artifact(
                    &mut boundaries.forwarded_request,
                    raw.forwarded_head.as_deref(),
                    "http-head",
                );
            } else {
                self.finalize_boundary_artifact(
                    &mut boundaries.forwarded_request,
                    Some(raw.forwarded_occurrences.as_slice()),
                    "headers.json",
                );
            }
            self.finalize_boundary_artifact(
                &mut boundaries.upstream_response,
                raw.upstream_occurrences.as_deref(),
                "headers.json",
            );
            self.finalize_boundary_artifact(
                &mut boundaries.relayed_response,
                Some(raw.relayed_head.as_slice()),
                "http-head",
            );
        }
        if self.capture_spec.http_raw {
            // Persist available complete entities and interrupted prefixes.
            // A successful write never promotes an incomplete observation
            // to Complete or manufactures an entity from Unknown/NoEntity.
            if matches!(
                record.request.http_raw_evidence,
                crate::models::EvidenceState::Complete | crate::models::EvidenceState::Interrupted
            ) {
                match artifacts {
                    Some(a) => match self.write_bytes_sidecar(
                        &a.request_body,
                        "http.body",
                        &Self::unique_tmp_tag(),
                    ) {
                        Ok(reference) => record.request.http_raw_body_ref = Some(reference),
                        Err(_) => {
                            self.write_errors.fetch_add(1, Ordering::Relaxed);
                            record.request.http_raw_body_ref = None;
                            record.request.http_raw_evidence =
                                crate::models::EvidenceState::PersistenceFailed;
                        }
                    },
                    None => {
                        record.request.http_raw_body_ref = None;
                        record.request.http_raw_evidence =
                            crate::models::EvidenceState::Interrupted;
                    }
                }
            }
            if matches!(
                record.response.http_raw_evidence,
                crate::models::EvidenceState::Complete | crate::models::EvidenceState::Interrupted
            ) {
                match artifacts.and_then(|a| a.raw_response_body.as_deref()) {
                    Some(body) => {
                        // Test-only fault injection for the response entity
                        // sidecar, isolated from the timing sidecar. See
                        // `test_inject_timing_fault` for why this seam is an
                        // env var rather than new public API surface.
                        let write_result =
                            if std::env::var("SNOOP_TEST_FAIL_RESPONSE_ENTITY_SIDECAR").is_ok() {
                                Err(anyhow::anyhow!(
                                    "test-injected response entity sidecar failure"
                                ))
                            } else {
                                self.write_bytes_sidecar(body, "http.body", &Self::unique_tmp_tag())
                            };
                        match write_result {
                            Ok(reference) => record.response.http_raw_body_ref = Some(reference),
                            Err(_) => {
                                self.write_errors.fetch_add(1, Ordering::Relaxed);
                                record.response.http_raw_body_ref = None;
                                record.response.http_raw_evidence =
                                    crate::models::EvidenceState::PersistenceFailed;
                            }
                        }
                    }
                    None => {
                        record.response.http_raw_body_ref = None;
                        record.response.http_raw_evidence =
                            crate::models::EvidenceState::PersistenceFailed;
                    }
                }
            }
        }
        let _ = self.record(record, port, channel);
    }

    fn write_atomic_file(dest_path: &str, content: &[u8]) -> Result<()> {
        let dest = Path::new(dest_path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp_path = format!("{}.tmp.{}", dest_path, std::process::id());
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(content)?;
        f.flush()?;
        drop(f);
        std::fs::rename(&tmp_path, dest)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ChunkArrival, RequestLogRecord, ResponseLogRecord};
    use std::sync::{Arc, Mutex};

    fn test_sink(dir: &std::path::Path) -> CaptureSink {
        let log_dir = dir.join("logs").to_string_lossy().to_string();
        let sink = CaptureSink::new(
            CaptureSpec::full(),
            4242,
            log_dir.clone(),
            Arc::new(Mutex::new(ChannelAllocations::default())),
            Arc::new(ChannelRouter::new(log_dir.clone())),
        );
        assert_eq!(sink.sidecar_dir, Path::new(&log_dir).join("sidecars"));
        sink.with_sidecar_dir(dir.join("bodies"))
    }

    fn sample_record() -> CaptureRecord {
        CaptureRecord {
            evidence: Default::default(),
            exchange_id: "ex-test".to_string(),
            timestamp: "2026-07-26T00:00:00Z".to_string(),
            duration_ms: 10,
            request: RequestLogRecord::default(),
            response: ResponseLogRecord::default(),
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: String::new(),
            probe_id: None,
            transport_flags: vec![],
        }
    }

    fn sample_artifacts() -> TransportArtifacts {
        TransportArtifacts {
            request_body: Vec::new(),
            body: b"data: hello\n\n".to_vec(),
            raw_response_body: Some(b"data: hello\n\n".to_vec()),
            response_evidence: crate::models::EvidenceState::Complete,
            timing: TimingLog {
                granularity: "transport-read".to_string(),
                version: 1,
                chunks: vec![ChunkArrival {
                    offset_us: 12,
                    len: 13,
                }],
            },
            boundary_artifacts: None,
        }
    }

    #[test]
    fn the_recorder_is_stamped_once_and_never_becomes_a_harness_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let sink = test_sink(dir.path());

        // A direct probe: nothing was launched, so there is no harness to
        // discover, but snoop still knows which snoop wrote the record.
        sink.record(sample_record(), 4242, "default").unwrap();
        let path = sink.channel_router.jsonl_path(4242, "default");
        let line = std::fs::read_to_string(&path).unwrap();
        let written: serde_json::Value =
            serde_json::from_str(line.lines().next().unwrap()).unwrap();

        assert_eq!(
            written["recorder"]["snoop_version"],
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(written["recorder"]["capture_schema"], "snoop.v2");
        assert_eq!(written["recorder"]["redaction_policy"], "hash_secrets_v1");
        assert!(
            written["provenance"].is_null(),
            "recorder facts must not be promoted into a harness manifest: {written}"
        );

        // A record that already carries a recorder keeps it: the sink reports
        // what wrote the record, and does not overwrite a better-informed
        // caller with its own identity.
        let mut preset = sample_record();
        preset.exchange_id = "ex-preset".to_string();
        preset.recorder = Some(crate::models::RecorderInfo {
            snoop_version: "0.0.0-earlier".to_string(),
            capture_schema: "snoop.v2".to_string(),
            redaction_policy: "hash_secrets_v1".to_string(),
        });
        sink.record(preset, 4242, "default").unwrap();
        let all = std::fs::read_to_string(&path).unwrap();
        let second: serde_json::Value = serde_json::from_str(all.lines().nth(1).unwrap()).unwrap();
        assert_eq!(second["recorder"]["snoop_version"], "0.0.0-earlier");
    }

    #[test]
    fn test_write_bytes_sidecar_content_addresses_and_dedupes() {
        let dir = tempfile::tempdir().unwrap();
        let sink = test_sink(dir.path());

        let a = sink
            .write_bytes_sidecar(b"same body", "body", "ex-1")
            .unwrap();
        let b = sink
            .write_bytes_sidecar(b"same body", "body", "ex-2")
            .unwrap();

        // Identical content → same content-addressed path and digest.
        assert_eq!(a.path, b.path);
        assert_eq!(a.digest.sha256, b.digest.sha256);
        assert_eq!(std::fs::read(&a.path).unwrap(), b"same body");
        // Distinct content → distinct path.
        let c = sink.write_bytes_sidecar(b"other", "body", "ex-3").unwrap();
        assert_ne!(a.path, c.path);
    }

    #[test]
    fn test_write_timing_sidecar_is_keyed_by_exchange_id() {
        let dir = tempfile::tempdir().unwrap();
        let sink = test_sink(dir.path());
        let timing = TimingLog {
            granularity: "transport-read".to_string(),
            version: 1,
            chunks: vec![ChunkArrival {
                offset_us: 7,
                len: 3,
            }],
        };

        let a = sink.write_timing_sidecar(&timing, "ex-A").unwrap();
        let b = sink.write_timing_sidecar(&timing, "ex-B").unwrap();

        // Identical timing from different exchanges must NOT collide.
        assert_ne!(a.path, b.path);
        assert!(a.path.contains("ex-A"));
        assert!(b.path.contains("ex-B"));
        // The serialized content round-trips.
        let parsed: TimingLog = serde_json::from_slice(&std::fs::read(&a.path).unwrap()).unwrap();
        assert_eq!(parsed, timing);
    }

    #[test]
    fn test_record_offloads_redacted_request_body_to_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let sink = test_sink(dir.path());
        let jsonl_path = sink.channel_router.jsonl_path(4242, "default");

        let mut record = sample_record();
        record.request.raw_body_json = Some(serde_json::json!({
            "model": "claude-x",
            "metadata": {"authorization": "Bearer sk-embedded-secret"}
        }));
        sink.record(record, 4242, "default").unwrap();

        let line = std::fs::read_to_string(&jsonl_path).unwrap();
        let rec: CaptureRecord = serde_json::from_str(line.trim()).unwrap();
        // Inline body offloaded to a content-addressed sidecar in the sink's dir.
        assert!(rec.request.raw_body_json.is_none());
        let br = rec.request.body_ref.expect("body_ref set by sink");
        assert!(br.path.contains("bodies"));
        assert!(br.path.ends_with(".json"));
        // Sidecar holds the REDACTED body (apply ran before offload).
        let body: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&br.path).unwrap()).unwrap();
        let auth = body["metadata"]["authorization"].as_str().unwrap();
        assert!(auth.contains("sha256:"), "got: {}", auth);
        assert!(!auth.contains("sk-embedded-secret"));
    }

    /// `--targets redacted` must not persist the exact HTTP entities.
    #[test]
    fn redacted_spec_writes_no_raw_http_entity_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let log_dir = dir.path().join("logs").to_string_lossy().to_string();
        let sidecar_dir = dir.path().join("bodies");
        let sink = CaptureSink::new(
            CaptureSpec::redacted(),
            4242,
            log_dir.clone(),
            Arc::new(Mutex::new(ChannelAllocations::default())),
            Arc::new(ChannelRouter::new(log_dir)),
        )
        .with_sidecar_dir(sidecar_dir.clone());
        let mut record = sample_record();
        record.request.http_raw_evidence = crate::models::EvidenceState::Complete;
        record.response.http_raw_evidence = crate::models::EvidenceState::Complete;
        let mut artifacts = sample_artifacts();
        artifacts.request_body = b"{\"api_key\":\"RAWENTITYSECRET\"}".to_vec();
        artifacts.raw_response_body = Some(b"Bearer RAWENTITYSECRET\n".to_vec());
        sink.write_with_artifacts(&record, Some(&artifacts), 4242, "default");

        let jsonl = sink.channel_router.jsonl_path(4242, "default");
        let rec: CaptureRecord =
            serde_json::from_str(std::fs::read_to_string(&jsonl).unwrap().trim()).unwrap();
        assert!(rec.request.http_raw_body_ref.is_none());
        assert!(rec.response.http_raw_body_ref.is_none());
        for entry in walkdir::WalkDir::new(dir.path()).into_iter().flatten() {
            if entry.file_type().is_file() {
                let bytes = std::fs::read(entry.path()).unwrap();
                assert!(
                    !bytes.windows(15).any(|w| w == b"RAWENTITYSECRET"),
                    "raw entity leaked into {}",
                    entry.path().display()
                );
            }
        }
    }

    /// The response `.body` sidecar is byte-exact under `full` and scrubbed
    /// under `redacted`, which keeps no exact entity anywhere.
    #[test]
    fn response_body_sidecar_follows_the_lossless_contract() {
        let secret = b"data: {\"authorization\": \"Bearer scrub_me_1234567890\"}\n\n";
        for (spec, keeps_secret) in [
            (CaptureSpec::full(), true),
            (CaptureSpec::redacted(), false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let log_dir = dir.path().join("logs").to_string_lossy().to_string();
            let sink = CaptureSink::new(
                spec,
                4242,
                log_dir.clone(),
                Arc::new(Mutex::new(ChannelAllocations::default())),
                Arc::new(ChannelRouter::new(log_dir)),
            )
            .with_sidecar_dir(dir.path().join("bodies"));
            let mut record = sample_record();
            record.response.http_raw_evidence = crate::models::EvidenceState::Complete;
            let mut artifacts = sample_artifacts();
            artifacts.body = secret.to_vec();
            artifacts.raw_response_body = Some(secret.to_vec());
            sink.write_with_artifacts(&record, Some(&artifacts), 4242, "default");

            let jsonl = sink.channel_router.jsonl_path(4242, "default");
            let rec: CaptureRecord =
                serde_json::from_str(std::fs::read_to_string(&jsonl).unwrap().trim()).unwrap();
            let body = std::fs::read(&rec.response.body_ref.unwrap().path).unwrap();
            assert_eq!(
                body.windows(19).any(|w| w == b"scrub_me_1234567890"),
                keeps_secret,
                "{body:?}"
            );
            let http_raw: Vec<_> = walkdir::WalkDir::new(dir.path())
                .into_iter()
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "body"))
                .map(|e| e.path().to_path_buf())
                .collect();
            assert_eq!(rec.response.http_raw_body_ref.is_some(), keeps_secret);
            let _ = http_raw;
        }
    }

    #[test]
    fn test_write_with_artifacts_gated_on_body_spec() {
        let dir = tempfile::tempdir().unwrap();
        let sink = test_sink(dir.path());
        let jsonl_path = sink.channel_router.jsonl_path(4242, "default");

        // Full spec (body on) → both sidecar refs populated in the record.
        sink.write_with_artifacts(&sample_record(), Some(&sample_artifacts()), 4242, "default");
        let line = std::fs::read_to_string(&jsonl_path).unwrap();
        let rec: CaptureRecord = serde_json::from_str(line.trim()).unwrap();
        assert!(rec.response.body_ref.is_some());
        assert!(rec.response.timing_ref.is_some());

        // Shape spec (body off) → no sidecar refs.
        let dir2 = tempfile::tempdir().unwrap();
        let log_dir2 = dir2.path().join("logs").to_string_lossy().to_string();
        let sink2 = CaptureSink::new(
            CaptureSpec::shape(),
            4242,
            log_dir2.clone(),
            Arc::new(Mutex::new(ChannelAllocations::default())),
            Arc::new(ChannelRouter::new(log_dir2)),
        )
        .with_sidecar_dir(dir2.path().join("bodies"));
        let jsonl2 = sink2.channel_router.jsonl_path(4242, "default");
        sink2.write_with_artifacts(&sample_record(), Some(&sample_artifacts()), 4242, "default");
        let line2 = std::fs::read_to_string(&jsonl2).unwrap();
        let rec2: CaptureRecord = serde_json::from_str(line2.trim()).unwrap();
        assert!(rec2.response.body_ref.is_none());
        assert!(rec2.response.timing_ref.is_none());
    }

    #[test]
    fn test_record_stamps_channel_as_out_of_band_identity() {
        let dir = tempfile::tempdir().unwrap();
        let sink = test_sink(dir.path());

        // Named channel is recorded; "default" carries no identity.
        sink.record(sample_record(), 4242, "pi").unwrap();
        sink.record(sample_record(), 4242, "default").unwrap();

        let read = |ch: &str| -> CaptureRecord {
            let line = std::fs::read_to_string(sink.channel_router.jsonl_path(4242, ch)).unwrap();
            serde_json::from_str(line.lines().next().unwrap()).unwrap()
        };
        assert_eq!(read("pi").channel, "pi");
        assert_eq!(read("default").channel, "");
    }
}
