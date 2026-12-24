//! Stdio relay and capture: raw stdin/stdout/stderr journal + derived exchanges.
//!
//! Relays bytes immediately between parent and child pipes without re-encoding
//! or holding partial writes on the wire. Off the relay path, decodes NDJSON,
//! LSP/MCP `Content-Length` headers, and line/raw streams, appending exact byte
//! sidecars to `<session_id>.stdio.jsonl` before forwarding each chunk so
//! bidirectional JSON-RPC causality (`stdin -> stdout` and reverse
//! `stdout -> stdin` requests) is strictly ordered.

use crate::capture_sink::{CaptureSink, RecordSink, StdioJournal};
use crate::capture_spec::CaptureSpec;
use crate::models::{
    CaptureRecord, ChunkArrival, DurationBasis, EvidenceState, RecordEvidence, RequestLogRecord,
    ResponseLogRecord, RunManifest, StdioLink, TimingLog,
};
use crate::pipeline::{TransportArtifacts, body_preview_from_bytes, shape_request};
use crate::reported_model::{NON_STREAM_EVENT_INDEX, ReportedModel};
use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde_json::Value;
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

pub const STDIO_TURN_DERIVATION_VERSION: &str = "snoop.stdio-turn.v1";

/// Maximum unframed chunk buffered before flushing a `"raw"` frame segment.
/// Never terminates the child's pipe: stdio logs or binary dumps keep flowing.
pub const MAX_STDIO_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum header block scanned when probing for `Content-Length:`.
const MAX_CONTENT_LENGTH_HEADER_BYTES: usize = 4096;

#[derive(Debug, Clone)]
pub struct StdioCaptureOptions {
    pub log_dir: PathBuf,
    pub channel: String,
    pub capture_spec: CaptureSpec,
    pub provenance: Option<RunManifest>,
    pub stdout_log: Option<PathBuf>,
    pub install_signal_handlers: bool,
}

#[derive(Debug, Clone)]
pub struct StdioSessionOutcome {
    pub session_id: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub success: bool,
    pub capture_jsonl_path: PathBuf,
    pub journal_path: Option<PathBuf>,
    pub exchanges_written: u64,
}

/// Resolve out-of-band stdio channel:
/// explicit `--channel` > `$SNOOP_CHANNEL` > recognized harness cmdline > `"default"`.
pub fn resolve_stdio_channel(explicit: Option<&str>, argv: &[String]) -> String {
    if let Some(ch) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return ch.to_string();
    }
    if let Ok(env_ch) = std::env::var("SNOOP_CHANNEL") {
        let trimmed = env_ch.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let arg_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    if let Some(harness) = crate::peer_identity::identify_cmdline(&arg_refs) {
        return harness;
    }
    "default".to_string()
}

// ---------------------------------------------------------------------------
// Off-path stream framing (NDJSON, Content-Length, plain lines, raw chunks)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    Stdin,
    Stdout,
    Stderr,
}

impl StreamKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StreamKind::Stdin => "stdin",
            StreamKind::Stdout => "stdout",
            StreamKind::Stderr => "stderr",
        }
    }

    pub fn direction_str(self) -> &'static str {
        match self {
            StreamKind::Stdin => "client",
            StreamKind::Stdout | StreamKind::Stderr => "server",
        }
    }

    pub fn supports_content_length(self) -> bool {
        matches!(self, StreamKind::Stdin | StreamKind::Stdout)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Ndjson,
    ContentLength,
    Line,
    Raw,
}

impl Framing {
    pub fn as_str(self) -> &'static str {
        match self {
            Framing::Ndjson => "ndjson",
            Framing::ContentLength => "content-length",
            Framing::Line => "line",
            Framing::Raw => "raw",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    pub framing: Framing,
    /// Stripped message payload (without `Content-Length` headers or trailing `\r?\n`).
    pub payload: Vec<u8>,
    /// Exact contiguous wire bytes from the stream; concatenating `wire` across
    /// all frames of a stream reproduces the stream byte-for-byte.
    pub wire: Vec<u8>,
}

pub struct FrameDecoder {
    stream: StreamKind,
    buf: Vec<u8>,
}

impl FrameDecoder {
    pub fn new(stream: StreamKind) -> Self {
        Self {
            stream,
            buf: Vec::new(),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Vec<DecodedFrame> {
        if bytes.is_empty() {
            return Vec::new();
        }
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            if self.buf.is_empty() {
                break;
            }
            if self.stream.supports_content_length() && starts_with_content_length_prefix(&self.buf)
            {
                match try_parse_content_length_frame(&self.buf) {
                    ContentLengthProbe::Complete {
                        header_len,
                        body_len,
                    } => {
                        let total = header_len + body_len;
                        let wire = self.buf[..total].to_vec();
                        let payload = wire[header_len..total].to_vec();
                        self.buf.drain(..total);
                        out.push(DecodedFrame {
                            framing: Framing::ContentLength,
                            payload,
                            wire,
                        });
                        continue;
                    }
                    ContentLengthProbe::NeedMoreBytes => {
                        break;
                    }
                    ContentLengthProbe::NotContentLength => {
                        // Fall through to line framing.
                    }
                }
            }

            if let Some(nl) = self.buf.iter().position(|&b| b == b'\n') {
                let wire = self.buf[..=nl].to_vec();
                let body_end = if nl > 0 && wire[nl - 1] == b'\r' {
                    nl - 1
                } else {
                    nl
                };
                let payload = wire[..body_end].to_vec();
                self.buf.drain(..=nl);
                let framing = classify_line_payload(&payload);
                out.push(DecodedFrame {
                    framing,
                    payload,
                    wire,
                });
                continue;
            }

            if self.buf.len() >= MAX_STDIO_FRAME_BYTES {
                let wire = std::mem::take(&mut self.buf);
                let payload = wire.clone();
                out.push(DecodedFrame {
                    framing: Framing::Raw,
                    payload,
                    wire,
                });
            }
            break;
        }
        out
    }

    pub fn flush_eof(&mut self) -> Option<DecodedFrame> {
        if self.buf.is_empty() {
            return None;
        }
        let wire = std::mem::take(&mut self.buf);
        let trimmed = trim_ascii_whitespace(&wire);
        let framing = if !trimmed.is_empty() && serde_json::from_slice::<Value>(trimmed).is_ok() {
            Framing::Ndjson
        } else {
            Framing::Raw
        };
        Some(DecodedFrame {
            framing,
            payload: wire.clone(),
            wire,
        })
    }
}

fn classify_line_payload(payload: &[u8]) -> Framing {
    let trimmed = trim_ascii_whitespace(payload);
    if !trimmed.is_empty() && serde_json::from_slice::<Value>(trimmed).is_ok() {
        Framing::Ndjson
    } else {
        Framing::Line
    }
}

fn trim_ascii_whitespace(mut b: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = b.split_first() {
        if first.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = b.split_last() {
        if last.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    b
}

enum ContentLengthProbe {
    Complete { header_len: usize, body_len: usize },
    NeedMoreBytes,
    NotContentLength,
}

fn starts_with_content_length_prefix(buf: &[u8]) -> bool {
    const PREFIX: &[u8] = b"content-length:";
    let cmp_len = buf.len().min(PREFIX.len());
    buf[..cmp_len].eq_ignore_ascii_case(&PREFIX[..cmp_len])
}

fn try_parse_content_length_frame(buf: &[u8]) -> ContentLengthProbe {
    const PREFIX: &[u8] = b"content-length:";
    if buf.len() < PREFIX.len() {
        return ContentLengthProbe::NeedMoreBytes;
    }
    if !buf[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return ContentLengthProbe::NotContentLength;
    }

    let search_cap = buf.len().min(MAX_CONTENT_LENGTH_HEADER_BYTES);
    let header_split = find_header_terminator(&buf[..search_cap]);
    let Some((headers_end, sep_len)) = header_split else {
        // If we already have a full first line and its value is not a valid
        // integer, stop waiting and treat it as an ordinary line.
        if let Some(first_nl) = buf[..search_cap].iter().position(|&b| b == b'\n') {
            let first_line = &buf[PREFIX.len()..first_nl];
            let val_str = std::str::from_utf8(trim_ascii_whitespace(first_line)).ok();
            if val_str.and_then(|s| s.parse::<usize>().ok()).is_none() {
                return ContentLengthProbe::NotContentLength;
            }
        }
        if buf.len() >= MAX_CONTENT_LENGTH_HEADER_BYTES {
            return ContentLengthProbe::NotContentLength;
        }
        return ContentLengthProbe::NeedMoreBytes;
    };

    let header_block = &buf[..headers_end];
    let Some(header_text) = std::str::from_utf8(header_block).ok() else {
        return ContentLengthProbe::NotContentLength;
    };
    let mut content_len: Option<usize> = None;
    for line in header_text.lines() {
        let line = line.trim_end_matches('\r');
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                let Ok(parsed) = value.trim().parse::<usize>() else {
                    return ContentLengthProbe::NotContentLength;
                };
                if parsed > MAX_STDIO_FRAME_BYTES {
                    return ContentLengthProbe::NotContentLength;
                }
                content_len = Some(parsed);
            }
        } else {
            return ContentLengthProbe::NotContentLength;
        }
    }
    let Some(body_len) = content_len else {
        return ContentLengthProbe::NotContentLength;
    };
    let header_len = headers_end + sep_len;
    if buf.len() < header_len + body_len {
        return ContentLengthProbe::NeedMoreBytes;
    }
    ContentLengthProbe::Complete {
        header_len,
        body_len,
    }
}

fn find_header_terminator(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if buf[i..].starts_with(b"\r\n\r\n") {
            return Some((i, 4));
        }
        if buf[i..].starts_with(b"\n\n") {
            return Some((i, 2));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 classification & SessionRecorder
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RpcDirection {
    /// Request sent on `stdin`, answered on `stdout`.
    ClientToServer,
    /// Reverse request sent on `stdout`, answered on `stdin`.
    ServerToClient,
}

impl RpcDirection {
    fn as_str(self) -> &'static str {
        match self {
            RpcDirection::ClientToServer => "client-to-server",
            RpcDirection::ServerToClient => "server-to-client",
        }
    }

    fn host(self) -> &'static str {
        match self {
            RpcDirection::ClientToServer => "stdio",
            RpcDirection::ServerToClient => "stdio.client",
        }
    }
}

enum ClassifiedJson {
    Request {
        id: Value,
        id_key: String,
        method: String,
        doc: Value,
    },
    Notification {
        method: String,
        doc: Value,
    },
    Response {
        id: Value,
        id_key: Option<String>,
        doc: Value,
    },
    Batch(Vec<Value>),
    OtherJson(Value),
}

fn classify_json_value(v: Value) -> ClassifiedJson {
    match v {
        Value::Array(items) if !items.is_empty() && items.iter().all(Value::is_object) => {
            ClassifiedJson::Batch(items)
        }
        Value::Object(ref map) => {
            if let Some(method) = map.get("method").and_then(Value::as_str) {
                let method = method.to_string();
                match map.get("id") {
                    Some(id) if !id.is_null() => {
                        let id_clone = id.clone();
                        let id_key = canonical_rpc_id(id);
                        ClassifiedJson::Request {
                            id: id_clone,
                            id_key,
                            method,
                            doc: v,
                        }
                    }
                    _ => ClassifiedJson::Notification { method, doc: v },
                }
            } else if map.contains_key("result") || map.contains_key("error") {
                let id = map.get("id").cloned().unwrap_or(Value::Null);
                let id_key = (!id.is_null()).then(|| canonical_rpc_id(&id));
                ClassifiedJson::Response { id, id_key, doc: v }
            } else {
                ClassifiedJson::OtherJson(v)
            }
        }
        other => ClassifiedJson::OtherJson(other),
    }
}

fn canonical_rpc_id(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

struct PendingRpc {
    exchange_id: String,
    timestamp: String,
    start: Instant,
    direction: RpcDirection,
    rpc_id: Value,
    rpc_id_key: String,
    session_key: Option<String>,
    framing: Framing,
    request: RequestLogRecord,
    request_body: Vec<u8>,
    request_sequence: Option<u64>,
    stream_body: Vec<u8>,
    chunks: Vec<ChunkArrival>,
    event_counts: BTreeMap<String, u64>,
    events: usize,
    response_sequences: Vec<u64>,
}

struct PendingRawInput {
    timestamp: String,
    start: Instant,
    framing: Framing,
    payload: Vec<u8>,
    sequence: Option<u64>,
}

enum ClientQueueSlot {
    Rpc(Box<PendingRpc>),
    RawInput(PendingRawInput),
    Ready(Box<(CaptureRecord, TransportArtifacts)>),
}

struct RawTurn {
    exchange_id: String,
    timestamp: String,
    start: Instant,
    request: RequestLogRecord,
    request_body: Vec<u8>,
    request_sequence: Option<u64>,
    response_body: Vec<u8>,
    chunks: Vec<ChunkArrival>,
    response_sequences: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownKind {
    NormalExit(Option<i32>),
    Signal(i32),
}

struct SessionRecorder<'a> {
    session_id: String,
    channel: String,
    provenance: Option<RunManifest>,
    sink: &'a CaptureSink,
    journal: Option<StdioJournal<'a>>,
    journal_path_str: Option<String>,
    stdin_decoder: FrameDecoder,
    stdout_decoder: FrameDecoder,
    stderr_decoder: FrameDecoder,
    /// FIFO queue of client-originated (`stdin`) requests, notifications, and
    /// raw lines so pipelined notifications stay ordered behind prior requests.
    client_queue: VecDeque<ClientQueueSlot>,
    /// Active reverse (`stdout -> stdin`) requests awaiting client replies.
    server_pending: Vec<PendingRpc>,
    /// Fallback non-JSON-RPC turn accumulator (e.g. `echo hello` or stream-json).
    raw_turn: Option<RawTurn>,
    saw_structured_rpc: bool,
    client_wire_harness: Option<String>,
    server_wire_harness: Option<String>,
    active_session_model: Option<String>,
    exchanges_written: u64,
}

impl<'a> SessionRecorder<'a> {
    fn new(
        session_id: String,
        channel: String,
        provenance: Option<RunManifest>,
        sink: &'a CaptureSink,
        journal: Option<StdioJournal<'a>>,
    ) -> Self {
        let journal_path_str = journal
            .as_ref()
            .map(|j| j.path().to_string_lossy().into_owned());
        Self {
            session_id,
            channel,
            provenance,
            sink,
            journal,
            journal_path_str,
            stdin_decoder: FrameDecoder::new(StreamKind::Stdin),
            stdout_decoder: FrameDecoder::new(StreamKind::Stdout),
            stderr_decoder: FrameDecoder::new(StreamKind::Stderr),
            client_queue: VecDeque::new(),
            server_pending: Vec::new(),
            raw_turn: None,
            saw_structured_rpc: false,
            client_wire_harness: None,
            server_wire_harness: None,
            active_session_model: None,
            exchanges_written: 0,
        }
    }

    fn ingest_chunk(&mut self, stream: StreamKind, bytes: &[u8]) {
        let frames = match stream {
            StreamKind::Stdin => self.stdin_decoder.push(bytes),
            StreamKind::Stdout => self.stdout_decoder.push(bytes),
            StreamKind::Stderr => self.stderr_decoder.push(bytes),
        };
        for frame in frames {
            self.process_frame(stream, frame);
        }
    }

    fn ingest_eof(&mut self, stream: StreamKind) {
        let tail = match stream {
            StreamKind::Stdin => self.stdin_decoder.flush_eof(),
            StreamKind::Stdout => self.stdout_decoder.flush_eof(),
            StreamKind::Stderr => self.stderr_decoder.flush_eof(),
        };
        if let Some(frame) = tail {
            self.process_frame(stream, frame);
        }
    }

    fn process_frame(&mut self, stream: StreamKind, frame: DecodedFrame) {
        let seq = if let Some(journal) = &mut self.journal {
            journal
                .record(
                    stream.as_str(),
                    stream.direction_str(),
                    frame.framing.as_str(),
                    &frame.payload,
                    &frame.wire,
                )
                .ok()
        } else {
            None
        };

        if stream == StreamKind::Stderr {
            return;
        }

        let trimmed = trim_ascii_whitespace(&frame.payload);
        if trimmed.is_empty() {
            return;
        }

        if let Ok(json_val) = serde_json::from_slice::<Value>(trimmed) {
            self.process_json_frame(stream, frame.framing, &frame.payload, seq, json_val);
        } else {
            self.process_raw_frame(stream, frame.framing, &frame.payload, seq);
        }
    }

    fn process_json_frame(
        &mut self,
        stream: StreamKind,
        framing: Framing,
        payload_bytes: &[u8],
        seq: Option<u64>,
        json_val: Value,
    ) {
        match classify_json_value(json_val) {
            ClassifiedJson::Batch(items) => {
                for item in items {
                    let item_bytes = serde_json::to_vec(&item).unwrap_or_default();
                    self.process_json_frame(stream, framing, &item_bytes, seq, item);
                }
            }
            ClassifiedJson::Request {
                id,
                id_key,
                method,
                doc,
            } => {
                self.saw_structured_rpc = true;
                self.observe_request_metadata(stream, &method, &doc);
                let direction = if stream == StreamKind::Stdin {
                    RpcDirection::ClientToServer
                } else {
                    RpcDirection::ServerToClient
                };
                let pending = self.open_pending_rpc(
                    direction,
                    id,
                    id_key.clone(),
                    &method,
                    &doc,
                    payload_bytes,
                    framing,
                    seq,
                );
                match direction {
                    RpcDirection::ClientToServer => {
                        self.retire_duplicate_client_id(&id_key);
                        self.client_queue
                            .push_back(ClientQueueSlot::Rpc(Box::new(pending)));
                    }
                    RpcDirection::ServerToClient => {
                        self.retire_duplicate_server_id(&id_key);
                        self.server_pending.push(pending);
                    }
                }
            }
            ClassifiedJson::Notification { method, doc } => {
                self.saw_structured_rpc = true;
                self.observe_request_metadata(stream, &method, &doc);
                if stream == StreamKind::Stdout {
                    if self.attach_server_notification(&method, &doc, payload_bytes, seq) {
                        return;
                    }
                    let built = self.build_notification_record(
                        RpcDirection::ServerToClient,
                        &method,
                        payload_bytes,
                        framing,
                        seq,
                    );
                    self.commit_record(&built.0, &built.1);
                } else {
                    let built = self.build_notification_record(
                        RpcDirection::ClientToServer,
                        &method,
                        payload_bytes,
                        framing,
                        seq,
                    );
                    self.client_queue
                        .push_back(ClientQueueSlot::Ready(Box::new(built)));
                    self.drain_ready_client_front();
                }
            }
            ClassifiedJson::Response { id, id_key, doc } => {
                self.saw_structured_rpc = true;
                self.observe_response_metadata(stream, &doc);
                if stream == StreamKind::Stdout {
                    if let Some(ref key) = id_key {
                        if let Some(completed) =
                            self.complete_client_rpc(key, &doc, payload_bytes, framing, seq)
                        {
                            self.replace_or_commit_client_slot(completed);
                            return;
                        }
                    }
                    // Null-id or unmatched JSON-RPC error on stdout: pair with
                    // the earliest pending raw/invalid input on stdin if present.
                    let completed = self.complete_null_or_unmatched_stdout_response(
                        id,
                        &doc,
                        payload_bytes,
                        framing,
                        seq,
                    );
                    self.commit_or_queue_unmatched(completed);
                } else {
                    // Response on stdin answers a reverse server->client request!
                    if let Some(ref key) = id_key {
                        if let Some(pos) = self
                            .server_pending
                            .iter()
                            .position(|p| p.rpc_id_key == *key)
                        {
                            let pending = self.server_pending.remove(pos);
                            let (rec, art) = self.finish_rpc_with_response(
                                pending,
                                &doc,
                                payload_bytes,
                                framing,
                                seq,
                            );
                            self.commit_record(&rec, &art);
                            return;
                        }
                    }
                    let (rec, art) = self.build_unmatched_response_record(
                        RpcDirection::ServerToClient,
                        id,
                        &doc,
                        payload_bytes,
                        framing,
                        seq,
                    );
                    self.commit_record(&rec, &art);
                }
            }
            ClassifiedJson::OtherJson(doc) => {
                // Non-JSON-RPC JSON (e.g. `[1]` invalid request or stream-json).
                if stream == StreamKind::Stdin {
                    if self.saw_structured_rpc {
                        self.client_queue
                            .push_back(ClientQueueSlot::RawInput(PendingRawInput {
                                timestamp: Utc::now().to_rfc3339(),
                                start: Instant::now(),
                                framing,
                                payload: payload_bytes.to_vec(),
                                sequence: seq,
                            }));
                    } else {
                        self.flush_raw_turn(200, &[]);
                        let path = doc
                            .get("type")
                            .and_then(Value::as_str)
                            .map(|t| format!("/{}", t.trim_start_matches('/')))
                            .unwrap_or_else(|| "/stdio".to_string());
                        self.open_raw_turn(&path, payload_bytes, seq);
                    }
                } else {
                    self.append_raw_turn_output(payload_bytes, seq);
                }
            }
        }
    }

    fn process_raw_frame(
        &mut self,
        stream: StreamKind,
        framing: Framing,
        payload_bytes: &[u8],
        seq: Option<u64>,
    ) {
        if stream == StreamKind::Stdin {
            if self.saw_structured_rpc {
                self.client_queue
                    .push_back(ClientQueueSlot::RawInput(PendingRawInput {
                        timestamp: Utc::now().to_rfc3339(),
                        start: Instant::now(),
                        framing,
                        payload: payload_bytes.to_vec(),
                        sequence: seq,
                    }));
            } else {
                self.flush_raw_turn(200, &[]);
                self.open_raw_turn("/stdio", payload_bytes, seq);
            }
        } else {
            // Retain trailing newline in raw text preview when line-framed.
            let mut line_with_nl = payload_bytes.to_vec();
            if framing == Framing::Line {
                line_with_nl.push(b'\n');
            }
            self.append_raw_turn_output(&line_with_nl, seq);
        }
    }

    fn observe_request_metadata(&mut self, stream: StreamKind, method: &str, doc: &Value) {
        if method == "initialize" && stream == StreamKind::Stdin {
            if let Some(name) = doc
                .pointer("/params/clientInfo/name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                self.client_wire_harness = Some(name.to_string());
            }
        }
        if let Some(m) = extract_request_model(method, doc) {
            self.active_session_model = Some(m);
        }
    }

    fn observe_response_metadata(&mut self, stream: StreamKind, doc: &Value) {
        if stream == StreamKind::Stdout {
            if let Some(name) = doc
                .pointer("/result/agentInfo/name")
                .or_else(|| doc.pointer("/result/serverInfo/name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                self.server_wire_harness = Some(name.to_string());
            }
            for rm in collect_stdio_reported_models(doc, NON_STREAM_EVENT_INDEX) {
                self.active_session_model = Some(rm.model);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_pending_rpc(
        &self,
        direction: RpcDirection,
        rpc_id: Value,
        rpc_id_key: String,
        method: &str,
        doc: &Value,
        payload_bytes: &[u8],
        framing: Framing,
        seq: Option<u64>,
    ) -> PendingRpc {
        let host = direction.host();
        let path = format!("/{}", method.trim_start_matches('/'));
        let url = format!("stdio://{host}{path}");
        let mut request = shape_request(
            "STDIO",
            &path,
            &url,
            host,
            &BTreeMap::new(),
            payload_bytes,
            Vec::new(),
        );
        request.http_raw_evidence = if payload_bytes.is_empty() {
            EvidenceState::NoEntity
        } else {
            EvidenceState::Complete
        };
        if let Some(h) = self.wire_harness_for(direction) {
            request.harness = h;
        }
        if let Some(model) =
            extract_request_model(method, doc).or_else(|| self.active_session_model.clone())
        {
            if request.model == "Unknown" {
                request.model = model.clone();
            }
            if request.known_params.model.is_none() {
                request.known_params.model = Some(model);
            }
        }
        let session_key = doc
            .pointer("/params/sessionId")
            .and_then(Value::as_str)
            .map(str::to_string);

        PendingRpc {
            exchange_id: uuid::Uuid::now_v7().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            start: Instant::now(),
            direction,
            rpc_id,
            rpc_id_key,
            session_key,
            framing,
            request,
            request_body: payload_bytes.to_vec(),
            request_sequence: seq,
            stream_body: Vec::new(),
            chunks: Vec::new(),
            event_counts: BTreeMap::new(),
            events: 0,
            response_sequences: Vec::new(),
        }
    }

    fn wire_harness_for(&self, direction: RpcDirection) -> Option<String> {
        match direction {
            RpcDirection::ClientToServer => self.client_wire_harness.clone(),
            RpcDirection::ServerToClient => self.server_wire_harness.clone(),
        }
    }

    fn attach_server_notification(
        &mut self,
        method: &str,
        doc: &Value,
        payload_bytes: &[u8],
        seq: Option<u64>,
    ) -> bool {
        let notif_session = doc.pointer("/params/sessionId").and_then(Value::as_str);
        let mut target_idx: Option<usize> = None;
        if let Some(sess) = notif_session {
            for (idx, slot) in self.client_queue.iter().enumerate() {
                if let ClientQueueSlot::Rpc(rpc) = slot {
                    if rpc.session_key.as_deref() == Some(sess) {
                        target_idx = Some(idx);
                        break;
                    }
                }
            }
        }
        if target_idx.is_none() {
            for (idx, slot) in self.client_queue.iter().enumerate() {
                if matches!(slot, ClientQueueSlot::Rpc(_)) {
                    target_idx = Some(idx);
                    break;
                }
            }
        }
        let Some(idx) = target_idx else {
            return false;
        };
        if let Some(ClientQueueSlot::Rpc(rpc)) = self.client_queue.get_mut(idx) {
            push_stdio_sse_event(rpc, Some(method), payload_bytes, seq);
            return true;
        }
        false
    }

    fn complete_client_rpc(
        &mut self,
        id_key: &str,
        doc: &Value,
        payload_bytes: &[u8],
        framing: Framing,
        seq: Option<u64>,
    ) -> Option<(usize, (CaptureRecord, TransportArtifacts))> {
        let pos = self.client_queue.iter().position(|slot| match slot {
            ClientQueueSlot::Rpc(p) => p.rpc_id_key == id_key,
            _ => false,
        })?;
        // Take the slot temporarily; if pos == 0 we pop and drain ready slots,
        // otherwise we swap `Ready` into `pos` to preserve arrival ordering.
        let slot = self.client_queue.remove(pos)?;
        let ClientQueueSlot::Rpc(pending) = slot else {
            unreachable!();
        };
        let built = self.finish_rpc_with_response(*pending, doc, payload_bytes, framing, seq);
        Some((pos, built))
    }

    fn replace_or_commit_client_slot(
        &mut self,
        (pos, built): (usize, (CaptureRecord, TransportArtifacts)),
    ) {
        if pos == 0 {
            self.commit_record(&built.0, &built.1);
            self.drain_ready_client_front();
        } else {
            self.client_queue
                .insert(pos, ClientQueueSlot::Ready(Box::new(built)));
            self.drain_ready_client_front();
        }
    }

    fn complete_null_or_unmatched_stdout_response(
        &mut self,
        id: Value,
        doc: &Value,
        payload_bytes: &[u8],
        framing: Framing,
        seq: Option<u64>,
    ) -> Option<(usize, (CaptureRecord, TransportArtifacts))> {
        if let Some(pos) = self
            .client_queue
            .iter()
            .position(|slot| matches!(slot, ClientQueueSlot::RawInput(_)))
        {
            let slot = self.client_queue.remove(pos)?;
            let ClientQueueSlot::RawInput(raw_in) = slot else {
                unreachable!();
            };
            let mut request = shape_request(
                "STDIO",
                "/jsonrpc/error",
                "stdio://stdio/jsonrpc/error",
                "stdio",
                &BTreeMap::new(),
                &raw_in.payload,
                Vec::new(),
            );
            request.http_raw_evidence = EvidenceState::Complete;
            if let Some(h) = self.wire_harness_for(RpcDirection::ClientToServer) {
                request.harness = h;
            }
            let pending = PendingRpc {
                exchange_id: uuid::Uuid::now_v7().to_string(),
                timestamp: raw_in.timestamp,
                start: raw_in.start,
                direction: RpcDirection::ClientToServer,
                rpc_id: id,
                rpc_id_key: String::new(),
                session_key: None,
                framing: raw_in.framing,
                request,
                request_body: raw_in.payload,
                request_sequence: raw_in.sequence,
                stream_body: Vec::new(),
                chunks: Vec::new(),
                event_counts: BTreeMap::new(),
                events: 0,
                response_sequences: Vec::new(),
            };
            let built = self.finish_rpc_with_response(pending, doc, payload_bytes, framing, seq);
            return Some((pos, built));
        }
        let built = self.build_unmatched_response_record(
            RpcDirection::ClientToServer,
            id,
            doc,
            payload_bytes,
            framing,
            seq,
        );
        Some((0, built))
    }

    fn commit_or_queue_unmatched(
        &mut self,
        item: Option<(usize, (CaptureRecord, TransportArtifacts))>,
    ) {
        let Some((pos, built)) = item else {
            return;
        };
        if pos == 0 && self.client_queue.is_empty() {
            self.commit_record(&built.0, &built.1);
        } else if pos == 0 {
            self.commit_record(&built.0, &built.1);
            self.drain_ready_client_front();
        } else {
            self.client_queue
                .insert(pos, ClientQueueSlot::Ready(Box::new(built)));
            self.drain_ready_client_front();
        }
    }

    fn drain_ready_client_front(&mut self) {
        while matches!(self.client_queue.front(), Some(ClientQueueSlot::Ready(_))) {
            let Some(ClientQueueSlot::Ready(boxed)) = self.client_queue.pop_front() else {
                break;
            };
            let (rec, art) = *boxed;
            self.commit_record(&rec, &art);
        }
    }

    fn retire_duplicate_client_id(&mut self, id_key: &str) {
        if let Some(pos) = self.client_queue.iter().position(|slot| match slot {
            ClientQueueSlot::Rpc(p) => p.rpc_id_key == id_key,
            _ => false,
        }) {
            if let Some(ClientQueueSlot::Rpc(stale)) = self.client_queue.remove(pos) {
                let built = self.finish_unanswered_rpc(
                    *stale,
                    &[
                        "stream-truncated-by-transport-error",
                        "stdio-unanswered",
                        "stdio-duplicate-id",
                    ],
                );
                self.replace_or_commit_client_slot((pos, built));
            }
        }
    }

    fn retire_duplicate_server_id(&mut self, id_key: &str) {
        if let Some(pos) = self
            .server_pending
            .iter()
            .position(|p| p.rpc_id_key == id_key)
        {
            let stale = self.server_pending.remove(pos);
            let (rec, art) = self.finish_unanswered_rpc(
                stale,
                &[
                    "stream-truncated-by-transport-error",
                    "stdio-unanswered",
                    "stdio-duplicate-id",
                ],
            );
            self.commit_record(&rec, &art);
        }
    }

    fn base_flags(&self, framing: Framing) -> Vec<String> {
        let mut flags = vec!["stdio".to_string()];
        if self.journal_path_str.is_some() {
            flags.push("stdio-raw".to_string());
        }
        if framing == Framing::ContentLength {
            flags.push("stdio-content-length".to_string());
        }
        flags
    }

    fn finish_rpc_with_response(
        &self,
        mut pending: PendingRpc,
        resp_doc: &Value,
        resp_bytes: &[u8],
        resp_framing: Framing,
        resp_seq: Option<u64>,
    ) -> (CaptureRecord, TransportArtifacts) {
        let duration_us = pending.start.elapsed().as_micros() as u64;
        let status = jsonrpc_status(resp_doc);
        let mut resp_headers = BTreeMap::new();
        if let Some(code) = resp_doc.pointer("/error/code").and_then(Value::as_i64) {
            resp_headers.insert("x-jsonrpc-error-code".to_string(), code.to_string());
        }

        let mut flags = self.base_flags(if resp_framing == Framing::ContentLength {
            Framing::ContentLength
        } else {
            pending.framing
        });

        let (response, artifacts) = if pending.events == 0 {
            if let Some(s) = resp_seq {
                pending.response_sequences.push(s);
            }
            let carving = crate::carver::carve_json(resp_doc);
            let mut reported_models =
                crate::reported_model::reported_models_from_document(&resp_headers, Some(resp_doc));
            extend_unique_models(
                &mut reported_models,
                collect_stdio_reported_models(resp_doc, NON_STREAM_EVENT_INDEX),
            );
            let response = ResponseLogRecord {
                status,
                headers: resp_headers,
                body_preview: body_preview_from_bytes(resp_bytes),
                bytes_len: resp_bytes.len(),
                sse_events_count: 0,
                sse_event_counts: BTreeMap::new(),
                body_ref: None,
                http_raw_body_ref: None,
                http_raw_evidence: EvidenceState::Complete,
                timing_ref: None,
                raw_body_json: Some(resp_doc.clone()),
                carving: Some(carving),
                stream_terminator: None,
                reported_models,
                ..Default::default()
            };
            let artifacts = TransportArtifacts {
                request_body: pending.request_body,
                body: resp_bytes.to_vec(),
                raw_response_body: Some(resp_bytes.to_vec()),
                response_evidence: EvidenceState::Complete,
                timing: TimingLog {
                    granularity: "stdio-message".to_string(),
                    version: 1,
                    chunks: vec![ChunkArrival {
                        offset_us: duration_us,
                        len: resp_bytes.len(),
                    }],
                },
                boundary_artifacts: None,
            };
            (response, artifacts)
        } else {
            flags.push("reframed-by-snoop".to_string());
            let final_event = if resp_doc.get("error").is_some() {
                "error"
            } else {
                "result"
            };
            push_stdio_sse_event(&mut pending, Some(final_event), resp_bytes, resp_seq);
            let blocks = crate::carver::parse_sse_events(&pending.stream_body);
            let mut reported_models =
                crate::reported_model::reported_models_from_events(&resp_headers, &blocks);
            for (idx, block) in blocks.iter().enumerate() {
                if let Ok(ev_doc) = serde_json::from_str::<Value>(&block.data) {
                    extend_unique_models(
                        &mut reported_models,
                        collect_stdio_reported_models(&ev_doc, idx as i64),
                    );
                }
            }
            let carving = crate::carver::carve_sse_blocks(&pending.stream_body, blocks);
            let response = ResponseLogRecord {
                status,
                headers: resp_headers,
                decoded_body_derivation: Some(STDIO_TURN_DERIVATION_VERSION.to_string()),
                body_preview: body_preview_from_bytes(&pending.stream_body),
                bytes_len: pending.stream_body.len(),
                sse_events_count: pending.events,
                sse_event_counts: pending.event_counts,
                body_ref: None,
                http_raw_body_ref: None,
                http_raw_evidence: EvidenceState::NoEntity,
                timing_ref: None,
                raw_body_json: Some(resp_doc.clone()),
                carving: Some(carving),
                stream_terminator: None,
                reported_models,
                ..Default::default()
            };
            let artifacts = TransportArtifacts {
                request_body: pending.request_body,
                body: pending.stream_body,
                raw_response_body: None,
                response_evidence: EvidenceState::Complete,
                timing: TimingLog {
                    granularity: "stdio-message".to_string(),
                    version: 1,
                    chunks: pending.chunks,
                },
                boundary_artifacts: None,
            };
            (response, artifacts)
        };

        let record = CaptureRecord {
            exchange_id: pending.exchange_id,
            timestamp: pending.timestamp,
            duration_ms: duration_us / 1000,
            request: pending.request,
            response,
            provenance: self.provenance.clone(),
            recorder: None,
            ws: None,
            stdio: Some(StdioLink {
                journal_path: self.journal_path_str.clone(),
                session_id: Some(self.session_id.clone()),
                rpc_id: (!pending.rpc_id.is_null()).then_some(pending.rpc_id),
                direction: Some(pending.direction.as_str().to_string()),
                request_sequence: pending.request_sequence,
                response_sequences: pending.response_sequences,
            }),
            channel: String::new(),
            probe_id: None,
            transport_flags: flags,
            evidence: RecordEvidence {
                duration_us: Some(duration_us),
                duration_basis: Some(DurationBasis::StdioRequestToResponse),
                response_timing: EvidenceState::Complete,
                response_timing_empty_reads: None,
                boundaries: None,
            },
        };
        (record, artifacts)
    }

    fn finish_unanswered_rpc(
        &self,
        pending: PendingRpc,
        extra_flags: &[&str],
    ) -> (CaptureRecord, TransportArtifacts) {
        let duration_us = pending.start.elapsed().as_micros() as u64;
        let mut flags = self.base_flags(pending.framing);
        if pending.events > 0 {
            flags.push("reframed-by-snoop".to_string());
        }
        for f in extra_flags {
            flags.push((*f).to_string());
        }
        let blocks = crate::carver::parse_sse_events(&pending.stream_body);
        let carving = if pending.stream_body.is_empty() {
            None
        } else {
            Some(crate::carver::carve_sse_blocks(
                &pending.stream_body,
                blocks,
            ))
        };
        let response = ResponseLogRecord {
            status: 502,
            headers: BTreeMap::new(),
            decoded_body_derivation: (pending.events > 0)
                .then(|| STDIO_TURN_DERIVATION_VERSION.to_string()),
            body_preview: body_preview_from_bytes(&pending.stream_body),
            bytes_len: pending.stream_body.len(),
            sse_events_count: pending.events,
            sse_event_counts: pending.event_counts,
            http_raw_evidence: EvidenceState::NoEntity,
            carving,
            ..Default::default()
        };
        let resp_ev = if pending.chunks.is_empty() {
            EvidenceState::NoEntity
        } else {
            EvidenceState::Interrupted
        };
        let artifacts = TransportArtifacts {
            request_body: pending.request_body,
            body: pending.stream_body,
            raw_response_body: None,
            response_evidence: resp_ev,
            timing: TimingLog {
                granularity: "stdio-message".to_string(),
                version: 1,
                chunks: pending.chunks,
            },
            boundary_artifacts: None,
        };
        let record = CaptureRecord {
            exchange_id: pending.exchange_id,
            timestamp: pending.timestamp,
            duration_ms: duration_us / 1000,
            request: pending.request,
            response,
            provenance: self.provenance.clone(),
            recorder: None,
            ws: None,
            stdio: Some(StdioLink {
                journal_path: self.journal_path_str.clone(),
                session_id: Some(self.session_id.clone()),
                rpc_id: (!pending.rpc_id.is_null()).then_some(pending.rpc_id),
                direction: Some(pending.direction.as_str().to_string()),
                request_sequence: pending.request_sequence,
                response_sequences: pending.response_sequences,
            }),
            channel: String::new(),
            probe_id: None,
            transport_flags: flags,
            evidence: RecordEvidence {
                duration_us: Some(duration_us),
                duration_basis: Some(DurationBasis::StdioRequestToResponse),
                response_timing: resp_ev,
                response_timing_empty_reads: None,
                boundaries: None,
            },
        };
        (record, artifacts)
    }

    fn build_notification_record(
        &self,
        direction: RpcDirection,
        method: &str,
        payload_bytes: &[u8],
        framing: Framing,
        seq: Option<u64>,
    ) -> (CaptureRecord, TransportArtifacts) {
        let host = direction.host();
        let path = format!("/{}", method.trim_start_matches('/'));
        let url = format!("stdio://{host}{path}");
        let mut request = shape_request(
            "STDIO",
            &path,
            &url,
            host,
            &BTreeMap::new(),
            payload_bytes,
            Vec::new(),
        );
        request.http_raw_evidence = EvidenceState::Complete;
        if let Some(h) = self.wire_harness_for(direction) {
            request.harness = h;
        }
        let mut flags = self.base_flags(framing);
        flags.push("stdio-notification".to_string());
        let response = ResponseLogRecord {
            status: 204,
            http_raw_evidence: EvidenceState::NoEntity,
            ..Default::default()
        };
        let artifacts = TransportArtifacts {
            request_body: payload_bytes.to_vec(),
            body: Vec::new(),
            raw_response_body: None,
            response_evidence: EvidenceState::NoEntity,
            timing: TimingLog {
                granularity: "stdio-message".to_string(),
                version: 1,
                chunks: Vec::new(),
            },
            boundary_artifacts: None,
        };
        let record = CaptureRecord {
            exchange_id: uuid::Uuid::now_v7().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            duration_ms: 0,
            request,
            response,
            provenance: self.provenance.clone(),
            recorder: None,
            ws: None,
            stdio: Some(StdioLink {
                journal_path: self.journal_path_str.clone(),
                session_id: Some(self.session_id.clone()),
                rpc_id: None,
                direction: Some(direction.as_str().to_string()),
                request_sequence: seq,
                response_sequences: Vec::new(),
            }),
            channel: String::new(),
            probe_id: None,
            transport_flags: flags,
            evidence: RecordEvidence {
                duration_us: Some(0),
                duration_basis: Some(DurationBasis::StdioRequestToResponse),
                response_timing: EvidenceState::NoEntity,
                response_timing_empty_reads: None,
                boundaries: None,
            },
        };
        (record, artifacts)
    }

    fn build_unmatched_response_record(
        &self,
        direction: RpcDirection,
        rpc_id: Value,
        resp_doc: &Value,
        resp_bytes: &[u8],
        framing: Framing,
        seq: Option<u64>,
    ) -> (CaptureRecord, TransportArtifacts) {
        let host = direction.host();
        let url = format!("stdio://{host}/jsonrpc/response");
        let mut request = shape_request(
            "STDIO",
            "/jsonrpc/response",
            &url,
            host,
            &BTreeMap::new(),
            &[],
            Vec::new(),
        );
        request.http_raw_evidence = EvidenceState::NoEntity;
        let pending = PendingRpc {
            exchange_id: uuid::Uuid::now_v7().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            start: Instant::now(),
            direction,
            rpc_id,
            rpc_id_key: String::new(),
            session_key: None,
            framing,
            request,
            request_body: Vec::new(),
            request_sequence: None,
            stream_body: Vec::new(),
            chunks: Vec::new(),
            event_counts: BTreeMap::new(),
            events: 0,
            response_sequences: Vec::new(),
        };
        let (mut rec, art) =
            self.finish_rpc_with_response(pending, resp_doc, resp_bytes, framing, seq);
        rec.transport_flags
            .push("stdio-unmatched-response".to_string());
        (rec, art)
    }

    fn open_raw_turn(&mut self, path: &str, payload: &[u8], seq: Option<u64>) {
        let url = format!("stdio://stdio{path}");
        let mut request = shape_request(
            "STDIO",
            path,
            &url,
            "stdio",
            &BTreeMap::new(),
            payload,
            Vec::new(),
        );
        request.http_raw_evidence = if payload.is_empty() {
            EvidenceState::NoEntity
        } else {
            EvidenceState::Complete
        };
        self.raw_turn = Some(RawTurn {
            exchange_id: uuid::Uuid::now_v7().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            start: Instant::now(),
            request,
            request_body: payload.to_vec(),
            request_sequence: seq,
            response_body: Vec::new(),
            chunks: Vec::new(),
            response_sequences: Vec::new(),
        });
    }

    fn append_raw_turn_output(&mut self, payload: &[u8], seq: Option<u64>) {
        if self.raw_turn.is_none() {
            self.open_raw_turn("/stdio", &[], None);
        }
        if let Some(turn) = &mut self.raw_turn {
            let offset_us = turn.start.elapsed().as_micros() as u64;
            if turn.response_body.len() + payload.len() <= MAX_STDIO_FRAME_BYTES * 2 {
                turn.response_body.extend_from_slice(payload);
                turn.chunks.push(ChunkArrival {
                    offset_us,
                    len: payload.len(),
                });
                if let Some(s) = seq {
                    turn.response_sequences.push(s);
                }
            }
        }
    }

    fn flush_raw_turn(&mut self, status: u16, extra_flags: &[&str]) {
        let Some(turn) = self.raw_turn.take() else {
            return;
        };
        let duration_us = turn.start.elapsed().as_micros() as u64;
        let mut flags = self.base_flags(Framing::Raw);
        flags.push("stdio-raw-stream".to_string());
        for f in extra_flags {
            flags.push((*f).to_string());
        }
        let raw_json = serde_json::from_slice::<Value>(&turn.response_body).ok();
        let carving = raw_json
            .as_ref()
            .map(crate::carver::carve_json)
            .unwrap_or_else(|| crate::carver::carve_bytes(&turn.response_body));
        let resp_ev = if turn.response_body.is_empty() {
            EvidenceState::NoEntity
        } else {
            EvidenceState::Complete
        };
        let response = ResponseLogRecord {
            status,
            body_preview: body_preview_from_bytes(&turn.response_body),
            bytes_len: turn.response_body.len(),
            http_raw_evidence: resp_ev,
            raw_body_json: raw_json,
            carving: Some(carving),
            ..Default::default()
        };
        let artifacts = TransportArtifacts {
            request_body: turn.request_body,
            body: turn.response_body.clone(),
            raw_response_body: (!turn.response_body.is_empty()).then_some(turn.response_body),
            response_evidence: resp_ev,
            timing: TimingLog {
                granularity: "stdio-chunk".to_string(),
                version: 1,
                chunks: turn.chunks,
            },
            boundary_artifacts: None,
        };
        let record = CaptureRecord {
            exchange_id: turn.exchange_id,
            timestamp: turn.timestamp,
            duration_ms: duration_us / 1000,
            request: turn.request,
            response,
            provenance: self.provenance.clone(),
            recorder: None,
            ws: None,
            stdio: Some(StdioLink {
                journal_path: self.journal_path_str.clone(),
                session_id: Some(self.session_id.clone()),
                rpc_id: None,
                direction: Some(RpcDirection::ClientToServer.as_str().to_string()),
                request_sequence: turn.request_sequence,
                response_sequences: turn.response_sequences,
            }),
            channel: String::new(),
            probe_id: None,
            transport_flags: flags,
            evidence: RecordEvidence {
                duration_us: Some(duration_us),
                duration_basis: Some(DurationBasis::StdioRequestToResponse),
                response_timing: resp_ev,
                response_timing_empty_reads: None,
                boundaries: None,
            },
        };
        self.commit_record(&record, &artifacts);
    }

    fn finalize(
        &mut self,
        shutdown: ShutdownKind,
        stdin_eof: bool,
        stdout_eof: bool,
        stderr_eof: bool,
    ) {
        let unanswered_flags: &[&str] = match shutdown {
            ShutdownKind::NormalExit(_) => {
                &["stream-truncated-by-transport-error", "stdio-unanswered"]
            }
            ShutdownKind::Signal(_) => &[
                "stream-truncated-by-capture-stop",
                "stdio-signal-shutdown",
                "stdio-unanswered",
            ],
        };

        while let Some(slot) = self.client_queue.pop_front() {
            match slot {
                ClientQueueSlot::Ready(boxed) => {
                    let (rec, art) = *boxed;
                    self.commit_record(&rec, &art);
                }
                ClientQueueSlot::Rpc(pending) => {
                    let (rec, art) = self.finish_unanswered_rpc(*pending, unanswered_flags);
                    self.commit_record(&rec, &art);
                }
                ClientQueueSlot::RawInput(raw_in) => {
                    self.open_raw_turn("/stdio", &raw_in.payload, raw_in.sequence);
                    self.flush_raw_turn(200, &[]);
                }
            }
        }

        let server_left = std::mem::take(&mut self.server_pending);
        for pending in server_left {
            let (rec, art) = self.finish_unanswered_rpc(pending, unanswered_flags);
            self.commit_record(&rec, &art);
        }

        let raw_status = match shutdown {
            ShutdownKind::NormalExit(Some(0)) => 200,
            ShutdownKind::NormalExit(_) | ShutdownKind::Signal(_) => 502,
        };
        self.flush_raw_turn(raw_status, &[]);

        if let Some(journal) = &mut self.journal {
            let (reason, exit_code, signal) = match shutdown {
                ShutdownKind::NormalExit(code) => ("child-exit", code, None),
                ShutdownKind::Signal(sig) => ("signal", None, Some(sig)),
            };
            let _ =
                journal.end_session(reason, exit_code, signal, stdin_eof, stdout_eof, stderr_eof);
        }
    }

    fn commit_record(&mut self, record: &CaptureRecord, artifacts: &TransportArtifacts) {
        RecordSink::write_with_artifacts(self.sink, record, Some(artifacts), 0, &self.channel);
        self.exchanges_written += 1;
    }
}

fn push_stdio_sse_event(
    rpc: &mut PendingRpc,
    explicit_event: Option<&str>,
    payload: &[u8],
    seq: Option<u64>,
) {
    let text = String::from_utf8_lossy(payload);
    let event_name = explicit_event
        .map(str::to_string)
        .or_else(|| {
            serde_json::from_slice::<Value>(payload).ok().and_then(|v| {
                v.get("method")
                    .or_else(|| v.get("type"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
        })
        .unwrap_or_else(|| "data".to_string());

    let mut block = Vec::with_capacity(payload.len() + 32);
    block.extend_from_slice(format!("event: {event_name}\n").as_bytes());
    for line in text.split('\n') {
        block.extend_from_slice(b"data: ");
        block.extend_from_slice(line.as_bytes());
        block.push(b'\n');
    }
    block.push(b'\n');

    let offset_us = rpc.start.elapsed().as_micros() as u64;
    rpc.chunks.push(ChunkArrival {
        offset_us,
        len: block.len(),
    });
    rpc.stream_body.extend_from_slice(&block);
    rpc.events += 1;
    *rpc.event_counts.entry(event_name).or_insert(0) += 1;
    if let Some(s) = seq {
        rpc.response_sequences.push(s);
    }
}

fn jsonrpc_status(doc: &Value) -> u16 {
    let Some(err) = doc.get("error") else {
        return 200;
    };
    match err.get("code").and_then(Value::as_i64) {
        Some(-32700 | -32600 | -32602) => 400,
        Some(-32601 | -32002) => 404,
        _ => 500,
    }
}

fn extract_request_model(method: &str, doc: &Value) -> Option<String> {
    if method == "session/set_config_option"
        && doc.pointer("/params/configId").and_then(Value::as_str) == Some("model")
    {
        if let Some(val) = doc.pointer("/params/value").and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    for ptr in ["/params/model", "/params/modelId", "/model"] {
        if let Some(val) = doc.pointer(ptr).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn collect_stdio_reported_models(doc: &Value, event_index: i64) -> Vec<ReportedModel> {
    let mut out = Vec::new();
    for ptr in [
        "/result/model",
        "/result/modelId",
        "/result/models/currentModelId",
        "/result/_meta/modelState/currentModelId",
        "/params/model",
        "/params/modelId",
    ] {
        if let Some(val) = doc.pointer(ptr).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                out.push(ReportedModel {
                    model: trimmed.to_string(),
                    source: "body".to_string(),
                    pointer: Some(ptr.to_string()),
                    event_index,
                });
            }
        }
    }
    if let Some(opts) = doc
        .pointer("/result/configOptions")
        .and_then(Value::as_array)
    {
        for (idx, opt) in opts.iter().enumerate() {
            if opt.get("id").and_then(Value::as_str) == Some("model") {
                if let Some(val) = opt
                    .get("currentValue")
                    .or_else(|| opt.get("value"))
                    .and_then(Value::as_str)
                {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        let key = if opt.get("currentValue").is_some() {
                            "currentValue"
                        } else {
                            "value"
                        };
                        out.push(ReportedModel {
                            model: trimmed.to_string(),
                            source: "body".to_string(),
                            pointer: Some(format!("/result/configOptions/{idx}/{key}")),
                            event_index,
                        });
                    }
                }
            }
        }
    }
    out
}

fn extend_unique_models(dst: &mut Vec<ReportedModel>, extra: Vec<ReportedModel>) {
    for item in extra {
        if !dst.iter().any(|m| {
            m.model == item.model && m.pointer == item.pointer && m.event_index == item.event_index
        }) {
            dst.push(item);
        }
    }
}

// ---------------------------------------------------------------------------
// Process spawning, signal forwarding, and non-blocking pollable stdio pumps
// ---------------------------------------------------------------------------

static RECEIVED_SIGNAL: AtomicI32 = AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn handle_termination_signal(sig: libc::c_int) {
    RECEIVED_SIGNAL.store(sig, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_stdio_signal_handlers() {
    RECEIVED_SIGNAL.store(0, Ordering::SeqCst);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_termination_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

/// Execute `cmd` while relaying `stdin`, `stdout`, and `stderr` transparently
/// and persisting both the lossless raw journal and derived `CaptureRecord`s.
pub fn capture_command(
    cmd: &mut Command,
    argv: &[String],
    opts: StdioCaptureOptions,
) -> Result<StdioSessionOutcome> {
    if argv.is_empty() {
        bail!("No command arguments provided for stdio capture");
    }

    #[cfg(unix)]
    if opts.install_signal_handlers {
        install_stdio_signal_handlers();
    }

    let start = Instant::now();
    let session_id = uuid::Uuid::now_v7().to_string();
    let base_dir = opts.log_dir.to_string_lossy().into_owned();
    let sink = CaptureSink::for_stdio(opts.capture_spec, base_dir, &opts.channel);
    let capture_jsonl_path = sink.stdio_jsonl_path(&opts.channel);

    let mut stdout_ndjson_file = match &opts.stdout_log {
        Some(path) => Some(
            std::fs::File::create(path)
                .with_context(|| format!("creating stdout log {}", path.display()))?,
        ),
        None => None,
    };

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to execute {}", argv[0]))?;

    let child_pid = child.id();
    let mut journal = sink.stdio_journal(&session_id, start)?;
    if let Some(j) = &mut journal {
        j.start_session(argv, &opts.channel, Some(child_pid))?;
    }
    let journal_path = journal.as_ref().map(|j| j.path().to_path_buf());

    let child_stdin = child.stdin.take().context("child stdin was not piped")?;
    let child_stdout = child.stdout.take().context("child stdout was not piped")?;
    let child_stderr = child.stderr.take().context("child stderr was not piped")?;

    #[cfg(windows)]
    let stop = &std::sync::atomic::AtomicBool::new(false);
    let (exchanges_written, shutdown) =
        std::thread::scope(|scope| -> Result<(u64, ShutdownKind)> {
            let recorder = Arc::new(Mutex::new(SessionRecorder::new(
                session_id.clone(),
                opts.channel.clone(),
                opts.provenance.clone(),
                &sink,
                journal,
            )));

            #[cfg(unix)]
            let (wake_read_fd, wake_write_fd) =
                std::io::pipe().context("creating stdio wakeup pipe")?;

            // 1. stdout pump: child_stdout -> journal/recorder -> parent stdout
            let rec_out = Arc::clone(&recorder);
            let (out_done_tx, out_done_rx) = mpsc::channel::<bool>();
            let mut stdout_line_remainder = Vec::new();
            let spawned_at = start;
            let mut stdout_seq = 0usize;
            scope.spawn(move || {
                let mut reader = child_stdout;
                let mut writer = std::io::stdout();
                let mut echoing = true;
                let mut buf = [0u8; 16384];
                let mut hit_eof = false;
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => {
                            hit_eof = true;
                            break;
                        }
                        Ok(n) => {
                            let slice = &buf[..n];
                            if let Ok(mut rec) = rec_out.lock() {
                                rec.ingest_chunk(StreamKind::Stdout, slice);
                            }
                            if let Some(log_file) = stdout_ndjson_file.as_mut() {
                                let _ = tee_ndjson_chunk(
                                    slice,
                                    &mut stdout_line_remainder,
                                    log_file,
                                    spawned_at,
                                    &mut stdout_seq,
                                );
                            }
                            if echoing
                                && (writer.write_all(slice).is_err() || writer.flush().is_err())
                            {
                                echoing = false;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                if let Some(log_file) = stdout_ndjson_file.as_mut() {
                    let _ = flush_ndjson_remainder(
                        &mut stdout_line_remainder,
                        log_file,
                        spawned_at,
                        &mut stdout_seq,
                    );
                }
                if let Ok(mut rec) = rec_out.lock() {
                    rec.ingest_eof(StreamKind::Stdout);
                }
                let _ = out_done_tx.send(hit_eof);
            });

            // 2. stderr pump: child_stderr -> journal/recorder -> parent stderr
            let rec_err = Arc::clone(&recorder);
            let (err_done_tx, err_done_rx) = mpsc::channel::<bool>();
            scope.spawn(move || {
                let mut reader = child_stderr;
                let mut writer = std::io::stderr();
                let mut echoing = true;
                let mut buf = [0u8; 16384];
                let mut hit_eof = false;
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => {
                            hit_eof = true;
                            break;
                        }
                        Ok(n) => {
                            let slice = &buf[..n];
                            if let Ok(mut rec) = rec_err.lock() {
                                rec.ingest_chunk(StreamKind::Stderr, slice);
                            }
                            if echoing
                                && (writer.write_all(slice).is_err() || writer.flush().is_err())
                            {
                                echoing = false;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                if let Ok(mut rec) = rec_err.lock() {
                    rec.ingest_eof(StreamKind::Stderr);
                }
                let _ = err_done_tx.send(hit_eof);
            });

            // 3. stdin pump: pollable parent stdin -> journal/recorder -> child_stdin
            let rec_in = Arc::clone(&recorder);
            #[cfg(windows)]
            let (thread_tx, thread_rx) = mpsc::channel();
            let stdin_handle = scope.spawn(move || -> bool {
                #[cfg(unix)]
                {
                    pump_stdin_unix(wake_read_fd, child_stdin, &rec_in)
                }
                #[cfg(not(unix))]
                {
                    #[cfg(windows)]
                    {
                        use std::os::windows::io::BorrowedHandle;
                        use windows_sys::Win32::System::Threading::GetCurrentThread;
                        // The pseudo-handle names the calling thread, so duplicate it here.
                        let thread = unsafe { BorrowedHandle::borrow_raw(GetCurrentThread()) };
                        let handle = thread.try_clone_to_owned();
                        let ready = handle.is_ok();
                        if thread_tx.send(handle).is_err() || !ready {
                            return false;
                        }
                    }
                    pump_stdin_portable(
                        child_stdin,
                        &rec_in,
                        #[cfg(windows)]
                        stop,
                    )
                }
            });

            // 4. Supervise child & forward SIGTERM/SIGINT when installed
            let mut forwarded_sig: Option<i32> = None;
            let mut force_kill_at: Option<Instant> = None;
            let status = loop {
                if opts.install_signal_handlers {
                    let sig = RECEIVED_SIGNAL.load(Ordering::SeqCst);
                    if sig != 0 && forwarded_sig.is_none() {
                        forwarded_sig = Some(sig);
                        #[cfg(unix)]
                        unsafe {
                            let _ = libc::kill(child_pid as i32, sig);
                        }
                        force_kill_at = Some(Instant::now() + Duration::from_secs(3));
                    }
                }
                if let Some(s) = child.try_wait()? {
                    break s;
                }
                if let Some(deadline) = force_kill_at {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        break child.wait()?;
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            };

            // Bounded drain of stdout and stderr in case a grandchild holds either pipe.
            let stdout_eof = out_done_rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap_or(false);
            let stderr_eof = err_done_rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap_or(false);

            // Wake the stdin poll loop immediately so open interactive TTYs / held
            // parent stdin pipes never hang after the child exits.
            #[cfg(unix)]
            drop(wake_write_fd);

            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawHandle;
                use windows_sys::Win32::System::IO::CancelSynchronousIo;
                stop.store(true, Ordering::Release);
                let thread = thread_rx.recv()?.context("opening stdin thread handle")?;
                // A read can start just after the stop check. Retry until the pump
                // exits, holding the recorder lock so we cannot cancel journal I/O.
                while !stdin_handle.is_finished() {
                    {
                        let _guard = recorder.lock();
                        // SAFETY: the duplicated handle stays owned until the pump exits.
                        unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            let stdin_eof = stdin_handle.join().unwrap_or(false);

            let shutdown = if let Some(sig) = forwarded_sig {
                ShutdownKind::Signal(sig)
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    if let Some(sig) = status.signal() {
                        ShutdownKind::Signal(sig)
                    } else {
                        ShutdownKind::NormalExit(status.code())
                    }
                }
                #[cfg(not(unix))]
                {
                    ShutdownKind::NormalExit(status.code())
                }
            };

            let written = if let Ok(mut rec) = recorder.lock() {
                rec.finalize(shutdown, stdin_eof, stdout_eof, stderr_eof);
                rec.exchanges_written
            } else {
                0
            };
            Ok((written, shutdown))
        })?;

    let (exit_code, signal, success) = match shutdown {
        ShutdownKind::NormalExit(code) => (code, None, code == Some(0)),
        ShutdownKind::Signal(sig) => (None, Some(sig), false),
    };

    Ok(StdioSessionOutcome {
        session_id,
        exit_code,
        signal,
        success,
        capture_jsonl_path,
        journal_path,
        exchanges_written,
    })
}

#[cfg(unix)]
fn pump_stdin_unix(
    wake_read: std::io::PipeReader,
    mut child_stdin: std::process::ChildStdin,
    recorder: &Arc<Mutex<SessionRecorder<'_>>>,
) -> bool {
    use std::os::fd::AsRawFd;
    let wake_fd = wake_read.as_raw_fd();
    let mut buf = [0u8; 16384];
    let mut hit_eof = false;
    loop {
        let mut poll_fds = [
            libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(poll_fds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if poll_fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let n = unsafe {
                libc::read(
                    libc::STDIN_FILENO,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n == 0 {
                hit_eof = true;
                break;
            } else if n > 0 {
                let slice = &buf[..n as usize];
                if let Ok(mut rec) = recorder.lock() {
                    rec.ingest_chunk(StreamKind::Stdin, slice);
                }
                if child_stdin.write_all(slice).is_err() || child_stdin.flush().is_err() {
                    break;
                }
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
        if poll_fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            break;
        }
        if poll_fds[0].revents & libc::POLLNVAL != 0 {
            hit_eof = true;
            break;
        }
    }
    if hit_eof {
        if let Ok(mut rec) = recorder.lock() {
            rec.ingest_eof(StreamKind::Stdin);
        }
    }
    // Dropping `child_stdin` delivers immediate EOF to the child process.
    drop(child_stdin);
    hit_eof
}

#[cfg(not(unix))]
fn pump_stdin_portable(
    mut child_stdin: std::process::ChildStdin,
    recorder: &Arc<Mutex<SessionRecorder<'_>>>,
    #[cfg(windows)] stop: &std::sync::atomic::AtomicBool,
) -> bool {
    let mut stdin = std::io::stdin();
    let mut buf = [0u8; 16384];
    let mut hit_eof = false;
    loop {
        #[cfg(windows)]
        if stop.load(Ordering::Acquire) {
            break;
        }
        match stdin.read(&mut buf) {
            Ok(0) => {
                hit_eof = true;
                break;
            }
            Ok(n) => {
                let slice = &buf[..n];
                if let Ok(mut rec) = recorder.lock() {
                    rec.ingest_chunk(StreamKind::Stdin, slice);
                }
                if child_stdin.write_all(slice).is_err() || child_stdin.flush().is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if hit_eof {
        if let Ok(mut rec) = recorder.lock() {
            rec.ingest_eof(StreamKind::Stdin);
        }
    }
    drop(child_stdin);
    hit_eof
}

fn tee_ndjson_chunk(
    chunk: &[u8],
    remainder: &mut Vec<u8>,
    log_file: &mut std::fs::File,
    spawned: Instant,
    seq: &mut usize,
) -> std::io::Result<()> {
    remainder.extend_from_slice(chunk);
    while let Some(nl) = remainder.iter().position(|&b| b == b'\n') {
        let line_bytes: Vec<u8> = remainder.drain(..=nl).collect();
        write_ndjson_line(
            &line_bytes[..line_bytes.len() - 1],
            true,
            log_file,
            spawned,
            seq,
        )?;
    }
    Ok(())
}

fn flush_ndjson_remainder(
    remainder: &mut Vec<u8>,
    log_file: &mut std::fs::File,
    spawned: Instant,
    seq: &mut usize,
) -> std::io::Result<()> {
    if !remainder.is_empty() {
        let tail = std::mem::take(remainder);
        write_ndjson_line(&tail, false, log_file, spawned, seq)?;
    }
    Ok(())
}

fn write_ndjson_line(
    body: &[u8],
    terminated: bool,
    log_file: &mut std::fs::File,
    spawned: Instant,
    seq: &mut usize,
) -> std::io::Result<()> {
    let t_utc = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    let since_spawn_ns = spawned.elapsed().as_nanos() as u64;
    let text = String::from_utf8_lossy(body);
    let record = serde_json::json!({
        "seq": *seq,
        "t_utc": t_utc,
        "since_spawn_ns": since_spawn_ns,
        "line": text,
        "terminated": terminated,
        "lossy": matches!(text, std::borrow::Cow::Owned(_)),
    });
    serde_json::to_writer(&mut *log_file, &record)?;
    log_file.write_all(b"\n")?;
    log_file.flush()?;
    *seq += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_decoder_handles_fragmented_content_length_and_ndjson() {
        let mut dec = FrameDecoder::new(StreamKind::Stdin);
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let cl_wire = format!(
            "Content-Length: {}\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        let nd_wire = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"pong\"}\r\nplain line\n";
        let mut combined = Vec::new();
        combined.extend_from_slice(cl_wire.as_bytes());
        combined.extend_from_slice(nd_wire.as_bytes());

        let mut frames = Vec::new();
        for chunk in combined.chunks(5) {
            frames.extend(dec.push(chunk));
        }
        assert!(dec.flush_eof().is_none());
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].framing, Framing::ContentLength);
        assert_eq!(frames[0].payload, body);
        assert_eq!(frames[1].framing, Framing::Ndjson);
        assert_eq!(
            frames[1].payload,
            br#"{"jsonrpc":"2.0","id":2,"method":"pong"}"#
        );
        assert_eq!(frames[2].framing, Framing::Line);
        assert_eq!(frames[2].payload, b"plain line");

        let reconstructed: Vec<u8> = frames.into_iter().flat_map(|f| f.wire).collect();
        assert_eq!(reconstructed, combined);
    }

    #[test]
    fn resolve_stdio_channel_follows_precedence() {
        assert_eq!(
            resolve_stdio_channel(Some("custom-mcp"), &["agy".into(), "acp".into()]),
            "custom-mcp"
        );
    }
}
