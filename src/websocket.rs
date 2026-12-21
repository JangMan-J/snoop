//! WebSocket relay + capture (RFC 6455 framing, provider-blind).
//!
//! `WsRelay` owns one upgraded client connection and its upstream twin.
//! Bytes relay unchanged in both directions; frames are decoded off the
//! relay path for capture only, so the wire is never re-encoded.
//!
//! Capture shape: every complete client data message opens a *turn*; the
//! server data messages that follow (until the next client message or the
//! close) form that turn's response. The response is rendered as SSE blocks
//! (`event: <type>` from a JSON `type` field when present, `data:` lines
//! carrying the payload verbatim) so a WebSocket turn carves and diffs
//! exactly like the same API served over HTTP `text/event-stream`. Records
//! carry `transport_flags: ["websocket", "reframed-by-snoop"]`; the timing
//! sidecar records per-message arrival at `ws-message` granularity.
//!
//! These SSE bodies are derived views, not lossless transport evidence.
//! CR/CRLF framing and event names can change their interpretation, and
//! they do not preserve text versus binary opcodes. With explicit `ws-raw`
//! capture, a separate `<handshake exchange_id>.ws.jsonl` journal references
//! exact, unredacted payload bytes and retains session, sequence, direction,
//! opcode, and observation time for each complete message (including control
//! messages). Frame masks and fragmentation boundaries are not
//! preserved for completed messages. Interrupted assemblies retain decoded
//! fragment prefixes and raw frame tails separately. Terminal journal entries
//! distinguish completed close handshakes from errors, EOF, and capture limits.
//!
//! The `sec-websocket-extensions` offer is stripped before the upgrade is
//! forwarded so the server never negotiates `permessage-deflate`; frames stay
//! plaintext and capture stays lossless. The handshake record is flagged
//! `ws-extensions-stripped` when the client had offered any.

use crate::capture_sink::{CaptureSink, RecordSink, WebSocketJournal};
use crate::models::{
    CaptureRecord, ChunkArrival, RequestLogRecord, ResponseLogRecord, TimingLog, WsLink,
};
use crate::pipeline::{
    Exchange, STRIPPED_HEADERS, TransportArtifacts, body_preview_from_bytes,
    collect_response_headers, shape_request,
};
use anyhow::{Context, Result};

/// Version of the derived WS-turn view: the message grouping plus the SSE
/// reframing of server payloads (manifest R4.3). Bump on any change to how a
/// turn is assembled; the journal keeps the lossless originals.
pub const WS_TURN_DERIVATION_VERSION: &str = "snoop.ws-turn.v1";
use chrono::Utc;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// `Connection: upgrade` + `Upgrade: websocket` on a (lowercased) header map.
pub fn is_upgrade(headers: &BTreeMap<String, String>) -> bool {
    let upgrade = headers
        .get("upgrade")
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let connection = headers
        .get("connection")
        .map(|v| v.to_ascii_lowercase().contains("upgrade"))
        .unwrap_or(false);
    upgrade && connection
}

/// `http(s)://` → `ws(s)://` for the record's `target_url`.
pub fn ws_url(http_url: &str) -> String {
    if let Some(rest) = http_url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = http_url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        http_url.to_string()
    }
}

// ---------------------------------------------------------------------------
// RFC 6455 framing (decode only — the relay never re-encodes)
// ---------------------------------------------------------------------------

/// Per-direction assembled-message bound. A header can trigger rejection
/// without waiting for its advertised payload or allocating that amount.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

fn declared_payload_len(b: &[u8]) -> Option<u64> {
    match b.get(1)? & 0x7f {
        126 => Some(u16::from_be_bytes(b.get(2..4)?.try_into().ok()?) as u64),
        127 => Some(u64::from_be_bytes(b.get(2..10)?.try_into().ok()?)),
        len => Some(len as u64),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// Parse one frame from the front of `b`; `None` while incomplete.
/// Client frames are unmasked here (the wire copy stays masked).
fn parse_frame(b: &[u8]) -> Option<(Frame, usize)> {
    if b.len() < 2 {
        return None;
    }
    let fin = b[0] & 0x80 != 0;
    let opcode = b[0] & 0x0f;
    let masked = b[1] & 0x80 != 0;
    let mut len = (b[1] & 0x7f) as u64;
    let mut i = 2;
    if len == 126 {
        len = u16::from_be_bytes([*b.get(2)?, *b.get(3)?]) as u64;
        i = 4;
    } else if len == 127 {
        let raw: [u8; 8] = b.get(2..10)?.try_into().ok()?;
        len = u64::from_be_bytes(raw);
        i = 10;
    }
    let mask = if masked {
        let m: [u8; 4] = b.get(i..i + 4)?.try_into().ok()?;
        i += 4;
        Some(m)
    } else {
        None
    };
    let len = usize::try_from(len).ok()?;
    let end = i.checked_add(len)?;
    if b.len() < end {
        return None;
    }
    let mut payload = b[i..end].to_vec();
    if let Some(m) = mask {
        for (j, byte) in payload.iter_mut().enumerate() {
            *byte ^= m[j % 4];
        }
    }
    Some((
        Frame {
            fin,
            opcode,
            payload,
        },
        end,
    ))
}

#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Text(Vec<u8>),
    Binary(Vec<u8>),
    Close(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
}

/// Incremental frame decoder + fragment assembler. Feed it the raw bytes of
/// one direction; it yields complete messages in wire order. Control frames
/// (which may interleave a fragmented data message) pass through as they
/// arrive.
#[derive(Default)]
pub struct MessageAssembler {
    buf: Vec<u8>,
    partial: Option<(u8, Vec<u8>)>,
    failure: Option<&'static str>,
}

impl MessageAssembler {
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Message> {
        if self.failure.is_some() {
            return Vec::new();
        }
        // Production reads are at most 16 KiB. Also bound direct callers of
        // this public decoder, retaining only the permitted prefix on failure.
        let room = (MAX_MESSAGE_BYTES + 14 + 16384).saturating_sub(self.buf.len());
        if bytes.len() > room {
            self.buf.extend_from_slice(&bytes[..room]);
            self.failure = Some("message-limit");
            return Vec::new();
        }
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut consumed = 0;
        loop {
            let b = &self.buf[consumed..];
            let Some(len) = declared_payload_len(b) else {
                break;
            };
            let opcode = b[0] & 0x0f;
            let prefix_len = if opcode == 0 {
                self.partial.as_ref().map_or(0, |(_, p)| p.len())
            } else {
                0
            };
            if len > (MAX_MESSAGE_BYTES - prefix_len) as u64 {
                self.failure = Some("message-limit");
                break;
            }
            if b[0] & 0x70 != 0
                || !matches!(opcode, 0 | 1 | 2 | 8 | 9 | 10)
                || (opcode == 0 && self.partial.is_none())
                || (matches!(opcode, 1 | 2) && self.partial.is_some())
                || (opcode >= 8 && (b[0] & 0x80 == 0 || len > 125))
            {
                self.failure = Some("protocol-error");
                break;
            }
            let Some((frame, used)) = parse_frame(b) else {
                break;
            };
            consumed += used;
            match frame.opcode {
                0x0 => {
                    if let Some((op, ref mut acc)) = self.partial {
                        acc.extend_from_slice(&frame.payload);
                        if frame.fin {
                            let (_, acc) = self.partial.take().unwrap();
                            out.push(Self::data(op, acc));
                        }
                    }
                }
                0x1 | 0x2 => {
                    if frame.fin {
                        out.push(Self::data(frame.opcode, frame.payload));
                    } else {
                        self.partial = Some((frame.opcode, frame.payload));
                    }
                }
                0x8 => out.push(Message::Close(frame.payload)),
                0x9 => out.push(Message::Ping(frame.payload)),
                0xA => out.push(Message::Pong(frame.payload)),
                _ => {}
            }
        }
        self.buf.drain(..consumed);
        out
    }

    /// Once set, push stops decoding. Callers must terminate rather than
    /// forward uninspectable traffic as if capture had succeeded.
    pub fn failure(&self) -> Option<&'static str> {
        self.failure
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.partial.is_some() || !self.buf.is_empty()
    }

    pub(crate) fn persist_incomplete(
        &self,
        journal: &mut WebSocketJournal<'_>,
        direction: &str,
    ) -> Result<()> {
        if self.has_pending() {
            let (opcode, prefix) = match &self.partial {
                Some((opcode, payload)) => (Some(*opcode), payload.as_slice()),
                None => (self.buf.first().map(|b| b & 0x0f), &[][..]),
            };
            journal.incomplete(direction, opcode, prefix, &self.buf)?;
        }
        Ok(())
    }

    fn data(opcode: u8, payload: Vec<u8>) -> Message {
        if opcode == 0x1 {
            Message::Text(payload)
        } else {
            Message::Binary(payload)
        }
    }
}

/// Preserve complete message bytes and type before forwarding or deriving
/// a turn view. The sequence is local observation order across directions,
/// not a claim about application causality.
/// Returns the journal sequence assigned to each message, positionally, or an
/// empty vector when raw journaling is off. A derived view keeps these numbers
/// instead of matching payloads later: identical frames recur on a live
/// session, so bytes do not identify a message.
pub(crate) fn journal_messages(
    journal: &mut Option<WebSocketJournal<'_>>,
    direction: &str,
    messages: &[Message],
) -> Result<Vec<u64>> {
    let mut sequences = Vec::new();
    if let Some(journal) = journal {
        for message in messages {
            let (opcode, payload) = match message {
                Message::Text(p) => (1, p),
                Message::Binary(p) => (2, p),
                Message::Close(p) => (8, p),
                Message::Ping(p) => (9, p),
                Message::Pong(p) => (10, p),
            };
            sequences.push(journal.record(direction, opcode, payload)?);
        }
    }
    Ok(sequences)
}

// ---------------------------------------------------------------------------
// SSE rendering of server messages
// ---------------------------------------------------------------------------

/// Render one server message as an SSE block. Returns the block bytes and
/// the event key used for `sse_event_counts` (`type` field, else `data`,
/// else `binary` for non-UTF-8 payloads).
pub fn sse_block(payload: &[u8]) -> (Vec<u8>, String) {
    let mut out = Vec::with_capacity(payload.len() + 32);
    match std::str::from_utf8(payload) {
        Ok(text) => {
            let event = serde_json::from_str::<serde_json::Value>(text)
                .ok()
                .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(String::from));
            if let Some(ev) = &event {
                out.extend_from_slice(format!("event: {ev}\n").as_bytes());
            }
            for line in text.split('\n') {
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(line.as_bytes());
                out.push(b'\n');
            }
            out.push(b'\n');
            (out, event.unwrap_or_else(|| "data".to_string()))
        }
        Err(_) => {
            out.extend_from_slice(b"event: binary\ndata: ");
            for byte in payload {
                out.extend_from_slice(format!("{byte:02x}").as_bytes());
            }
            out.extend_from_slice(b"\n\n");
            (out, "binary".to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// Turn accumulation
// ---------------------------------------------------------------------------

/// Derived views remain bounded even when no next client message arrives.
pub const MAX_TURN_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TURN_EVENTS: usize = 4096;

/// One client message and the server messages that answer it.
pub(crate) struct Turn {
    exchange_id: String,
    timestamp: String,
    start: Instant,
    request: RequestLogRecord,
    body: Vec<u8>,
    chunks: Vec<ChunkArrival>,
    event_counts: BTreeMap<String, u64>,
    events: usize,
    last_server_us: u64,
    /// Handshake exchange whose journal holds this turn's messages. `None`
    /// when the session is captured without raw journaling.
    session_id: Option<String>,
    /// Journal sequence of the client message that opened the turn, when one
    /// was journaled. A turn opened by an unsolicited server message has none.
    client_sequence: Option<u64>,
    /// Journal sequences of the server messages, in body order.
    server_sequences: Vec<u64>,
}

impl Turn {
    pub(crate) fn open(
        request: RequestLogRecord,
        session_id: Option<String>,
        client_sequence: Option<u64>,
    ) -> Self {
        Self {
            exchange_id: uuid::Uuid::now_v7().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            start: Instant::now(),
            request,
            body: Vec::new(),
            chunks: Vec::new(),
            event_counts: BTreeMap::new(),
            events: 0,
            last_server_us: 0,
            session_id,
            client_sequence,
            server_sequences: Vec::new(),
        }
    }

    /// The journal sequence of the server message being appended, recorded
    /// only when the append succeeds so the view and the numbers agree.
    pub(crate) fn push_server_at(&mut self, payload: &[u8], sequence: Option<u64>) -> bool {
        let pushed = self.push_server(payload);
        if pushed {
            if let Some(sequence) = sequence {
                self.server_sequences.push(sequence);
            }
        }
        pushed
    }

    /// Linkage this turn can state truthfully. A turn whose events were not
    /// all journaled reports no range: a partial range would misdescribe the
    /// derived body.
    fn link(&self) -> Option<WsLink> {
        let session_id = self.session_id.clone()?;
        if self.server_sequences.len() != self.events {
            return Some(WsLink {
                journal_path: None,
                session_id: Some(session_id),
                message_range: None,
                server_sequences: Vec::new(),
            });
        }
        let first = self
            .client_sequence
            .or_else(|| self.server_sequences.first().copied())?;
        let last = self.server_sequences.last().copied().unwrap_or(first);
        Some(WsLink {
            journal_path: None,
            session_id: Some(session_id),
            message_range: Some([first, last]),
            server_sequences: self.server_sequences.clone(),
        })
    }

    fn push_server(&mut self, payload: &[u8]) -> bool {
        if self.events >= MAX_TURN_EVENTS {
            return false;
        }
        let (block, key) = sse_block(payload);
        if block.len() > MAX_TURN_BYTES - self.body.len() {
            return false;
        }
        self.last_server_us = self.start.elapsed().as_micros() as u64;
        self.chunks.push(ChunkArrival {
            offset_us: self.last_server_us,
            len: block.len(),
        });
        self.body.extend_from_slice(&block);
        self.events += 1;
        *self.event_counts.entry(key).or_insert(0) += 1;
        true
    }

    pub(crate) fn finish(
        self,
        status: u16,
        headers: &BTreeMap<String, String>,
        truncated: bool,
    ) -> (CaptureRecord, TransportArtifacts) {
        // Read the linkage before the record consumes `self`.
        let ws = self.link();
        let mut flags = vec!["websocket".to_string(), "reframed-by-snoop".to_string()];
        if truncated {
            flags.push("stream-truncated-by-transport-error".to_string());
        }
        // Split once: a turn can carry tens of megabytes of messages.
        let blocks = crate::carver::parse_sse_events(&self.body);
        let reported_models = crate::reported_model::reported_models_from_events(headers, &blocks);
        let carving = crate::carver::carve_sse_blocks(&self.body, blocks);
        let response = ResponseLogRecord {
            status,
            headers: headers.clone(),
            body_preview: body_preview_from_bytes(&self.body),
            bytes_len: self.body.len(),
            sse_events_count: self.events,
            sse_event_counts: self.event_counts,
            body_ref: None,
            timing_ref: None,
            raw_body_json: None,
            stream_terminator: crate::terminator::stream_terminator(&carving),
            reported_models,
            // The turn body is a derived view; record the code version that
            // produced it, not just that snoop reframed it.
            decoded_body_derivation: Some(WS_TURN_DERIVATION_VERSION.to_string()),
            carving: Some(carving),
            ..Default::default()
        };
        let evidence = crate::models::RecordEvidence {
            duration_us: Some(self.last_server_us),
            duration_basis: Some(crate::models::DurationBasis::WsTurnOpenToLastServerMessage),
            response_timing: crate::models::EvidenceState::Unknown,
            response_timing_empty_reads: None,
            // A ws-turn exchange inherits its handshake's boundaries
            // (contract v3): no separate observation exists for a turn.
            boundaries: None,
        };
        let record = CaptureRecord {
            evidence,
            exchange_id: self.exchange_id,
            timestamp: self.timestamp,
            duration_ms: self.last_server_us / 1000,
            probe_id: crate::proxy::extract_probe_id(&self.request.headers),
            request: self.request,
            response,
            provenance: None,
            recorder: None,
            ws,
            stdio: None,
            channel: String::new(),
            transport_flags: flags,
        };
        let artifacts = TransportArtifacts {
            request_body: Vec::new(),
            body: self.body,
            raw_response_body: None,
            response_evidence: crate::models::EvidenceState::NoEntity,
            timing: TimingLog {
                granularity: "ws-message".to_string(),
                version: 1,
                chunks: self.chunks,
            },
            boundary_artifacts: None,
        };
        (record, artifacts)
    }
}

// ---------------------------------------------------------------------------
// Relay
// ---------------------------------------------------------------------------

/// Where the relay persists turns. Bundles the sink with the routing facts
/// a record needs (`port`, `channel`) so the relay loop stays transport-only.
pub struct CaptureTarget<'a> {
    /// Concrete persistence substrate for the WebSocket journal.
    pub sink: &'a CaptureSink,
    /// S5 seam for finalized handshake/turn records (ADR 0012).
    pub record_sink: &'a dyn RecordSink,
    pub port: u16,
    pub channel: &'a str,
}

impl CaptureTarget<'_> {
    fn write(&self, record: &CaptureRecord, artifacts: &TransportArtifacts) {
        self.record_sink
            .write_with_artifacts(record, Some(artifacts), self.port, self.channel);
    }
}

pub struct WsRelay {
    /// HTTP/1.1-only, no whole-request timeout: an upgrade must not be
    /// negotiated over h2 and a session may live for minutes.
    client: crate::upstream::UpstreamClient,
    /// Flipped once by [`WsRelay::shutdown`]; every live session ends and
    /// writes its open turn.
    stop: tokio::sync::watch::Sender<bool>,
    /// Sessions currently in their relay loop.
    active: Arc<AtomicUsize>,
}

/// Counts a session or HTTP exchange as active until it has written its
/// final record.
pub struct ActiveSession(Arc<AtomicUsize>);

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl WsRelay {
    pub fn new() -> Result<Self> {
        let client = crate::upstream::UpstreamClient::new(true)
            .map_err(|e| anyhow::anyhow!("upstream WS client: {e}"))?;
        Ok(Self {
            client,
            stop: tokio::sync::watch::channel(false).0,
            active: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Shutdown signal for in-flight HTTP exchanges, which share this
    /// lifecycle so daemon stop records them as interrupted.
    pub fn stop_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.stop.subscribe()
    }

    /// Count an HTTP exchange as active until the guard drops, so shutdown
    /// waits for its record.
    pub fn track(&self) -> ActiveSession {
        self.active.fetch_add(1, Ordering::SeqCst);
        ActiveSession(Arc::clone(&self.active))
    }

    /// End every live session and wait up to `grace` for each to write its
    /// open turn. A turn's record is otherwise written only when the next
    /// client message arrives or the socket ends, so a daemon killed right
    /// after a client exits would lose the last message.
    pub async fn shutdown(&self, grace: Duration) {
        self.stop.send_replace(true);
        let deadline = Instant::now() + grace;
        while self.active.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Forward the upgrade, mirror the 101 to the client, then relay and
    /// capture until either side closes. `leftover` is any client bytes that
    /// arrived after the upgrade headers (clients should wait for the 101,
    /// but nothing is dropped if they do not).
    pub async fn run<S>(
        &self,
        stream: &mut S,
        exchange: Exchange,
        leftover: Vec<u8>,
        target: CaptureTarget<'_>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let start = Instant::now();
        let handshake_ts = Utc::now().to_rfc3339();
        let handshake_id = uuid::Uuid::now_v7().to_string();
        let Exchange {
            method,
            path,
            upstream_url,
            target_host,
            headers,
            body,
            header_evidence,
            received_head,
            request_chunked,
        } = exchange;
        let record_url = ws_url(&upstream_url);

        // Decision 4 (frozen contract): forward ordered occurrences, not the
        // collapsed map, so duplicate client headers reach upstream in order
        // and the removal of each is recorded as a `forwarded-request`
        // transformation \u2014 same source of truth `build_request` uses for HTTP.
        let forward_headers = header_evidence.clone();
        let forward_occurrences_list =
            crate::pipeline::forward_occurrences(&headers, &forward_headers);
        let offered_extensions = headers.contains_key("sec-websocket-extensions");
        let mut send_headers = Vec::new();
        for header in &forward_occurrences_list {
            let lower = header.name.to_ascii_lowercase();
            if STRIPPED_HEADERS.contains(&lower.as_str()) || lower == "sec-websocket-extensions" {
                continue;
            }
            send_headers.push((header.name.clone(), header.value.clone()));
        }

        let mut handshake_flags = vec!["websocket-upgrade".to_string()];
        if offered_extensions {
            handshake_flags.push("ws-extensions-stripped".to_string());
        }
        let handshake_request = shape_request(
            &method,
            &path,
            &record_url,
            &target_host,
            &headers,
            &body,
            header_evidence,
        );

        let received_boundary = crate::pipeline::received_request_boundary(
            &received_head,
            &handshake_request.header_evidence,
        );
        let upstream = self
            .client
            .send("GET", &upstream_url, &send_headers, Vec::new())
            .await;
        // The tap observation resolves the forwarded boundary uniformly
        // for the 101 and refused-upgrade paths (h2 or ambiguity falls
        // back, never guesses).
        let observation = match &upstream {
            Ok(resp) => resp.forwarded.clone(),
            Err(_) => crate::upstream::ForwardedObservation::Uncorrelated,
        };
        let (forwarded_boundary, forwarded_head) = crate::pipeline::resolve_forwarded_boundary(
            &forward_occurrences_list,
            request_chunked,
            true,
            &observation,
        );
        let (_, forwarded_kept) =
            crate::pipeline::forwarded_request_boundary(&forward_occurrences_list, request_chunked);
        let forwarded_occurrences_json = crate::pipeline::header_occurrences_artifact(
            &handshake_id,
            "forwarded-request",
            "snoop-to-client-library",
            None,
            None,
            &forwarded_kept,
        );

        let resp = match upstream {
            Ok(resp) if resp.status().as_u16() == 101 => resp,
            other => {
                // An attempted upgrade is still HTTP until the upstream
                // accepts it. Reuse HTTP finalization without another send.
                let mut request = handshake_request;
                request.target_url = upstream_url;
                let (mut record, artifacts) = crate::pipeline::RequestPipeline::respond(
                    stream,
                    request,
                    body,
                    other,
                    start,
                    handshake_ts,
                    handshake_id,
                    Some(self.stop.subscribe()),
                    received_head,
                    forward_occurrences_list,
                    request_chunked,
                )
                .await?;
                record
                    .transport_flags
                    .push("upgrade-not-established".to_string());
                if offered_extensions {
                    record
                        .transport_flags
                        .push("ws-extensions-stripped".to_string());
                }
                target.record_sink.write_with_artifacts(
                    &record,
                    artifacts.as_ref(),
                    target.port,
                    target.channel,
                );
                return Ok(());
            }
        };
        let upstream_version = resp.version();
        let upstream_occurrences: Vec<(String, Vec<u8>)> = resp
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str().to_string(), value.as_bytes().to_vec()))
            .collect();
        let upstream_boundary = crate::pipeline::upstream_response_boundary(
            &upstream_occurrences,
            upstream_version,
            101,
        );
        let upstream_occurrences_json = crate::pipeline::header_occurrences_artifact(
            &handshake_id,
            "upstream-response",
            "client-library-headermap",
            crate::pipeline::http_version_string(upstream_version),
            Some(101),
            &upstream_occurrences,
        );
        let resp_headers = collect_response_headers(resp.headers());

        let mut head = String::from("HTTP/1.1 101 Switching Protocols\r\n");
        for (k, v) in &resp_headers {
            head.push_str(&format!("{}: {}\r\n", k, v));
        }
        head.push_str("\r\n");
        let relayed_head = head.into_bytes();
        stream.write_all(&relayed_head).await?;
        stream.flush().await?;

        // The 101 head keeps `connection`/`keep-alive` (the persistent
        // connection the upgrade needs); only content-length/transfer-encoding
        // are dropped, since a WS handshake carries no entity.
        const WS_HANDSHAKE_RELAY_DROPPED: &[(&str, crate::models::TransformationCode)] = &[
            (
                "content-length",
                crate::models::TransformationCode::RemovedContentLength,
            ),
            (
                "transfer-encoding",
                crate::models::TransformationCode::RemovedTransferEncoding,
            ),
        ];
        let relay_transformations = crate::pipeline::relay_response_transformations(
            &upstream_occurrences,
            WS_HANDSHAKE_RELAY_DROPPED,
            Some(upstream_version),
            false,
            None,
        );
        let relayed_boundary =
            crate::pipeline::relayed_response_boundary(&relayed_head, 101, relay_transformations);
        let evidence = crate::models::RecordEvidence {
            duration_us: Some(start.elapsed().as_micros() as u64),
            duration_basis: Some(crate::models::DurationBasis::WsHandshakeStartToRecord),
            response_timing: crate::models::EvidenceState::Unknown,
            response_timing_empty_reads: None,
            boundaries: Some(crate::models::Boundaries {
                received_request: received_boundary,
                forwarded_request: forwarded_boundary,
                upstream_response: upstream_boundary,
                relayed_response: relayed_boundary,
            }),
        };

        let (mut record, mut artifacts) = buffered_record(
            handshake_request,
            handshake_ts,
            start,
            101,
            resp_headers.clone(),
            Vec::new(),
            handshake_flags,
            handshake_id,
        );
        record.evidence = evidence;
        artifacts.boundary_artifacts = Some(crate::pipeline::BoundaryArtifacts {
            received_head,
            forwarded_occurrences: forwarded_occurrences_json,
            forwarded_head,
            upstream_occurrences: Some(upstream_occurrences_json),
            relayed_head,
        });
        let mut journal = match target.sink.websocket_journal(&record.exchange_id, start) {
            Ok(journal) => journal,
            Err(error) => {
                // The client already has its 101. Without a journal the raw
                // messages cannot be retained, so the relay stops rather than
                // forward unobserved traffic, and the handshake record says why.
                target
                    .sink
                    .write_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                record.transport_flags.extend([
                    "websocket-journal-error".to_string(),
                    "stream-truncated-by-capture-error".to_string(),
                ]);
                target.write(&record, &artifacts);
                let _ = stream.shutdown().await;
                return Err(error).context("websocket journal could not be created");
            }
        };
        let session_id = journal.is_some().then(|| record.exchange_id.clone());
        if let Some(journal) = &journal {
            record.transport_flags.push("websocket-raw".to_string());
            // Name the journal on the handshake, which is written now, before
            // any message exists: a path, not a digest of a growing file.
            record.ws = Some(WsLink {
                journal_path: Some(journal.path().to_string_lossy().into_owned()),
                ..WsLink::default()
            });
        }
        target.write(&record, &artifacts);

        let mut upstream = match crate::upstream::TokioUpgraded::from_response(resp.response).await
        {
            Ok(upstream) => upstream,
            Err(error) => {
                eprintln!("[snoop websocket] upstream upgrade failed: {error}");
                if let Some(journal) = &mut journal {
                    journal.end("upgrade-error", false, false)?;
                }
                return Err(error).context("upstream websocket upgrade failed");
            }
        };

        // Per-turn request records reuse the upgrade's identity (headers,
        // path, host); only the body changes per message.
        let turn_request = |payload: &[u8]| {
            shape_request(
                "WS",
                &path,
                &record_url,
                &target_host,
                &headers,
                payload,
                Vec::new(),
            )
        };

        self.active.fetch_add(1, Ordering::SeqCst);
        let _active = ActiveSession(Arc::clone(&self.active));
        let mut stop = self.stop.subscribe();

        let mut client_asm = MessageAssembler::default();
        let mut upstream_asm = MessageAssembler::default();
        let mut turn: Option<Turn> = None;
        let mut client_close = false;
        let mut server_close = false;
        let mut close_deadline = None;
        let mut persistence_error = None;

        let close_turn = |t: Option<Turn>, reason: Option<&str>| {
            if let Some(t) = t {
                let (mut record, artifacts) = t.finish(101, &resp_headers, reason.is_some());
                if let Some(reason) = reason {
                    let capture_flag = match reason {
                        "message-limit" | "turn-limit" => Some("stream-truncated-by-capture-limit"),
                        "journal-error" => Some("stream-truncated-by-capture-error"),
                        "daemon-shutdown" => Some("stream-truncated-by-capture-stop"),
                        _ => None,
                    };
                    if let Some(flag) = capture_flag {
                        record
                            .transport_flags
                            .retain(|f| f != "stream-truncated-by-transport-error");
                        record.transport_flags.push(flag.to_string());
                    }
                    record.transport_flags.push(format!("websocket-{reason}"));
                }
                target.write(&record, &artifacts);
            }
        };

        let mut pending = (!leftover.is_empty()).then_some(leftover);
        let mut client_buf = [0u8; 16384];
        let mut upstream_buf = [0u8; 16384];
        let mut reason = loop {
            // Early frames and ordinary reads follow the same close/error path.
            let (from_client, bytes) = if let Some(bytes) = pending.take() {
                (true, bytes)
            } else {
                let (from_client, read) = tokio::select! {
                    read = stream.read(&mut client_buf), if !client_close => (true, read),
                    read = upstream.read(&mut upstream_buf), if !server_close => (false, read),
                    Ok(_) = stop.wait_for(|stop| *stop) => break "daemon-shutdown",
                    _ = async {
                        if let Some(deadline) = close_deadline {
                            tokio::time::sleep_until(deadline).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => break "close-timeout",
                };
                match read {
                    Ok(0) => {
                        break if from_client {
                            "client-eof"
                        } else {
                            "server-eof"
                        };
                    }
                    Err(_) => {
                        break if from_client {
                            "client-read-error"
                        } else {
                            "server-read-error"
                        };
                    }
                    Ok(n) => (
                        from_client,
                        if from_client {
                            client_buf[..n].to_vec()
                        } else {
                            upstream_buf[..n].to_vec()
                        },
                    ),
                }
            };
            let direction = if from_client { "client" } else { "server" };
            let messages = if from_client {
                client_asm.push(&bytes)
            } else {
                upstream_asm.push(&bytes)
            };
            let sequences = match journal_messages(&mut journal, direction, &messages) {
                Ok(sequences) => sequences,
                Err(error) => {
                    persistence_error = Some(error);
                    break "journal-error";
                }
            };
            let mut turn_limit = false;
            for (index, message) in messages.into_iter().enumerate() {
                // Positional: the journal recorded these messages in this
                // order, so index is identity here, unlike payload bytes.
                let sequence = sequences.get(index).copied();
                match message {
                    Message::Text(payload) | Message::Binary(payload) => {
                        if from_client {
                            close_turn(turn.take(), None);
                            turn = Some(Turn::open(
                                turn_request(&payload),
                                session_id.clone(),
                                sequence,
                            ));
                        } else {
                            if !turn
                                .get_or_insert_with(|| {
                                    Turn::open(turn_request(&[]), session_id.clone(), None)
                                })
                                .push_server_at(&payload, sequence)
                            {
                                turn_limit = true;
                                break;
                            }
                        }
                    }
                    Message::Close(_) => {
                        if from_client {
                            client_close = true;
                        } else {
                            server_close = true;
                        }
                        close_deadline.get_or_insert_with(|| {
                            tokio::time::Instant::now() + std::time::Duration::from_secs(2)
                        });
                    }
                    _ => {}
                }
            }

            if turn_limit {
                break "turn-limit";
            }
            if let Some(failure) = client_asm.failure().or(upstream_asm.failure()) {
                break failure;
            }

            // Bound stalled writes too: a peer must not pin this task forever.
            let deadline = close_deadline.unwrap_or_else(|| {
                tokio::time::Instant::now() + std::time::Duration::from_secs(15)
            });
            let write = tokio::time::timeout_at(deadline, async {
                if from_client {
                    upstream.write_all(&bytes).await?;
                    upstream.flush().await
                } else {
                    stream.write_all(&bytes).await?;
                    stream.flush().await
                }
            })
            .await;
            match write {
                Err(_) => {
                    break if close_deadline.is_some() {
                        "close-timeout"
                    } else if from_client {
                        "server-write-timeout"
                    } else {
                        "client-write-timeout"
                    };
                }
                Ok(Err(_)) => {
                    break if from_client {
                        "server-write-error"
                    } else {
                        "client-write-error"
                    };
                }
                Ok(Ok(())) => {}
            }
            if client_close && server_close {
                break "close-handshake";
            }
        };

        if reason == "close-handshake" && (client_asm.has_pending() || upstream_asm.has_pending()) {
            reason = "incomplete-message";
        }
        if let Some(journal) = &mut journal {
            for (assembler, direction) in [(&client_asm, "client"), (&upstream_asm, "server")] {
                if let Err(error) = assembler.persist_incomplete(journal, direction) {
                    persistence_error = Some(error);
                    reason = "journal-error";
                }
            }
            if let Err(error) = journal.end(reason, client_close, server_close) {
                persistence_error = Some(error);
                reason = "journal-error";
            }
        }
        let abnormal = reason != "close-handshake";
        if abnormal {
            eprintln!(
                "[snoop websocket] session {} ended: {reason}",
                record.exchange_id
            );
            // Keep abnormal termination visible even before the first complete
            // data message, and when raw journaling is disabled.
            turn.get_or_insert_with(|| Turn::open(turn_request(&[]), session_id.clone(), None));
        }
        close_turn(turn.take(), abnormal.then_some(reason));
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let _ = upstream.shutdown().await;
            let _ = stream.shutdown().await;
        })
        .await;
        if let Some(error) = persistence_error {
            return Err(error);
        }
        Ok(())
    }
}

/// A whole-body record for the handshake (101, refused upgrade, or
/// synthesized 502).
#[allow(clippy::too_many_arguments)]
pub(crate) fn buffered_record(
    request: RequestLogRecord,
    timestamp: String,
    start: Instant,
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    flags: Vec<String>,
    exchange_id: String,
) -> (CaptureRecord, TransportArtifacts) {
    let offset_us = start.elapsed().as_micros() as u64;
    let raw_body_json = serde_json::from_slice::<serde_json::Value>(&body).ok();
    let carving = raw_body_json
        .as_ref()
        .map(crate::carver::carve_json)
        .unwrap_or_else(|| crate::carver::carve_bytes(&body));
    let response = ResponseLogRecord {
        status,
        headers,
        body_preview: body_preview_from_bytes(&body),
        bytes_len: body.len(),
        sse_events_count: 0,
        sse_event_counts: BTreeMap::new(),
        body_ref: None,
        timing_ref: None,
        raw_body_json,
        carving: Some(carving),
        ..Default::default()
    };
    // Defaulted here; the WS-101 caller overwrites this with the full
    // handshake boundary/duration evidence it computed before the upgrade
    // was written. The refused-upgrade and journal-error paths never reach
    // this function (they use `RequestPipeline::respond`, which sets its
    // own evidence).
    let record = CaptureRecord {
        evidence: Default::default(),
        exchange_id,
        timestamp,
        duration_ms: offset_us / 1000,
        probe_id: crate::proxy::extract_probe_id(&request.headers),
        request,
        response,
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        transport_flags: flags,
    };
    let artifacts = TransportArtifacts {
        request_body: Vec::new(),
        raw_response_body: None,
        response_evidence: crate::models::EvidenceState::NoEntity,
        timing: TimingLog {
            granularity: "whole-body".to_string(),
            version: 1,
            chunks: vec![ChunkArrival {
                offset_us,
                len: body.len(),
            }],
        },
        body,
        boundary_artifacts: None,
    };
    (record, artifacts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masked_text(payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut f = vec![0x81];
        if payload.len() < 126 {
            f.push(0x80 | payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            f.push(0x80 | 126);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            f.push(0x80 | 127);
            f.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        f.extend_from_slice(&mask);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        f
    }

    fn unmasked(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![(if fin { 0x80 } else { 0 }) | opcode];
        if payload.len() < 126 {
            f.push(payload.len() as u8);
        } else {
            f.push(126);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn unmasks_client_frame_and_handles_split_delivery() {
        let wire = masked_text(b"{\"type\":\"response.create\"}", [1, 2, 3, 4]);
        let mut asm = MessageAssembler::default();
        let (a, b) = wire.split_at(7);
        assert!(asm.push(a).is_empty());
        let msgs = asm.push(b);
        assert_eq!(
            msgs,
            vec![Message::Text(b"{\"type\":\"response.create\"}".to_vec())]
        );
    }

    #[test]
    fn decodes_16_and_64_bit_lengths() {
        let mid = vec![b'x'; 300];
        let big = vec![b'y'; 70_000];
        let mut asm = MessageAssembler::default();
        let mut wire = masked_text(&mid, [9, 9, 9, 9]);
        wire.extend(masked_text(&big, [0, 0, 0, 0]));
        let msgs = asm.push(&wire);
        assert_eq!(msgs, vec![Message::Text(mid), Message::Text(big)]);
    }

    #[test]
    fn assembles_fragments_with_interleaved_ping() {
        let mut wire = unmasked(0x1, false, b"hel");
        wire.extend(unmasked(0x9, true, b"p"));
        wire.extend(unmasked(0x0, true, b"lo"));
        wire.extend(unmasked(0x8, true, &[0x03, 0xe8]));
        let msgs = MessageAssembler::default().push(&wire);
        assert_eq!(
            msgs,
            vec![
                Message::Ping(b"p".to_vec()),
                Message::Text(b"hello".to_vec()),
                Message::Close(vec![0x03, 0xe8]),
            ]
        );
    }

    #[test]
    fn sse_block_uses_json_type_as_event_and_round_trips_data() {
        let (block, key) = sse_block(br#"{"type":"response.output_text.delta","delta":"a\nb"}"#);
        assert_eq!(key, "response.output_text.delta");
        assert_eq!(
            block,
            b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"a\\nb\"}\n\n"
        );
        let carving = crate::carver::carve_sse_bytes(&block);
        match carving.root.kind {
            crate::carver::SegmentKind::SseStream { events, .. } => assert_eq!(events, 1),
            other => panic!("expected SseStream, got {other:?}"),
        }
    }

    #[test]
    fn sse_block_falls_back_for_plain_text_and_binary() {
        let (block, key) = sse_block(b"plain");
        assert_eq!(key, "data");
        assert_eq!(block, b"data: plain\n\n");
        let (block, key) = sse_block(&[0xff, 0x00]);
        assert_eq!(key, "binary");
        assert_eq!(block, b"event: binary\ndata: ff00\n\n");
    }

    #[test]
    fn is_upgrade_requires_both_headers_case_insensitively() {
        let mut h = BTreeMap::new();
        h.insert("upgrade".to_string(), "WebSocket".to_string());
        assert!(!is_upgrade(&h));
        h.insert("connection".to_string(), "keep-alive, Upgrade".to_string());
        assert!(is_upgrade(&h));
        assert_eq!(
            ws_url("https://chatgpt.com/backend-api/codex/responses"),
            "wss://chatgpt.com/backend-api/codex/responses"
        );
        assert_eq!(ws_url("http://127.0.0.1:1/x"), "ws://127.0.0.1:1/x");
    }

    #[test]
    fn response_incomplete_or_failed_is_captured_independently_of_ws_transport_outcome() {
        for (kind, payload) in [
            ("response.incomplete", br#"{"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"}}}"#.as_slice()),
            ("response.failed", br#"{"type":"response.failed","response":{"status":"failed","error":{"code":"server_error","message":"Generation failed"}}}"#.as_slice()),
        ] {
        for truncated in [false, true] {
            let req = shape_request(
                "WS",
                "/v1/responses",
                "wss://h/v1/responses",
                "h",
                &BTreeMap::new(),
                br#"{"model":"gpt-x"}"#,
                Vec::new(),
            );
            let mut turn = Turn::open(req, None, None);
            turn.push_server(payload);
            let (record, artifacts) = turn.finish(101, &BTreeMap::new(), truncated);
            assert_eq!(
                record.response.stream_terminator,
                Some(crate::terminator::StreamTerminator::JsonType {
                    value: kind.to_string()
                })
            );
            assert_eq!(record.response.sse_event_counts[kind], 1);
            assert_eq!(artifacts.body, sse_block(payload).0);
            assert_eq!(
                record
                    .transport_flags
                    .iter()
                    .any(|flag| flag == "stream-truncated-by-transport-error"),
                truncated
            );
        }
        }
    }

    #[test]
    fn turn_renders_server_messages_as_sse_with_counts() {
        let req = shape_request(
            "WS",
            "/v1/responses",
            "wss://h/v1/responses",
            "h",
            &BTreeMap::new(),
            br#"{"model":"gpt-x"}"#,
            Vec::new(),
        );
        let mut t = Turn::open(req, None, None);
        t.push_server(br#"{"type":"response.created"}"#);
        t.push_server(br#"{"type":"response.completed"}"#);
        let (rec, art) = t.finish(101, &BTreeMap::new(), false);
        assert_eq!(rec.request.model, "gpt-x");
        assert_eq!(rec.response.sse_events_count, 2);
        assert_eq!(rec.response.sse_event_counts["response.completed"], 1);
        assert_eq!(rec.transport_flags, vec!["websocket", "reframed-by-snoop"]);
        assert_eq!(
            rec.response.decoded_body_derivation.as_deref(),
            Some(WS_TURN_DERIVATION_VERSION),
            "a derived turn must name the code version that produced it"
        );
        assert_eq!(art.timing.granularity, "ws-message");
        assert_eq!(art.timing.chunks.len(), 2);
        assert!(art.body.starts_with(b"event: response.created\ndata: "));
        assert_eq!(rec.response.body_preview.as_bytes(), art.body.as_slice());
    }
}
