//! Envoy `ext_proc` (`observability_mode: true`, `STREAMED`) capture receiver.
//!
//! Replaces buffered `envoy.filters.http.tap` (16 MiB cap, no per-chunk timing,
//! no WebSocket frames, temp files + access-log polling) with a streaming gRPC
//! HTTP/2 service over a Unix domain socket (`ext-proc.sock`):
//!
//! - One HTTP/2 gRPC stream per HTTP exchange or WebSocket connection — zero
//!   cross-connection mixing and zero buffered body limit.
//! - Unwatched hosts are closed cleanly (`grpc-status: 0`) on `RequestHeaders`
//!   before Envoy sends any body chunks.
//! - HTTP + SSE streams get real chunk arrival timings (`TimingLog`), TTFB,
//!   decompressed body + `http-raw` sidecars, and `Complete`/`Interrupted` status.
//! - WebSocket `101` upgrades get the handshake record, lossless `ws-raw`
//!   journal, and per-turn `WS` records via `websocket::Turn`.

use anyhow::{Context, Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use chrono::Utc;
use http_body::Frame;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::net::UnixListener;
use tokio::sync::oneshot;

use crate::capture_sink::{CaptureSink, WebSocketJournal};
use crate::capture_spec::CaptureSpec;
use crate::models::{
    CaptureRecord, ChunkArrival, EmptyReads, EvidenceState, HeaderEvidence, RecordEvidence,
    ResponseLogRecord, TimingLog, WsLink,
};
use crate::pipeline::{
    TransportArtifacts, body_preview_from_bytes, decode_content_encoded_entity, shape_request,
};
use crate::provider_matcher::ProviderRegistry;
use crate::proxy::{ChannelAllocations, ChannelRouter};
use crate::shape_extractor::ShapeExtractor;
use crate::watch::WatchFilter;
use crate::websocket::{self, Message, MessageAssembler, Turn, buffered_record, journal_messages};

pub const DEFAULT_EXT_PROC_SOCK_NAME: &str = "ext-proc.sock";

// ---------------------------------------------------------------------------
// Minimal protobuf wire decoder for envoy.service.ext_proc.v3.ProcessingRequest
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtProcEvent {
    RequestHeaders {
        headers: Vec<(String, String)>,
        end_of_stream: bool,
    },
    ResponseHeaders {
        headers: Vec<(String, String)>,
        end_of_stream: bool,
    },
    RequestBody {
        bytes: Vec<u8>,
        end_of_stream: bool,
    },
    ResponseBody {
        bytes: Vec<u8>,
        end_of_stream: bool,
    },
    RequestTrailers(Vec<(String, String)>),
    ResponseTrailers(Vec<(String, String)>),
}

fn read_varint(buf: &mut &[u8]) -> Option<u64> {
    let mut val = 0u64;
    for shift in (0..64).step_by(7) {
        let b = *buf.first()?;
        *buf = &buf[1..];
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
    }
    None
}

fn read_len_delimited<'a>(buf: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = read_varint(buf)? as usize;
    if buf.len() < len {
        return None;
    }
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    Some(head)
}

fn skip_field(wire_type: u8, buf: &mut &[u8]) -> Option<()> {
    match wire_type {
        0 => {
            read_varint(buf)?;
            Some(())
        }
        1 => {
            if buf.len() < 8 {
                return None;
            }
            *buf = &buf[8..];
            Some(())
        }
        2 => {
            read_len_delimited(buf)?;
            Some(())
        }
        5 => {
            if buf.len() < 4 {
                return None;
            }
            *buf = &buf[4..];
            Some(())
        }
        _ => None,
    }
}

fn decode_header_value(mut buf: &[u8]) -> Option<(String, String)> {
    let mut key = None;
    let mut val = None;
    while !buf.is_empty() {
        let tag = read_varint(&mut buf)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x7) as u8;
        match (field, wire) {
            (1, 2) => {
                let b = read_len_delimited(&mut buf)?;
                key = Some(String::from_utf8_lossy(b).to_ascii_lowercase());
            }
            (2, 2) | (3, 2) => {
                let b = read_len_delimited(&mut buf)?;
                val = Some(String::from_utf8_lossy(b).into_owned());
            }
            _ => skip_field(wire, &mut buf)?,
        }
    }
    Some((key?, val.unwrap_or_default()))
}

fn decode_header_map(mut buf: &[u8]) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let tag = read_varint(&mut buf)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x7) as u8;
        match (field, wire) {
            (1, 2) => {
                let item = read_len_delimited(&mut buf)?;
                if let Some(pair) = decode_header_value(item) {
                    out.push(pair);
                }
            }
            _ => skip_field(wire, &mut buf)?,
        }
    }
    Some(out)
}

fn decode_http_headers(mut buf: &[u8]) -> Option<(Vec<(String, String)>, bool)> {
    let mut headers = Vec::new();
    let mut eos = false;
    while !buf.is_empty() {
        let tag = read_varint(&mut buf)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x7) as u8;
        match (field, wire) {
            (1, 2) => {
                let map_bytes = read_len_delimited(&mut buf)?;
                headers = decode_header_map(map_bytes)?;
            }
            (3, 0) => eos = read_varint(&mut buf)? != 0,
            _ => skip_field(wire, &mut buf)?,
        }
    }
    Some((headers, eos))
}

fn decode_http_body(mut buf: &[u8]) -> Option<(Vec<u8>, bool)> {
    let mut body = Vec::new();
    let mut eos = false;
    while !buf.is_empty() {
        let tag = read_varint(&mut buf)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x7) as u8;
        match (field, wire) {
            (1, 2) => body = read_len_delimited(&mut buf)?.to_vec(),
            (2, 0) => eos = read_varint(&mut buf)? != 0,
            _ => skip_field(wire, &mut buf)?,
        }
    }
    Some((body, eos))
}

fn decode_http_trailers(mut buf: &[u8]) -> Option<Vec<(String, String)>> {
    let mut trailers = Vec::new();
    while !buf.is_empty() {
        let tag = read_varint(&mut buf)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x7) as u8;
        match (field, wire) {
            (1, 2) => {
                let map_bytes = read_len_delimited(&mut buf)?;
                trailers = decode_header_map(map_bytes)?;
            }
            _ => skip_field(wire, &mut buf)?,
        }
    }
    Some(trailers)
}

pub fn decode_processing_request(mut buf: &[u8]) -> Result<Option<ExtProcEvent>> {
    let mut event = None;
    while !buf.is_empty() {
        let tag = read_varint(&mut buf).context("varint tag")?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x7) as u8;
        match (field, wire) {
            (2, 2) => {
                let sub = read_len_delimited(&mut buf).context("request_headers")?;
                let (headers, end_of_stream) =
                    decode_http_headers(sub).context("decoding request_headers")?;
                event = Some(ExtProcEvent::RequestHeaders {
                    headers,
                    end_of_stream,
                });
            }
            (3, 2) => {
                let sub = read_len_delimited(&mut buf).context("response_headers")?;
                let (headers, end_of_stream) =
                    decode_http_headers(sub).context("decoding response_headers")?;
                event = Some(ExtProcEvent::ResponseHeaders {
                    headers,
                    end_of_stream,
                });
            }
            (4, 2) => {
                let sub = read_len_delimited(&mut buf).context("request_body")?;
                let (bytes, end_of_stream) =
                    decode_http_body(sub).context("decoding request_body")?;
                event = Some(ExtProcEvent::RequestBody {
                    bytes,
                    end_of_stream,
                });
            }
            (5, 2) => {
                let sub = read_len_delimited(&mut buf).context("response_body")?;
                let (bytes, end_of_stream) =
                    decode_http_body(sub).context("decoding response_body")?;
                event = Some(ExtProcEvent::ResponseBody {
                    bytes,
                    end_of_stream,
                });
            }
            (6, 2) => {
                let sub = read_len_delimited(&mut buf).context("request_trailers")?;
                let trailers = decode_http_trailers(sub).context("decoding request_trailers")?;
                event = Some(ExtProcEvent::RequestTrailers(trailers));
            }
            (7, 2) => {
                let sub = read_len_delimited(&mut buf).context("response_trailers")?;
                let trailers = decode_http_trailers(sub).context("decoding response_trailers")?;
                event = Some(ExtProcEvent::ResponseTrailers(trailers));
            }
            _ => skip_field(wire, &mut buf).context("skipping unknown ProcessingRequest field")?,
        }
    }
    Ok(event)
}

// ---------------------------------------------------------------------------
// gRPC framing & streaming trailer-only / deferred-trailer response body
// ---------------------------------------------------------------------------

struct GrpcFrameBuf {
    buf: BytesMut,
}

impl GrpcFrameBuf {
    fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(4096),
        }
    }

    fn push(&mut self, data: &[u8]) {
        self.buf.put_slice(data);
    }

    fn next_frame(&mut self) -> Result<Option<Bytes>> {
        if self.buf.len() < 5 {
            return Ok(None);
        }
        let compressed = self.buf[0];
        if compressed != 0 {
            bail!("compressed gRPC frames (flag={compressed}) are unsupported");
        }
        let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        if self.buf.len() < 5 + len {
            return Ok(None);
        }
        let _ = self.buf.split_to(5);
        Ok(Some(self.buf.split_to(len).freeze()))
    }
}

/// Emits zero DATA frames and resolves with `grpc-status: 0` trailers once
/// the processor task finishes consuming the gRPC request stream.
struct DeferredGrpcBody {
    done: oneshot::Receiver<&'static str>,
    sent: bool,
}

impl http_body::Body for DeferredGrpcBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        if self.sent {
            return Poll::Ready(None);
        }
        match Pin::new(&mut self.done).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                self.sent = true;
                let code = res.unwrap_or("0");
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", code.parse().unwrap());
                Poll::Ready(Some(Ok(Frame::trailers(trailers))))
            }
        }
    }
}

fn trailers_only_ok() -> Response<http_body_util::combinators::BoxBody<Bytes, Infallible>> {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", "0".parse().unwrap());
    let body = Empty::<Bytes>::new()
        .with_trailers(async move { Some(Ok(trailers)) })
        .boxed();
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(body)
        .unwrap()
}

// ---------------------------------------------------------------------------
// Per-stream HTTP/SSE + WebSocket capture state machine
// ---------------------------------------------------------------------------

fn collapse_headers(list: &[(String, String)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in list {
        map.entry(k.clone())
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(v);
            })
            .or_insert_with(|| v.clone());
    }
    map
}

fn extract_host(headers: &BTreeMap<String, String>) -> (String, String, Option<u16>) {
    let authority = headers
        .get(":authority")
        .or_else(|| headers.get("host"))
        .cloned()
        .unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse::<u16>().ok()),
        _ => (authority.clone(), None),
    };
    (authority, host, port)
}

struct StreamState<'a> {
    sink: &'a CaptureSink,
    extractor: &'a ShapeExtractor<'a>,
    port: u16,
    default_channel: &'a str,
    start: Instant,
    timestamp: String,
    req_headers: Vec<(String, String)>,
    req_map: BTreeMap<String, String>,
    req_body: Vec<u8>,
    req_eos: bool,
    resp_headers: Vec<(String, String)>,
    resp_map: BTreeMap<String, String>,
    resp_body: Vec<u8>,
    resp_eos: bool,
    resp_no_body: bool,
    status: u16,
    ttfb_us: Option<u64>,
    chunks: Vec<ChunkArrival>,
    ws: Option<WsSession<'a>>,
    finished: bool,
}

struct WsSession<'a> {
    session_id: String,
    path: String,
    record_url: String,
    host: String,
    channel: String,
    req_map: BTreeMap<String, String>,
    resp_map: BTreeMap<String, String>,
    journal: Option<WebSocketJournal<'a>>,
    client_asm: MessageAssembler,
    server_asm: MessageAssembler,
    turn: Option<Turn>,
    client_close: bool,
    server_close: bool,
    recorded_error: bool,
}

impl<'a> StreamState<'a> {
    fn new(
        sink: &'a CaptureSink,
        extractor: &'a ShapeExtractor<'a>,
        port: u16,
        default_channel: &'a str,
        req_headers: Vec<(String, String)>,
        req_eos: bool,
    ) -> Self {
        let req_map = collapse_headers(&req_headers);
        Self {
            sink,
            extractor,
            port,
            default_channel,
            start: Instant::now(),
            timestamp: Utc::now().to_rfc3339(),
            req_headers,
            req_map,
            req_body: Vec::new(),
            req_eos,
            resp_headers: Vec::new(),
            resp_map: BTreeMap::new(),
            resp_body: Vec::new(),
            resp_eos: false,
            resp_no_body: false,
            status: 0,
            ttfb_us: None,
            chunks: Vec::new(),
            ws: None,
            finished: false,
        }
    }

    fn channel(&self) -> String {
        self.req_map
            .get("x-snoop-channel")
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| self.default_channel.to_string())
    }

    fn is_done(&self) -> bool {
        if let Some(ws) = &self.ws {
            ws.client_close && ws.server_close
        } else {
            self.resp_eos && !self.resp_headers.is_empty()
        }
    }

    fn handle_event(&mut self, event: ExtProcEvent) {
        match event {
            ExtProcEvent::RequestHeaders {
                headers,
                end_of_stream,
            } => {
                self.req_headers = headers;
                self.req_map = collapse_headers(&self.req_headers);
                self.req_eos |= end_of_stream;
            }
            ExtProcEvent::RequestBody {
                bytes,
                end_of_stream,
            } => {
                if let Some(ws) = &mut self.ws {
                    ws.push_bytes(true, &bytes);
                    if end_of_stream {
                        ws.client_close |= true;
                    }
                } else {
                    self.req_body.extend_from_slice(&bytes);
                    self.req_eos |= end_of_stream;
                }
            }
            ExtProcEvent::ResponseHeaders {
                headers,
                end_of_stream,
            } => {
                self.ttfb_us = Some(self.start.elapsed().as_micros() as u64);
                self.resp_headers = headers;
                self.resp_map = collapse_headers(&self.resp_headers);
                self.status = self
                    .resp_map
                    .get(":status")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                self.resp_no_body = end_of_stream;
                self.resp_eos |= end_of_stream;
                if self.status == 101 && websocket::is_upgrade(&self.req_map) {
                    self.open_websocket();
                }
            }
            ExtProcEvent::ResponseBody {
                bytes,
                end_of_stream,
            } => {
                if let Some(ws) = &mut self.ws {
                    ws.push_bytes(false, &bytes);
                    if end_of_stream {
                        ws.server_close |= true;
                    }
                } else {
                    if !bytes.is_empty() {
                        self.chunks.push(ChunkArrival {
                            offset_us: self.start.elapsed().as_micros() as u64,
                            len: bytes.len(),
                        });
                        self.resp_body.extend_from_slice(&bytes);
                    }
                    self.resp_eos |= end_of_stream;
                }
            }
            ExtProcEvent::RequestTrailers(_) => {
                self.req_eos = true;
            }
            ExtProcEvent::ResponseTrailers(_) => {
                self.resp_eos = true;
            }
        }
    }

    fn open_websocket(&mut self) {
        let method = self
            .req_map
            .get(":method")
            .cloned()
            .unwrap_or_else(|| "GET".into());
        let path = self
            .req_map
            .get(":path")
            .cloned()
            .unwrap_or_else(|| "/".into());
        let (authority, host, _) = extract_host(&self.req_map);
        let http_url = format!("https://{authority}{path}");
        let record_url = websocket::ws_url(&http_url);
        let channel = self.channel();
        let handshake_id = uuid::Uuid::now_v7().to_string();

        let header_evidence: Vec<HeaderEvidence> = self
            .req_headers
            .iter()
            .map(|(name, value)| HeaderEvidence {
                name: name.clone(),
                value: value.clone(),
            })
            .collect();
        let mut flags = vec![
            "envoy-ext-proc".to_string(),
            "websocket-upgrade".to_string(),
        ];
        if self.req_map.contains_key("sec-websocket-extensions") {
            flags.push("ws-extensions-stripped".to_string());
        }
        let req = shape_request(
            &method,
            &path,
            &record_url,
            &host,
            &self.req_map,
            &self.req_body,
            header_evidence,
        );
        let (mut record, artifacts) = buffered_record(
            req,
            self.timestamp.clone(),
            self.start,
            101,
            self.resp_map.clone(),
            Vec::new(),
            flags,
            handshake_id.clone(),
        );
        record.evidence = RecordEvidence {
            duration_us: self.ttfb_us,
            duration_basis: Some(crate::models::DurationBasis::WsHandshakeStartToRecord),
            response_timing: EvidenceState::Unknown,
            response_timing_empty_reads: None,
            boundaries: None,
        };
        let mut journal = match self.sink.websocket_journal(&handshake_id, self.start) {
            Ok(j) => j,
            Err(e) => {
                self.sink.write_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!("[snoop envoy-ext-proc] websocket journal failed: {e}");
                record
                    .transport_flags
                    .push("websocket-journal-error".into());
                self.sink
                    .write_with_artifacts(&record, Some(&artifacts), self.port, &channel);
                return;
            }
        };
        if let Some(j) = &mut journal {
            record.transport_flags.push("websocket-raw".to_string());
            record.ws = Some(WsLink {
                journal_path: Some(j.path().to_string_lossy().into_owned()),
                ..WsLink::default()
            });
        }
        self.sink
            .write_with_artifacts(&record, Some(&artifacts), self.port, &channel);
        self.ws = Some(WsSession {
            session_id: handshake_id,
            path,
            record_url,
            host,
            channel,
            req_map: self.req_map.clone(),
            resp_map: self.resp_map.clone(),
            journal,
            client_asm: MessageAssembler::default(),
            server_asm: MessageAssembler::default(),
            turn: None,
            client_close: false,
            server_close: false,
            recorded_error: false,
        });
    }

    fn finish(mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if let Some(ws) = self.ws.take() {
            ws.finish(self.sink, self.port);
            return;
        }
        if self.resp_headers.is_empty() && self.resp_body.is_empty() && !self.req_eos {
            // Cancelled before any response arrived.
            if self.req_headers.is_empty() {
                return;
            }
        }
        let method = self
            .req_map
            .get(":method")
            .cloned()
            .unwrap_or_else(|| "GET".into());
        let full_path = self
            .req_map
            .get(":path")
            .cloned()
            .unwrap_or_else(|| "/".into());
        let (raw_path, raw_query) = match full_path.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (full_path.clone(), None),
        };
        let (authority, host, target_port) = extract_host(&self.req_map);
        let channel = self.channel();
        let req_encoding = self.req_map.get("content-encoding").cloned();
        let (decoded_req, decoded_req_encoding, req_derivation) =
            decode_content_encoded_entity(req_encoding.as_deref(), &self.req_body);
        let req_json: Option<serde_json::Value> = serde_json::from_slice(&decoded_req).ok();
        let extracted = self
            .extractor
            .extract(req_json.as_ref(), &self.req_map, &host, &full_path);

        let content_encoding = self.resp_map.get("content-encoding").cloned();
        let (decoded, decoded_encoding, derivation) =
            decode_content_encoded_entity(content_encoding.as_deref(), &self.resp_body);
        let is_sse = self
            .resp_map
            .get("content-type")
            .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"));
        let blocks = if is_sse {
            crate::carver::parse_sse_events(&decoded)
        } else {
            Vec::new()
        };
        let mut sse_event_counts = BTreeMap::new();
        for block in &blocks {
            let kind = serde_json::from_str::<serde_json::Value>(&block.data)
                .ok()
                .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(str::to_string))
                .unwrap_or_else(|| block.event.clone());
            *sse_event_counts.entry(kind).or_insert(0u64) += 1;
        }
        let sse_events_count = blocks.len();
        let reported_models = if is_sse {
            crate::reported_model::reported_models_from_events(&self.resp_map, &blocks)
        } else {
            crate::reported_model::reported_models(&self.resp_map, Some(&decoded), false)
        };
        let resp_carving = if is_sse {
            Some(crate::carver::carve_sse_blocks(&decoded, blocks))
        } else if !decoded.is_empty() {
            Some(crate::carver::carve_bytes(&decoded))
        } else {
            None
        };
        let stream_terminator = resp_carving
            .as_ref()
            .and_then(crate::terminator::stream_terminator);

        let req_evidence = if self.req_body.is_empty() {
            EvidenceState::NoEntity
        } else if self.req_eos {
            EvidenceState::Complete
        } else {
            EvidenceState::Interrupted
        };
        let resp_evidence = if self.resp_body.is_empty() && (self.resp_no_body || self.resp_eos) {
            EvidenceState::NoEntity
        } else if self.resp_eos {
            EvidenceState::Complete
        } else {
            EvidenceState::Interrupted
        };

        let mut transport_flags = vec!["envoy-ext-proc".to_string()];
        if is_sse {
            transport_flags.push("sse".to_string());
        }
        if resp_evidence == EvidenceState::Interrupted {
            transport_flags.push("stream-truncated-by-transport-error".to_string());
        }

        let exchange_id = uuid::Uuid::now_v7().to_string();
        let duration_us = self.start.elapsed().as_micros() as u64;
        let model = extracted
            .known_params
            .model
            .clone()
            .unwrap_or_else(|| "Unknown".to_string());
        let is_https = self
            .req_map
            .get(":scheme")
            .is_some_and(|s| s.eq_ignore_ascii_case("https"))
            || self.port == 443;
        let scheme = if is_https { "https" } else { "http" };

        let record = CaptureRecord {
            evidence: RecordEvidence {
                duration_us: Some(duration_us),
                duration_basis: Some(crate::models::DurationBasis::PipelineStartToRecord),
                response_timing: resp_evidence,
                response_timing_empty_reads: matches!(
                    resp_evidence,
                    EvidenceState::Complete | EvidenceState::Interrupted
                )
                .then_some(EmptyReads::Dropped),
                boundaries: None,
            },
            exchange_id,
            timestamp: self.timestamp,
            duration_ms: duration_us / 1000,
            request: crate::models::RequestLogRecord {
                method,
                target_url: format!("{scheme}://{authority}{full_path}"),
                target_host: host,
                path: full_path,
                headers: crate::redact::redact_headers(&self.req_map),
                header_evidence: self
                    .req_headers
                    .iter()
                    .map(|(k, v)| HeaderEvidence {
                        name: k.clone(),
                        value: crate::redact::redact_header_value(k, v),
                    })
                    .collect(),
                client_target: None,
                target_port: target_port.or(is_https.then_some(443)),
                raw_path,
                raw_query,
                harness: extracted.harness,
                model,
                known_params: extracted.known_params,
                unknown_params: extracted.unknown_params,
                raw_body_json: req_json,
                body_ref: None,
                http_raw_body_ref: None,
                decoded_body_encoding: decoded_req_encoding,
                decoded_body_derivation: req_derivation,
                body_shape: extracted.body_shape,
                carving: (!decoded_req.is_empty())
                    .then(|| crate::carver::carve_bytes(&decoded_req)),
                http_raw_evidence: req_evidence,
            },
            response: ResponseLogRecord {
                status: self.status,
                headers: crate::redact::redact_headers(&self.resp_map),
                header_evidence: self
                    .resp_headers
                    .iter()
                    .map(|(k, v)| HeaderEvidence {
                        name: k.clone(),
                        value: crate::redact::redact_header_value(k, v),
                    })
                    .collect(),
                content_encoding,
                decoded_body_encoding: decoded_encoding,
                decoded_body_derivation: derivation,
                body_preview: body_preview_from_bytes(&decoded),
                bytes_len: self.resp_body.len(),
                sse_events_count,
                sse_event_counts,
                body_ref: None,
                http_raw_body_ref: None,
                http_raw_evidence: resp_evidence,
                carving: resp_carving,
                stream_terminator,
                reported_models,
                ..Default::default()
            },
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: channel.clone(),
            probe_id: self.req_map.get("x-snoop-probe-id").cloned(),
            transport_flags,
        };
        let artifacts = TransportArtifacts {
            request_body: self.req_body,
            raw_response_body: (!self.resp_body.is_empty()).then_some(self.resp_body),
            response_evidence: resp_evidence,
            timing: TimingLog {
                granularity: "chunk".to_string(),
                version: 1,
                chunks: self.chunks,
            },
            body: decoded,
            boundary_artifacts: None,
        };
        self.sink
            .write_with_artifacts(&record, Some(&artifacts), self.port, &channel);
    }
}

impl<'a> WsSession<'a> {
    fn turn_request(&self, payload: &[u8]) -> crate::models::RequestLogRecord {
        shape_request(
            "WS",
            &self.path,
            &self.record_url,
            &self.host,
            &self.req_map,
            payload,
            Vec::new(),
        )
    }

    fn flush_turn(&mut self, sink: &CaptureSink, port: u16, reason: Option<&str>) {
        let Some(turn) = self.turn.take() else {
            return;
        };
        let (mut record, artifacts) = turn.finish(101, &self.resp_map, reason.is_some());
        record
            .transport_flags
            .insert(0, "envoy-ext-proc".to_string());
        if let Some(reason) = reason {
            let flag = match reason {
                "message-limit" | "turn-limit" => Some("stream-truncated-by-capture-limit"),
                "journal-error" => Some("stream-truncated-by-capture-error"),
                _ => None,
            };
            if let Some(f) = flag {
                record.transport_flags.push(f.to_string());
            }
        }
        sink.write_with_artifacts(&record, Some(&artifacts), port, &self.channel);
    }

    fn push_bytes_with_sink(
        &mut self,
        sink: &CaptureSink,
        port: u16,
        from_client: bool,
        bytes: &[u8],
    ) {
        if bytes.is_empty() || self.recorded_error {
            return;
        }
        let direction = if from_client { "client" } else { "server" };
        let messages = if from_client {
            self.client_asm.push(bytes)
        } else {
            self.server_asm.push(bytes)
        };
        let sequences = match journal_messages(&mut self.journal, direction, &messages) {
            Ok(seq) => seq,
            Err(_) => {
                self.recorded_error = true;
                self.flush_turn(sink, port, Some("journal-error"));
                return;
            }
        };
        for (idx, msg) in messages.into_iter().enumerate() {
            let seq = sequences.get(idx).copied();
            match msg {
                Message::Text(payload) | Message::Binary(payload) => {
                    if from_client {
                        self.flush_turn(sink, port, None);
                        self.turn = Some(Turn::open(
                            self.turn_request(&payload),
                            Some(self.session_id.clone()),
                            seq,
                        ));
                    } else {
                        let req = self.turn_request(&[]);
                        let sid = Some(self.session_id.clone());
                        let pushed = self
                            .turn
                            .get_or_insert_with(|| Turn::open(req, sid, None))
                            .push_server_at(&payload, seq);
                        if !pushed {
                            self.flush_turn(sink, port, Some("turn-limit"));
                        }
                    }
                }
                Message::Close(_) => {
                    if from_client {
                        self.client_close = true;
                    } else {
                        self.server_close = true;
                    }
                }
                _ => {}
            }
        }
    }

    fn push_bytes(&mut self, _from_client: bool, _bytes: &[u8]) {
        // Routed via push_bytes_with_sink in process_stream.
    }

    fn finish(mut self, sink: &CaptureSink, port: u16) {
        let mut reason = if self.client_close && self.server_close {
            "close-handshake"
        } else if self.client_close {
            "client-eof"
        } else if self.server_close {
            "server-eof"
        } else {
            "stream-closed"
        };
        if reason == "close-handshake"
            && (self.client_asm.has_pending() || self.server_asm.has_pending())
        {
            reason = "incomplete-message";
        }
        if let Some(j) = &mut self.journal {
            for (asm, dir) in [(&self.client_asm, "client"), (&self.server_asm, "server")] {
                if asm.persist_incomplete(j, dir).is_err() {
                    reason = "journal-error";
                }
            }
            if j.end(reason, self.client_close, self.server_close).is_err() {
                reason = "journal-error";
            }
        }
        let abnormal = reason != "close-handshake";
        if abnormal && self.turn.is_none() {
            // Keep abnormal EOF visible when no messages completed.
            let req = self.turn_request(&[]);
            self.turn = Some(Turn::open(req, Some(self.session_id.clone()), None));
        }
        self.flush_turn(sink, port, abnormal.then_some(reason));
    }
}

// ---------------------------------------------------------------------------
// Stream driver + UDS server lifecycle
// ---------------------------------------------------------------------------

struct SocketCleanup(PathBuf);
impl Drop for SocketCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn handle_grpc_stream(
    req: Request<Incoming>,
    sink: Arc<CaptureSink>,
    registry: Arc<ProviderRegistry>,
    watch_filter: Arc<WatchFilter>,
    port: u16,
    active_streams: Arc<AtomicUsize>,
) -> std::result::Result<
    Response<http_body_util::combinators::BoxBody<Bytes, Infallible>>,
    Infallible,
> {
    let mut body = req.into_body();
    let mut frames = GrpcFrameBuf::new();

    // Read until the first ProcessingRequest (RequestHeaders) so we can decide
    // immediately whether this host is watched before committing to the stream.
    let first_event = loop {
        match frames.next_frame() {
            Ok(Some(msg)) => match decode_processing_request(&msg) {
                Ok(Some(ev)) => break Some(ev),
                Ok(None) => continue,
                Err(e) => {
                    eprintln!("[snoop envoy-ext-proc] decode error: {e:#}");
                    return Ok(trailers_only_ok());
                }
            },
            Ok(None) => match body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        frames.push(data);
                    }
                }
                _ => break None,
            },
            Err(e) => {
                eprintln!("[snoop envoy-ext-proc] gRPC frame error: {e:#}");
                return Ok(trailers_only_ok());
            }
        }
    };

    let Some(ExtProcEvent::RequestHeaders {
        headers,
        end_of_stream,
    }) = first_event
    else {
        return Ok(trailers_only_ok());
    };

    let header_map = collapse_headers(&headers);
    let (_, host, _) = extract_host(&header_map);
    if !watch_filter.covers_raw_at(&host, Utc::now()) {
        // Closing cleanly with grpc-status: 0 tells Envoy to proceed without
        // sending any request/response body chunks for this unwatched host.
        return Ok(trailers_only_ok());
    }

    let (done_tx, done_rx) = oneshot::channel();
    active_streams.fetch_add(1, Ordering::SeqCst);
    tokio::spawn(async move {
        let extractor = ShapeExtractor::with_registry(&registry);
        let mut state =
            StreamState::new(&sink, &extractor, port, "default", headers, end_of_stream);
        'stream: loop {
            while let Ok(Some(msg)) = frames.next_frame() {
                match decode_processing_request(&msg) {
                    Ok(Some(ev)) => {
                        match &ev {
                            ExtProcEvent::RequestBody {
                                bytes,
                                end_of_stream,
                            } if state.ws.is_some() => {
                                if let Some(ws) = state.ws.as_mut() {
                                    ws.push_bytes_with_sink(state.sink, state.port, true, bytes);
                                    if *end_of_stream {
                                        ws.client_close = true;
                                    }
                                }
                            }
                            ExtProcEvent::ResponseBody {
                                bytes,
                                end_of_stream,
                            } if state.ws.is_some() => {
                                if let Some(ws) = state.ws.as_mut() {
                                    ws.push_bytes_with_sink(state.sink, state.port, false, bytes);
                                    if *end_of_stream {
                                        ws.server_close = true;
                                    }
                                }
                            }
                            _ => state.handle_event(ev),
                        }
                        if state.is_done() {
                            break 'stream;
                        }
                    }
                    Ok(None) => {}
                    Err(e) => eprintln!("[snoop envoy-ext-proc] stream decode error: {e:#}"),
                }
            }
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        frames.push(data);
                    }
                }
                Some(Err(_)) | None => break,
            }
        }
        state.finish();
        active_streams.fetch_sub(1, Ordering::SeqCst);
        let _ = done_tx.send("0");
    });

    let resp_body = DeferredGrpcBody {
        done: done_rx,
        sent: false,
    }
    .boxed();
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(resp_body)
        .unwrap())
}

/// Serve Envoy `ext_proc` on `socket_path` until `stop` completes.
/// Captures land under `<watch_log_dir>/<port>/<channel>/capture_*.jsonl`.
pub async fn serve_uds(
    socket_path: &Path,
    watch_file: &Path,
    watch_log_dir: String,
    port: u16,
    stop: impl std::future::Future<Output = ()>,
) -> Result<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("binding Envoy ext_proc socket {}", socket_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));
    }
    let _cleanup = SocketCleanup(socket_path.to_path_buf());

    let allocations = Arc::new(Mutex::new(ChannelAllocations::default()));
    let router = Arc::new(ChannelRouter::new(watch_log_dir.clone()));
    let sink = Arc::new(CaptureSink::new(
        CaptureSpec::full(),
        port,
        watch_log_dir,
        allocations,
        router,
    ));
    let registry = Arc::new(ProviderRegistry::load_manifests_default());
    let watch_filter = Arc::new(WatchFilter::new(watch_file.to_path_buf()));
    let active_streams = Arc::new(AtomicUsize::new(0));

    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => break,
            res = listener.accept() => {
                let Ok((stream, _)) = res else { continue };
                let sink = Arc::clone(&sink);
                let registry = Arc::clone(&registry);
                let watch_filter = Arc::clone(&watch_filter);
                let active_streams = Arc::clone(&active_streams);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        handle_grpc_stream(
                            req,
                            Arc::clone(&sink),
                            Arc::clone(&registry),
                            Arc::clone(&watch_filter),
                            port,
                            Arc::clone(&active_streams),
                        )
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        }
    }

    // Give active streams a short grace period to flush closing records.
    let deadline = Instant::now() + Duration::from_secs(2);
    while active_streams.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
    }

    fn encode_ld(field: u32, payload: &[u8], out: &mut Vec<u8>) {
        encode_varint(((field as u64) << 3) | 2, out);
        encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn encode_header_pair(k: &str, v: &str, use_raw_value: bool) -> Vec<u8> {
        let mut hv = Vec::new();
        encode_ld(1, k.as_bytes(), &mut hv);
        encode_ld(if use_raw_value { 3 } else { 2 }, v.as_bytes(), &mut hv);
        hv
    }

    #[test]
    fn protobuf_decoder_handles_headers_raw_value_and_streaming_bodies() {
        // ProcessingRequest.request_headers (tag 2) -> HttpHeaders.headers (tag 1)
        let mut hmap = Vec::new();
        encode_ld(
            1,
            &encode_header_pair(":Authority", "api.openai.com", true),
            &mut hmap,
        );
        encode_ld(1, &encode_header_pair(":method", "POST", false), &mut hmap);
        let mut hh = Vec::new();
        encode_ld(1, &hmap, &mut hh);
        encode_varint(3 << 3, &mut hh);
        encode_varint(0, &mut hh);
        let mut req = Vec::new();
        encode_ld(2, &hh, &mut req);
        // Trailing observability_mode = true (tag 10, varint 1)
        encode_varint(10 << 3, &mut req);
        encode_varint(1, &mut req);

        assert_eq!(
            decode_processing_request(&req).unwrap(),
            Some(ExtProcEvent::RequestHeaders {
                headers: vec![
                    (":authority".into(), "api.openai.com".into()),
                    (":method".into(), "POST".into()),
                ],
                end_of_stream: false,
            })
        );

        // ProcessingRequest.response_body (tag 5) -> HttpBody.body (tag 1), end_of_stream (tag 2)
        let mut hb = Vec::new();
        encode_ld(1, b"data: [DONE]\n\n", &mut hb);
        encode_varint(2 << 3, &mut hb);
        encode_varint(1, &mut hb);
        let mut resp = Vec::new();
        encode_ld(5, &hb, &mut resp);
        assert_eq!(
            decode_processing_request(&resp).unwrap(),
            Some(ExtProcEvent::ResponseBody {
                bytes: b"data: [DONE]\n\n".to_vec(),
                end_of_stream: true,
            })
        );
    }

    #[test]
    fn grpc_frame_buf_reassembles_split_frames() {
        let mut g = GrpcFrameBuf::new();
        let payload = b"hello-protobuf";
        let mut wire = vec![0u8];
        wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        wire.extend_from_slice(payload);
        g.push(&wire[..3]);
        assert!(g.next_frame().unwrap().is_none());
        g.push(&wire[3..]);
        assert_eq!(g.next_frame().unwrap().as_deref(), Some(&payload[..]));
        assert!(g.next_frame().unwrap().is_none());
    }
}
