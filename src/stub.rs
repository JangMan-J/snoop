//! `snoop stub`: a cassette-driven replay server for HTTP+SSE and WebSocket
//! traffic captured by snoop. See `docs/wire-lab.md` for the design and the
//! knob table.
//!
//! The stub never authors payloads: it indexes a capture file (plus its
//! sidecars and WS journals) at start and replays recorded bytes back to
//! whatever client connects, with a small set of fault-injection knobs.
//! Request bodies are decoded for key matching only; the stub never
//! validates a request, so a malformed client is replayed to, not rejected.

use crate::pipeline::decode_content_encoded_entity;
use crate::websocket::{Message, MessageAssembler, is_upgrade};
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;

// ---------------------------------------------------------------------------
// CLI-facing configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct StubArgs {
    pub listen: SocketAddr,
    pub cassette: PathBuf,
    pub only: Option<String>,
    pub encode: Option<String>,
    pub status: Option<u16>,
    pub body: Option<PathBuf>,
    pub truncate_after: Option<usize>,
    pub drop_terminator: bool,
    pub headers: Vec<(String, String)>,
    pub ws_close: Option<u16>,
    pub ws_eof: bool,
    pub accept_extensions: bool,
    pub delay_ms: u64,
    pub speed: f64,
}

/// `key=value`, used for `--header` (repeatable).
pub fn parse_header_flag(raw: &str) -> Result<(String, String)> {
    let (name, value) = raw
        .split_once('=')
        .with_context(|| format!("--header expects name=value, got '{raw}'"))?;
    Ok((name.trim().to_string(), value.trim().to_string()))
}

// ---------------------------------------------------------------------------
// Cassette model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
struct HttpKey {
    method: String,
    raw_path: String,
    model: String,
}

#[derive(Debug, Clone)]
struct HttpExchange {
    raw_path: String,
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    content_encoding: Option<String>,
    /// Reproducibility label: bundle dir + exchange id + artifact id, or
    /// capture path + line, naming the exact input bytes served.
    source_label: String,
    /// The served entity is the retained prefix of an interrupted response:
    /// replay it as interrupted (prefix, then drop).
    interrupted: bool,
    /// Served from a capture-JSONL recorder-view `body_ref` under the
    /// explicit opt-in. Never set for bundle inputs; never a wire claim.
    recorder_view: bool,
}

/// A cassette exchange that is known but not servable: requested traffic
/// matching it gets a 404 with a machine-readable limitation, never a
/// substituted body.
#[derive(Debug, Clone)]
struct UnservableExchange {
    /// Pre-rendered JSON refusal body naming the input, the exchange, and
    /// the limitation.
    error_body: String,
    source_label: String,
}

#[derive(Debug, Clone)]
struct JournalEntry {
    #[allow(dead_code)]
    sequence: u64,
    direction: String,
    opcode: u8,
    offset_us: u64,
    payload: Vec<u8>,
    /// Recorded truncated (`snoop.ws-incomplete.v1` / `ws_message`
    /// completeness `truncated`): `payload` holds the retained prefix.
    /// Replay still sends those bytes verbatim; the gap is flagged in the
    /// cassette limitations.
    #[allow(dead_code)]
    truncated: bool,
}

#[derive(Debug, Clone)]
struct WsSession {
    entries: Vec<JournalEntry>,
    end_reason: Option<String>,
}

impl WsSession {
    /// `(client_index, entry_index)` pairs: the position in `entries` of
    /// every recorded client data message, in order.
    fn client_positions(&self) -> Vec<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.direction == "client" && matches!(e.opcode, 1 | 2))
            .map(|(i, _)| i)
            .collect()
    }

    /// Server frames recorded strictly after the entry at `from_index` and
    /// before the next client message (or the end of the journal).
    fn server_frames_after(&self, from_index: usize) -> &[JournalEntry] {
        let start = from_index + 1;
        let end = self.entries[start..]
            .iter()
            .position(|e| e.direction == "client" && matches!(e.opcode, 1 | 2))
            .map(|i| start + i)
            .unwrap_or(self.entries.len());
        &self.entries[start..end]
    }
}

// ---------------------------------------------------------------------------
// Cassette input options (Work 4: bundle-only inputs + source discipline)
// ---------------------------------------------------------------------------

/// Input options for [`Cassette::load_with_options`].
#[derive(Debug, Clone, Copy, Default)]
pub struct CassetteOptions {
    /// Serve recorder-view `body_ref` bytes for capture-JSONL cassettes whose
    /// exchanges have no raw wire bytes (`http_raw_body_ref` absent or
    /// unreadable). Default off: such exchanges are unservable and the stub
    /// refuses them with a machine-readable limitation instead of silently
    /// substituting the recorder view for wire evidence. Bundle inputs never
    /// carry recorder views, so this flag has no effect on them.
    pub allow_recorder_view_body: bool,
}

impl CassetteOptions {
    /// Read the explicit opt-in from the environment:
    /// `SNOOP_STUB_ALLOW_RECORDER_VIEW=1` (also `true`/`yes`). Anything else
    /// (including unset) keeps the safe default of refusing recorder-view
    /// bodies. The CLI also accepts `--allow-recorder-view-body`.
    pub fn from_env() -> Self {
        let allow = std::env::var("SNOOP_STUB_ALLOW_RECORDER_VIEW")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        Self {
            allow_recorder_view_body: allow,
        }
    }
}

/// One machine-readable evidence gap or source label attached to a cassette
/// exchange. Printed as JSON at startup (`stub limitation: {...}`) and
/// embedded in the refusal body when the exchange is requested but not
/// servable, so bundle-vs-capture provenance and wire-vs-recorder-view
/// distinctions survive into tool output (Work 4 requirements b and e).
#[derive(Debug, Clone, serde::Serialize)]
pub struct StubLimitation {
    /// The cassette input: a bundle directory or a capture JSONL path.
    pub input: String,
    /// Bundle `exchange_id`, or the capture line's `exchange_id` when present
    /// (empty for legacy capture lines that carry none).
    pub exchange_id: String,
    pub raw_path: String,
    #[serde(flatten)]
    pub detail: StubLimitationDetail,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum StubLimitationDetail {
    /// No authorized body source exists for this side.
    BodyUnavailable {
        side: String,
        state: String,
        interpretation: String,
    },
    /// The `upstream-response` boundary projection carries no status, so the
    /// stub cannot invent one: the exchange is not servable.
    StatusUnknown { boundary: String },
    /// The boundary state is not `observed`; the served projection is what
    /// the bundle states, not fresh wire evidence.
    BoundaryNotObserved { boundary: String, state: String },
    /// The boundary projection carries no headers; served with an empty
    /// header list rather than invented headers.
    BoundaryHeadersAbsent { boundary: String, state: String },
    /// The served entity is the retained prefix of an interrupted response;
    /// the stub replays it as interrupted (prefix, then drop).
    TruncatedEntity { artifact_id: String },
    /// A WS message was recorded truncated; the stub replays its retained
    /// prefix bytes.
    TruncatedWsMessage { sequence: u64 },
    /// A `ws_message` row could not be turned into a replayable frame
    /// (missing artifact, null opcode, unknown direction).
    WsMessageSkipped { sequence: u64, reason: String },
    /// A `ws` handshake exchange exported no `ws_message` rows: no session
    /// to replay.
    WsSessionWithoutMessages,
    /// A capture-JSONL exchange has only a recorder-view `body_ref` and the
    /// opt-in is off: refused, never silently substituted.
    RecorderViewRefused { note: String },
    /// A capture-JSONL recorder-view `body_ref` served under the explicit
    /// opt-in: wire-fidelity claims must not rest on it.
    RecorderViewServed { note: String },
}

pub struct Cassette {
    path: PathBuf,
    http: BTreeMap<HttpKey, Vec<HttpExchange>>,
    http_by_path: BTreeMap<String, HttpExchange>,
    http_unservable: BTreeMap<HttpKey, Vec<UnservableExchange>>,
    http_unservable_by_path: BTreeMap<String, UnservableExchange>,
    ws: BTreeMap<String, Vec<WsSession>>,
    limitations: Vec<StubLimitation>,
    ws_turns_skipped: usize,
}

/// Record an exchange as known-but-not-servable: append its machine-readable
/// limitation and index its pre-rendered JSON refusal by full key and by
/// bare path, so requesting it refuses with the limitation instead of a
/// substituted body. A free function (not a closure) so loaders can also
/// push limitations directly without double-borrowing them.
#[allow(clippy::too_many_arguments)]
fn push_unservable(
    http_unservable: &mut BTreeMap<HttpKey, Vec<UnservableExchange>>,
    http_unservable_by_path: &mut BTreeMap<String, UnservableExchange>,
    limitations: &mut Vec<StubLimitation>,
    input: &str,
    origin: &str,
    key: HttpKey,
    exchange_id: &str,
    raw_path: &str,
    detail: StubLimitationDetail,
) {
    let limitation = StubLimitation {
        input: input.to_string(),
        exchange_id: exchange_id.to_string(),
        raw_path: raw_path.to_string(),
        detail,
    };
    limitations.push(limitation.clone());
    let error_body = serde_json::json!({
        "error": "exchange-not-servable",
        "input": limitation.input,
        "exchange_id": limitation.exchange_id,
        "raw_path": limitation.raw_path,
        "limitation": limitation.detail,
    })
    .to_string();
    let entry = UnservableExchange {
        error_body,
        source_label: format!("{origin} {input} exchange {exchange_id}"),
    };
    http_unservable_by_path
        .entry(raw_path.to_string())
        .or_insert_with(|| entry.clone());
    http_unservable.entry(key).or_default().push(entry);
}

impl Cassette {
    /// Load a cassette: a capture JSONL file (plus its sidecars and WS
    /// journals), or — when `path` is a `snoop.contract.v3` bundle directory
    /// (`export.ndjson` + `bytes/`) — the bundle alone, with no access to
    /// the original capture directory. Recorder-view `body_ref` bytes are
    /// refused unless the explicit opt-in is set; see
    /// [`Cassette::load_with_options`].
    pub fn load(path: &Path) -> Result<Self> {
        Self::load_with_options(path, CassetteOptions::default())
    }

    /// Load a cassette with explicit input options. Bundle inputs ignore the
    /// recorder-view flag: a bundle never carries recorder views.
    pub fn load_with_options(path: &Path, opts: CassetteOptions) -> Result<Self> {
        if crate::bundle::looks_like_bundle(path) {
            return Self::load_bundle(path);
        }
        Self::load_capture(path, opts)
    }

    /// Machine-readable evidence gaps and source labels for this cassette.
    /// A superset of what the refusal bodies carry; printed as JSON at
    /// startup by [`run_with_options`].
    pub fn limitations(&self) -> &[StubLimitation] {
        &self.limitations
    }

    /// Serve-only bundle input: HTTP responses replay the exact raw response
    /// entity bytes (content-encoding preserved) with status and headers
    /// from the `upstream-response` boundary projection; WS sessions replay
    /// from `ws_message` rows. Nothing is read outside the bundle directory.
    /// Exchanges with no authorized source become explicit limitations and
    /// 404 refusals, never substitutions.
    fn load_bundle(dir: &Path) -> Result<Self> {
        use crate::bundle::{BodySource, BundleArchive, Side};

        let archive = BundleArchive::open(dir)?;
        let input = dir.display().to_string();
        let mut http: BTreeMap<HttpKey, Vec<HttpExchange>> = BTreeMap::new();
        let mut http_by_path: BTreeMap<String, HttpExchange> = BTreeMap::new();
        let mut http_unservable: BTreeMap<HttpKey, Vec<UnservableExchange>> = BTreeMap::new();
        let mut http_unservable_by_path: BTreeMap<String, UnservableExchange> = BTreeMap::new();
        let mut ws: BTreeMap<String, Vec<WsSession>> = BTreeMap::new();
        let mut limitations: Vec<StubLimitation> = Vec::new();
        let mut ws_turns_skipped = 0usize;

        for exchange_id in archive.exchange_ids() {
            let ex = archive
                .exchange(exchange_id)
                .cloned()
                .with_context(|| format!("bundle {input}: missing exchange {exchange_id}"))?;
            // A journal-backed turn's response is snoop's derived SSE
            // rendering of server messages, not replayable wire bytes: the
            // stub serves sessions (handshakes), never derived turns.
            if ex.transport == "ws-turn" {
                ws_turns_skipped += 1;
                continue;
            }
            if ex.transport == "ws" {
                match ws_session_from_bundle(&archive, exchange_id, &input, &mut limitations) {
                    Some(session) => {
                        ws.entry(ex.raw_path.clone()).or_default().push(session);
                    }
                    None => {
                        let limitation = StubLimitation {
                            input: input.clone(),
                            exchange_id: exchange_id.clone(),
                            raw_path: ex.raw_path.clone(),
                            detail: StubLimitationDetail::WsSessionWithoutMessages,
                        };
                        limitations.push(limitation);
                    }
                }
                continue;
            }

            let model = ex.requested_model.clone().unwrap_or_default();
            let key = HttpKey {
                method: ex.method.clone(),
                raw_path: ex.raw_path.clone(),
                model,
            };
            let raw_path = ex.raw_path.clone();

            // Status + response headers come from the upstream-response
            // boundary projection. Nulls are limitations, never inventions.
            let boundary = archive.boundary(exchange_id, "upstream-response").ok();
            let status = boundary.and_then(|b| b.status);
            let Some(status) = status else {
                push_unservable(
                    &mut http_unservable,
                    &mut http_unservable_by_path,
                    &mut limitations,
                    &input,
                    "bundle",
                    key,
                    exchange_id,
                    &raw_path,
                    StubLimitationDetail::StatusUnknown {
                        boundary: "upstream-response".to_string(),
                    },
                );
                continue;
            };
            let boundary = boundary.expect("status was Some");
            let boundary_state = format!("{:?}", boundary.state).to_ascii_lowercase();
            if boundary_state != "observed" {
                limitations.push(StubLimitation {
                    input: input.clone(),
                    exchange_id: exchange_id.clone(),
                    raw_path: raw_path.clone(),
                    detail: StubLimitationDetail::BoundaryNotObserved {
                        boundary: "upstream-response".to_string(),
                        state: boundary_state.clone(),
                    },
                });
            }
            let mut headers = Vec::new();
            match &boundary.headers {
                Some(pairs) => {
                    for (name, value) in pairs {
                        if let (Some(name), Some(value)) = (name, value) {
                            headers.push((name.clone(), value.clone()));
                        }
                    }
                }
                None => limitations.push(StubLimitation {
                    input: input.clone(),
                    exchange_id: exchange_id.clone(),
                    raw_path: raw_path.clone(),
                    detail: StubLimitationDetail::BoundaryHeadersAbsent {
                        boundary: "upstream-response".to_string(),
                        state: boundary_state,
                    },
                }),
            }

            // The EXACT raw response entity bytes, content-encoding
            // preserved: `Raw` as-is; `Decoded` via its raw source artifact
            // (never the decoded view); anything else is not servable.
            let mut body_limitation: Option<StubLimitationDetail> = None;
            let mut raw: Option<(Vec<u8>, String)> = None;
            match archive.body_source(exchange_id, Side::Response) {
                Ok(BodySource::Raw { bytes, artifact_id }) => {
                    raw = Some((bytes, artifact_id));
                }
                Ok(BodySource::Decoded {
                    source_artifact_id, ..
                }) => match archive.artifact_bytes(&source_artifact_id) {
                    Some(bytes) => raw = Some((bytes.to_vec(), source_artifact_id)),
                    None => {
                        body_limitation = Some(StubLimitationDetail::BodyUnavailable {
                            side: "response".to_string(),
                            state: ex.response_evidence.clone(),
                            interpretation: format!(
                                "decoded source artifact {source_artifact_id} missing from bundle"
                            ),
                        });
                    }
                },
                Ok(BodySource::DerivedWsSse { .. }) => {
                    body_limitation = Some(StubLimitationDetail::BodyUnavailable {
                        side: "response".to_string(),
                        state: ex.response_evidence.clone(),
                        interpretation: "derived ws-turn SSE view is not replayable wire bytes"
                            .to_string(),
                    });
                }
                Ok(BodySource::Unavailable {
                    evidence_state,
                    interpretation,
                }) => {
                    body_limitation = Some(StubLimitationDetail::BodyUnavailable {
                        side: "response".to_string(),
                        state: evidence_state,
                        interpretation,
                    });
                }
                Err(err) => {
                    body_limitation = Some(StubLimitationDetail::BodyUnavailable {
                        side: "response".to_string(),
                        state: ex.response_evidence.clone(),
                        interpretation: format!("{err:#}"),
                    });
                }
            }
            let Some((body, artifact_id)) = raw else {
                push_unservable(
                    &mut http_unservable,
                    &mut http_unservable_by_path,
                    &mut limitations,
                    &input,
                    "bundle",
                    key,
                    exchange_id,
                    &raw_path,
                    body_limitation.unwrap_or(StubLimitationDetail::BodyUnavailable {
                        side: "response".to_string(),
                        state: ex.response_evidence.clone(),
                        interpretation: ex.response_interpretation.clone(),
                    }),
                );
                continue;
            };

            // An interrupted entity replays as interrupted: the retained
            // prefix is served, then the connection drops.
            let interrupted = ex.response_evidence == "interrupted";
            if interrupted {
                limitations.push(StubLimitation {
                    input: input.clone(),
                    exchange_id: exchange_id.clone(),
                    raw_path: raw_path.clone(),
                    detail: StubLimitationDetail::TruncatedEntity {
                        artifact_id: artifact_id.clone(),
                    },
                });
            }

            let exchange = HttpExchange {
                raw_path: raw_path.clone(),
                status,
                headers,
                body,
                content_encoding: ex
                    .response_decoding
                    .as_ref()
                    .map(|d| d.content_encoding.clone()),
                source_label: format!(
                    "bundle {input} exchange {exchange_id} artifact {artifact_id}"
                ),
                interrupted,
                recorder_view: false,
            };
            http_by_path
                .entry(raw_path.clone())
                .or_insert_with(|| exchange.clone());
            http.entry(key).or_default().push(exchange);
        }

        Ok(Self {
            path: dir.to_path_buf(),
            http,
            http_by_path,
            http_unservable,
            http_unservable_by_path,
            ws,
            limitations,
            ws_turns_skipped,
        })
    }

    fn load_capture(path: &Path, opts: CassetteOptions) -> Result<Self> {
        let dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading cassette {}", path.display()))?;
        let input = path.display().to_string();

        let mut http: BTreeMap<HttpKey, Vec<HttpExchange>> = BTreeMap::new();
        let mut http_by_path: BTreeMap<String, HttpExchange> = BTreeMap::new();
        let mut http_unservable: BTreeMap<HttpKey, Vec<UnservableExchange>> = BTreeMap::new();
        let mut http_unservable_by_path: BTreeMap<String, UnservableExchange> = BTreeMap::new();
        let mut ws: BTreeMap<String, Vec<WsSession>> = BTreeMap::new();
        let mut limitations: Vec<StubLimitation> = Vec::new();

        for (line_index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let record: Value = match serde_json::from_str(line) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let method = record["request"]["method"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let raw_path = record["request"]["raw_path"]
                .as_str()
                .or_else(|| record["request"]["path"].as_str())
                .unwrap_or("")
                .to_string();
            if raw_path.is_empty() {
                continue;
            }
            let status = record["response"]["status"].as_u64().unwrap_or(0) as u16;
            let headers = record_request_headers(&record);

            if method != "WS" && status == 101 && is_upgrade(&headers) {
                if let Some(session) = load_ws_session(&record, &dir) {
                    ws.entry(raw_path).or_default().push(session);
                }
                continue;
            }
            if method == "WS" {
                // Derived turn view; not a fresh session or a replayable body.
                continue;
            }

            let exchange_id = record["exchange_id"].as_str().unwrap_or("").to_string();
            let model = record["request"]["known_params"]["model"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let key = HttpKey {
                method: method.clone(),
                raw_path: raw_path.clone(),
                model,
            };
            // Source discipline: the exact raw wire bytes are the only
            // default serving source. A recorder-view `body_ref` is served
            // only behind the explicit opt-in (and labelled as such); with
            // neither, the exchange is refused with a limitation rather
            // than silently substituted or treated as field-absent.
            match capture_response_body(&record, &dir) {
                CaptureBody::Wire(body) => {
                    let exchange = HttpExchange {
                        raw_path: raw_path.clone(),
                        status,
                        headers: response_headers(&record),
                        body,
                        content_encoding: record["response"]["content_encoding"]
                            .as_str()
                            .map(str::to_string),
                        source_label: format!("capture {} line {}", input, line_index + 1),
                        interrupted: false,
                        recorder_view: false,
                    };
                    http_by_path
                        .entry(raw_path.clone())
                        .or_insert_with(|| exchange.clone());
                    http.entry(key).or_default().push(exchange);
                }
                CaptureBody::RecorderView(body) if opts.allow_recorder_view_body => {
                    limitations.push(StubLimitation {
                        input: input.clone(),
                        exchange_id: exchange_id.clone(),
                        raw_path: raw_path.clone(),
                        detail: StubLimitationDetail::RecorderViewServed {
                            note: format!(
                                "capture line {}: serving recorder-view response.body_ref; \
                                 raw wire bytes absent (http_raw_body_ref missing or unreadable); \
                                 not a wire-fidelity claim",
                                line_index + 1
                            ),
                        },
                    });
                    let exchange = HttpExchange {
                        raw_path: raw_path.clone(),
                        status,
                        headers: response_headers(&record),
                        body,
                        content_encoding: record["response"]["content_encoding"]
                            .as_str()
                            .map(str::to_string),
                        source_label: format!(
                            "capture {} line {} (recorder-view body_ref)",
                            input,
                            line_index + 1
                        ),
                        interrupted: false,
                        recorder_view: true,
                    };
                    http_by_path
                        .entry(raw_path.clone())
                        .or_insert_with(|| exchange.clone());
                    http.entry(key).or_default().push(exchange);
                }
                CaptureBody::RecorderView(_) => {
                    push_unservable(
                        &mut http_unservable,
                        &mut http_unservable_by_path,
                        &mut limitations,
                        &input,
                        "capture",
                        key,
                        &exchange_id,
                        &raw_path,
                        StubLimitationDetail::RecorderViewRefused {
                            note: format!(
                                "capture line {}: response has only recorder-view body_ref; \
                                 raw wire bytes absent (http_raw_body_ref missing or unreadable); \
                                 serve with SNOOP_STUB_ALLOW_RECORDER_VIEW=1",
                                line_index + 1
                            ),
                        },
                    );
                }
                CaptureBody::Missing => {
                    let state = record["response"]["http_raw_evidence"]
                        .as_str()
                        .unwrap_or("unknown")
                        .to_string();
                    push_unservable(
                        &mut http_unservable,
                        &mut http_unservable_by_path,
                        &mut limitations,
                        &input,
                        "capture",
                        key,
                        &exchange_id,
                        &raw_path,
                        StubLimitationDetail::BodyUnavailable {
                            side: "response".to_string(),
                            state,
                            interpretation: format!(
                                "capture line {}: no readable response sidecar \
                                 (http_raw_body_ref and body_ref both missing or unreadable)",
                                line_index + 1
                            ),
                        },
                    );
                }
            }
        }

        Ok(Self {
            path: path.to_path_buf(),
            http,
            http_by_path,
            http_unservable,
            http_unservable_by_path,
            ws,
            limitations,
            ws_turns_skipped: 0,
        })
    }

    pub fn summary(&self) -> String {
        let http_count: usize = self.http.values().map(Vec::len).sum();
        let ws_count: usize = self.ws.values().map(Vec::len).sum();
        let unservable: usize = self.http_unservable.values().map(Vec::len).sum();
        let mut out = format!(
            "{}: {} HTTP exchange(s) across {} key(s), {} WS session(s) across {} path(s)",
            self.path.display(),
            http_count,
            self.http.len(),
            ws_count,
            self.ws.len()
        );
        if unservable > 0 {
            out.push_str(&format!(", {unservable} unservable"));
        }
        if !self.limitations.is_empty() {
            out.push_str(&format!(" ({} limitation(s))", self.limitations.len()));
        }
        if self.ws_turns_skipped > 0 {
            out.push_str(&format!(
                ", {} ws-turn derived view(s) skipped (sessions serve instead)",
                self.ws_turns_skipped
            ));
        }
        out
    }
}

fn record_request_headers(record: &Value) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    if let Some(obj) = record["request"]["headers"].as_object() {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                headers.insert(k.to_ascii_lowercase(), s.to_string());
            }
        }
    }
    headers
}

fn response_headers(record: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(obj) = record["response"]["headers"].as_object() {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.push((k.clone(), s.to_string()));
            }
        }
    }
    out
}

/// The response body source for one capture-JSONL line. The silent
/// `http_raw_body_ref` -> `body_ref` fallback for wire serving is gone:
/// callers decide explicitly whether a recorder view may be served.
enum CaptureBody {
    /// Exact raw wire bytes.
    Wire(Vec<u8>),
    /// Recorder-view bytes (reserialized/decoded), servable only behind
    /// the explicit opt-in and always labelled as such.
    RecorderView(Vec<u8>),
    /// Neither sidecar was readable.
    Missing,
}

fn capture_response_body(record: &Value, dir: &Path) -> CaptureBody {
    if let Some(p) = record["response"]["http_raw_body_ref"]["path"].as_str()
        && let Some(bytes) = read_sidecar(p, dir)
    {
        return CaptureBody::Wire(bytes);
    }
    if let Some(p) = record["response"]["body_ref"]["path"].as_str()
        && let Some(bytes) = read_sidecar(p, dir)
    {
        return CaptureBody::RecorderView(bytes);
    }
    CaptureBody::Missing
}

fn read_sidecar(recorded_path: &str, dir: &Path) -> Option<Vec<u8>> {
    let direct = PathBuf::from(recorded_path);
    if direct.exists() {
        return std::fs::read(&direct).ok();
    }
    // Cassette-relative resolution: recorded paths are rewritten to
    // `sidecars/<name>` when a cassette is extracted from a live capture.
    let by_join = dir.join(recorded_path);
    if by_join.exists() {
        return std::fs::read(&by_join).ok();
    }
    let by_name = recorded_path
        .rsplit('/')
        .next()
        .map(|n| dir.join("sidecars").join(n));
    by_name
        .filter(|p| p.exists())
        .and_then(|p| std::fs::read(&p).ok())
}

/// Try the recorded WS journal path first. If it is absent or unreadable,
/// look for `sidecars/<exchange_id>.ws.jsonl` beside the capture.
fn load_ws_session(record: &Value, dir: &Path) -> Option<WsSession> {
    let exchange_id = record["exchange_id"].as_str().unwrap_or("");
    let journal_path = record["ws"]["journal_path"].as_str().map(str::to_string);
    let candidates: Vec<PathBuf> = journal_path
        .map(PathBuf::from)
        .into_iter()
        .chain(std::iter::once(
            dir.join("sidecars").join(format!("{exchange_id}.ws.jsonl")),
        ))
        .collect();

    let journal_text = candidates.iter().find_map(|p| {
        if p.exists() {
            std::fs::read_to_string(p).ok()
        } else {
            let joined = dir.join(p);
            joined
                .exists()
                .then(|| std::fs::read_to_string(joined).ok())
                .flatten()
        }
    })?;

    let mut entries = Vec::new();
    let mut end_reason = None;
    for line in journal_text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let schema = entry["schema_version"].as_str().unwrap_or("");
        if schema == "snoop.ws-session-end.v1" {
            end_reason = entry["reason"].as_str().map(str::to_string);
            continue;
        }
        let payload_field = if schema == "snoop.ws-incomplete.v1" {
            "payload_prefix"
        } else {
            "payload"
        };
        let Some(payload_path) = entry[payload_field]["path"].as_str() else {
            continue;
        };
        let Some(bytes) = read_sidecar(payload_path, dir) else {
            continue;
        };
        entries.push(JournalEntry {
            sequence: entry["sequence"].as_u64().unwrap_or(0),
            direction: entry["direction"].as_str().unwrap_or("").to_string(),
            opcode: entry["opcode"].as_u64().unwrap_or(1) as u8,
            offset_us: entry["offset_us"].as_u64().unwrap_or(0),
            payload: bytes,
            truncated: schema == "snoop.ws-incomplete.v1",
        });
    }
    if entries.is_empty() {
        return None;
    }
    Some(WsSession {
        entries,
        end_reason,
    })
}

/// Reconstruct one WS session from a bundle's `ws_message` rows for a `ws`
/// handshake exchange: direction, opcode, sequence, and payload bytes come
/// from the rows (payloads already digest-verified at bundle open), never
/// from journal files. Rows that cannot become replayable frames are skipped
/// with a limitation rather than invented; truncated messages replay their
/// retained prefix and are flagged. `None` when no replayable message
/// remains.
fn ws_session_from_bundle(
    archive: &crate::bundle::BundleArchive,
    exchange_id: &str,
    input: &str,
    limitations: &mut Vec<StubLimitation>,
) -> Option<WsSession> {
    let rows = archive.ws_messages(exchange_id);
    if rows.is_empty() {
        return None;
    }
    let raw_path = archive
        .exchange(exchange_id)
        .map(|ex| ex.raw_path.clone())
        .unwrap_or_default();
    let mut sorted: Vec<_> = rows.iter().collect();
    sorted.sort_by_key(|row| row.sequence);
    let mut entries = Vec::new();
    for row in sorted {
        let limited = |detail: StubLimitationDetail| StubLimitation {
            input: input.to_string(),
            exchange_id: exchange_id.to_string(),
            raw_path: raw_path.clone(),
            detail,
        };
        let Some(bytes) = archive.artifact_bytes(&row.raw_artifact_id) else {
            limitations.push(limited(StubLimitationDetail::WsMessageSkipped {
                sequence: row.sequence,
                reason: format!("raw artifact {} not in bundle", row.raw_artifact_id),
            }));
            continue;
        };
        let Some(opcode) = row.opcode else {
            limitations.push(limited(StubLimitationDetail::WsMessageSkipped {
                sequence: row.sequence,
                reason: "null opcode; not invented".to_string(),
            }));
            continue;
        };
        if row.direction != "client" && row.direction != "server" {
            limitations.push(limited(StubLimitationDetail::WsMessageSkipped {
                sequence: row.sequence,
                reason: format!("unknown direction {:?}", row.direction),
            }));
            continue;
        }
        let truncated = row.completeness == "truncated";
        if truncated {
            limitations.push(limited(StubLimitationDetail::TruncatedWsMessage {
                sequence: row.sequence,
            }));
        }
        entries.push(JournalEntry {
            sequence: row.sequence,
            direction: row.direction.clone(),
            opcode: opcode as u8,
            offset_us: row.offset_us.unwrap_or(0),
            payload: bytes.to_vec(),
            truncated,
        });
    }
    if entries.is_empty() {
        return None;
    }
    Some(WsSession {
        entries,
        end_reason: None,
    })
}

// ---------------------------------------------------------------------------
// Glob matching for `--only <path-glob>` (supports `*`, no external dep)
// ---------------------------------------------------------------------------

fn glob_match(pattern: &str, text: &str) -> bool {
    fn inner(p: &[u8], t: &[u8]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some(b'*') => inner(&p[1..], t) || (!t.is_empty() && inner(p, &t[1..])),
            Some(c) => !t.is_empty() && t[0] == *c && inner(&p[1..], &t[1..]),
        }
    }
    inner(pattern.as_bytes(), text.as_bytes())
}

fn knob_applies(only: &Option<String>, raw_path: &str) -> bool {
    only.as_deref()
        .is_none_or(|glob| glob_match(glob, raw_path))
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

struct SharedState {
    cassette: Cassette,
    args: StubArgs,
    http_cursors: AsyncMutex<BTreeMap<HttpKey, usize>>,
    ws_cursors: AsyncMutex<BTreeMap<String, usize>>,
    ws_session_cursors: AsyncMutex<BTreeMap<(String, usize), usize>>,
}

/// Serve the cassette until SIGTERM or Ctrl-C. Bundle directories and
/// capture JSONL files are both accepted (see [`Cassette::load`]); the
/// recorder-view opt-in comes from the environment here — use
/// [`run_with_options`] to pass it explicitly.
pub async fn run(args: StubArgs) -> Result<()> {
    run_with_options(args, CassetteOptions::from_env()).await
}

/// Serve the cassette with explicit input options.
pub async fn run_with_options(args: StubArgs, opts: CassetteOptions) -> Result<()> {
    let cassette = Cassette::load_with_options(&args.cassette, opts)?;
    println!("snoop stub listening on {}", args.listen);
    println!("cassette: {}", cassette.summary());
    for limitation in cassette.limitations() {
        match serde_json::to_string(limitation) {
            Ok(json) => println!("stub limitation: {json}"),
            Err(err) => println!("stub limitation: <unserializable: {err}>"),
        }
    }
    if opts.allow_recorder_view_body {
        println!(
            "stub recorder-view mode: capture-JSONL body_ref bytes are served where raw wire \
             bytes are absent (labelled recorder-view; not a wire-fidelity claim)"
        );
    }

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("binding stub listener on {}", args.listen))?;
    let state = Arc::new(SharedState {
        cassette,
        args,
        http_cursors: AsyncMutex::new(BTreeMap::new()),
        ws_cursors: AsyncMutex::new(BTreeMap::new()),
        ws_session_cursors: AsyncMutex::new(BTreeMap::new()),
    });

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, state).await;
                });
            }
            _ = termination_signal() => {
                println!("snoop stub: SIGTERM, shutting down");
                return Ok(());
            }
        }
    }
}

async fn handle_connection(
    mut stream: tokio::net::TcpStream,
    state: Arc<SharedState>,
) -> Result<()> {
    let (head, rest) = read_http_head(&mut stream).await?;
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers_buf);
    let parsed = req
        .parse(head.as_bytes())
        .context("parsing stub request head")?;
    if parsed.is_partial() {
        bail!("incomplete request head");
    }
    let method = req.method.unwrap_or("GET").to_string();
    let full_path = req.path.unwrap_or("/").to_string();
    let raw_path = full_path.split('?').next().unwrap_or("/").to_string();

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut content_length: usize = 0;
    for h in req.headers.iter() {
        if h.name.is_empty() {
            continue;
        }
        let name = h.name.to_ascii_lowercase();
        let value = String::from_utf8_lossy(h.value).trim().to_string();
        if name == "content-length" {
            content_length = value.parse().unwrap_or(0);
        }
        headers.insert(name, value);
    }

    let mut body = rest;
    while body.len() < content_length {
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }

    if is_upgrade(&headers) {
        return handle_ws(stream, state, &raw_path, &headers).await;
    }
    handle_http(stream, state, &method, &raw_path, &headers, &body).await
}

async fn read_http_head(stream: &mut tokio::net::TcpStream) -> Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            bail!("client closed before sending a request head");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos + 4]).to_string();
            let rest = buf[pos + 4..].to_vec();
            return Ok((head, rest));
        }
        if buf.len() > 1 << 20 {
            bail!("request head too large");
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP + SSE replay
// ---------------------------------------------------------------------------

async fn handle_http(
    mut stream: tokio::net::TcpStream,
    state: Arc<SharedState>,
    method: &str,
    raw_path: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<()> {
    let (decoded, _, _) =
        decode_content_encoded_entity(headers.get("content-encoding").map(String::as_str), body);
    let model = serde_json::from_slice::<Value>(&decoded)
        .ok()
        .and_then(|v| v["model"].as_str().map(str::to_string))
        .unwrap_or_default();

    let key = HttpKey {
        method: method.to_string(),
        raw_path: raw_path.to_string(),
        model,
    };

    let exchange = {
        let exchanges = state.cassette.http.get(&key);
        match exchanges {
            Some(list) if !list.is_empty() => {
                let mut cursors = state.http_cursors.lock().await;
                let idx = cursors.entry(key.clone()).or_insert(0);
                let exchange = list[*idx % list.len()].clone();
                *idx += 1;
                Some(exchange)
            }
            _ => state.cassette.http_by_path.get(raw_path).cloned(),
        }
    };

    let Some(exchange) = exchange else {
        // Known but not servable: refuse with the machine-readable
        // limitation instead of substituting or treating missing bytes as
        // field-absent.
        if let Some(unservable) = state
            .cassette
            .http_unservable
            .get(&key)
            .and_then(|list| list.first())
            .or_else(|| state.cassette.http_unservable_by_path.get(raw_path))
        {
            eprintln!(
                "stub refuse {method} {raw_path} -> 404 ({})",
                unservable.source_label
            );
            write_simple_response(
                &mut stream,
                404,
                "application/json",
                unservable.error_body.as_bytes(),
            )
            .await?;
            return Ok(());
        }
        let body = format!(
            "no exchange for {method} {raw_path} in cassette {}",
            state.cassette.path.display()
        );
        write_simple_response(&mut stream, 404, "application/json", body.as_bytes()).await?;
        return Ok(());
    };

    // Name the exact input served so results are reproducible; recorder-view
    // and interrupted replays are labelled, never silent.
    eprintln!(
        "stub serve {method} {raw_path} -> status {} ({})",
        exchange.status, exchange.source_label
    );
    if exchange.recorder_view {
        eprintln!(
            "stub serve recorder-view {method} {raw_path} ({})",
            exchange.source_label
        );
    }
    if exchange.interrupted {
        eprintln!(
            "stub serve interrupted entity {method} {raw_path} ({})",
            exchange.source_label
        );
    }

    if state.args.delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(state.args.delay_ms)).await;
    }

    write_replayed_response(&mut stream, &state.args, &exchange).await
}

async fn write_simple_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {status} stub\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

fn is_authorization_shaped(value: &str) -> bool {
    value.contains("sha256:") && value.contains("<len=")
}

/// Apply `--status/--body`, `--encode`, `--header`, `--truncate-after` and
/// `--drop-terminator`, then write the result: recorded bytes and headers,
/// `date` and `content-length` regenerated, hashed `authorization`-shaped
/// response headers dropped rather than replayed.
async fn write_replayed_response(
    stream: &mut tokio::net::TcpStream,
    args: &StubArgs,
    exchange: &HttpExchange,
) -> Result<()> {
    let applies = knob_applies(&args.only, &exchange.raw_path);

    let mut status = exchange.status;
    let mut content_encoding = exchange.content_encoding.clone();
    let mut body = if let (true, Some(status_override), Some(body_path)) =
        (applies, args.status, args.body.as_ref())
    {
        status = status_override;
        content_encoding = None;
        std::fs::read(body_path)
            .with_context(|| format!("reading --body file {}", body_path.display()))?
    } else {
        exchange.body.clone()
    };

    let mut headers: Vec<(String, String)> = exchange
        .headers
        .iter()
        .filter(|(name, value)| {
            let lower = name.to_ascii_lowercase();
            lower != "date"
                && lower != "content-length"
                && lower != "content-encoding"
                && lower != "transfer-encoding"
                && lower != "connection"
                && !(lower == "authorization" || is_authorization_shaped(value))
        })
        .cloned()
        .collect();

    let is_sse = body.starts_with(b"event:")
        || body.starts_with(b"data:")
        || headers
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("content-type") && v.contains("event-stream"));

    if applies && args.status.is_some() && args.body.is_some() {
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
        headers.push(("content-type".into(), "application/json".into()));
    }
    let original_length = body.len();
    let mut truncate_after_events = args.truncate_after;
    if applies && args.drop_terminator && is_sse {
        let blocks = crate::carver::parse_sse_events(&body);
        if blocks.len() > 1 {
            let keep = blocks.len() - 1;
            truncate_after_events = Some(truncate_after_events.map_or(keep, |n| n.min(keep)));
        }
    }

    let mut force_close_after_write = false;
    if applies
        && let Some(n) = truncate_after_events
        && is_sse
    {
        let blocks = crate::carver::parse_sse_events(&body);
        if n < blocks.len() {
            if n == 0 {
                body.clear();
            } else {
                body.truncate(blocks[n - 1].byte_end);
            }
            force_close_after_write = args.truncate_after.is_some();
        }
    }

    if applies && let Some(encoding) = &args.encode {
        let (raw, _, _) = decode_content_encoded_entity(content_encoding.as_deref(), &body);
        body = encode_entity(encoding, &raw)?;
        if encoding == "identity" {
            content_encoding = None;
        } else {
            content_encoding = Some(encoding.clone());
        }
    }

    if let Some(encoding) = &content_encoding {
        headers.push(("content-encoding".to_string(), encoding.clone()));
    }
    headers.push(("date".to_string(), httpdate_now()));
    if applies {
        for (name, value) in &args.headers {
            headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
            headers.push((name.clone(), value.clone()));
        }
    }
    // handle_connection serves one request. Tell HTTP/1.1 clients not to
    // reuse this socket, including when the cassette came from a pooled client.
    headers.retain(|(n, _)| !n.eq_ignore_ascii_case("connection"));
    headers.push(("connection".to_string(), "close".to_string()));
    if force_close_after_write {
        // An incomplete entity is a transport failure, unlike dropping the
        // terminal SSE event while sending a complete HTTP entity.
        headers.push(("content-length".to_string(), original_length.to_string()));
    } else if exchange.interrupted {
        // Interrupted wire entity (bundle `response_evidence: interrupted`):
        // replay as interrupted by serving the retained prefix, advertising
        // one byte more than it, then dropping the connection — the same
        // shape as `--truncate-after` truncation. The gap is already flagged
        // in the cassette limitations (`truncated-entity`).
        headers.retain(|(n, _)| !n.eq_ignore_ascii_case("content-length"));
        headers.push(("content-length".to_string(), (body.len() + 1).to_string()));
        force_close_after_write = true;
    } else {
        headers.push(("content-length".to_string(), body.len().to_string()));
    }

    let reason = http_reason(status);
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    for (name, value) in &headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    if force_close_after_write {
        stream.shutdown().await?;
    }
    Ok(())
}

fn http_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        101 => "Switching Protocols",
        _ => "stub",
    }
}

fn httpdate_now() -> String {
    chrono::Utc::now()
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string()
}

fn encode_entity(encoding: &str, raw: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write;
    match encoding {
        "identity" => Ok(raw.to_vec()),
        "gzip" => {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(raw)?;
            Ok(enc.finish()?)
        }
        "br" => {
            let mut out = Vec::new();
            let params = brotli::enc::BrotliEncoderParams::default();
            brotli::BrotliCompress(&mut std::io::Cursor::new(raw), &mut out, &params)?;
            Ok(out)
        }
        "zstd" => Ok(zstd::stream::encode_all(std::io::Cursor::new(raw), 0)?),
        other => bail!("unsupported --encode value '{other}' (want gzip|zstd|br|identity)"),
    }
}

// ---------------------------------------------------------------------------
// WebSocket replay
// ---------------------------------------------------------------------------

fn sec_websocket_accept(key: &str) -> String {
    use sha1::{Digest, Sha1};
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(GUID.as_bytes());
    base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        hasher.finalize(),
    )
}

fn encode_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    let len = payload.len();
    if len < 126 {
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

async fn handle_ws(
    mut stream: tokio::net::TcpStream,
    state: Arc<SharedState>,
    raw_path: &str,
    headers: &BTreeMap<String, String>,
) -> Result<()> {
    let sessions = state.cassette.ws.get(raw_path).cloned().unwrap_or_default();
    if sessions.is_empty() {
        let body = format!(
            "no WS session for {raw_path} in cassette {}",
            state.cassette.path.display()
        );
        write_simple_response(&mut stream, 404, "application/json", body.as_bytes()).await?;
        return Ok(());
    }

    let session_idx = {
        let mut cursors = state.ws_cursors.lock().await;
        let idx = cursors.entry(raw_path.to_string()).or_insert(0);
        let chosen = *idx % sessions.len();
        *idx += 1;
        chosen
    };
    let session = sessions[session_idx].clone();

    let accept = headers
        .get("sec-websocket-key")
        .map(|k| sec_websocket_accept(k))
        .unwrap_or_default();
    let extensions_line =
        if state.args.accept_extensions && headers.contains_key("sec-websocket-extensions") {
            "Sec-WebSocket-Extensions: permessage-deflate\r\n"
        } else {
            ""
        };
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{extensions_line}\r\n"
    );
    if state.args.delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(state.args.delay_ms)).await;
    }
    stream.write_all(handshake.as_bytes()).await?;
    stream.flush().await?;

    let client_positions = session.client_positions();
    let mut turn_cursor = {
        let key = (raw_path.to_string(), session_idx);
        let mut cursors = state.ws_session_cursors.lock().await;
        *cursors.entry(key).or_insert(0)
    };

    let mut assembler = MessageAssembler::default();
    let mut buf = [0u8; 8192];
    let mut frames_sent = 0usize;
    loop {
        let n = match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        for msg in assembler.push(&buf[..n]) {
            match msg {
                Message::Text(_) | Message::Binary(_) => {
                    if client_positions.is_empty() {
                        continue;
                    }
                    let pos = client_positions[turn_cursor % client_positions.len()];
                    turn_cursor += 1;
                    let frames = session.server_frames_after(pos);
                    let mut prev_offset = session.entries[pos].offset_us;
                    for frame in frames {
                        if let Some(limit) = state.args.truncate_after
                            && frames_sent >= limit
                        {
                            let _ = stream.shutdown().await;
                            return Ok(());
                        }
                        let delta_us = frame.offset_us.saturating_sub(prev_offset);
                        prev_offset = frame.offset_us;
                        let wait_us = (delta_us as f64 / state.args.speed.max(0.0001)) as u64;
                        if wait_us > 0 {
                            tokio::time::sleep(Duration::from_micros(wait_us)).await;
                        }
                        stream
                            .write_all(&encode_ws_frame(frame.opcode, &frame.payload))
                            .await?;
                        stream.flush().await?;
                        frames_sent += 1;
                    }
                    if state.args.ws_eof {
                        stream.shutdown().await?;
                        return Ok(());
                    }
                }
                Message::Close(_) => {
                    return close_ws(&mut stream, &session, &state.args).await;
                }
                Message::Ping(payload) => {
                    stream.write_all(&encode_ws_frame(0xA, &payload)).await?;
                    stream.flush().await?;
                }
                Message::Pong(_) => {}
            }
        }
    }
    close_ws(&mut stream, &session, &state.args).await
}

async fn close_ws(
    stream: &mut tokio::net::TcpStream,
    session: &WsSession,
    args: &StubArgs,
) -> Result<()> {
    if args.ws_eof {
        let _ = stream.shutdown().await;
        return Ok(());
    }
    if let Some(code) = args.ws_close {
        let payload = code.to_be_bytes();
        let _ = stream.write_all(&encode_ws_frame(0x8, &payload)).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        return Ok(());
    }
    // Replicate the recorded session's own ending when no override is given.
    if session.end_reason.as_deref() == Some("server-eof")
        || session.end_reason.as_deref() == Some("client-eof")
    {
        let _ = stream.shutdown().await;
        return Ok(());
    }
    let payload = 1000u16.to_be_bytes();
    let _ = stream.write_all(&encode_ws_frame(0x8, &payload)).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
    Ok(())
}

/// Resolves on SIGTERM or Ctrl-C. Mirrors `main::termination_signal`; the
/// stub is a library entry point reused by both the `snoop stub` binary
/// command and tests that drive it in-process.
async fn termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
