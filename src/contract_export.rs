//! Contract export v3 (frozen contract:
//! `docs/behavior-evidence-v3.md`; spec:
//! `docs/contract-export-v3.md`).
//!
//! Reads one capture `.jsonl` and writes the interchange format defined in
//! `docs/contract-export-v3.md`: UTF-8 JSONL, one record per line, plus a
//! `bytes/` directory holding every artifact the records reference. The
//! exporter never writes the consumer database and never infers provider or
//! endpoint names.
//!
//! Scope: `http`, `sse`, `ws` and `ws-turn` exchanges. Content-encoded
//! entities are decoded with the capture pipeline's own decoder and the
//! decoded view becomes a separate artifact beside the raw one. No `honored`
//! verdict is ever emitted, because effect proof is provider semantics the
//! consumer owns.
//!
//! v3 adds `exchange_timing` and `exchange_boundary` rows and moves header
//! evidence from `exchange.headers` (removed) into `exchange_boundary.headers`.
//! A capture line written before the v3 recorder (`record.evidence` at its
//! default) exports `unknown`/`not-recorded` timing and boundary rows per the
//! contract's applicability precedence; it is never backfilled.

use crate::carver::parse_sse_events;
use crate::contract_walker::{PathObservation, walk_json, walk_sse_bytes};
use crate::models::{CaptureRecord, EvidenceState};
use crate::provider_matcher::{CatalogConfig, ProviderRegistry};
use crate::redact::{is_secret_key, is_secret_value};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const SCHEMA_VERSION: &str = "snoop.contract.v3";
/// Default class. Kept as a name because callers and tests assert the literal.
pub const EVIDENCE_CLASS: &str = "live-observation";
/// Version of the SSE event derivation this exporter applies.
pub const DERIVATION_VERSION: &str = "snoop.sse.v1";

/// Evidence class stamped on every row of one bundle (manifest v2 join keys).
/// Bundle-uniform by contract: a consumer's `live_*` views select on it, so a
/// fixture upstream must never be exported as a live observation. The class is
/// an export-time decision, not an inference from the address: a real provider
/// can serve from loopback, and a fixture can serve from anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EvidenceClass {
    /// Bytes observed from the real provider the consumer asks about.
    #[default]
    LiveObservation,
    /// Bytes produced by a local fixture standing in for a provider.
    MockSerialization,
}

impl EvidenceClass {
    /// The two accepted spellings, in the order the CLI should present them.
    pub const NAMES: [&'static str; 2] = [EVIDENCE_CLASS, "mock-serialization"];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::LiveObservation => EVIDENCE_CLASS,
            Self::MockSerialization => "mock-serialization",
        }
    }

    /// Parse a CLI value. Unknown spellings are refused rather than defaulted,
    /// because defaulting a misspelling would silently publish fixture rows as
    /// live evidence.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim() {
            EVIDENCE_CLASS => Ok(Self::LiveObservation),
            "mock-serialization" => Ok(Self::MockSerialization),
            other => bail!(
                "unknown evidence class {other:?}; expected one of {}",
                Self::NAMES.join(", ")
            ),
        }
    }
}

/// Export-time choices. Adding a field here does not change `export_capture`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExportOptions {
    pub evidence_class: EvidenceClass,
}

impl ExportOptions {
    pub fn with_evidence_class(evidence_class: EvidenceClass) -> Self {
        Self { evidence_class }
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct ExportSummary {
    pub exchanges: usize,
    pub records: usize,
    pub artifacts: usize,
    /// Lines the exporter deliberately did not export, with the reason.
    pub skipped: Vec<String>,
}

/// Export one capture file to `out` (JSONL) plus `<out dir>/bytes/`, as live
/// observations. Unchanged entry point for existing callers and tests.
pub fn export_capture(capture: &Path, out: &Path) -> Result<ExportSummary> {
    export_capture_with(capture, out, ExportOptions::default())
}

/// Export one capture file with explicit options.
pub fn export_capture_with(
    capture: &Path,
    out: &Path,
    options: ExportOptions,
) -> Result<ExportSummary> {
    let evidence_class = options.evidence_class;
    let capture_bytes =
        fs::read(capture).with_context(|| format!("reading capture {}", capture.display()))?;
    let text = String::from_utf8(capture_bytes.clone())
        .with_context(|| format!("capture {} is not UTF-8", capture.display()))?;

    // Refuse before any artifact is written: a half-written bundle of
    // mislabeled rows is the failure this check exists to prevent.
    refuse_fixture_under_live_class(&text, evidence_class)?;

    // The capture artifact covers the complete-line prefix: a trailing
    // partial JSONL line from an actively written capture stays outside the
    // exported prefix, and the exported rows never reference it.
    let prefix_len = capture_bytes
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |index| index + 1);
    let prefix_text = &text[..prefix_len];

    let out_dir = out.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
    let mut bundle = Bundle::new(out_dir, evidence_class);
    let capture_artifact_id = bundle.add(&capture_bytes[..prefix_len], "application/x-ndjson")?;

    let mut summary = ExportSummary::default();
    let mut rows: Vec<Value> = Vec::new();
    let mut ws_sessions: BTreeMap<String, WsSession> = BTreeMap::new();

    for (index, line) in prefix_text.lines().enumerate() {
        let line_number = index + 1;
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(err) => {
                summary.skipped.push(format!("line {line_number}: {err}"));
                continue;
            }
        };
        let record: CaptureRecord = match serde_json::from_value(value.clone())
            .ok()
            .or_else(|| crate::record_parser::parse_legacy_flat_record(&value))
        {
            Some(record) => record,
            None => {
                summary
                    .skipped
                    .push(format!("line {line_number}: not a capture record"));
                continue;
            }
        };

        let transport = transport_of(&record);
        let mut facts = WsExchangeFacts::default();
        match transport {
            "ws" => {
                // The handshake owns the session: load its journal once, add
                // every raw payload to the bundle, and emit one row per
                // message. Turns later in the file reference these by the
                // sequence the journal assigned, never by payload equality.
                match load_ws_session(&record, capture, &mut bundle, evidence_class, &mut rows)? {
                    Some(session) => {
                        facts.ws_end = session.end.clone();
                        facts.turn_attribution = Some(if session.named_responses {
                            if !session.reconstructed.is_empty()
                                && session.reconstructed.len() == session.client_messages
                            {
                                "protocol-id"
                            } else {
                                "ambiguous"
                            }
                        } else if session.ambiguous_turns {
                            "ambiguous"
                        } else {
                            "positional"
                        });
                        facts.journal_artifact_id = Some(session.journal_artifact_id.clone());
                        ws_sessions.insert(record.exchange_id.clone(), session);
                    }
                    None => summary.skipped.push(format!(
                        "line {line_number}: ws session has no readable journal; handshake exported without message rows"
                    )),
                }
            }
            "ws-turn" => {
                let link = record.ws.as_ref();
                let session_id = link.and_then(|link| link.session_id.clone());
                let range = link.and_then(|link| link.message_range);
                let sequences = link
                    .map(|link| link.server_sequences.clone())
                    .unwrap_or_default();
                let session = session_id.as_deref().and_then(|id| ws_sessions.get(id));
                match (session_id.clone(), range, session) {
                    (Some(session_id), Some(range), Some(session)) => {
                        if session.named_responses {
                            let Some(turn) = session.reconstructed.get(&range[0]) else {
                                summary.skipped.push(format!(
                                    "line {line_number}: ambiguous WS turn attribution; no proven protocol pair; raw session {session_id} retained"
                                ));
                                continue;
                            };
                            if !reconstruct_ws_body(session, turn, &mut facts)? {
                                summary.skipped.push(format!(
                                    "line {line_number}: reconstructed WS turn exceeds derived-view limits; raw session {session_id} retained"
                                ));
                                continue;
                            }
                            facts.session_id = Some(session_id);
                        } else {
                            if session.ambiguous_turns {
                                summary.skipped.push(format!(
                                    "line {line_number}: ambiguous WS turn attribution; raw session {session_id} retained"
                                ));
                                continue;
                            }
                            facts.turn_attribution = Some("positional");
                            let resolved: Option<Vec<(u64, String)>> = sequences
                                .iter()
                                .map(|sequence| {
                                    session
                                        .messages
                                        .get(sequence)
                                        .map(|message| (*sequence, message.artifact_id.clone()))
                                })
                                .collect();
                            match resolved {
                                Some(server) => {
                                    // The turn's own request is the client frame
                                    // the journal recorded under the first
                                    // sequence of its range.
                                    facts.client = session.messages.get(&range[0]).map(|message| {
                                        (
                                            range[0],
                                            message.artifact_id.clone(),
                                            message.path.clone(),
                                        )
                                    });
                                    facts.session_id = Some(session_id);
                                    facts.message_range = Some(range);
                                    facts.server = server;
                                }
                                None => {
                                    summary.skipped.push(format!(
                                    "line {line_number}: ws-turn references journal sequences its session does not contain"
                                ));
                                    continue;
                                }
                            }
                        }
                    }
                    _ => {
                        // No recorded linkage, or the handshake is not in this
                        // capture. A range guessed from payload similarity
                        // would be a fabrication, so the turn is skipped.
                        summary.skipped.push(format!(
                            "line {line_number}: ws-turn has no recorded session linkage in this capture"
                        ));
                        continue;
                    }
                }
            }
            _ => {}
        }

        export_exchange(
            &record,
            &capture_artifact_id,
            line_number,
            transport,
            capture,
            &mut bundle,
            &mut rows,
            evidence_class,
            &facts,
        )?;
        summary.exchanges += 1;
    }

    let mut out_lines: Vec<String> = Vec::new();
    for artifact in bundle.records() {
        out_lines.push(serde_json::to_string(&artifact)?);
    }
    summary.artifacts = out_lines.len();
    for row in &rows {
        out_lines.push(serde_json::to_string(row)?);
    }
    summary.records = out_lines.len();

    let mut body = out_lines.join("\n");
    body.push('\n');
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out, body).with_context(|| format!("writing export {}", out.display()))?;
    Ok(summary)
}

/// A record the operator marked as fixture traffic: either a `fixture:`-prefixed
/// probe id naming the exact fixture body, or a capture channel of `fixture`.
/// Read from the raw JSON so legacy and current record shapes behave alike.
fn fixture_marker(value: &Value) -> Option<String> {
    let probe = value.get("probe_id").and_then(Value::as_str).unwrap_or("");
    if probe.trim().to_ascii_lowercase().starts_with("fixture:") {
        return Some(format!("probe_id {probe:?}"));
    }
    let channel = value.get("channel").and_then(Value::as_str).unwrap_or("");
    if channel.trim().eq_ignore_ascii_case("fixture") {
        return Some(format!("channel {channel:?}"));
    }
    None
}

/// Fixture-marked bytes cannot become live evidence. The operator chose the
/// marker on the wire; honoring it here is cheaper than retracting a published
/// row later. Editing the class after export is no better: it leaves the
/// bundle internally inconsistent, with rows attributing themselves to a
/// class the run that produced them never declared.
fn refuse_fixture_under_live_class(text: &str, evidence_class: EvidenceClass) -> Result<()> {
    if evidence_class != EvidenceClass::LiveObservation {
        return Ok(());
    }
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(marker) = fixture_marker(&value) {
            bail!(
                "line {}: {marker} marks fixture traffic; export it with evidence class {:?}, not {:?}",
                index + 1,
                EvidenceClass::MockSerialization.as_str(),
                EvidenceClass::LiveObservation.as_str()
            );
        }
    }
    Ok(())
}

/// One session's raw messages, as the journal recorded them.
struct WsSession {
    journal_artifact_id: String,
    /// Journal sequence to the message recorded under it.
    messages: BTreeMap<u64, WsMessage>,
    /// Terminal journal entry: close reason and which side closed.
    end: Option<Value>,
    /// Positional turns cannot establish pairs once requests overlap or the
    /// journal cannot establish the boundaries. Raw messages remain exportable.
    ambiguous_turns: bool,
    /// A named Responses lane opts this session out of positional fallback.
    named_responses: bool,
    client_messages: usize,
    reconstructed: BTreeMap<u64, crate::ws_reconstruct::Turn>,
}

struct WsMessage {
    artifact_id: String,
    /// Where the bundle wrote those exact bytes, so a later row can reuse the
    /// recorded frame instead of a re-serialization of its parsed form.
    path: PathBuf,
}

/// WebSocket facts an exchange row carries, filled from the journal for a
/// handshake and from the recorded linkage for a derived turn. Empty for
/// every other transport.
#[derive(Default)]
struct WsExchangeFacts {
    ws_end: Option<Value>,
    turn_attribution: Option<&'static str>,
    journal_artifact_id: Option<String>,
    session_id: Option<String>,
    message_range: Option<[u64; 2]>,
    /// `(journal sequence, payload artifact)` per derived event, in body order.
    server: Vec<(u64, String)>,
    /// The client message that opened this turn: its journal sequence, the
    /// artifact holding the exact frame payload, and where those bytes live.
    /// The turn's `request_artifact_id` must be this frame, not a
    /// re-serialization of the parsed request view.
    client: Option<(u64, String, PathBuf)>,
    /// Read-time derivation, never written back to the capture.
    response_body: Option<Vec<u8>>,
    correlation: Option<Value>,
    terminal: Option<String>,
}

fn reconstruct_ws_body(
    session: &WsSession,
    turn: &crate::ws_reconstruct::Turn,
    facts: &mut WsExchangeFacts,
) -> Result<bool> {
    if turn.server_sequences.len() > crate::websocket::MAX_TURN_EVENTS {
        return Ok(false);
    }
    let mut body = Vec::new();
    for sequence in &turn.server_sequences {
        let message = &session.messages[sequence];
        let payload = fs::read(&message.path)?;
        let (block, _) = crate::websocket::sse_block(&payload);
        if block.len() > crate::websocket::MAX_TURN_BYTES - body.len() {
            return Ok(false);
        }
        body.extend_from_slice(&block);
        facts.server.push((*sequence, message.artifact_id.clone()));
    }
    let client = &session.messages[&turn.client_sequence];
    facts.client = Some((
        turn.client_sequence,
        client.artifact_id.clone(),
        client.path.clone(),
    ));
    facts.message_range = Some([
        turn.client_sequence,
        *turn
            .server_sequences
            .last()
            .expect("reconstructed turn has a terminal"),
    ]);
    facts.ws_end = session.end.clone();
    facts.journal_artifact_id = Some(session.journal_artifact_id.clone());
    facts.turn_attribution = Some("protocol-id");
    facts.correlation = Some(json!({
        "protocol": "openai-responses",
        "basis": "stream-id-fifo",
        "stream_id": turn.stream_id,
        "response_id": turn.response_id,
        "client_sequence": turn.client_sequence,
        "server_sequences": turn.server_sequences,
    }));
    facts.terminal = Some(turn.terminal.clone());
    facts.response_body = Some(body);
    Ok(true)
}

/// Read a session journal, bundle its payloads, and emit one `ws_message` row
/// per entry. Digests are verified against what the journal recorded, so a
/// tampered or truncated sidecar is an absent artifact rather than a silent
/// substitution.
fn load_ws_session(
    record: &CaptureRecord,
    capture: &Path,
    bundle: &mut Bundle,
    evidence_class: EvidenceClass,
    rows: &mut Vec<Value>,
) -> Result<Option<WsSession>> {
    let Some(path) = record
        .ws
        .as_ref()
        .and_then(|link| link.journal_path.as_deref())
    else {
        return Ok(None);
    };
    let direct = PathBuf::from(path);
    let resolved = if direct.exists() {
        direct
    } else {
        match capture.parent() {
            Some(parent) => parent.join(path),
            None => direct,
        }
    };
    let Ok(journal_bytes) = fs::read(&resolved) else {
        return Ok(None);
    };
    let journal_artifact_id = bundle.add(&journal_bytes, "application/x-ndjson")?;
    let journal_text = String::from_utf8_lossy(&journal_bytes).into_owned();

    let mut session = WsSession {
        journal_artifact_id,
        messages: BTreeMap::new(),
        end: None,
        ambiguous_turns: false,
        named_responses: false,
        client_messages: 0,
        reconstructed: BTreeMap::new(),
    };
    let mut protocol_messages = Vec::new();
    let mut protocol_complete = true;
    let mut next_sequence = 0;
    let mut pending_response = false;
    let mut seen_client = false;

    for line in journal_text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            session.ambiguous_turns = true;
            protocol_complete = false;
            continue;
        };
        if entry.get("sequence").and_then(Value::as_u64) != Some(next_sequence)
            || entry.get("session_id").and_then(Value::as_str) != Some(record.exchange_id.as_str())
            || session.end.is_some()
        {
            protocol_complete = false;
            session.ambiguous_turns = true;
        }
        next_sequence += 1;
        let schema = entry
            .get("schema_version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if schema == "snoop.ws-session-end.v1" {
            session.end = Some(json!({
                "reason": entry.get("reason").cloned().unwrap_or(Value::Null),
                "client_close": entry.get("client_close").cloned().unwrap_or(Value::Null),
                "server_close": entry.get("server_close").cloned().unwrap_or(Value::Null),
                "timestamp": entry.get("timestamp").cloned().unwrap_or(Value::Null),
            }));
            continue;
        }
        let Some(sequence) = entry.get("sequence").and_then(Value::as_u64) else {
            session.ambiguous_turns = true;
            protocol_complete = false;
            continue;
        };
        // A complete message carries one payload; an interrupted one keeps its
        // decoded prefix and the undecoded frame tail apart, and says so.
        let incomplete = schema == "snoop.ws-incomplete.v1";
        let completeness = if incomplete { "truncated" } else { "complete" };
        let payload_field = if incomplete {
            "payload_prefix"
        } else {
            "payload"
        };
        let Some(payload_ref) = entry
            .get(payload_field)
            .and_then(|v| serde_json::from_value::<crate::models::BodyRef>(v.clone()).ok())
        else {
            session.ambiguous_turns = true;
            protocol_complete = false;
            continue;
        };
        let Some(bytes) = read_body(Some(&payload_ref), capture)? else {
            session.ambiguous_turns = true;
            protocol_complete = false;
            continue;
        };
        let opcode = entry.get("opcode").and_then(Value::as_u64);
        let direction = entry.get("direction").and_then(Value::as_str);
        if incomplete || schema != "snoop.ws-message.v1" {
            protocol_complete = false;
        }
        if matches!(opcode, Some(1 | 2)) {
            let client = direction == Some("client");
            session.client_messages += usize::from(client);
            if let Ok(payload) = serde_json::from_slice::<Value>(&bytes) {
                session.named_responses |= client
                    && payload["type"] == "response.create"
                    && payload.get("stream_id").is_some();
                protocol_messages.push(crate::ws_reconstruct::Message {
                    sequence,
                    client,
                    payload,
                });
            } else {
                protocol_complete = false;
            }
            if opcode != Some(1) {
                protocol_complete = false;
            }
        } else if !matches!(opcode, Some(8..=10)) {
            protocol_complete = false;
        }
        if !matches!(direction, Some("client" | "server")) {
            protocol_complete = false;
        }
        if incomplete {
            session.ambiguous_turns = true;
        } else if matches!(entry.get("opcode").and_then(Value::as_u64), Some(1 | 2)) {
            // Read-time guard, not protocol correlation in the relay. A new
            // request before a recognized terminal makes positional pairing
            // uncertain for this session. Latch that uncertainty: later
            // completions cannot reconstruct which requests they answered.
            match entry.get("direction").and_then(Value::as_str) {
                Some("client") => {
                    session.ambiguous_turns |= pending_response;
                    pending_response = true;
                    seen_client = true;
                }
                Some("server") => {
                    let (sse, _) = crate::websocket::sse_block(&bytes);
                    let terminal =
                        crate::terminator::stream_terminator(&crate::carver::carve_sse_bytes(&sse))
                            .is_some();
                    // A terminal trailer may follow completion, but no server
                    // payload can be a client request before any client spoke.
                    session.ambiguous_turns |= !seen_client || (!pending_response && !terminal);
                    if terminal {
                        pending_response = false;
                    }
                }
                _ => session.ambiguous_turns = true,
            }
        }
        let artifact_id = bundle.add(&bytes, "application/octet-stream")?;
        let artifact_path = bundle.path_of(&artifact_id);
        let frame_tail_artifact_id = entry
            .get("frame_tail")
            .and_then(|v| serde_json::from_value::<crate::models::BodyRef>(v.clone()).ok())
            .and_then(|reference| read_body(Some(&reference), capture).transpose())
            .transpose()?
            .map(|bytes| bundle.add(&bytes, "application/octet-stream"))
            .transpose()?;

        rows.push(json!({
            "schema_version": SCHEMA_VERSION,
            "evidence_class": evidence_class.as_str(),
            "kind": "ws_message",
            "exchange_id": record.exchange_id,
            "sequence": sequence,
            "direction": entry.get("direction").cloned().unwrap_or(Value::Null),
            "opcode": entry.get("opcode").cloned().unwrap_or(Value::Null),
            "timestamp": entry.get("timestamp").cloned().unwrap_or(Value::Null),
            "offset_us": entry.get("offset_us").cloned().unwrap_or(Value::Null),
            "raw_artifact_id": artifact_id,
            "completeness": completeness,
            "frame_tail_artifact_id": frame_tail_artifact_id,
            "journal_schema": schema,
        }));
        session.messages.insert(
            sequence,
            WsMessage {
                artifact_id,
                path: artifact_path,
            },
        );
    }

    if protocol_complete
        && session
            .end
            .as_ref()
            .is_some_and(|end| end["reason"] != "journal-error")
        && session.named_responses
    {
        session.reconstructed = crate::ws_reconstruct::reconstruct(&protocol_messages)
            .into_iter()
            .map(|turn| (turn.client_sequence, turn))
            .collect();
    }
    Ok(Some(session))
}

#[allow(clippy::too_many_arguments)]
fn export_exchange(
    record: &CaptureRecord,
    capture_artifact_id: &str,
    capture_line: usize,
    transport: &'static str,
    capture: &Path,
    bundle: &mut Bundle,
    rows: &mut Vec<Value>,
    evidence_class: EvidenceClass,
    ws: &WsExchangeFacts,
) -> Result<()> {
    let exchange_id = record.exchange_id.clone();
    if exchange_id.is_empty() {
        bail!("capture line {capture_line} has no exchange_id; nothing can reference it");
    }
    let mut omissions: Vec<Value> = Vec::new();

    // ---- bodies -----------------------------------------------------------
    // A WS turn's request is a recorded frame, and the journal already holds
    // those exact bytes. The record's own request body is a parsed view whose
    // sidecar is a re-serialization (keys sorted, whitespace normalized), so
    // referencing it would contradict `request_artifact_id`'s documented
    // meaning as a raw body reference.
    let client_frame = match &ws.client {
        Some((_, _, path)) => Some(
            fs::read(path)
                .with_context(|| format!("reading recorded client frame {}", path.display()))?,
        ),
        None => None,
    };
    // Only authorized sources become body artifacts: the raw HTTP entity, a
    // journal client frame, or a journal-backed turn's rendered SSE view.
    // Otherwise `body_ref` and inline `raw_body_json` are recorder views, not
    // wire bytes (a reserialized request, a content-decoded response), so
    // they never source a body artifact or a derived body observation. Wire
    // bytes are still content encoded, so only they are decoded here.
    let request_is_wire = client_frame.is_none() && record.request.http_raw_body_ref.is_some();
    let response_is_wire =
        ws.response_body.is_none() && record.response.http_raw_body_ref.is_some();
    let request_bytes = match &client_frame {
        Some(bytes) => Some(bytes.clone()),
        None => read_body(record.request.http_raw_body_ref.as_ref(), capture)?,
    };
    let response_bytes = match &ws.response_body {
        Some(body) => Some(body.clone()),
        // Every exported turn is journal-backed. Its response is the relay's
        // SSE rendering of those server messages: a derived view that the
        // stream events name as such, never raw WS evidence.
        None if transport == "ws-turn" => read_body(record.response.body_ref.as_ref(), capture)?,
        None => read_body(record.response.http_raw_body_ref.as_ref(), capture)?,
    };

    let request_artifact_id = match (&ws.client, &request_bytes) {
        // Reuse the journal's artifact: same bytes, same identity, and the
        // ws_message row and the turn agree by construction.
        (Some((_, artifact_id, _)), _) => Some(artifact_id.clone()),
        (None, Some(bytes)) => {
            Some(bundle.add(bytes, header_of(&record.request.headers, "content-type"))?)
        }
        (None, None) => None,
    };
    let response_artifact_id = match &response_bytes {
        Some(bytes) => {
            Some(bundle.add(bytes, header_of(&record.response.headers, "content-type"))?)
        }
        None => None,
    };

    // The recorded evidence state is authoritative; the flags cover captures
    // written before every truncation cause set it (for example capture stop).
    let interrupted = ws.response_body.is_none()
        && (record.response.http_raw_evidence == EvidenceState::Interrupted
            || record.transport_flags.iter().any(|flag| {
                flag == "stream-truncated-by-transport-error"
                    || flag == "upstream-body-interrupted"
                    || flag == "stream-truncated-by-capture-stop"
            }));
    // Requests are read whole before forwarding, so truncation flags are
    // response-side only; the recorded state still applies.
    let request_evidence = evidence_label(
        request_artifact_id.is_some(),
        record.request.http_raw_evidence == EvidenceState::Interrupted,
        record.request.http_raw_evidence,
    );
    let response_evidence = evidence_label(
        response_artifact_id.is_some(),
        interrupted,
        record.response.http_raw_evidence,
    );

    // ---- envelope facts ---------------------------------------------------
    let snoop_origin = record
        .transport_flags
        .iter()
        .any(|flag| flag == "snoop-origin");
    let response_origin = if snoop_origin { "snoop" } else { "upstream" };
    let status = record.response.status;

    // ---- content decoding -------------------------------------------------
    // Every derived observation (paths, events, models) reads the decoded
    // view. The raw artifact stays the wire evidence; a distinct decoded
    // artifact is referenced from `*_decoding` with its derivation version.
    let request_decoding = decode_view(
        request_bytes.as_deref().filter(|_| request_is_wire),
        record
            .request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
            .map(|(_, value)| value.as_str()),
        request_artifact_id.as_deref(),
        header_of(&record.request.headers, "content-type"),
        bundle,
    )?;
    let response_decoding = decode_view(
        response_bytes.as_deref().filter(|_| response_is_wire),
        record.response.content_encoding.as_deref(),
        response_artifact_id.as_deref(),
        header_of(&record.response.headers, "content-type"),
        bundle,
    )?;
    let request_view: Option<&[u8]> = match &request_decoding {
        Some(decoding) => decoding.bytes.as_deref(),
        None => request_bytes.as_deref(),
    };
    let response_view: Option<&[u8]> = match &response_decoding {
        Some(decoding) => decoding.bytes.as_deref(),
        None => response_bytes.as_deref(),
    };
    let response_view_artifact_id: Option<String> = match &response_decoding {
        Some(decoding) => decoding.artifact_id.clone(),
        None => response_artifact_id.clone(),
    };

    let request_json = request_view.and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());
    let response_json = response_view.and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());

    let (query, mut query_omissions) = project_query(record.request.raw_query.as_deref());
    omissions.append(&mut query_omissions);
    let raw_query = match record.request.raw_query.as_deref() {
        Some(raw) if query_has_unsafe_value(raw) => {
            omissions.push(json!({"pointer": "/raw_query", "reason": "unsafe-value"}));
            Value::Null
        }
        Some(raw) => json!(raw),
        None => Value::Null,
    };
    // ---- v3 evidence: duration, timing, boundaries ------------------------
    let (duration_us, duration_resolution, duration_basis) =
        duration_fields(&record.evidence, record.duration_ms);
    let (timing_request_row, timing_response_row, identity_chunks) = build_exchange_timing(
        &exchange_id,
        evidence_class,
        transport,
        &record.evidence,
        record.response.timing_ref.as_ref(),
        response_evidence,
        response_artifact_id.as_deref(),
        response_decoding.as_ref(),
        read_path(record),
        capture,
        bundle,
    )?;
    let boundary_rows = build_exchange_boundary_rows(
        &exchange_id,
        evidence_class,
        transport,
        record.evidence.boundaries.as_ref(),
        capture,
        bundle,
    )?;

    let requested_model = (record.request.model != "Unknown" && !record.request.model.is_empty())
        .then(|| record.request.model.clone());
    // The source is an observed match, never an inference by elimination: a
    // capture can keep a body-derived model after its body was dropped, and
    // then neither the body nor the path shows it.
    let requested_model_source = requested_model.as_ref().and_then(|model| {
        let from_body = request_json
            .as_ref()
            .and_then(|body| body.pointer("/model"))
            .and_then(Value::as_str)
            == Some(model.as_str());
        let from_path = crate::shape_extractor::model_from_path(&record.request.raw_path)
            .as_deref()
            == Some(model.as_str());
        if from_body {
            Some(json!({"source": "body", "pointer": "/model"}))
        } else if from_path {
            Some(json!({"source": "path", "pointer": null}))
        } else {
            None
        }
    });

    // A derived WS turn is rendered as SSE blocks too, one per server
    // message, so the same splitter enumerates its events.
    let is_stream = transport == "sse" || transport == "ws-turn";
    let request_interpretation = interpretation(
        request_evidence,
        request_artifact_id.is_some(),
        request_decoding.as_ref(),
        request_view,
        false,
        declares_json_body(&record.request.headers),
    );
    let response_interpretation = interpretation(
        response_evidence,
        response_artifact_id.is_some(),
        response_decoding.as_ref(),
        response_view,
        is_stream,
        declares_json_body(&record.response.headers),
    );
    let blocks = (response_interpretation == "stream")
        .then(|| response_view.map(parse_sse_events))
        .flatten()
        .unwrap_or_default();
    let mut terminal = terminal_facts(record, &blocks);
    // Derived again from the decoded body so any model length and any
    // content encoding is observed, including in captures written before the
    // capture side read parsed bodies. For a reconstructed WS turn the view is
    // only the selected raw server messages, never another lane's.
    // Without an exported view, only header observations remain: the
    // recorder's body observations would point into bytes this bundle does
    // not carry, which is the recorder-view substitution Change 2 removed.
    let reported_models = match response_view {
        Some(bytes) if transport != "ws" => {
            crate::reported_model::reported_models(&record.response.headers, Some(bytes), is_stream)
        }
        _ => crate::reported_model::reported_models(&record.response.headers, None, false),
    };
    if let Some(semantic) = &ws.terminal {
        terminal = json!({
            "semantic": semantic,
            "event_index": blocks.len().checked_sub(1),
            "transport_outcome": match ws.ws_end.as_ref().and_then(|end| end["reason"].as_str()) {
                _ if record.transport_flags.iter().any(|flag| flag.contains("capture-error")) => "persistence-failure",
                // This reconstructed turn already has a recorded semantic
                // terminal. EOF after it does not truncate the turn.
                Some("close-handshake" | "server-eof") => "clean-eof",
                Some("client-eof" | "client-read-error" | "client-write-error" | "client-write-timeout") => "downstream-failure",
                Some("server-read-error" | "server-write-error" | "server-write-timeout") => "upstream-failure",
                _ => "unknown",
            },
        });
    }
    let terminal_event_index = terminal["event_index"].as_u64();
    let ws_derivation = if ws.response_body.is_some() {
        crate::ws_reconstruct::DERIVATION_VERSION
    } else {
        record
            .response
            .decoded_body_derivation
            .as_deref()
            .unwrap_or(crate::websocket::WS_TURN_DERIVATION_VERSION)
    };

    rows.push(json!({
        "schema_version": SCHEMA_VERSION,
        "evidence_class": evidence_class.as_str(),
        "kind": "exchange",
        "exchange_id": exchange_id,
        "observed_at": record.timestamp,
        "capture_artifact_id": capture_artifact_id,
        "capture_line": capture_line,
        "target_host": record.request.target_host,
        "target_port": record.request.target_port,
        "method": record.request.method,
        "raw_path": record.request.raw_path,
        "raw_query": raw_query,
        "query": query,
        "duration_us": duration_us,
        "duration_resolution": duration_resolution,
        "duration_basis": duration_basis,
        "requested_model": requested_model,
        "requested_model_source": requested_model_source,
        "reported_models": reported_models,
        "transport": transport,
        "status": (status > 0).then_some(status),
        "response_origin": response_origin,
        "request_artifact_id": request_artifact_id,
        "response_artifact_id": response_artifact_id,
        "request_evidence": request_evidence,
        "response_evidence": response_evidence,
        "request_decoding": request_decoding.as_ref().map(|d| d.record.clone()),
        "response_decoding": response_decoding.as_ref().map(|d| d.record.clone()),
        "request_interpretation": request_interpretation,
        "response_interpretation": response_interpretation,
        "ws_end": ws.ws_end.clone(),
        "ws_journal_artifact_id": ws.journal_artifact_id,
        "terminal": terminal,
        "channel": (!record.channel.is_empty()).then(|| record.channel.clone()),
        "probe_id": record.probe_id,
        "provenance": provenance(record),
        "session_id": ws.session_id,
        "message_range": ws.message_range.map(|range| json!([range[0], range[1]])),
        "ws_turn_attribution": ws.turn_attribution,
        "ws_correlation": ws.correlation,
        "derivation_version": match transport {
            "sse" => Some(DERIVATION_VERSION.to_string()),
            // The turn body is snoop's reframing of server messages; the
            // record's own derivation version names the code that built it.
            "ws-turn" => Some(ws_derivation.to_string()),
            _ => None,
        },
        "omissions": omissions,
    }));
    rows.push(timing_request_row);
    rows.push(timing_response_row);
    rows.extend(boundary_rows);

    // ---- request paths ----------------------------------------------------
    let error = response_json.as_ref().and_then(error_facts);
    let verdict = verdict_for(
        status,
        response_origin,
        error.as_ref().map(|e| e.message.as_str()),
    );
    // Unsafe error text becomes null; the raw response artifact still
    // establishes the rejection.
    let error_message = match error.as_ref() {
        Some(facts) if facts.message_is_safe => json!(facts.message),
        _ => Value::Null,
    };
    if let Some(body) = request_json
        .as_ref()
        .filter(|_| request_interpretation == "json")
    {
        for observation in walk_json(body) {
            rows.push(json!({
                "schema_version": SCHEMA_VERSION,
                "evidence_class": evidence_class.as_str(),
                "kind": "request_path",
                "exchange_id": exchange_id,
                "path": observation.path,
                "json_type": observation.json_type,
                "verdict": verdict.verdict,
                "verdict_reason": verdict.reason,
                "attribution": verdict.attribution,
                "error_code": error.as_ref().map(|e| e.code.clone()),
                "error_message": error_message,
                "error_pointer": Value::Null,
            }));
        }
    }

    // ---- stream events and response paths ---------------------------------
    // Spans and pointers address the view they were read from: the decoded
    // artifact for an encoded entity, otherwise the raw one.
    let Some(view_artifact_id) = response_view_artifact_id else {
        return Ok(());
    };
    if response_interpretation == "stream" {
        for (index, block) in blocks.iter().enumerate() {
            let parse_state = parse_state(block.has_data, &block.data);
            // An SSE event is a range of the response entity. A WS turn event
            // is one server message: it points at that message's raw payload
            // and its journal sequence, and claims no offset into the
            // reframed body, which is a derived view rather than the wire.
            let server = (transport == "ws-turn")
                .then(|| ws.server.get(index))
                .flatten();
            // Non-null iff the response timing row mapped identity: a WS
            // turn event and a content-encoded or timing-unavailable SSE
            // stream both keep this null.
            let arrival_read_index = match (&identity_chunks, server) {
                (Some(chunks), None) => Some(compute_arrival_read_index(chunks, block.byte_end)?),
                _ => None,
            };
            rows.push(json!({
                "schema_version": SCHEMA_VERSION,
                "evidence_class": evidence_class.as_str(),
                "kind": "stream_event",
                "exchange_id": exchange_id,
                "event_index": index,
                "wire_event": (!block.event.is_empty()).then(|| block.event.clone()),
                "data_type": serde_json::from_str::<Value>(&block.data)
                    .ok()
                    .as_ref()
                    .and_then(|v| v.pointer("/type"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
                "parse_state": parse_state,
                "framing_complete": block.framing_complete,
                // Journal-backed WS turns have no SSE dispatch rules and no
                // parser-selected sub-spans: each event's span covers its
                // complete source payload artifact, and the rendered SSE
                // view is named separately.
                "dispatched": match server {
                    Some(_) => Value::Null,
                    None => json!(block.framing_complete && block.has_data),
                },
                "raw_artifact_id": match server {
                    Some((_, artifact_id)) => artifact_id.clone(),
                    None => view_artifact_id.clone(),
                },
                "byte_start": match server {
                    Some(_) => json!(0),
                    None => json!(block.byte_start),
                },
                "byte_end": match server {
                    Some((_, message_artifact_id)) => {
                        bundle.records.get(message_artifact_id)
                            .and_then(|record| record.get("bytes_len"))
                            .context("WS source artifact is missing its byte length")?
                            .clone()
                    }
                    None => json!(block.byte_end),
                },
                "derived_from_artifact_id": server.map(|_| view_artifact_id.clone()),
                "derivation_version": match transport {
                    "ws-turn" => ws_derivation,
                    _ => DERIVATION_VERSION,
                },
                "ws_sequence": server.map(|(sequence, _)| *sequence),
                "terminator": terminal_event_index == Some(index as u64),
                "arrival_read_index": arrival_read_index,
            }));
        }
        if let Some(bytes) = response_view {
            push_response_paths(
                rows,
                &exchange_id,
                &view_artifact_id,
                walk_sse_bytes(bytes),
                evidence_class,
                (transport == "ws-turn").then_some(ws.server.as_slice()),
            );
        }
    } else if let Some(body) = response_json
        .as_ref()
        .filter(|_| response_interpretation == "json")
    {
        push_response_paths(
            rows,
            &exchange_id,
            &view_artifact_id,
            walk_json(body),
            evidence_class,
            None,
        );
    }

    // ---- model catalog ----------------------------------------------------
    if record.request.method.eq_ignore_ascii_case("GET") {
        if let (Some(provider), Some(body)) = (catalog_provider(record), response_json.as_ref()) {
            let catalog = provider
                .catalog
                .as_ref()
                .expect("catalog provider has a catalog");
            for (model, field, value) in catalog_rows(catalog, body) {
                rows.push(json!({
                    "schema_version": SCHEMA_VERSION,
                    "evidence_class": evidence_class.as_str(),
                    "kind": "model_catalog",
                    "exchange_id": exchange_id,
                    "model": model,
                    "field": field,
                    "value": value,
                    "origin": catalog.origin,
                    "raw_artifact_id": view_artifact_id,
                }));
            }
        }
    }
    Ok(())
}

fn push_response_paths(
    rows: &mut Vec<Value>,
    exchange_id: &str,
    raw_artifact_id: &str,
    observations: Vec<PathObservation>,
    evidence_class: EvidenceClass,
    // For a derived WS turn, the artifact behind event *i* is that server
    // message's raw payload, so a pointer is traceable to the frame it came
    // from rather than to snoop's reframed rendering of the session.
    server: Option<&[(u64, String)]>,
) {
    for observation in observations {
        let artifact = server
            .filter(|_| observation.event_index >= 0)
            .and_then(|server| server.get(observation.event_index as usize))
            .map(|(_, artifact_id)| artifact_id.as_str())
            .unwrap_or(raw_artifact_id);
        rows.push(json!({
            "schema_version": SCHEMA_VERSION,
            "evidence_class": evidence_class.as_str(),
            "kind": "response_path",
            "exchange_id": exchange_id,
            "event_index": observation.event_index,
            "path": observation.path,
            "json_type": observation.json_type,
            "raw_artifact_id": artifact,
        }));
    }
}

/// The provider whose catalog listing this exchange is, if any. `snoop
/// catalog` names the provider on the wire through `X-Snoop-Probe-Id`; an
/// untagged listing is recognized by its declared host and path.
fn catalog_provider(
    record: &CaptureRecord,
) -> Option<&'static crate::provider_matcher::ProviderDefinition> {
    let registry = ProviderRegistry::global();
    if let Some(id) = record
        .probe_id
        .as_deref()
        .and_then(|probe| probe.strip_prefix("catalog:"))
    {
        return registry.by_id(id).filter(|p| p.catalog.is_some());
    }
    registry.catalog_for_host_path(&record.request.target_host, &record.request.raw_path)
}

/// `(model, field, value)` rows for one listing. `field` is the exact pointer
/// into the listing, index included, so a consumer can trace any value back to
/// the byte range it came from. Origin is the provider's declaration, never an
/// inference from the values.
fn catalog_rows(catalog: &CatalogConfig, body: &Value) -> Vec<(String, String, Value)> {
    let Some(listing) = body
        .pointer(&catalog.listing_pointer)
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for (index, item) in listing.iter().enumerate() {
        let Some(model) = item
            .get(&catalog.model_field)
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            // An entry that does not name a model is not a catalog fact.
            continue;
        };
        let base = format!("{}/{index}", catalog.listing_pointer);
        let mut leaves = Vec::new();
        scalar_leaves(item, base, &mut leaves);
        for (field, value) in leaves {
            rows.push((model.clone(), field, value));
        }
    }
    rows
}

/// Scalar leaves with their pointers. Objects and arrays are structure, not
/// values; only their leaves become catalog rows.
fn scalar_leaves(value: &Value, path: String, out: &mut Vec<(String, Value)>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let token = key.replace('~', "~0").replace('/', "~1");
                scalar_leaves(child, format!("{path}/{token}"), out);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                scalar_leaves(child, format!("{path}/{index}"), out);
            }
        }
        scalar => out.push((path, scalar.clone())),
    }
}

// ---------------------------------------------------------------------------
// Facts
// ---------------------------------------------------------------------------

/// How one side's body was interpreted: the first branch that applies, in
/// the order the spec defines. `stream` is response-only.
fn interpretation(
    evidence: &str,
    has_source: bool,
    decoding: Option<&Decoding>,
    view: Option<&[u8]>,
    stream: bool,
    declared_json: bool,
) -> &'static str {
    if evidence == "no-entity" {
        return "no-body";
    }
    if !has_source {
        return "unavailable";
    }
    if decoding.is_some_and(|d| d.bytes.is_none()) {
        return "undecodable";
    }
    let Some(view) = view else {
        return "unavailable";
    };
    if evidence == "complete" && view.is_empty() {
        return "no-body";
    }
    if stream {
        return "stream";
    }
    if serde_json::from_slice::<Value>(view).is_ok() {
        return "json";
    }
    if declared_json {
        "invalid-json"
    } else {
        "unsupported"
    }
}

/// Whether one side's captured headers declare a JSON media type: a non-null
/// `content-type` naming `application/json` or any `+json` type, parameters
/// ignored. `content-type` is a contract header (`redact.rs`), never redacted,
/// so reading it from the raw record agrees with what a consumer would see in
/// the (v3) boundary projection.
fn declares_json_body(headers: &BTreeMap<String, String>) -> bool {
    let media = header_of(headers, "content-type")
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    media == "application/json" || media.ends_with("+json")
}

/// Which HTTP response read loop produced the timing, as the line records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadPath {
    /// `text/event-stream` responses, relayed chunk by chunk.
    StreamedSse,
    /// Every other entity, including SSE inferred from an absent content-type.
    Buffered,
}

fn read_path(record: &CaptureRecord) -> ReadPath {
    let flags = &record.transport_flags;
    if flags.iter().any(|f| f == "sse")
        && !flags
            .iter()
            .any(|f| f == "sse-inferred-absent-content-type")
    {
        ReadPath::StreamedSse
    } else {
        ReadPath::Buffered
    }
}

fn transport_of(record: &CaptureRecord) -> &'static str {
    let flags = &record.transport_flags;
    if flags.iter().any(|f| f == "websocket-upgrade") {
        "ws"
    } else if flags.iter().any(|f| f == "websocket") {
        "ws-turn"
    } else if flags.iter().any(|f| f == "sse") {
        "sse"
    } else {
        "http"
    }
}

/// A body reference becomes an artifact only when its bytes are present and
/// their digest matches; the evidence state follows the bytes, never the other
/// way round (the reference schema enforces that pairing).
fn evidence_label(has_artifact: bool, interrupted: bool, state: EvidenceState) -> &'static str {
    if has_artifact {
        return if interrupted {
            "interrupted"
        } else {
            "complete"
        };
    }
    match state {
        EvidenceState::NoEntity => "no-entity",
        EvidenceState::PersistenceFailed => "persistence-failed",
        EvidenceState::CaptureDisabled => "capture-disabled",
        EvidenceState::Complete | EvidenceState::Interrupted => "capture-disabled",
        EvidenceState::Unknown => "unknown",
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct VerdictFacts {
    pub(crate) verdict: Option<&'static str>,
    pub(crate) reason: Option<&'static str>,
    pub(crate) attribution: &'static str,
}

/// R5.4. `honored` is never emitted: it needs effect proof, which is provider
/// semantics the consumer owns.
pub(crate) fn verdict_for(
    status: u16,
    response_origin: &str,
    error_message: Option<&str>,
) -> VerdictFacts {
    if response_origin == "snoop" {
        return VerdictFacts {
            verdict: None,
            reason: Some("proxy-response"),
            attribution: "none",
        };
    }
    if status == 0 {
        return VerdictFacts {
            verdict: None,
            reason: Some("no-http-status"),
            attribution: "none",
        };
    }
    match status {
        200..=299 => VerdictFacts {
            verdict: Some("accepted-unverified"),
            reason: None,
            attribution: "exchange",
        },
        400..=499 if error_message.is_some() => VerdictFacts {
            verdict: Some("rejected"),
            reason: None,
            // Field attribution needs explicit parameter evidence; this
            // exporter does not claim it.
            attribution: "exchange",
        },
        400..=499 => VerdictFacts {
            verdict: None,
            reason: Some("error-message-absent"),
            attribution: "none",
        },
        _ => VerdictFacts {
            verdict: None,
            reason: Some("status-not-classified"),
            attribution: "none",
        },
    }
}

pub(crate) struct ErrorFacts {
    pub(crate) code: Option<String>,
    pub(crate) message: String,
    pub(crate) message_is_safe: bool,
}

/// Provider error text, wherever the dialect puts it. Presence is what drives
/// the verdict; the text itself is an independent observation.
pub(crate) fn error_facts(body: &Value) -> Option<ErrorFacts> {
    let message = ["/error/message", "/message", "/error", "/detail"]
        .iter()
        .find_map(|pointer| body.pointer(pointer).and_then(Value::as_str))?
        .to_string();
    let code = ["/error/code", "/error/type", "/code", "/type"]
        .iter()
        .find_map(|pointer| body.pointer(pointer).and_then(Value::as_str))
        .map(str::to_string);
    let message_is_safe = !message.split_whitespace().any(is_secret_value);
    Some(ErrorFacts {
        code,
        message,
        message_is_safe,
    })
}

fn parse_state(has_data: bool, data: &str) -> &'static str {
    if !has_data {
        return "no-data";
    }
    if serde_json::from_str::<Value>(data).is_ok() {
        return "json";
    }
    // `[DONE]` and other sentinels are text, not broken JSON. Only something
    // that opened an object claims to have been JSON.
    if data.trim_start().starts_with('{') {
        "invalid-json"
    } else {
        "text"
    }
}

fn terminal_facts(record: &CaptureRecord, blocks: &[crate::carver::SseEventBlock]) -> Value {
    let semantic = record.response.stream_terminator.as_ref().map(|t| match t {
        crate::terminator::StreamTerminator::Text { value } => value.clone(),
        crate::terminator::StreamTerminator::JsonType { value } => value.clone(),
    });
    let event_index = semantic.as_ref().and_then(|value| {
        blocks.iter().rposition(|block| {
            block.data.trim() == value
                || serde_json::from_str::<Value>(&block.data)
                    .ok()
                    .as_ref()
                    .and_then(|v| v.pointer("/type"))
                    .and_then(Value::as_str)
                    == Some(value.as_str())
        })
    });
    json!({
        "semantic": semantic,
        "transport_outcome": transport_outcome(record),
        "event_index": event_index,
    })
}

/// Independent of the semantic terminator: a stream can end with
/// `message_stop` and still fail on the wire afterwards.
fn transport_outcome(record: &CaptureRecord) -> &'static str {
    let flags = &record.transport_flags;
    if flags.iter().any(|f| f.contains("capture-error")) {
        "persistence-failure"
    } else if flags.iter().any(|f| f == "websocket-server-eof")
        && record.response.stream_terminator.is_some()
    {
        // Plain EOF after a complete WS turn is not an incomplete response.
        // Explicit read/write failures below remain failures after a terminal.
        "clean-eof"
    } else if flags.iter().any(|f| f == "websocket")
        && flags.iter().any(|f| f.starts_with("stream-truncated-by-"))
    {
        // WS truncation alone does not identify a peer. Preserve the relay's
        // explicit side, including on old captures; never infer it from the
        // presence or absence of an application terminal event.
        if flags.iter().any(|f| {
            matches!(
                f.as_str(),
                "websocket-client-eof"
                    | "websocket-client-read-error"
                    | "websocket-client-write-error"
                    | "websocket-client-write-timeout"
            )
        }) {
            "downstream-failure"
        } else if flags.iter().any(|f| {
            matches!(
                f.as_str(),
                "websocket-server-eof"
                    | "websocket-server-read-error"
                    | "websocket-server-write-error"
                    | "websocket-server-write-timeout"
            )
        }) {
            "upstream-failure"
        } else {
            // Close timeouts, framing faults, limits and legacy write timeouts
            // do not establish which peer failed.
            "unknown"
        }
    } else if flags
        .iter()
        .any(|f| f == "stream-truncated-by-capture-stop")
    {
        // The daemon stopped reading; neither peer is known to have failed.
        "unknown"
    } else if flags
        .iter()
        .any(|f| f == "stream-truncated-by-transport-error" || f == "upstream-body-interrupted")
    {
        "upstream-failure"
    } else if flags.iter().any(|f| f.contains("downstream")) {
        "downstream-failure"
    } else if flags.iter().any(|f| f == "snoop-origin") {
        "unknown"
    } else {
        "clean-eof"
    }
}

fn provenance(record: &CaptureRecord) -> Value {
    match &record.provenance {
        Some(manifest) => {
            // The recorder is the snoop that wrote the bytes; the manifest's
            // version is the launching CLI's, which can differ from the
            // daemon's. Prefer the recorder, fall back to the manifest.
            let recorder = record.recorder.as_ref();
            let snoop_version = recorder
                .map(|r| r.snoop_version.clone())
                .or_else(|| {
                    (!manifest.snoop_version.is_empty()).then(|| manifest.snoop_version.clone())
                })
                .filter(|version| !version.is_empty());
            let executable_path = (!manifest.executable_path.is_empty()
                && manifest.executable_path != "unknown")
                .then(|| manifest.executable_path.clone());
            let mut unavailable = Vec::new();
            if manifest.harness_version.is_none() {
                unavailable.push(json!("harness_version"));
            }
            if executable_path.is_none() {
                unavailable.push(json!("executable_path"));
            }
            if manifest.libraries.is_none() {
                unavailable.push(json!("libraries"));
            }
            if snoop_version.is_none() {
                unavailable.push(json!("snoop_version"));
            }
            json!({
                "harness_name": manifest.harness_name,
                "harness_version": manifest.harness_version,
                "executable_path": executable_path,
                // Export vocabulary: null when discovery did not run, `{}`
                // when it ran and verified an empty result.
                "libraries": match &manifest.libraries {
                    None => Value::Null,
                    Some(None) => json!({}),
                    Some(Some(map)) => json!(map),
                },
                "snoop_version": snoop_version,
                "capture_schema": recorder
                    .map(|r| r.capture_schema.clone())
                    .unwrap_or_else(|| manifest.capture_schema.clone()),
                "carve_version": crate::carver::CARVE_VERSION,
                "redaction_policy": recorder
                    .map(|r| r.redaction_policy.clone())
                    .unwrap_or_else(|| manifest.redaction_policy.clone()),
                "timing_version": 1,
                "run_id": manifest.run_id,
                "discovery": {"source": "run-manifest", "unavailable": unavailable},
            })
        }
        // No harness manifest: the wire's self-declared harness is all the
        // record carries about the sender, and behind a proxy that label is
        // the proxy, not the client. The recorder block, when the capturing
        // snoop wrote one, supplies what the recorder knew about itself.
        // A missing recorder version stays null: this exporter's own version
        // is not evidence of which version recorded the bytes.
        None => {
            let recorder = record.recorder.as_ref();
            let mut unavailable = vec![
                json!("harness_version"),
                json!("executable_path"),
                json!("libraries"),
            ];
            if recorder.is_none() {
                unavailable.push(json!("snoop_version"));
            }
            json!({
                "harness_name": record.request.harness,
                "harness_version": Value::Null,
                "executable_path": Value::Null,
                "libraries": Value::Null,
                "snoop_version": recorder.map(|r| r.snoop_version.clone()),
                "capture_schema": recorder
                    .map(|r| r.capture_schema.clone())
                    .unwrap_or_else(|| "snoop.v2".to_string()),
                "carve_version": crate::carver::CARVE_VERSION,
                "redaction_policy": recorder
                    .map(|r| r.redaction_policy.clone())
                    .unwrap_or_else(|| "hash_secrets_v1".to_string()),
                "timing_version": 1,
                "discovery": {
                    "source": if recorder.is_some() {
                        "capture-record+recorder"
                    } else {
                        "capture-record"
                    },
                    "unavailable": unavailable,
                },
            })
        }
    }
}

fn header_of<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> &'a str {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .unwrap_or("application/octet-stream")
}

/// One `&`-separated query component as a key and an optional value.
fn query_component(part: &str) -> (&str, Option<&str>) {
    match part.split_once('=') {
        Some((key, value)) => (key, Some(value)),
        None => (part, None),
    }
}

fn unsafe_query_component(key: &str, value: Option<&str>) -> bool {
    is_secret_key(key) || value.is_some_and(is_secret_value)
}

/// True when the verbatim query would disclose a value `project_query` omits.
fn query_has_unsafe_value(raw: &str) -> bool {
    raw.split('&').any(|part| {
        let (key, value) = query_component(part);
        unsafe_query_component(key, value)
    })
}

/// Ordered query pairs, one per `&`-separated component, empty components
/// included (`a=1&&b` has three). A secret-named value becomes null with an
/// omission pointer naming the value slot, never the whole query.
fn project_query(raw_query: Option<&str>) -> (Value, Vec<Value>) {
    let mut omissions = Vec::new();
    let Some(raw) = raw_query.filter(|raw| !raw.is_empty()) else {
        return (json!([]), omissions);
    };
    let mut pairs = Vec::new();
    for (index, part) in raw.split('&').enumerate() {
        let (key, value) = query_component(part);
        let (key, value) = (key.to_string(), value.map(str::to_string));
        if unsafe_query_component(&key, value.as_deref()) {
            omissions.push(json!({
                "pointer": format!("/query/{index}/1"),
                "reason": "unsafe-value",
            }));
            pairs.push(json!([key, Value::Null]));
        } else {
            pairs.push(json!([key, value]));
        }
    }
    (json!(pairs), omissions)
}

/// Names whose values are credentials even though `is_secret_key` passes them.
const CREDENTIAL_HEADERS: &[&str] = &["cookie", "set-cookie"];

/// RFC 9110 `tchar`: the characters legal in a header field name token.
fn is_tchar_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// The v3 `unsafe-name` policy: a name is unsafe when the name text itself is
/// secret-shaped (`is_secret_value`, the v2 policy for "no secret appears
/// through a key"), not merely a well-known credential *field* name
/// (`authorization`, `x-api-key`: those are ordinary tokens whose *value* is
/// redacted instead), or when it contains a byte outside RFC 9110 `tchar`.
/// Boundary head-bytes evidence can hold whatever wire bytes were present,
/// unlike v2, which only ever saw valid tokens from `HeaderMap`-backed
/// evidence.
fn header_name_is_unsafe(name: &str) -> bool {
    is_secret_value(name) || !name.bytes().all(is_tchar_byte)
}

/// Safe projection of one boundary's redacted header occurrences
/// (`exchange_boundary.headers`). Names are ASCII-lowercased; an unsafe or
/// non-`tchar` name becomes null with `unsafe-name`. Values are trimmed of
/// leading/trailing SP/HTAB; a credential-shaped value becomes null with
/// `unsafe-value`, and a value the recorder could not decode as UTF-8 (held as
/// `None`) becomes null with `non-utf8-value`. Omission pointers address the
/// exported array, local to this row.
fn project_boundary_headers(
    list: &[crate::models::BoundaryHeader],
    omissions: &mut Vec<Value>,
) -> Vec<Value> {
    let mut out = Vec::with_capacity(list.len());
    for (index, header) in list.iter().enumerate() {
        let name = if header_name_is_unsafe(&header.name) {
            omissions
                .push(json!({"pointer": format!("/headers/{index}/0"), "reason": "unsafe-name"}));
            Value::Null
        } else {
            json!(header.name.to_ascii_lowercase())
        };
        let value = match &header.value {
            None => {
                omissions.push(
                    json!({"pointer": format!("/headers/{index}/1"), "reason": "non-utf8-value"}),
                );
                Value::Null
            }
            Some(raw) => {
                let trimmed = raw.trim_matches([' ', '\t']);
                let lower = header.name.to_ascii_lowercase();
                if is_secret_key(&lower)
                    || CREDENTIAL_HEADERS.contains(&lower.as_str())
                    || is_secret_value(trimmed)
                    || trimmed.contains("sha256:")
                {
                    omissions.push(
                        json!({"pointer": format!("/headers/{index}/1"), "reason": "unsafe-value"}),
                    );
                    Value::Null
                } else {
                    json!(trimmed)
                }
            }
        };
        out.push(json!([name, value]));
    }
    out
}

/// `exchange.duration_us` / `duration_resolution` / `duration_basis`. A
/// capture line that carries only `duration_ms` (no v3 duration evidence)
/// exports the millisecond value scaled up, with `duration_basis: unknown`:
/// this avoids claiming microsecond precision the recorder never observed.
fn duration_fields(
    evidence: &crate::models::RecordEvidence,
    duration_ms: u64,
) -> (Value, Value, Value) {
    match (evidence.duration_us, evidence.duration_basis) {
        (Some(us), Some(basis)) => (
            json!(us),
            json!("microsecond"),
            serde_json::to_value(basis).expect("DurationBasis serializes"),
        ),
        _ => (
            json!(duration_ms.saturating_mul(1000)),
            json!("millisecond"),
            json!("unknown"),
        ),
    }
}

/// One `exchange_timing` row. Nullability follows the contract's state table
/// exactly: `timed_entity`/`clock_origin`/`granularity`/`version`/
/// `empty_reads` are non-null for `complete`, `interrupted` and
/// `persistence-failed`; `timing_artifact_id`/`reads`/`bytes_total`/
/// `last_read_offset_us`/`entity_artifact_id` are non-null only for
/// `complete` and `interrupted`.
#[allow(clippy::too_many_arguments)]
fn exchange_timing_row(
    exchange_id: &str,
    evidence_class: EvidenceClass,
    side: &'static str,
    state: &'static str,
    timing_artifact_id: Option<String>,
    reads: Option<u64>,
    bytes_total: Option<u64>,
    last_read_offset_us: Option<u64>,
    empty_reads: Option<Value>,
    entity_artifact_id: Option<String>,
    event_mapping: Option<&'static str>,
    event_mapping_reason: Option<&'static str>,
    event_mapping_derivation: Option<&'static str>,
) -> Value {
    let timed_entity_present = matches!(state, "complete" | "interrupted" | "persistence-failed");
    json!({
        "schema_version": SCHEMA_VERSION,
        "evidence_class": evidence_class.as_str(),
        "kind": "exchange_timing",
        "exchange_id": exchange_id,
        "side": side,
        "state": state,
        "timing_artifact_id": timing_artifact_id,
        "timed_entity": timed_entity_present.then_some("http-response-entity"),
        "clock_origin": timed_entity_present.then_some("pipeline-start"),
        "granularity": timed_entity_present.then_some("transport-read"),
        "version": timed_entity_present.then_some(1),
        "reads": reads,
        "bytes_total": bytes_total,
        "last_read_offset_us": last_read_offset_us,
        "empty_reads": empty_reads,
        "entity_artifact_id": entity_artifact_id,
        "event_mapping": event_mapping,
        "event_mapping_reason": event_mapping_reason,
        "event_mapping_derivation": event_mapping_derivation,
    })
}

/// The exchange's two `exchange_timing` rows (`request`, `response`), plus the
/// response timing chunks when `event_mapping: identity`, for
/// `stream_event.arrival_read_index`. Rule G (timing/entity consistency) is
/// enforced here: a violation fails the export loudly rather than shipping an
/// inconsistent bundle.
#[allow(clippy::too_many_arguments)]
fn build_exchange_timing(
    exchange_id: &str,
    evidence_class: EvidenceClass,
    transport: &str,
    evidence: &crate::models::RecordEvidence,
    timing_ref: Option<&crate::models::BodyRef>,
    response_evidence_label: &str,
    response_artifact_id: Option<&str>,
    response_decoding: Option<&Decoding>,
    read_path: ReadPath,
    capture: &Path,
    bundle: &mut Bundle,
) -> Result<(Value, Value, Option<Vec<crate::models::ChunkArrival>>)> {
    let is_ws = matches!(transport, "ws" | "ws-turn");
    let request_row = exchange_timing_row(
        exchange_id,
        evidence_class,
        "request",
        if is_ws {
            "not-applicable"
        } else {
            "not-recorded"
        },
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    );
    if is_ws {
        let response_row = exchange_timing_row(
            exchange_id,
            evidence_class,
            "response",
            "not-applicable",
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        return Ok((request_row, response_row, None));
    }

    let state: &'static str = match evidence.response_timing {
        EvidenceState::Complete => "complete",
        EvidenceState::Interrupted => "interrupted",
        EvidenceState::CaptureDisabled => "capture-disabled",
        EvidenceState::PersistenceFailed => "persistence-failed",
        EvidenceState::NoEntity => "no-entity",
        EvidenceState::Unknown => "unknown",
    };
    let timed_entity_present = matches!(state, "complete" | "interrupted" | "persistence-failed");
    let is_sse = transport == "sse";

    let mut chunks: Option<Vec<crate::models::ChunkArrival>> = None;
    let (timing_artifact_id, reads, bytes_total, last_read_offset_us, entity_artifact_id) = if matches!(
        state,
        "complete" | "interrupted"
    ) {
        let reference = timing_ref.ok_or_else(|| {
                anyhow::anyhow!(
                    "exchange {exchange_id}: response timing state {state} but response.timing_ref is missing"
                )
            })?;
        let bytes = read_body(Some(reference), capture)?.ok_or_else(|| {
            anyhow::anyhow!("exchange {exchange_id}: response timing sidecar is missing on disk")
        })?;
        let artifact_id = bundle.add(&bytes, "application/x-snoop-timing+json")?;
        let timing: crate::models::TimingLog = serde_json::from_slice(&bytes)
            .with_context(|| format!("exchange {exchange_id}: timing sidecar is not valid JSON"))?;
        let reads = timing.chunks.len() as u64;
        let bytes_total: u64 = timing.chunks.iter().map(|c| c.len as u64).sum();
        let last_offset = timing.chunks.last().map(|c| c.offset_us);
        let entity_id = response_artifact_id.map(str::to_string);
        if let Some(entity_id) = &entity_id {
            let entity_len = bundle
                .records
                .get(entity_id)
                .and_then(|record| record.get("bytes_len"))
                .and_then(Value::as_u64)
                .context("timing entity artifact is missing its byte length")?;
            if bytes_total != entity_len {
                bail!(
                    "exchange {exchange_id}: rule G violation: timing bytes_total {bytes_total} does not equal entity artifact length {entity_len}"
                );
            }
        }
        let allowed = if state == "complete" {
            matches!(
                response_evidence_label,
                "complete" | "capture-disabled" | "persistence-failed"
            )
        } else {
            matches!(
                response_evidence_label,
                "interrupted" | "capture-disabled" | "persistence-failed"
            )
        };
        if !allowed {
            bail!(
                "exchange {exchange_id}: rule G violation: timing state {state} is incompatible with response_evidence {response_evidence_label}"
            );
        }
        chunks = Some(timing.chunks.clone());
        (
            Some(artifact_id),
            Some(reads),
            Some(bytes_total),
            last_offset,
            entity_id,
        )
    } else {
        (None, None, None, None, None)
    };

    let empty_reads = if timed_entity_present {
        let policy = match evidence.response_timing_empty_reads {
            Some(crate::models::EmptyReads::Recorded) => "recorded",
            Some(crate::models::EmptyReads::Dropped) => "dropped",
            None => bail!(
                "exchange {exchange_id}: response timing state {state} requires response_timing_empty_reads"
            ),
        };
        // The frozen rule belongs to the read path, which the line records:
        // the streamed SSE path drops zero-length reads; the buffered path
        // (including SSE inferred from an absent content-type) records them.
        let expected = match read_path {
            ReadPath::StreamedSse => "dropped",
            ReadPath::Buffered => "recorded",
        };
        ensure!(
            policy == expected,
            "exchange {exchange_id}: wrong empty-read policy: {policy} on the {read_path:?} read path"
        );
        Some(json!(policy))
    } else {
        None
    };

    let (event_mapping, event_mapping_reason, event_mapping_derivation) = if is_sse {
        if !matches!(state, "complete" | "interrupted") {
            (Some("unavailable"), Some("timing-unavailable"), None)
        } else if response_decoding.is_some() {
            (Some("unavailable"), Some("content-encoded"), None)
        } else if entity_artifact_id.is_none() {
            (Some("unavailable"), Some("entity-unavailable"), None)
        } else {
            (Some("identity"), None, Some("timing-identity-span.v1"))
        }
    } else {
        (None, None, None)
    };
    let identity_chunks = if event_mapping == Some("identity") {
        chunks.take()
    } else {
        None
    };

    let response_row = exchange_timing_row(
        exchange_id,
        evidence_class,
        "response",
        state,
        timing_artifact_id,
        reads,
        bytes_total,
        last_read_offset_us,
        empty_reads,
        entity_artifact_id,
        event_mapping,
        event_mapping_reason,
        event_mapping_derivation,
    );
    Ok((request_row, response_row, identity_chunks))
}

/// The exchange's four `exchange_boundary` rows, one per named boundary.
/// `ws-turn` always reports all four as `not-applicable` (it inherits its
/// handshake's boundaries). Otherwise a `None` boundary set (a capture line
/// written before the v3 recorder) reports all four as `unknown`, per the
/// contract's applicability precedence.
fn build_exchange_boundary_rows(
    exchange_id: &str,
    evidence_class: EvidenceClass,
    transport: &str,
    boundaries: Option<&crate::models::Boundaries>,
    capture: &Path,
    bundle: &mut Bundle,
) -> Result<Vec<Value>> {
    let named: [(&str, Option<&crate::models::Boundary>); 4] = match boundaries {
        Some(b) => [
            ("received-request", Some(&b.received_request)),
            ("forwarded-request", Some(&b.forwarded_request)),
            ("upstream-response", Some(&b.upstream_response)),
            ("relayed-response", Some(&b.relayed_response)),
        ],
        None => [
            ("received-request", None),
            ("forwarded-request", None),
            ("upstream-response", None),
            ("relayed-response", None),
        ],
    };
    let mut rows = Vec::with_capacity(4);
    for (name, boundary) in named {
        let row = if transport == "ws-turn" {
            trivial_boundary_row(exchange_id, evidence_class, name, "not-applicable")
        } else {
            match boundary {
                None => trivial_boundary_row(exchange_id, evidence_class, name, "unknown"),
                Some(b) => {
                    project_boundary_row(exchange_id, evidence_class, name, b, capture, bundle)?
                }
            }
        };
        rows.push(row);
    }
    Ok(rows)
}

/// A boundary row for a state the contract defines with every field null:
/// `not-applicable` (ws-turn, or a boundary the exchange never crossed) and
/// `unknown` (a capture line written before the v3 recorder).
fn trivial_boundary_row(
    exchange_id: &str,
    evidence_class: EvidenceClass,
    name: &str,
    state: &'static str,
) -> Value {
    json!({
        "schema_version": SCHEMA_VERSION,
        "evidence_class": evidence_class.as_str(),
        "kind": "exchange_boundary",
        "exchange_id": exchange_id,
        "boundary": name,
        "state": state,
        "observation_point": Value::Null,
        "http_version": Value::Null,
        "http_version_source": Value::Null,
        "status": Value::Null,
        "order": "unavailable",
        "name_case": "unavailable",
        "duplicates": "unavailable",
        "head_artifact_id": Value::Null,
        "header_count": Value::Null,
        "headers": Value::Null,
        "transformations": json!([]),
        "transformations_state": "not-applicable",
        "omissions": json!([]),
    })
}

/// One observed/reconstructed/persistence-failed/capture-disabled/unavailable
/// boundary row, projected from the recorder's `Boundary` evidence.
fn project_boundary_row(
    exchange_id: &str,
    evidence_class: EvidenceClass,
    name: &str,
    b: &crate::models::Boundary,
    capture: &Path,
    bundle: &mut Bundle,
) -> Result<Value> {
    let head_artifact_id = match &b.artifact {
        Some(reference) => {
            let bytes = read_body(Some(reference), capture)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "exchange {exchange_id}: boundary {name} artifact is missing on disk"
                )
            })?;
            let media_type = match b.observation_point {
                Some(crate::models::ObservationPoint::ClientSocketHead)
                | Some(crate::models::ObservationPoint::UpstreamSocketHead) => "message/http-head",
                _ => "application/x-snoop-header-occurrences+json",
            };
            Some(bundle.add(&bytes, media_type)?)
        }
        None => None,
    };

    let mut omissions = Vec::new();
    let headers = b
        .headers
        .as_ref()
        .map(|list| project_boundary_headers(list, &mut omissions));
    // header_count counts the raw artifact's occurrences: null whenever the
    // artifact is absent, even when a redacted projection survives.
    let header_count = match (&head_artifact_id, &headers) {
        (Some(_), Some(list)) => Some(list.len() as u64),
        _ => None,
    };

    let mut transformations = Vec::with_capacity(b.transformations.len());
    for (index, t) in b.transformations.iter().enumerate() {
        let code = serde_json::to_value(t.code)?;
        let header_name = if t.code.is_named() {
            let name_value = t.header_name.as_ref().with_context(|| {
                format!(
                    "exchange {exchange_id}: boundary {name} transformation {code} is named but carries no header_name"
                )
            })?;
            if header_name_is_unsafe(name_value) {
                omissions.push(json!({
                    "pointer": format!("/transformations/{index}/header_name"),
                    "reason": "unsafe-name",
                }));
                Value::Null
            } else {
                json!(name_value.to_ascii_lowercase())
            }
        } else {
            ensure!(
                t.header_name.is_none(),
                "exchange {exchange_id}: boundary {name} transformation {code} is unnamed but carries a header_name"
            );
            Value::Null
        };
        transformations.push(json!({"code": code, "header_name": header_name}));
    }

    let row = json!({
        "schema_version": SCHEMA_VERSION,
        "evidence_class": evidence_class.as_str(),
        "kind": "exchange_boundary",
        "exchange_id": exchange_id,
        "boundary": name,
        "state": serde_json::to_value(b.state)?,
        "observation_point": serde_json::to_value(b.observation_point)?,
        "http_version": b.http_version,
        "http_version_source": serde_json::to_value(b.http_version_source)?,
        "status": b.status,
        "order": serde_json::to_value(b.order)?,
        "name_case": serde_json::to_value(b.name_case)?,
        "duplicates": serde_json::to_value(b.duplicates)?,
        "head_artifact_id": head_artifact_id,
        "header_count": header_count,
        "headers": headers,
        "transformations": transformations,
        "transformations_state": serde_json::to_value(b.transformations_state)?,
        "omissions": omissions,
    });
    // A capture line that breaks the frozen matrix must fail the export
    // loudly rather than produce a bundle a strict consumer rejects.
    check_boundary_matrix(&row)
        .with_context(|| format!("exchange {exchange_id}: capture line boundary evidence"))?;
    Ok(row)
}

/// Frozen v3 boundary state x nullability matrix
/// (docs/behavior-evidence-v3.md, "State and nullability
/// matrix" and "Rows by boundary"). Applied to one exported row.
fn check_boundary_matrix(row: &serde_json::Value) -> anyhow::Result<()> {
    use anyhow::{bail, ensure};
    let boundary = row["boundary"].as_str().unwrap_or_default();
    let state = row["state"].as_str().unwrap_or_default();
    let point = row["observation_point"].as_str();
    let has_head = !row["head_artifact_id"].is_null();
    let has_count = !row["header_count"].is_null();
    let headers = row["headers"].as_array();
    let has_version = !row["http_version"].is_null();
    let has_status = !row["status"].is_null();
    let ts = row["transformations_state"].as_str().unwrap_or_default();
    let response_side = matches!(boundary, "upstream-response" | "relayed-response");
    let ctx = |what: &str| format!("boundary {boundary} state {state}: {what}");

    ensure!(
        has_count == has_head,
        ctx("header_count is non-null iff head_artifact_id is")
    );
    if has_count {
        let pairs = headers.ok_or_else(|| anyhow::anyhow!(ctx("header_count without headers")))?;
        ensure!(
            row["header_count"].as_u64() == Some(pairs.len() as u64),
            ctx("header_count disagrees with headers length")
        );
    }
    if headers.is_none() {
        ensure!(
            row["order"] == "unavailable"
                && row["name_case"] == "unavailable"
                && row["duplicates"] == "unavailable",
            ctx("null headers require order/name_case/duplicates unavailable")
        );
    }
    if !response_side {
        ensure!(!has_status, ctx("request boundaries carry null status"));
    }
    match state {
        "observed" => {
            ensure!(
                point.is_some() && has_head && headers.is_some() && has_version,
                ctx("observed requires observation_point, head artifact, headers, http_version")
            );
            ensure!(
                has_status == response_side,
                ctx("observed status is non-null iff response boundary")
            );
        }
        "reconstructed" => {
            ensure!(
                boundary == "forwarded-request",
                ctx("only forwarded-request can be reconstructed")
            );
            ensure!(
                point == Some("snoop-to-client-library") && has_head && headers.is_some(),
                ctx("reconstructed requires snoop-to-client-library, head artifact, headers")
            );
            ensure!(
                !has_version && !has_status,
                ctx("reconstructed requires null http_version and status")
            );
        }
        "persistence-failed" | "capture-disabled" => {
            ensure!(point.is_some(), ctx("requires observation_point"));
            ensure!(
                !has_head,
                ctx("requires null head_artifact_id and header_count")
            );
        }
        "unavailable" | "not-applicable" | "unknown" => {
            ensure!(
                point.is_none() && !has_head && headers.is_none() && !has_version && !has_status,
                ctx("requires null observation_point, artifact, headers, http_version, status")
            );
        }
        other => bail!("invalid boundary state {other}"),
    }
    if let Some(point) = point {
        let allowed = match boundary {
            "received-request" | "relayed-response" => point == "client-socket-head",
            "forwarded-request" => match state {
                "reconstructed" => point == "snoop-to-client-library",
                "observed" => point == "upstream-socket-head",
                _ => matches!(point, "upstream-socket-head" | "snoop-to-client-library"),
            },
            "upstream-response" => point == "client-library-headermap",
            _ => false,
        };
        ensure!(
            allowed,
            ctx("observation_point not allowed for this boundary")
        );
    }
    let expected = match state {
        "not-applicable" | "unknown" => "not-applicable",
        "unavailable" | "reconstructed" if boundary == "forwarded-request" => "partial",
        "unavailable" => "not-applicable",
        // Even without a retained head, the observation point distinguishes
        // a complete list of transformations (tap) from a partial one
        // (before the client library).
        _ if boundary == "forwarded-request"
            && matches!(state, "persistence-failed" | "capture-disabled") =>
        {
            if point == Some("upstream-socket-head") {
                "complete"
            } else {
                "partial"
            }
        }
        _ => match boundary {
            "received-request" | "upstream-response" => "not-applicable",
            "relayed-response" => "complete",
            _ if state == "observed" => "complete",
            _ => "partial",
        },
    };
    // library-added / name-lowercased are observations of the tapped head:
    // never valid at the pre-library point or without a tap observation.
    if boundary == "forwarded-request"
        && point != Some("upstream-socket-head")
        && let Some(list) = row["transformations"].as_array()
    {
        ensure!(
            !list.iter().any(|t| matches!(
                t["code"].as_str(),
                Some("library-added" | "name-lowercased")
            )),
            ctx("library-added/name-lowercased require the upstream-socket-head observation point")
        );
    }
    ensure!(
        ts == expected,
        ctx(&format!(
            "transformations_state must be {expected}, got {ts}"
        ))
    );
    Ok(())
}

/// `stream_event.arrival_read_index`: the smallest `i` such that the timing
/// chunks' cumulative length through index `i` reaches `byte_end`.
fn compute_arrival_read_index(
    chunks: &[crate::models::ChunkArrival],
    byte_end: usize,
) -> Result<u64> {
    let mut cumulative: usize = 0;
    for (index, chunk) in chunks.iter().enumerate() {
        cumulative += chunk.len;
        if cumulative >= byte_end {
            return Ok(index as u64);
        }
    }
    bail!(
        "arrival_read_index: byte_end {byte_end} exceeds the timing artifact's cumulative length {cumulative}"
    )
}

/// Content decoding applied to one wire entity.
struct Decoding {
    /// Decoded bytes, or `None` when the entity could not be decoded.
    bytes: Option<Vec<u8>>,
    artifact_id: Option<String>,
    /// The exchange's `request_decoding` / `response_decoding` value.
    record: Value,
}

/// Decode a content-encoded wire entity with the same code the capture
/// pipeline uses. `None` when there is no wire entity or its encoding is
/// identity, so the raw artifact is already the view. An undecodable entity
/// keeps its raw artifact and says so, with no fabricated view.
fn decode_view(
    wire: Option<&[u8]>,
    content_encoding: Option<&str>,
    source_artifact_id: Option<&str>,
    media_type: &str,
    bundle: &mut Bundle,
) -> Result<Option<Decoding>> {
    let (Some(wire), Some(encoding)) = (wire, content_encoding) else {
        return Ok(None);
    };
    if encoding
        .split(',')
        .all(|token| matches!(token.trim().to_ascii_lowercase().as_str(), "identity" | ""))
    {
        return Ok(None);
    }
    let (decoded, state, derivation) =
        crate::pipeline::decode_content_encoded_entity(Some(encoding), wire);
    if state.is_none() {
        return Ok(Some(Decoding {
            bytes: None,
            artifact_id: None,
            record: json!({
                "content_encoding": encoding,
                "source_artifact_id": source_artifact_id,
                "artifact_id": Value::Null,
                "derivation_version": Value::Null,
                "state": "undecodable",
            }),
        }));
    }
    let artifact_id = bundle.add(&decoded, media_type)?;
    Ok(Some(Decoding {
        bytes: Some(decoded),
        artifact_id: Some(artifact_id.clone()),
        record: json!({
            "content_encoding": encoding,
            "source_artifact_id": source_artifact_id,
            "artifact_id": artifact_id,
            "derivation_version": derivation,
            "state": "decoded",
        }),
    }))
}

pub(crate) fn read_body(
    reference: Option<&crate::models::BodyRef>,
    capture: &Path,
) -> Result<Option<Vec<u8>>> {
    let Some(reference) = reference else {
        return Ok(None);
    };
    let direct = PathBuf::from(&reference.path);
    let path = if direct.exists() {
        direct
    } else {
        match capture.parent() {
            Some(parent) => parent.join(&reference.path),
            None => direct,
        }
    };
    let Ok(bytes) = fs::read(&path) else {
        // A missing sidecar is an absent artifact, not a fabricated one.
        return Ok(None);
    };
    let digest = hex_sha256(&bytes);
    if digest != reference.digest.sha256 {
        bail!(
            "sidecar {} digest {} does not match the record's {}",
            path.display(),
            digest,
            reference.digest.sha256
        );
    }
    Ok(Some(bytes))
}

// ---------------------------------------------------------------------------
// Artifact bundle
// ---------------------------------------------------------------------------

struct Bundle {
    dir: PathBuf,
    order: Vec<String>,
    records: BTreeMap<String, Value>,
    evidence_class: EvidenceClass,
}

impl Bundle {
    fn new(dir: PathBuf, evidence_class: EvidenceClass) -> Self {
        Self {
            dir,
            order: Vec::new(),
            records: BTreeMap::new(),
            evidence_class,
        }
    }

    /// Identical bytes share one identity and one path.
    fn add(&mut self, bytes: &[u8], media_type: &str) -> Result<String> {
        let artifact_id = hex_sha256(bytes);
        if self.records.contains_key(&artifact_id) {
            return Ok(artifact_id);
        }
        let extension = if media_type.starts_with("application/x-ndjson") {
            "ndjson"
        } else {
            "txt"
        };
        let relative = format!("bytes/{artifact_id}.{extension}");
        let target = self.dir.join(&relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, bytes)
            .with_context(|| format!("writing artifact {}", target.display()))?;
        self.records.insert(
            artifact_id.clone(),
            json!({
                "schema_version": SCHEMA_VERSION,
                "evidence_class": self.evidence_class.as_str(),
                "kind": "artifact",
                "artifact_id": artifact_id,
                "path": relative,
                "bytes_len": bytes.len(),
                "media_type": media_type,
            }),
        );
        self.order.push(artifact_id.clone());
        Ok(artifact_id)
    }

    /// Filesystem location of an artifact this bundle already wrote.
    fn path_of(&self, artifact_id: &str) -> PathBuf {
        let relative = self.records[artifact_id]["path"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        self.dir.join(relative)
    }

    fn records(&self) -> Vec<Value> {
        self.order
            .iter()
            .filter_map(|id| self.records.get(id).cloned())
            .collect()
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R5.4, table-driven over status, message presence, and origin.
    #[test]
    fn verdict_table_matches_the_contract() {
        // status, origin, error message, expected verdict, expected reason, attribution
        type Case = (
            u16,
            &'static str,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
            &'static str,
        );
        let cases: &[Case] = &[
            (
                200,
                "upstream",
                None,
                Some("accepted-unverified"),
                None,
                "exchange",
            ),
            (
                204,
                "upstream",
                None,
                Some("accepted-unverified"),
                None,
                "exchange",
            ),
            (
                400,
                "upstream",
                Some("top_p must be <= 1"),
                Some("rejected"),
                None,
                "exchange",
            ),
            (
                429,
                "upstream",
                Some("rate limited"),
                Some("rejected"),
                None,
                "exchange",
            ),
            (
                400,
                "upstream",
                None,
                None,
                Some("error-message-absent"),
                "none",
            ),
            (
                500,
                "upstream",
                Some("boom"),
                None,
                Some("status-not-classified"),
                "none",
            ),
            (502, "snoop", None, None, Some("proxy-response"), "none"),
            (0, "upstream", None, None, Some("no-http-status"), "none"),
        ];
        for (status, origin, message, verdict, reason, attribution) in cases {
            let facts = verdict_for(*status, origin, *message);
            assert_eq!(
                (facts.verdict, facts.reason, facts.attribution),
                (*verdict, *reason, *attribution),
                "status {status} origin {origin} message {message:?}"
            );
        }
    }

    #[test]
    fn honored_is_never_emitted() {
        for status in [200u16, 201, 299] {
            assert_ne!(
                verdict_for(status, "upstream", None).verdict,
                Some("honored")
            );
        }
    }

    #[test]
    fn detail_errors_retain_the_upstream_rejection_message() {
        let error = error_facts(&json!({"detail": "Unsupported parameter: top_p"})).unwrap();
        assert_eq!(error.message, "Unsupported parameter: top_p");
        assert!(error.message_is_safe);
        assert!(error_facts(&json!({"detail": {"unknown": true}})).is_none());
    }

    #[test]
    fn error_message_carrying_a_credential_is_marked_unsafe() {
        let safe = error_facts(
            &json!({"error": {"message": "top_p must be <= 1", "type": "invalid_request_error"}}),
        )
        .unwrap();
        assert!(safe.message_is_safe);
        assert_eq!(safe.code.as_deref(), Some("invalid_request_error"));

        let unsafe_facts =
            error_facts(&json!({"error": {"message": "bad key sk-ant-api03-abcdef"}})).unwrap();
        assert!(!unsafe_facts.message_is_safe);
    }

    #[test]
    fn parse_states_follow_the_export_vocabulary() {
        assert_eq!(parse_state(true, "{\"a\":1}"), "json");
        assert_eq!(parse_state(true, "[DONE]"), "text");
        assert_eq!(parse_state(true, "{\"a\":"), "invalid-json");
        assert_eq!(parse_state(false, ""), "no-data");
    }

    #[test]
    fn ws_transport_outcomes_use_peer_evidence_and_preserve_unknowns() {
        let mut record = CaptureRecord {
            evidence: Default::default(),
            exchange_id: "x".to_string(),
            timestamp: String::new(),
            duration_ms: 0,
            request: Default::default(),
            response: Default::default(),
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: String::new(),
            probe_id: None,
            transport_flags: Vec::new(),
        };
        for (reason, expected) in [
            ("client-eof", "downstream-failure"),
            ("client-read-error", "downstream-failure"),
            ("client-write-error", "downstream-failure"),
            ("client-write-timeout", "downstream-failure"),
            ("server-eof", "upstream-failure"),
            ("server-read-error", "upstream-failure"),
            ("server-write-error", "upstream-failure"),
            ("server-write-timeout", "upstream-failure"),
            ("write-timeout", "unknown"),
            ("close-timeout", "unknown"),
            ("incomplete-message", "unknown"),
            ("message-limit", "unknown"),
        ] {
            record.transport_flags = vec![
                "websocket".into(),
                "stream-truncated-by-transport-error".into(),
                format!("websocket-{reason}"),
            ];
            assert_eq!(transport_outcome(&record), expected, "{reason}");
            record
                .transport_flags
                .push("stream-truncated-by-capture-error".into());
            assert_eq!(transport_outcome(&record), "persistence-failure");
        }
        record.transport_flags = vec!["websocket".into(), "reframed-by-snoop".into()];
        assert_eq!(transport_outcome(&record), "clean-eof");
        record.transport_flags = vec!["http".into(), "upstream-body-interrupted".into()];
        assert_eq!(transport_outcome(&record), "upstream-failure");
        record.transport_flags = vec!["http".into(), "downstream-disconnected".into()];
        assert_eq!(transport_outcome(&record), "downstream-failure");
    }

    #[test]
    fn evidence_follows_the_bytes() {
        assert_eq!(
            evidence_label(true, false, EvidenceState::Unknown),
            "complete"
        );
        assert_eq!(
            evidence_label(true, true, EvidenceState::Complete),
            "interrupted"
        );
        assert_eq!(
            evidence_label(false, false, EvidenceState::NoEntity),
            "no-entity"
        );
        assert_eq!(
            evidence_label(false, false, EvidenceState::Complete),
            "capture-disabled"
        );
        assert_eq!(
            evidence_label(false, false, EvidenceState::Unknown),
            "unknown"
        );
    }

    #[test]
    fn catalog_rows_are_exact_listing_pointers_per_model() {
        let catalog = CatalogConfig {
            path: "/v1/models".to_string(),
            origin: "direct".to_string(),
            listing_pointer: "/data".to_string(),
            model_field: "id".to_string(),
            auth_header: None,
            auth_prefix: None,
            auth_env: None,
            extra_headers: BTreeMap::new(),
        };
        let body = json!({
            "data": [
                {"id": "claude-x-2026", "context_length": 200000, "deprecated": false},
                {"id": "claude-y-2026", "limits": {"max_output": 64000}},
                {"object": "model"}
            ]
        });
        let rows = catalog_rows(&catalog, &body);
        assert!(rows.contains(&(
            "claude-x-2026".to_string(),
            "/data/0/context_length".to_string(),
            json!(200000)
        )));
        assert!(rows.contains(&(
            "claude-x-2026".to_string(),
            "/data/0/deprecated".to_string(),
            json!(false)
        )));
        assert!(rows.contains(&(
            "claude-y-2026".to_string(),
            "/data/1/limits/max_output".to_string(),
            json!(64000)
        )));
        assert!(
            rows.iter().all(|(model, _, _)| !model.is_empty()),
            "an entry without a model name is not a catalog fact"
        );
        // Scalar leaves only: the model's own id plus the nested limit, not
        // the `limits` container.
        assert_eq!(
            rows.iter()
                .filter(|(m, _, _)| m == "claude-y-2026")
                .map(|(_, field, _)| field.as_str())
                .collect::<Vec<_>>(),
            vec!["/data/1/id", "/data/1/limits/max_output"]
        );
    }

    #[test]
    fn a_listing_without_the_declared_array_yields_no_rows() {
        let catalog = CatalogConfig {
            path: "/v1/models".to_string(),
            origin: "gateway".to_string(),
            listing_pointer: "/data".to_string(),
            model_field: "id".to_string(),
            auth_header: None,
            auth_prefix: None,
            auth_env: None,
            extra_headers: BTreeMap::new(),
        };
        assert!(catalog_rows(&catalog, &json!({"error": "unauthorized"})).is_empty());
    }

    #[test]
    fn boundary_header_projection_lowercases_names_and_reduces_credentials() {
        let list = [
            ("Accept", Some("*/*")),
            ("Content-Type", Some("application/json")),
            ("X-Custom", Some("whatever")),
            ("X-Api-Key", Some("sk-ant-api03-secret")),
        ]
        .into_iter()
        .map(|(name, value)| crate::models::BoundaryHeader {
            name: name.to_string(),
            value: value.map(str::to_string),
        })
        .collect::<Vec<_>>();
        let mut omissions = Vec::new();
        let projected = project_boundary_headers(&list, &mut omissions);
        assert_eq!(
            projected,
            json!([
                ["accept", "*/*"],
                ["content-type", "application/json"],
                ["x-custom", "whatever"],
                // The field name is an ordinary token, not itself secret
                // shaped, so it survives; only its value is redacted.
                ["x-api-key", null],
            ])
            .as_array()
            .unwrap()
            .clone()
        );
        assert_eq!(
            omissions,
            vec![json!({"pointer": "/headers/3/1", "reason": "unsafe-value"})],
            "the pointer must name the exported slot"
        );
    }

    #[test]
    fn boundary_header_projection_marks_non_utf8_and_unsafe_names() {
        let list = vec![
            crate::models::BoundaryHeader {
                name: "x-ok".to_string(),
                value: None, // recorder could not decode the value as UTF-8
            },
            crate::models::BoundaryHeader {
                name: "bad\u{7}name".to_string(),
                value: Some("fine".to_string()),
            },
            crate::models::BoundaryHeader {
                // The name text itself is secret-shaped: "no secret appears
                // through a key".
                name: "sk-ant-api03-embedded-in-a-name".to_string(),
                value: Some("fine".to_string()),
            },
        ];
        let mut omissions = Vec::new();
        let projected = project_boundary_headers(&list, &mut omissions);
        assert_eq!(projected[0], json!(["x-ok", null]));
        assert_eq!(projected[1][0], Value::Null);
        assert_eq!(projected[1][1], json!("fine"));
        assert_eq!(projected[2][0], Value::Null, "secret-shaped name is unsafe");
        assert_eq!(projected[2][1], json!("fine"), "an ordinary value survives");
        assert_eq!(
            omissions,
            vec![
                json!({"pointer": "/headers/0/1", "reason": "non-utf8-value"}),
                json!({"pointer": "/headers/1/0", "reason": "unsafe-name"}),
                json!({"pointer": "/headers/2/0", "reason": "unsafe-name"}),
            ]
        );
    }

    #[test]
    fn duration_fields_fall_back_to_legacy_milliseconds() {
        let legacy = crate::models::RecordEvidence::default();
        assert_eq!(
            duration_fields(&legacy, 7),
            (json!(7000), json!("millisecond"), json!("unknown"))
        );
        let v3 = crate::models::RecordEvidence {
            duration_us: Some(1234),
            duration_basis: Some(crate::models::DurationBasis::PipelineStartToRecord),
            ..Default::default()
        };
        assert_eq!(
            duration_fields(&v3, 7),
            (
                json!(1234),
                json!("microsecond"),
                json!("pipeline-start-to-record")
            )
        );
    }

    #[test]
    fn arrival_read_index_finds_the_first_read_that_reaches_byte_end() {
        let chunks = vec![
            crate::models::ChunkArrival {
                offset_us: 0,
                len: 10,
            },
            crate::models::ChunkArrival {
                offset_us: 5,
                len: 0,
            },
            crate::models::ChunkArrival {
                offset_us: 10,
                len: 10,
            },
        ];
        assert_eq!(compute_arrival_read_index(&chunks, 10).unwrap(), 0);
        assert_eq!(compute_arrival_read_index(&chunks, 15).unwrap(), 2);
        assert_eq!(compute_arrival_read_index(&chunks, 20).unwrap(), 2);
        assert!(compute_arrival_read_index(&chunks, 21).is_err());
    }

    /// R1.3 / R2.5: ordered evidence wins over the collapsed map, so repeats
    /// and wire order survive; credentials keep presence only.
    #[test]
    /// Each interpretation value is reached by its branch, in the spec's
    /// order: an earlier branch wins over a later one that would also apply.
    fn interpretation_follows_the_branch_order() {
        let failed = Decoding {
            bytes: None,
            artifact_id: None,
            record: Value::Null,
        };
        let decoded_empty = Decoding {
            bytes: Some(Vec::new()),
            artifact_id: Some("d".into()),
            record: Value::Null,
        };
        let json = Some(br#"{"a":1}"#.as_slice());
        let text = Some(b"a=1".as_slice());
        let empty = Some(b"".as_slice());
        for (evidence, source, decoding, view, stream, declared, expected) in [
            ("no-entity", false, None, None, true, true, "no-body"),
            (
                "capture-disabled",
                false,
                None,
                None,
                true,
                true,
                "unavailable",
            ),
            // Decoding failed on real wire bytes: undecodable, even for an
            // SSE response and even when the wire entity is empty.
            (
                "complete",
                true,
                Some(&failed),
                None,
                true,
                true,
                "undecodable",
            ),
            // Compressed empty content is judged on the decoded view.
            (
                "complete",
                true,
                Some(&decoded_empty),
                empty,
                true,
                true,
                "no-body",
            ),
            // An empty interrupted capture is not a no-body observation.
            ("interrupted", true, None, empty, true, false, "stream"),
            (
                "interrupted",
                true,
                None,
                empty,
                false,
                true,
                "invalid-json",
            ),
            ("complete", true, None, text, true, false, "stream"),
            // Parsing is not gated on the declared media type.
            ("complete", true, None, json, false, false, "json"),
            ("complete", true, None, text, false, true, "invalid-json"),
            ("complete", true, None, text, false, false, "unsupported"),
        ] {
            assert_eq!(
                interpretation(evidence, source, decoding, view, stream, declared),
                expected,
                "{evidence} source={source} stream={stream} declared={declared}"
            );
        }
    }

    #[test]
    /// A declared JSON media type is read straight from the record's headers.
    fn json_media_type_comes_from_non_null_content_type() {
        for (value, expected) in [
            (Some("application/json; charset=utf-8"), true),
            (Some("Application/Problem+JSON"), true),
            (Some("text/plain"), false),
            (None, false),
        ] {
            let mut headers = BTreeMap::new();
            if let Some(value) = value {
                headers.insert("content-type".to_string(), value.to_string());
            }
            assert_eq!(declares_json_body(&headers), expected, "{value:?}");
        }
    }

    /// MC1: empty components keep their positions and the verbatim query
    /// survives unless it would disclose an omitted value.
    #[test]
    fn query_keeps_empty_components_and_raw_query_hides_only_unsafe_values() {
        let (query, omissions) = project_query(Some("a=1&&b=&c"));
        assert_eq!(
            query,
            json!([["a", "1"], ["", null], ["b", ""], ["c", null]])
        );
        assert!(omissions.is_empty());
        assert!(!query_has_unsafe_value("a=1&&b=&c"));
        assert!(query_has_unsafe_value("alt=sse&key=AIzaSecret"));
        assert_eq!(project_query(Some("")).0, json!([]));
    }

    #[test]
    fn secret_query_values_become_null_with_an_omission() {
        let (query, omissions) = project_query(Some("beta=tools&api_key=sk-live-1"));
        assert_eq!(query, json!([["beta", "tools"], ["api_key", null]]));
        assert_eq!(
            omissions,
            vec![json!({"pointer": "/query/1/1", "reason": "unsafe-value"})]
        );
    }
}
