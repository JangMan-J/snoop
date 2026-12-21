//! BundleArchive — reader for `snoop.contract.v3` export bundles.
//!
//! A bundle is a directory containing `export.ndjson` (one JSON object per
//! line, `kind`-tagged: `artifact`, `exchange`, `exchange_timing`,
//! `exchange_boundary`, `request_path`, `response_path`, `stream_event`,
//! `ws_message`, `model_catalog`) plus `bytes/<artifact_id>.{ndjson,txt}`
//! artifact sidecars.
//!
//! This module is a pure reader over that self-contained bundle. It never
//! reads outside the bundle directory, never fabricates evidence the bundle
//! does not state, and never resolves recorder-time sidecars (`body_ref`,
//! `http_raw_body_ref`, `timing_ref`): those are capture-directory concepts
//! that do not exist for an exported bundle. Every artifact is verified
//! (digest + length) before its bytes are exposed to a caller.
//!
//! See `docs/behavior-evidence-v3.md` and `docs/contract-export-v3.md`.
//! The reader reuses `crate::models::RecordEvidence` and its nested types
//! where their shape matches the export.

use crate::carver::{carve_bytes, carve_sse_bytes};
use crate::models::{
    Boundaries, Boundary, BoundaryHeader, BoundaryState, CaptureRecord, Duplicates, DurationBasis,
    EmptyReads, EvidenceState, HeaderOrder, HttpVersionSource, NameCase, RecordEvidence,
    RecorderInfo, RequestLogRecord, ResponseLogRecord, Transformation, TransformationCode,
    TransformationsState,
};
use crate::pipeline::body_preview_from_bytes;
use crate::reported_model::ReportedModel;
use crate::shape_extractor::ShapeExtractor;
use crate::terminator::stream_terminator;
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};

/// The only schema version this reader accepts. A bundle asserting
/// `snoop.contract.v2` (or anything else) is rejected outright, per the
/// frozen contract's decision 1: "The consumer's schema revision 3 strictly
/// rejects v2 rows."
pub const SCHEMA_VERSION: &str = "snoop.contract.v3";

// ---------------------------------------------------------------------------
// Row types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct ArtifactRow {
    pub artifact_id: String,
    pub path: String,
    pub bytes_len: u64,
    #[serde(default)]
    pub media_type: String,
}

/// `*_decoding` object on an `exchange` row: null when the raw entity has no
/// content encoding, or the encoding is identity.
#[derive(Debug, Clone, Deserialize)]
pub struct DecodingInfo {
    pub content_encoding: String,
    pub source_artifact_id: String,
    pub artifact_id: Option<String>,
    pub derivation_version: Option<String>,
    /// `decoded` or `undecodable`.
    pub state: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExchangeRow {
    pub exchange_id: String,
    pub observed_at: String,
    #[serde(default)]
    pub capture_artifact_id: Option<String>,
    #[serde(default)]
    pub capture_line: Option<u64>,
    pub target_host: String,
    #[serde(default)]
    pub target_port: Option<u16>,
    pub method: String,
    pub raw_path: String,
    #[serde(default)]
    pub raw_query: Option<String>,
    #[serde(default)]
    pub requested_model: Option<String>,
    #[serde(default)]
    pub reported_models: Vec<Value>,
    /// `http`, `sse`, `ws`, or `ws-turn`.
    pub transport: String,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub response_origin: Option<String>,
    #[serde(default)]
    pub request_artifact_id: Option<String>,
    #[serde(default)]
    pub response_artifact_id: Option<String>,
    /// Independent body evidence states, e.g. `complete`, `interrupted`,
    /// `capture-disabled`, `persistence-failed`, `no-entity`, `unknown`.
    pub request_evidence: String,
    pub response_evidence: String,
    #[serde(default)]
    pub request_decoding: Option<DecodingInfo>,
    #[serde(default)]
    pub response_decoding: Option<DecodingInfo>,
    /// `json`, `invalid-json`, `unsupported`, `undecodable`, `no-body`,
    /// `unavailable`, or (response only) `stream`.
    pub request_interpretation: String,
    pub response_interpretation: String,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub probe_id: Option<String>,
    /// `harness_name`, `harness_version`, `snoop_version`, `capture_schema`,
    /// `redaction_policy`, etc.
    #[serde(default)]
    pub provenance: Option<Value>,
    /// `pipeline-start-to-record`, `ws-handshake-start-to-record`,
    /// `ws-turn-open-to-last-server-message`, or `unknown`.
    pub duration_basis: String,
    #[serde(default)]
    pub duration_us: Option<u64>,
    #[serde(default)]
    pub duration_resolution: Option<String>,
    #[serde(default)]
    pub derivation_version: Option<String>,
    #[serde(default)]
    pub omissions: Vec<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TimingRow {
    pub exchange_id: String,
    /// `request` or `response`.
    pub side: String,
    /// `complete`, `interrupted`, `capture-disabled`, `persistence-failed`,
    /// `no-entity`, `not-recorded`, `not-applicable`, or `unknown`.
    pub state: String,
    #[serde(default)]
    pub timing_artifact_id: Option<String>,
    #[serde(default)]
    pub reads: Option<u64>,
    #[serde(default)]
    pub bytes_total: Option<u64>,
    #[serde(default)]
    pub last_read_offset_us: Option<u64>,
    /// `recorded` or `dropped`.
    #[serde(default)]
    pub empty_reads: Option<String>,
    #[serde(default)]
    pub entity_artifact_id: Option<String>,
    /// `identity` or `unavailable`, response/`sse` only.
    #[serde(default)]
    pub event_mapping: Option<String>,
    #[serde(default)]
    pub event_mapping_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TransformationRow {
    pub code: TransformationCode,
    #[serde(default)]
    pub header_name: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BoundaryRow {
    pub exchange_id: String,
    /// `received-request`, `forwarded-request`, `upstream-response`, or
    /// `relayed-response`.
    pub boundary: String,
    pub state: BoundaryState,
    #[serde(default)]
    pub observation_point: Option<crate::models::ObservationPoint>,
    #[serde(default)]
    pub http_version: Option<String>,
    #[serde(default)]
    pub http_version_source: Option<HttpVersionSource>,
    #[serde(default)]
    pub status: Option<u16>,
    pub order: HeaderOrder,
    pub name_case: NameCase,
    pub duplicates: Duplicates,
    #[serde(default)]
    pub head_artifact_id: Option<String>,
    #[serde(default)]
    pub header_count: Option<u64>,
    /// `[name, value]` pairs; either slot can be null (redacted or unsafe).
    #[serde(default)]
    pub headers: Option<Vec<(Option<String>, Option<String>)>>,
    #[serde(default)]
    pub transformations: Vec<TransformationRow>,
    pub transformations_state: TransformationsState,
    #[serde(default)]
    pub omissions: Vec<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StreamEventRow {
    pub exchange_id: String,
    pub event_index: u64,
    #[serde(default)]
    pub wire_event: Option<String>,
    #[serde(default)]
    pub data_type: Option<String>,
    /// `json`, `text`, `invalid-json`, or `no-data`.
    pub parse_state: String,
    pub framing_complete: bool,
    #[serde(default)]
    pub dispatched: Option<bool>,
    pub raw_artifact_id: String,
    pub byte_start: u64,
    pub byte_end: u64,
    #[serde(default)]
    pub derived_from_artifact_id: Option<String>,
    #[serde(default)]
    pub derivation_version: Option<String>,
    #[serde(default)]
    pub ws_sequence: Option<u64>,
    #[serde(default)]
    pub terminator: Option<bool>,
    #[serde(default)]
    pub arrival_read_index: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WsMessageRow {
    pub exchange_id: String,
    pub sequence: u64,
    /// `client` or `server`.
    pub direction: String,
    #[serde(default)]
    pub opcode: Option<u64>,
    #[serde(default)]
    pub timestamp: Option<String>,
    #[serde(default)]
    pub offset_us: Option<u64>,
    pub raw_artifact_id: String,
    /// `complete` or `truncated`.
    pub completeness: String,
    #[serde(default)]
    pub frame_tail_artifact_id: Option<String>,
    #[serde(default)]
    pub journal_schema: String,
}

// ---------------------------------------------------------------------------
// BundleArchive
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct BundleArchive {
    pub dir: PathBuf,
    artifacts: HashMap<String, ArtifactRow>,
    artifact_bytes: HashMap<String, Vec<u8>>,
    exchange_order: Vec<String>,
    exchanges: HashMap<String, ExchangeRow>,
    timings: HashMap<String, Vec<TimingRow>>,
    boundaries: HashMap<String, Vec<BoundaryRow>>,
    stream_events: HashMap<String, Vec<StreamEventRow>>,
    ws_messages: HashMap<String, Vec<WsMessageRow>>,
    request_paths: HashMap<String, Vec<Value>>,
    response_paths: HashMap<String, Vec<Value>>,
    model_catalog: HashMap<String, Vec<Value>>,
}

/// Side of an exchange a body source or timing row belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Request,
    Response,
}

/// The four body sources supported by the export. A bundle does not
/// carry a recorder view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodySource {
    /// No content encoding, or identity: the raw entity artifact as-is.
    Raw { artifact_id: String, bytes: Vec<u8> },
    /// Successful content decoding of the raw entity.
    Decoded {
        artifact_id: String,
        source_artifact_id: String,
        derivation_version: String,
        bytes: Vec<u8>,
    },
    /// The response of a journal-backed `ws-turn`: snoop's SSE rendering of
    /// the turn's server messages. Always labelled derived — never raw WS
    /// evidence — per the frozen contract's body-source rule.
    DerivedWsSse {
        artifact_id: String,
        derivation_version: String,
        bytes: Vec<u8>,
    },
    /// No authorized source exists, or content decoding failed.
    Unavailable {
        evidence_state: String,
        interpretation: String,
    },
}

impl BodySource {
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            BodySource::Raw { bytes, .. }
            | BodySource::Decoded { bytes, .. }
            | BodySource::DerivedWsSse { bytes, .. } => Some(bytes),
            BodySource::Unavailable { .. } => None,
        }
    }

    pub fn artifact_id(&self) -> Option<&str> {
        match self {
            BodySource::Raw { artifact_id, .. }
            | BodySource::Decoded { artifact_id, .. }
            | BodySource::DerivedWsSse { artifact_id, .. } => Some(artifact_id),
            BodySource::Unavailable { .. } => None,
        }
    }
}

/// A machine-readable evidence gap, derived only from states the bundle
/// itself exported — never inferred beyond what a row states.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Limitation {
    BodyUnavailable {
        side: String,
        state: String,
        interpretation: String,
    },
    TimingUnavailable {
        side: String,
        state: String,
    },
    BoundaryUnavailable {
        boundary: String,
        state: String,
    },
    BoundaryOrderUnavailable {
        boundary: String,
        order: String,
    },
    BoundaryNameCaseUnavailable {
        boundary: String,
        name_case: String,
    },
    /// One `{pointer, reason}` omission taken verbatim from an exported
    /// `omissions` array (exchange- or boundary-level).
    Omission {
        pointer: String,
        reason: String,
    },
    /// `forwarded-request` is `reconstructed`: a truthful intermediate, not
    /// the actually forwarded head (decision 3 in the frozen contract).
    ForwardedRequestReconstructed,
    /// `forwarded-request` is `unavailable` and the upstream negotiated
    /// HTTP/2, so no connector-tap head can exist.
    ForwardedRequestHttp2Unavailable,
}

impl BundleArchive {
    /// Open a bundle directory: parse `export.ndjson`, index every row by
    /// `kind`, and eagerly verify every listed artifact's digest and length
    /// before any bytes are exposed to a caller. Rejects unsafe artifact
    /// paths (absolute, `..`, symlink escape) and any row whose
    /// `schema_version` is not `snoop.contract.v3` — including v2 bundles.
    pub fn open<P: AsRef<Path>>(dir: P) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        let export_path = dir.join("export.ndjson");
        let content = std::fs::read_to_string(&export_path)
            .with_context(|| format!("reading {}", export_path.display()))?;

        let mut artifacts: HashMap<String, ArtifactRow> = HashMap::new();
        let mut exchange_order = Vec::new();
        let mut exchanges: HashMap<String, ExchangeRow> = HashMap::new();
        let mut timings: HashMap<String, Vec<TimingRow>> = HashMap::new();
        let mut boundaries: HashMap<String, Vec<BoundaryRow>> = HashMap::new();
        let mut stream_events: HashMap<String, Vec<StreamEventRow>> = HashMap::new();
        let mut ws_messages: HashMap<String, Vec<WsMessageRow>> = HashMap::new();
        let mut request_paths: HashMap<String, Vec<Value>> = HashMap::new();
        let mut response_paths: HashMap<String, Vec<Value>> = HashMap::new();
        let mut model_catalog: HashMap<String, Vec<Value>> = HashMap::new();

        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let row: Value = serde_json::from_str(trimmed)
                .with_context(|| format!("export.ndjson:{line_no}: invalid JSON"))?;
            let schema_version = row
                .get("schema_version")
                .and_then(Value::as_str)
                .unwrap_or("");
            if schema_version != SCHEMA_VERSION {
                bail!(
                    "export.ndjson:{line_no}: unsupported schema_version {schema_version:?} \
                     (bundle reader requires {SCHEMA_VERSION:?}; v2 and other bundles are rejected)"
                );
            }
            let kind = row
                .get("kind")
                .and_then(Value::as_str)
                .with_context(|| format!("export.ndjson:{line_no}: missing kind"))?
                .to_string();

            match kind.as_str() {
                "artifact" => {
                    let art: ArtifactRow = serde_json::from_value(row).with_context(|| {
                        format!("export.ndjson:{line_no}: invalid artifact record")
                    })?;
                    artifacts.insert(art.artifact_id.clone(), art);
                }
                "exchange" => {
                    let ex: ExchangeRow = serde_json::from_value(row).with_context(|| {
                        format!("export.ndjson:{line_no}: invalid exchange record")
                    })?;
                    ensure!(
                        !ex.exchange_id.is_empty(),
                        "export.ndjson:{line_no}: exchange row has empty exchange_id"
                    );
                    exchange_order.push(ex.exchange_id.clone());
                    exchanges.insert(ex.exchange_id.clone(), ex);
                }
                "exchange_timing" => {
                    let t: TimingRow = serde_json::from_value(row).with_context(|| {
                        format!("export.ndjson:{line_no}: invalid exchange_timing record")
                    })?;
                    timings.entry(t.exchange_id.clone()).or_default().push(t);
                }
                "exchange_boundary" => {
                    let b: BoundaryRow = serde_json::from_value(row).with_context(|| {
                        format!("export.ndjson:{line_no}: invalid exchange_boundary record")
                    })?;
                    boundaries.entry(b.exchange_id.clone()).or_default().push(b);
                }
                "stream_event" => {
                    let s: StreamEventRow = serde_json::from_value(row).with_context(|| {
                        format!("export.ndjson:{line_no}: invalid stream_event record")
                    })?;
                    stream_events
                        .entry(s.exchange_id.clone())
                        .or_default()
                        .push(s);
                }
                "ws_message" => {
                    let w: WsMessageRow = serde_json::from_value(row).with_context(|| {
                        format!("export.ndjson:{line_no}: invalid ws_message record")
                    })?;
                    ws_messages
                        .entry(w.exchange_id.clone())
                        .or_default()
                        .push(w);
                }
                "request_path" => {
                    let id = exchange_id_of(&row, line_no)?;
                    request_paths.entry(id).or_default().push(row);
                }
                "response_path" => {
                    let id = exchange_id_of(&row, line_no)?;
                    response_paths.entry(id).or_default().push(row);
                }
                "model_catalog" => {
                    let id = exchange_id_of(&row, line_no)?;
                    model_catalog.entry(id).or_default().push(row);
                }
                other => bail!("export.ndjson:{line_no}: unknown record kind {other:?}"),
            }
        }

        // Verify every listed artifact's path safety, digest, and length
        // before any bytes are exposed through this archive.
        let mut artifact_bytes = HashMap::with_capacity(artifacts.len());
        for (id, art) in &artifacts {
            let bytes = verify_and_read_artifact(&dir, art)
                .with_context(|| format!("artifact {id} (path {:?})", art.path))?;
            artifact_bytes.insert(id.clone(), bytes);
        }

        Ok(BundleArchive {
            dir,
            artifacts,
            artifact_bytes,
            exchange_order,
            exchanges,
            timings,
            boundaries,
            stream_events,
            ws_messages,
            request_paths,
            response_paths,
            model_catalog,
        })
    }

    pub fn exchange_ids(&self) -> &[String] {
        &self.exchange_order
    }

    pub fn exchange(&self, exchange_id: &str) -> Option<&ExchangeRow> {
        self.exchanges.get(exchange_id)
    }

    pub fn artifact_meta(&self, artifact_id: &str) -> Option<&ArtifactRow> {
        self.artifacts.get(artifact_id)
    }

    /// Verified bytes of one artifact. `None` only when no `artifact` row
    /// named this id — every id that does resolve here has already passed
    /// digest and length verification in [`BundleArchive::open`].
    pub fn artifact_bytes(&self, artifact_id: &str) -> Option<&[u8]> {
        self.artifact_bytes.get(artifact_id).map(Vec::as_slice)
    }

    pub fn timings(&self, exchange_id: &str) -> &[TimingRow] {
        self.timings
            .get(exchange_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn boundaries(&self, exchange_id: &str) -> &[BoundaryRow] {
        self.boundaries
            .get(exchange_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// One named boundary row (`received-request`, `forwarded-request`,
    /// `upstream-response`, `relayed-response`) for an exchange.
    pub fn boundary(&self, exchange_id: &str, name: &str) -> Result<&BoundaryRow> {
        self.boundaries(exchange_id)
            .iter()
            .find(|b| b.boundary == name)
            .with_context(|| format!("exchange {exchange_id}: missing boundary row {name:?}"))
    }

    pub fn stream_events(&self, exchange_id: &str) -> &[StreamEventRow] {
        self.stream_events
            .get(exchange_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn ws_messages(&self, exchange_id: &str) -> &[WsMessageRow] {
        self.ws_messages
            .get(exchange_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn request_paths(&self, exchange_id: &str) -> &[Value] {
        self.request_paths
            .get(exchange_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn response_paths(&self, exchange_id: &str) -> &[Value] {
        self.response_paths
            .get(exchange_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn model_catalog(&self, exchange_id: &str) -> &[Value] {
        self.model_catalog
            .get(exchange_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Resolve the selected body view for one side of one exchange, per the
    /// frozen contract's body-source rules. Never reads or synthesizes
    /// anything the exchange row does not itself name.
    pub fn body_source(&self, exchange_id: &str, side: Side) -> Result<BodySource> {
        let ex = self
            .exchange(exchange_id)
            .with_context(|| format!("unknown exchange {exchange_id}"))?;

        let (evidence, interpretation, artifact_id, decoding) = match side {
            Side::Request => (
                &ex.request_evidence,
                &ex.request_interpretation,
                &ex.request_artifact_id,
                &ex.request_decoding,
            ),
            Side::Response => (
                &ex.response_evidence,
                &ex.response_interpretation,
                &ex.response_artifact_id,
                &ex.response_decoding,
            ),
        };

        // The response of a journal-backed ws-turn is always snoop's derived
        // SSE rendering of the turn's server messages — never raw WS
        // evidence, and never subject to the decoding branch below.
        if side == Side::Response && ex.transport == "ws-turn" {
            let Some(id) = artifact_id.clone() else {
                return Ok(BodySource::Unavailable {
                    evidence_state: evidence.clone(),
                    interpretation: interpretation.clone(),
                });
            };
            let derivation_version = ex.derivation_version.clone().unwrap_or_default();
            let bytes = self
                .artifact_bytes(&id)
                .ok_or_else(|| {
                    anyhow!(
                        "response_artifact_id {id} not found in bundle for exchange {exchange_id}"
                    )
                })?
                .to_vec();
            return Ok(BodySource::DerivedWsSse {
                artifact_id: id,
                derivation_version,
                bytes,
            });
        }

        let Some(id) = artifact_id.clone() else {
            return Ok(BodySource::Unavailable {
                evidence_state: evidence.clone(),
                interpretation: interpretation.clone(),
            });
        };

        match decoding {
            None => {
                let bytes = self
                    .artifact_bytes(&id)
                    .ok_or_else(|| {
                        anyhow!("artifact {id} not found in bundle for exchange {exchange_id}")
                    })?
                    .to_vec();
                Ok(BodySource::Raw {
                    artifact_id: id,
                    bytes,
                })
            }
            Some(d) if d.state == "decoded" => {
                let decoded_id = d.artifact_id.clone().ok_or_else(|| {
                    anyhow!(
                        "exchange {exchange_id}: decoding state 'decoded' but artifact_id is null"
                    )
                })?;
                let derivation_version = d.derivation_version.clone().ok_or_else(|| {
                    anyhow!("exchange {exchange_id}: decoding state 'decoded' but derivation_version is null")
                })?;
                let bytes = self
                    .artifact_bytes(&decoded_id)
                    .ok_or_else(|| anyhow!("decoded artifact {decoded_id} not found in bundle for exchange {exchange_id}"))?
                    .to_vec();
                Ok(BodySource::Decoded {
                    artifact_id: decoded_id,
                    source_artifact_id: d.source_artifact_id.clone(),
                    derivation_version,
                    bytes,
                })
            }
            // `undecodable`: raw source bytes exist but there is no selected
            // view. The contract defines no case where the reader falls back
            // to the raw entity here — doing so would silently present
            // encoded bytes as if they were the decoded view.
            Some(_) => Ok(BodySource::Unavailable {
                evidence_state: evidence.clone(),
                interpretation: interpretation.clone(),
            }),
        }
    }

    /// Machine-readable evidence gaps for one exchange: body unavailability,
    /// timing unavailability, boundary state/order/name_case gaps, every
    /// `{pointer, reason}` omission the bundle recorded, and the two named
    /// `forwarded-request` limitations from decision 3.
    pub fn limitations(&self, exchange_id: &str) -> Result<Vec<Limitation>> {
        let ex = self
            .exchange(exchange_id)
            .with_context(|| format!("unknown exchange {exchange_id}"))?;
        let mut out = Vec::new();

        if let BodySource::Unavailable {
            evidence_state,
            interpretation,
        } = self.body_source(exchange_id, Side::Request)?
        {
            out.push(Limitation::BodyUnavailable {
                side: "request".to_string(),
                state: evidence_state,
                interpretation,
            });
        }
        if let BodySource::Unavailable {
            evidence_state,
            interpretation,
        } = self.body_source(exchange_id, Side::Response)?
        {
            out.push(Limitation::BodyUnavailable {
                side: "response".to_string(),
                state: evidence_state,
                interpretation,
            });
        }

        for t in self.timings(exchange_id) {
            if matches!(
                t.state.as_str(),
                "not-recorded"
                    | "capture-disabled"
                    | "persistence-failed"
                    | "no-entity"
                    | "unknown"
                    | "interrupted"
            ) {
                out.push(Limitation::TimingUnavailable {
                    side: t.side.clone(),
                    state: t.state.clone(),
                });
            }
        }

        let upstream_http_version = self
            .boundary(exchange_id, "upstream-response")
            .ok()
            .and_then(|b| b.http_version.clone());

        for b in self.boundaries(exchange_id) {
            match b.state {
                BoundaryState::Observed | BoundaryState::NotApplicable => {}
                BoundaryState::Reconstructed if b.boundary == "forwarded-request" => {
                    out.push(Limitation::ForwardedRequestReconstructed);
                }
                BoundaryState::Unavailable
                    if b.boundary == "forwarded-request"
                        && upstream_http_version.as_deref() == Some("HTTP/2") =>
                {
                    out.push(Limitation::ForwardedRequestHttp2Unavailable);
                }
                _ => {
                    out.push(Limitation::BoundaryUnavailable {
                        boundary: b.boundary.clone(),
                        state: format!("{:?}", b.state),
                    });
                }
            }
            // Only a limitation when headers were captured but order/case
            // fidelity is still degraded (e.g. `reconstructed`); when
            // `headers` is null the boundary is already flagged above.
            if b.headers.is_some() {
                if b.order == HeaderOrder::Unavailable {
                    out.push(Limitation::BoundaryOrderUnavailable {
                        boundary: b.boundary.clone(),
                        order: "unavailable".to_string(),
                    });
                }
                if b.name_case == NameCase::Unavailable {
                    out.push(Limitation::BoundaryNameCaseUnavailable {
                        boundary: b.boundary.clone(),
                        name_case: "unavailable".to_string(),
                    });
                }
            }
            for om in &b.omissions {
                push_omission(&mut out, om);
            }
        }

        for om in &ex.omissions {
            push_omission(&mut out, om);
        }

        Ok(out)
    }
}

fn push_omission(out: &mut Vec<Limitation>, om: &Value) {
    if let (Some(pointer), Some(reason)) = (
        om.get("pointer").and_then(Value::as_str),
        om.get("reason").and_then(Value::as_str),
    ) {
        out.push(Limitation::Omission {
            pointer: pointer.to_string(),
            reason: reason.to_string(),
        });
    }
}

fn exchange_id_of(row: &Value, line_no: usize) -> Result<String> {
    row.get("exchange_id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .with_context(|| format!("export.ndjson:{line_no}: missing exchange_id"))
}

/// Resolve `art.path` strictly under `dir`, verify its digest and length,
/// and return its bytes. Rejects absolute paths, `..` traversal, and
/// symlink escapes (via canonicalization + prefix check); rejects missing
/// or corrupt files.
fn verify_and_read_artifact(dir: &Path, art: &ArtifactRow) -> Result<Vec<u8>> {
    ensure!(!art.path.is_empty(), "empty artifact path");
    let rel = Path::new(&art.path);
    ensure!(
        rel.components().all(|c| matches!(c, Component::Normal(_))),
        "artifact path is not a plain relative path (absolute or traversal): {:?}",
        art.path
    );

    let dir_canon = dir
        .canonicalize()
        .with_context(|| format!("canonicalize bundle directory {}", dir.display()))?;
    let joined = dir.join(rel);
    let resolved = joined
        .canonicalize()
        .with_context(|| format!("artifact file missing: {}", joined.display()))?;
    ensure!(
        resolved.starts_with(&dir_canon),
        "artifact path escapes bundle directory: {:?}",
        art.path
    );

    let bytes = std::fs::read(&resolved)
        .with_context(|| format!("reading artifact bytes: {}", resolved.display()))?;
    ensure!(
        bytes.len() as u64 == art.bytes_len,
        "artifact {} length mismatch: expected {} got {}",
        art.artifact_id,
        art.bytes_len,
        bytes.len()
    );
    let digest = format!("{:x}", Sha256::digest(&bytes));
    ensure!(
        digest == art.artifact_id,
        "artifact digest mismatch: id {} computed {}",
        art.artifact_id,
        digest
    );
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Bridge: CaptureArchive::from_bundle
// ---------------------------------------------------------------------------

fn map_evidence_state(state: &str) -> EvidenceState {
    match state {
        "complete" => EvidenceState::Complete,
        "interrupted" => EvidenceState::Interrupted,
        "capture-disabled" => EvidenceState::CaptureDisabled,
        "persistence-failed" => EvidenceState::PersistenceFailed,
        "no-entity" => EvidenceState::NoEntity,
        // `not-recorded`, `not-applicable`, and legacy `unknown` all
        // collapse to `Unknown`: the pre-v3 `EvidenceState` enum has no
        // variant for "does not apply to this side", and `Unknown` is the
        // least-claiming value already defined for that vocabulary gap.
        _ => EvidenceState::Unknown,
    }
}

fn map_duration_basis(basis: &str) -> Option<DurationBasis> {
    match basis {
        "pipeline-start-to-record" => Some(DurationBasis::PipelineStartToRecord),
        "ws-handshake-start-to-record" => Some(DurationBasis::WsHandshakeStartToRecord),
        "ws-turn-open-to-last-server-message" => Some(DurationBasis::WsTurnOpenToLastServerMessage),
        "stdio-request-to-response" => Some(DurationBasis::StdioRequestToResponse),
        // "unknown" has no matching variant; `None` is the recorder type's
        // own spelling of "not stated" and is the conservative choice.
        _ => None,
    }
}

fn map_empty_reads(s: &str) -> Option<EmptyReads> {
    match s {
        "recorded" => Some(EmptyReads::Recorded),
        "dropped" => Some(EmptyReads::Dropped),
        _ => None,
    }
}

/// Redacted header occurrences with both name and value present, in
/// artifact order, including duplicates. Entries with a null name or value
/// (redacted or unsafe) are dropped here; the omission survives separately
/// through [`BundleArchive::limitations`].
fn boundary_header_pairs(row: &BoundaryRow) -> Vec<(String, String)> {
    row.headers
        .as_ref()
        .map(|pairs| {
            pairs
                .iter()
                .filter_map(|(name, value)| match (name, value) {
                    (Some(n), Some(v)) => Some((n.clone(), v.clone())),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn boundary_headers_map(row: &BoundaryRow) -> BTreeMap<String, String> {
    boundary_header_pairs(row).into_iter().collect()
}

fn build_boundary(row: &BoundaryRow) -> Boundary {
    Boundary {
        state: row.state,
        observation_point: row.observation_point,
        http_version: row.http_version.clone(),
        http_version_source: row.http_version_source,
        status: row.status,
        order: row.order,
        name_case: row.name_case,
        duplicates: row.duplicates,
        // A bundle's artifact identity (content-addressed, verified against
        // this directory) does not fit `BodyRef`'s recorder-sidecar shape
        // (a locally resolvable on-disk path outside any archive). Rather
        // than fabricate a path that would not resolve the way a capture's
        // `body_ref` does, this is left `None`; the artifact remains
        // reachable through `BoundaryRow::head_artifact_id` and
        // `BundleArchive::artifact_bytes`.
        artifact: None,
        headers: row.headers.as_ref().map(|pairs| {
            pairs
                .iter()
                .filter_map(|(name, value)| {
                    name.clone().map(|name| BoundaryHeader {
                        name,
                        value: value.clone(),
                    })
                })
                .collect()
        }),
        transformations: row
            .transformations
            .iter()
            .map(|t| Transformation {
                code: t.code,
                header_name: t.header_name.clone(),
            })
            .collect(),
        transformations_state: row.transformations_state,
    }
}

fn build_boundaries(bundle: &BundleArchive, exchange_id: &str) -> Result<Boundaries> {
    Ok(Boundaries {
        received_request: build_boundary(bundle.boundary(exchange_id, "received-request")?),
        forwarded_request: build_boundary(bundle.boundary(exchange_id, "forwarded-request")?),
        upstream_response: build_boundary(bundle.boundary(exchange_id, "upstream-response")?),
        relayed_response: build_boundary(bundle.boundary(exchange_id, "relayed-response")?),
    })
}

/// Build one `CaptureRecord` (plus its evidence gaps) for an exchange,
/// filling only what the bundle's authorized sources provide. `body_ref`,
/// `http_raw_body_ref`, and `timing_ref` are always `None`: those name
/// recorder-time local sidecars, which a bundle never has and which this
/// function never calls `resolve_body_ref`-style logic to invent.
pub fn build_capture_record(
    bundle: &BundleArchive,
    exchange_id: &str,
) -> Result<(CaptureRecord, Vec<Limitation>)> {
    let ex = bundle
        .exchange(exchange_id)
        .with_context(|| format!("unknown exchange {exchange_id}"))?
        .clone();
    let limitations = bundle.limitations(exchange_id)?;

    let received_request = bundle.boundary(exchange_id, "received-request")?;
    let upstream_response = bundle.boundary(exchange_id, "upstream-response")?;
    let request_headers = boundary_headers_map(received_request);
    let response_headers = boundary_headers_map(upstream_response);

    let request_body = bundle.body_source(exchange_id, Side::Request)?;
    let response_body = bundle.body_source(exchange_id, Side::Response)?;

    // ---- request -----------------------------------------------------
    let request_bytes = request_body.bytes();
    let request_raw_body_json = if ex.request_interpretation == "json" {
        request_bytes.and_then(|b| serde_json::from_slice::<Value>(b).ok())
    } else {
        None
    };
    let request_carving = request_bytes.map(carve_bytes);
    let request_decoded = matches!(request_body, BodySource::Decoded { .. });

    let extraction = ShapeExtractor::new().extract(
        request_raw_body_json.as_ref(),
        &request_headers,
        &ex.target_host,
        &ex.raw_path,
    );

    // The bundle records host and port but no scheme: build a
    // scheme-relative URL rather than invent `https://` or drop the port.
    let target_url = format!(
        "//{}{}{}{}",
        ex.target_host,
        ex.target_port.map(|p| format!(":{p}")).unwrap_or_default(),
        ex.raw_path,
        ex.raw_query
            .as_ref()
            .map(|q| format!("?{q}"))
            .unwrap_or_default(),
    );

    let request = RequestLogRecord {
        method: ex.method.clone(),
        target_url,
        target_host: ex.target_host.clone(),
        path: ex.raw_path.clone(),
        headers: request_headers,
        decoded_body_encoding: request_decoded.then(|| "identity".to_string()),
        decoded_body_derivation: match &request_body {
            BodySource::Decoded {
                derivation_version, ..
            } => Some(derivation_version.clone()),
            _ => None,
        },
        header_evidence: boundary_header_pairs(received_request)
            .into_iter()
            .map(|(name, value)| crate::models::HeaderEvidence { name, value })
            .collect(),
        client_target: None,
        target_port: ex.target_port,
        raw_path: ex.raw_path.clone(),
        raw_query: ex.raw_query.clone(),
        harness: extraction.harness,
        model: ex
            .requested_model
            .clone()
            .unwrap_or_else(|| "Unknown".to_string()),
        known_params: extraction.known_params,
        unknown_params: extraction.unknown_params,
        raw_body_json: request_raw_body_json,
        body_ref: None,
        http_raw_body_ref: None,
        http_raw_evidence: map_evidence_state(&ex.request_evidence),
        body_shape: extraction.body_shape,
        carving: request_carving,
    };

    // ---- response ------------------------------------------------------
    let response_bytes = response_body.bytes();
    let response_raw_body_json = if ex.response_interpretation == "json" {
        response_bytes.and_then(|b| serde_json::from_slice::<Value>(b).ok())
    } else {
        None
    };
    let is_stream = ex.response_interpretation == "stream";
    let response_carving = response_bytes.map(|b| {
        if is_stream {
            carve_sse_bytes(b)
        } else {
            carve_bytes(b)
        }
    });
    let stream_terminator_value = response_carving.as_ref().and_then(stream_terminator);

    let reported_models: Vec<ReportedModel> =
        serde_json::from_value(Value::Array(ex.reported_models.clone())).unwrap_or_default();

    let sse_rows = bundle.stream_events(exchange_id);
    let mut sse_event_counts: BTreeMap<String, u64> = BTreeMap::new();
    for row in sse_rows {
        if let Some(name) = row.data_type.clone().or_else(|| row.wire_event.clone()) {
            *sse_event_counts.entry(name).or_insert(0) += 1;
        }
    }

    let response = ResponseLogRecord {
        status: ex.status.unwrap_or(0),
        headers: response_headers,
        header_evidence: boundary_header_pairs(upstream_response)
            .into_iter()
            .map(|(name, value)| crate::models::HeaderEvidence { name, value })
            .collect(),
        content_encoding: ex
            .response_decoding
            .as_ref()
            .map(|d| d.content_encoding.clone()),
        decoded_body_encoding: matches!(&response_body, BodySource::Decoded { .. })
            .then(|| "identity".to_string()),
        decoded_body_derivation: match &response_body {
            BodySource::Decoded {
                derivation_version, ..
            } => Some(derivation_version.clone()),
            BodySource::DerivedWsSse {
                derivation_version, ..
            } => Some(derivation_version.clone()),
            _ => None,
        },
        body_preview: response_bytes
            .map(body_preview_from_bytes)
            .unwrap_or_default(),
        bytes_len: response_bytes.map(<[u8]>::len).unwrap_or(0),
        sse_events_count: sse_rows.len(),
        sse_event_counts,
        body_ref: None,
        http_raw_body_ref: None,
        http_raw_evidence: map_evidence_state(&ex.response_evidence),
        timing_ref: None,
        raw_body_json: response_raw_body_json,
        carving: response_carving,
        stream_terminator: stream_terminator_value,
        reported_models,
    };

    // ---- evidence --------------------------------------------------------
    let response_timing = bundle
        .timings(exchange_id)
        .iter()
        .find(|t| t.side == "response");
    let evidence = RecordEvidence {
        duration_us: ex.duration_us,
        duration_basis: map_duration_basis(&ex.duration_basis),
        response_timing: response_timing
            .map(|t| map_evidence_state(&t.state))
            .unwrap_or_default(),
        response_timing_empty_reads: response_timing
            .and_then(|t| t.empty_reads.as_deref())
            .and_then(map_empty_reads),
        boundaries: Some(build_boundaries(bundle, exchange_id)?),
    };

    let recorder = ex.provenance.as_ref().and_then(|p| {
        let snoop_version = p.get("snoop_version")?.as_str()?.to_string();
        let capture_schema = p.get("capture_schema")?.as_str()?.to_string();
        let redaction_policy = p.get("redaction_policy")?.as_str()?.to_string();
        Some(RecorderInfo {
            snoop_version,
            capture_schema,
            redaction_policy,
        })
    });

    let record = CaptureRecord {
        exchange_id: ex.exchange_id.clone(),
        timestamp: ex.observed_at.clone(),
        duration_ms: ex.duration_us.map(|us| us / 1000).unwrap_or(0),
        request,
        response,
        // `RunManifest` requires run-launch fields (`run_id`, `args`,
        // `cwd`, ...) a bundle's per-exchange `provenance` object does not
        // carry. Fabricating them would misrepresent a bundle read as a
        // harness-launch record, so this stays `None`; the exported
        // provenance is not lost — see `recorder` above and the raw
        // `ExchangeRow::provenance` value.
        provenance: None,
        recorder,
        // `WsLink::journal_path` names a recorder-time local file; the
        // bundle's equivalent is `ws_journal_artifact_id`, reachable
        // through the raw exchange row and `BundleArchive::artifact_bytes`.
        ws: None,
        stdio: None,
        channel: ex.channel.clone().unwrap_or_default(),
        probe_id: ex.probe_id.clone(),
        // `transport_flags` is a recorder-time label set with no exported
        // v3 equivalent; `ExchangeRow::transport` carries the authorized
        // transport classification instead.
        transport_flags: Vec::new(),
        evidence,
    };

    Ok((record, limitations))
}

/// Build a [`crate::store::CaptureArchive`] from a bundle directory. Every
/// exchange that fails to bridge (a malformed or self-contradictory row) is
/// skipped and recorded in the report rather than aborting the whole
/// archive, matching `CaptureArchive::open`'s per-line tolerance.
pub fn build_capture_archive(dir: &Path) -> Result<crate::store::CaptureArchive> {
    let bundle = BundleArchive::open(dir)?;
    let mut records = Vec::with_capacity(bundle.exchange_ids().len());
    let mut skipped_reasons = Vec::new();

    for exchange_id in bundle.exchange_ids() {
        match build_capture_record(&bundle, exchange_id) {
            Ok((record, _limitations)) => records.push(record),
            Err(err) => skipped_reasons.push(format!("exchange {exchange_id}: {err:#}")),
        }
    }

    let total = bundle.exchange_ids().len();
    let parsed_count = records.len();
    let skipped_count = skipped_reasons.len();

    Ok(crate::store::CaptureArchive {
        path: dir.to_string_lossy().to_string(),
        records,
        report: crate::store::ArchiveReadReport {
            total_lines: total,
            parsed_count,
            skipped_count,
            skipped_reasons,
        },
    })
}

/// True when `path` looks like a `snoop.contract.v3` bundle directory:
/// `export.ndjson` and a `bytes/` sidecar directory both present.
pub fn looks_like_bundle(path: &Path) -> bool {
    path.is_dir() && path.join("export.ndjson").is_file() && path.join("bytes").is_dir()
}
