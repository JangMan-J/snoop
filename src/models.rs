use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub use crate::provider_matcher::{
    HeaderMatchConfig, HeaderMatchRule, PayloadAliases, ProviderDefinition, ProviderMatching,
    ProviderRegistry, SystemPromptConfig, ToolsConfig,
};

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default)]
pub struct KnownParams {
    pub model: Option<String>,
    pub max_tokens: Option<u64>,
    pub temperature: Option<f64>,
    #[serde(default)]
    pub system_prompt_len: usize,
    #[serde(default)]
    pub messages_count: usize,
    #[serde(default)]
    pub tools_count: usize,
    #[serde(default)]
    pub tools_list: Vec<String>,
    pub thinking: Option<serde_json::Value>,
    pub stream: Option<bool>,
}

/// Length + truncated SHA-256 of a piece of content. Equality-comparable
/// across captures without storing the content itself.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct ContentDigest {
    pub len: usize,
    pub sha256: String,
}

/// Reference to a request body stored in a sidecar file (content-addressed
/// by full sha256), so the capture jsonl stays shape-sized while the body
/// remains available for replay extraction. `CaptureArchive::open` resolves
/// a `body_ref` back into `raw_body_json` when the file exists.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct BodyRef {
    pub path: String,
    pub digest: ContentDigest,
}

/// Availability of a raw HTTP entity. Legacy records deserialize to
/// `Unknown`; absence never implies complete evidence.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceState {
    #[default]
    Unknown,
    Complete,
    Interrupted,
    CaptureDisabled,
    PersistenceFailed,
    NoEntity,
}

/// One redacted captured header occurrence. Request ingress values preserve the
/// bytes after `:` (including optional whitespace), duplicate order, and name
/// casing. Response evidence preserves reqwest HeaderMap iteration order and
/// duplicates, but its header names may already be normalized by reqwest.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct HeaderEvidence {
    pub name: String,
    pub value: String,
}

/// One observed transport-read arrival: the byte offset of a chunk relative to
/// request ingress, in microseconds. Monotonic by construction; the single
/// ingress wall-clock anchor lives in the record's `timestamp`.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct ChunkArrival {
    pub offset_us: u64,
    pub len: usize,
}

/// Framing metadata for a per-chunk arrival-timing sidecar. Self-describes the
/// observation granularity so consumers can distinguish "transport-read"
/// arrival times from SSE-event times without archaeology.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct TimingLog {
    pub granularity: String,
    pub version: u32,
    pub chunks: Vec<ChunkArrival>,
}

pub fn content_digest_of_str(s: &str) -> ContentDigest {
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    ContentDigest {
        len: s.len(),
        sha256: hex[..16].to_string(),
    }
}

pub fn content_digest_of_value(v: &serde_json::Value) -> ContentDigest {
    match v.as_str() {
        Some(s) => content_digest_of_str(s),
        // serde_json maps are BTreeMap-backed, so serialization order is
        // deterministic and digests are comparable across captures.
        None => content_digest_of_str(&serde_json::to_string(v).unwrap_or_default()),
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct BlockShape {
    pub block_type: String,
    pub digest: ContentDigest,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct MessageShape {
    pub role: String,
    pub blocks: Vec<BlockShape>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct ToolShape {
    pub name: String,
    pub schema_digest: Option<ContentDigest>,
}

/// Structural digest of a request body: the shape diff/parity analysis
/// needs, without any prompt or message content.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct BodyShape {
    pub top_level_keys: Vec<String>,
    pub system: Option<ContentDigest>,
    pub messages: Vec<MessageShape>,
    pub tools: Vec<ToolShape>,
    pub body_digest: ContentDigest,
}

pub use crate::shape_extractor::build_body_shape;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct RequestLogRecord {
    pub method: String,
    pub target_url: String,
    pub target_host: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    /// Encoding of the parsed request compatibility view. `identity` is set
    /// only after explicit content decoding succeeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded_body_encoding: Option<String>,
    /// Versioned derivation used for the parsed request compatibility view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded_body_derivation: Option<String>,
    /// Redacted, ordered header occurrences, including duplicates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_evidence: Vec<HeaderEvidence>,
    /// Exact client request target before proxy resolution, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_target: Option<String>,
    /// Actual upstream port after proxy resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_port: Option<u16>,
    /// Encoded path without its query.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw_path: String,
    /// Ordered query text without the leading question mark.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_query: Option<String>,
    pub harness: String,
    pub model: String,
    pub known_params: KnownParams,
    pub unknown_params: BTreeMap<String, serde_json::Value>,
    pub raw_body_json: Option<serde_json::Value>,
    /// Sidecar reference to the request body when captured in replay-grade
    /// mode. Present on freshly-captured records; resolved into
    /// `raw_body_json` by `CaptureArchive::open` on read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_ref: Option<BodyRef>,
    /// Exact request entity bytes, before parsing or redaction. Requires the
    /// explicit `http-raw` facet and is distinct from replay `body_ref`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_raw_body_ref: Option<BodyRef>,
    #[serde(default)]
    pub http_raw_evidence: EvidenceState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_shape: Option<BodyShape>,
    /// Structural carving of the request body (ADR 0009, capture layer 1).
    /// Absent on legacy (snoop.v1) records and non-parsed bodies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carving: Option<crate::carver::Carving>,
}

impl Default for RequestLogRecord {
    fn default() -> Self {
        RequestLogRecord {
            method: "GET".to_string(),
            target_url: String::new(),
            target_host: String::new(),
            path: "/".to_string(),
            headers: BTreeMap::new(),
            decoded_body_encoding: None,
            decoded_body_derivation: None,
            header_evidence: Vec::new(),
            client_target: None,
            target_port: None,
            raw_path: String::new(),
            raw_query: None,
            harness: "Unknown".to_string(),
            model: "Unknown".to_string(),
            known_params: KnownParams::default(),
            unknown_params: BTreeMap::new(),
            raw_body_json: None,
            body_ref: None,
            http_raw_body_ref: None,
            http_raw_evidence: EvidenceState::Unknown,
            body_shape: None,
            carving: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ResponseLogRecord {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    /// Redacted response header occurrences, including duplicates. Header-name
    /// casing follows reqwest's normalized HeaderMap boundary.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_evidence: Vec<HeaderEvidence>,
    /// Content-Encoding as received, when present. The raw sidecar contains
    /// this encoded entity rather than a decoder-produced body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    /// Encoding of the compatibility view (`raw_body_json` and `body_preview`).
    /// It is `identity` only after explicit content decoding succeeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded_body_encoding: Option<String>,
    /// Versioned derivation used for the decoded compatibility view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded_body_derivation: Option<String>,
    pub body_preview: String,
    pub bytes_len: usize,
    pub sse_events_count: usize,
    /// Event-type histogram of the SSE stream (e.g. "content_block_delta": 42).
    /// Empty for non-streamed responses.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sse_event_counts: BTreeMap<String, u64>,
    /// Sidecar reference to the raw response body (SSE or otherwise), captured
    /// byte-for-byte. Present when the transport body was persisted to a
    /// content-addressed sidecar during capture. `body_preview` remains a
    /// truncated, derived convenience view; this is the lossless artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_ref: Option<BodyRef>,
    /// Exact response entity bytes under the explicit `http-raw` facet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_raw_body_ref: Option<BodyRef>,
    #[serde(default)]
    pub http_raw_evidence: EvidenceState,
    /// Sidecar reference to the per-chunk arrival-timing log for the response
    /// body. Present alongside `body_ref` when timing fidelity is captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing_ref: Option<BodyRef>,
    /// Parsed JSON body of the response (present only for non-SSE JSON
    /// responses). The primary structural diff surface for response bodies;
    /// `body_ref` remains the lossless artifact (ADR 0009 — derived view,
    /// regenerable from bytes). Absent on legacy records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_body_json: Option<serde_json::Value>,
    /// Structural carving of the response body: carved JSON for JSON bodies,
    /// `Opaque` for SSE/non-JSON (ADR 0009). Absent on legacy records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carving: Option<crate::carver::Carving>,
    /// Terminal condition of a streamed response: the exact text of a text
    /// terminator, the `/type` of a JSON terminator, or null when the stream
    /// carried none (manifest R2.4). Independent of the transport outcome,
    /// which stays in `CaptureRecord::transport_flags`. Always serialized so
    /// "no terminator" is recorded rather than implied.
    #[serde(default)]
    pub stream_terminator: Option<crate::terminator::StreamTerminator>,
    /// Provider-reported model observations: body pointers, per-SSE-event
    /// pointers, and model-bearing response headers, each with its source and
    /// pointer (manifest `model` join key). Separate from the client-sent
    /// `RequestLogRecord.model`; disagreements are retained, never resolved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reported_models: Vec<crate::reported_model::ReportedModel>,
}

impl Default for ResponseLogRecord {
    fn default() -> Self {
        ResponseLogRecord {
            status: 200,
            headers: BTreeMap::new(),
            header_evidence: Vec::new(),
            content_encoding: None,
            decoded_body_encoding: None,
            decoded_body_derivation: None,
            body_preview: String::new(),
            bytes_len: 0,
            sse_events_count: 0,
            sse_event_counts: BTreeMap::new(),
            body_ref: None,
            http_raw_body_ref: None,
            http_raw_evidence: EvidenceState::Unknown,
            timing_ref: None,
            raw_body_json: None,
            carving: None,
            stream_terminator: None,
            reported_models: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ExtensionProvenance {
    pub name: String,
    pub version: Option<String>,
    pub source_hash: String,
    pub config_path: Option<String>,
    pub defaults_used: bool,
}

/// Distinguish "field absent" from "field present and null" (manifest R3.1:
/// discovery that did not run versus discovery that found nothing). Serde's
/// default would collapse both to `None`.
fn present_but_null<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct RunManifest {
    pub capture_schema: String, // "snoop.v2" (v1 + optional carvings)
    pub capture_id: String,
    pub run_id: String,
    pub started_at: String,
    pub harness_name: String,
    pub harness_version: Option<String>,
    pub executable_path: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub environment_snapshot: BTreeMap<String, String>,
    pub extensions: Vec<ExtensionProvenance>,
    /// Embedded provider-library versions, by package name (manifest R3.1).
    /// Absent when discovery did not run for this harness, null when it ran
    /// and found nothing, populated otherwise.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_but_null"
    )]
    pub libraries: Option<Option<BTreeMap<String, String>>>,
    pub redaction_policy: String, // "hash_secrets_v1"
    /// Version of snoop that produced this capture (`CARGO_PKG_VERSION`).
    /// Empty only when read back from a manifest written before this field
    /// existed; every manifest snoop writes now carries it (manifest R3.2).
    #[serde(default)]
    pub snoop_version: String,
    /// Local harness configuration that can select what the model is offered
    /// (binary digest, plugin and MCP lists, settings, workspace tree hash),
    /// collected per `HarnessSpec.config`. Absent when the harness declares none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_config: Option<serde_json::Value>,
    /// Capture spec of the daemon that pinned this manifest, as its health
    /// endpoint reported it. Absent when no daemon was asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_spec: Option<String>,
}

/// WebSocket session linkage, recorded rather than reconstructed.
///
/// The journal assigns every message its sequence, so the relay can state the
/// exact numbers a derived turn covers. Nothing here is recoverable by
/// matching payloads after the fact: repeated frames are common on a live
/// session, and equal bytes are not the same message.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct WsLink {
    /// Journal file holding this session's raw messages. Set on the handshake
    /// record, which is written before any message exists, so it names the
    /// file rather than digesting it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_path: Option<String>,
    /// Handshake `exchange_id` this derived turn belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Inclusive journal sequence range this turn covers, first to last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_range: Option<[u64; 2]>,
    /// Journal sequences of the server messages, in the order the derived
    /// body concatenated them. Positional, so event *i* of the turn is
    /// message `server_sequences[i]` and no payload comparison is needed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_sequences: Vec<u64>,
}

/// Stdio session linkage, recorded at capture time alongside the raw journal.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct StdioLink {
    /// Journal file holding this session's raw stdin/stdout/stderr frames.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_path: Option<String>,
    /// Session UUID linking exchanges and raw journal entries of one child run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// JSON-RPC `id` when this exchange was paired by JSON-RPC request/response id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_id: Option<serde_json::Value>,
    /// Request direction: `"client-to-server"` (`stdin` -> `stdout`) or
    /// `"server-to-client"` (`stdout` -> `stdin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    /// Raw journal sequence of the request frame, when journaled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sequence: Option<u64>,
    /// Raw journal sequences of the response/notification frames, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_sequences: Vec<u64>,
}

/// Self-description of the snoop process that wrote a record. Deliberately
/// narrow: version, capture schema and redaction policy are properties of the
/// recorder, discoverable without inspecting any client. Harness identity,
/// versions and library discovery live in [`RunManifest`], which only a
/// harness-launching command can fill honestly.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct RecorderInfo {
    /// Version of snoop that captured this record (`CARGO_PKG_VERSION` at
    /// capture time, never at export time).
    pub snoop_version: String,
    pub capture_schema: String,
    pub redaction_policy: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ExchangeRecord {
    pub capture_id: String,
    pub run_id: String,
    pub exchange_id: String,
    pub sequence_no: u64,
    pub timestamp: String,
    pub duration_ms: u64,
    pub transport_flags: Vec<String>,
    pub request: RequestLogRecord,
    pub response: ResponseLogRecord,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(tag = "type")]
pub enum SnoopLogEnvelope {
    Manifest(Box<RunManifest>),
    Exchange(Box<ExchangeRecord>),
    RunEnd {
        run_id: String,
        exit_code: i32,
        total_exchanges: u64,
        ended_at: String,
    },
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct CaptureRecord {
    /// Unique per-exchange identity (uuid v7), minted at ingress. Keys the
    /// per-exchange timing sidecar and correlates artifacts without parsing
    /// filenames. Legacy records deserialize to empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exchange_id: String,
    pub timestamp: String,
    pub duration_ms: u64,
    pub request: RequestLogRecord,
    pub response: ResponseLogRecord,
    #[serde(default)]
    pub provenance: Option<RunManifest>,
    /// What recorded this exchange, as opposed to who produced it. These are
    /// the only facts the daemon knows about itself with certainty, so they
    /// are stamped even when no harness was launched and no `RunManifest`
    /// exists (manifest R3.2). Never a claim about the client: a direct probe
    /// through the proxy carries a recorder and no harness identity. Absent on
    /// records written before this field existed, and a reader must leave the
    /// recorder version unknown in that case rather than assume its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorder: Option<RecorderInfo>,
    /// WebSocket linkage recorded at capture time: which journal holds this
    /// session's raw messages, and which journal sequences a derived turn was
    /// assembled from. Absent for non-WebSocket records and for sessions
    /// captured without raw journaling, where no linkage exists to state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws: Option<WsLink>,
    /// Stdio linkage recorded at capture time: which journal holds this
    /// session's raw frames, and which journal sequences assembled this
    /// derived exchange. Absent for non-stdio records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdio: Option<StdioLink>,
    /// Capture channel the daemon routed this exchange to (hook
    /// `X-Snoop-Channel` or control-API allocation). Out-of-band harness
    /// identity: `request.harness` is what the wire *presents as*; this is
    /// who the operator said was talking. Empty on legacy records.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub channel: String,
    /// Probe identity from the `X-Snoop-Probe-Id` request header: the id of the
    /// deliberate probe that produced this exchange, naming the exact wire body
    /// it sent (manifest R3.5). Null for harness traffic. Like
    /// `X-Snoop-Channel`, the header is snoop's own control input and is
    /// stripped before the request is forwarded upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_id: Option<String>,
    #[serde(default = "default_transport_flags")]
    pub transport_flags: Vec<String>,
    /// Contract v3 timing, duration and boundary evidence. Default (and thus
    /// omitted) on records written before the v3 recorder; exporters map that
    /// to `unknown` states rather than reconstructing it.
    #[serde(default, skip_serializing_if = "RecordEvidence::is_legacy")]
    pub evidence: RecordEvidence,
}

impl Default for CaptureRecord {
    fn default() -> Self {
        Self {
            exchange_id: String::new(),
            timestamp: String::new(),
            duration_ms: 0,
            request: RequestLogRecord::default(),
            response: ResponseLogRecord::default(),
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: String::new(),
            probe_id: None,
            transport_flags: default_transport_flags(),
            evidence: RecordEvidence::default(),
        }
    }
}

// -- Contract v3 recorder evidence ------------------------------------------
// Frozen contract: docs/behavior-evidence-v3.md.

/// Evidence the v3 recorder states explicitly for every exchange.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
pub struct RecordEvidence {
    /// Monotonic duration in microseconds, measured per `duration_basis`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_basis: Option<DurationBasis>,
    /// Response timing observation state. Independent of body evidence and
    /// of the transport outcome. `Unknown` only on legacy records.
    #[serde(default)]
    pub response_timing: EvidenceState,
    /// Whether zero-length transport reads are recorded in the timing log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_timing_empty_reads: Option<EmptyReads>,
    /// The four observation boundaries. None on legacy records and on
    /// derived records (WS turns) that inherit their handshake's boundaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundaries: Option<Boundaries>,
}

impl RecordEvidence {
    pub fn is_legacy(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DurationBasis {
    PipelineStartToRecord,
    WsHandshakeStartToRecord,
    WsTurnOpenToLastServerMessage,
    StdioRequestToResponse,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EmptyReads {
    Recorded,
    Dropped,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Boundaries {
    pub received_request: Boundary,
    pub forwarded_request: Boundary,
    pub upstream_response: Boundary,
    pub relayed_response: Boundary,
}

/// One observation boundary. `headers` is the redacted occurrence list in
/// artifact order (secret values already replaced by redaction markers,
/// non-UTF-8 values as `None`); `artifact` holds the raw values and is
/// persisted only under `http-raw`.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Boundary {
    pub state: BoundaryState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_point: Option<ObservationPoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version_source: Option<HttpVersionSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub order: HeaderOrder,
    pub name_case: NameCase,
    pub duplicates: Duplicates,
    /// `message/http-head` bytes for socket heads, otherwise the
    /// `snoop.header-occurrences.v1` JSON document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<BodyRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<BoundaryHeader>>,
    #[serde(default)]
    pub transformations: Vec<Transformation>,
    pub transformations_state: TransformationsState,
}

impl Boundary {
    /// A boundary that did not occur for this exchange.
    pub fn not_applicable() -> Self {
        Self {
            state: BoundaryState::NotApplicable,
            observation_point: None,
            http_version: None,
            http_version_source: None,
            status: None,
            order: HeaderOrder::Unavailable,
            name_case: NameCase::Unavailable,
            duplicates: Duplicates::Unavailable,
            artifact: None,
            headers: None,
            transformations: Vec::new(),
            transformations_state: TransformationsState::NotApplicable,
        }
    }
}

/// A redacted header occurrence: exact name as held at the observation point,
/// value redacted by policy, `None` when the value bytes are not UTF-8.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct BoundaryHeader {
    pub name: String,
    pub value: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Transformation {
    pub code: TransformationCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_name: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum BoundaryState {
    Observed,
    Reconstructed,
    Unavailable,
    NotApplicable,
    CaptureDisabled,
    PersistenceFailed,
    /// Export-side only: the capture line predates the v3 recorder. The
    /// recorder never writes it; bundle readers must accept it.
    Unknown,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ObservationPoint {
    ClientSocketHead,
    UpstreamSocketHead,
    SnoopToClientLibrary,
    ClientLibraryHeadermap,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum HttpVersionSource {
    RequestLine,
    StatusLine,
    NegotiatedResponse,
    WrittenBySnoop,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum HeaderOrder {
    WireOrder,
    LibraryMapOrder,
    OccurrenceListOrder,
    Unavailable,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum NameCase {
    WireCase,
    LibraryLowercased,
    Unavailable,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Duplicates {
    Preserved,
    Unavailable,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TransformationsState {
    Complete,
    Partial,
    NotApplicable,
}

/// Closed transformation codes. Named codes carry `header_name`; unnamed
/// codes (`body-dechunked`, `reason-phrase-replaced`, `http-version-changed`,
/// `status-synthesized`) never do.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TransformationCode {
    // forwarded-request
    RemovedProxyControl,
    RemovedHost,
    RemovedAcceptEncoding,
    RemovedContentLength,
    RemovedTransferEncoding,
    RemovedWsExtensions,
    BodyDechunked,
    LibraryAdded,
    NameLowercased,
    // relayed-response
    RemovedConnection,
    RemovedKeepAlive,
    NonUtf8ValueDropped,
    AddedConnectionClose,
    AddedTransferEncodingChunked,
    AddedContentLength,
    ReasonPhraseReplaced,
    HttpVersionChanged,
    StatusSynthesized,
}

impl TransformationCode {
    pub fn is_named(self) -> bool {
        !matches!(
            self,
            Self::BodyDechunked
                | Self::ReasonPhraseReplaced
                | Self::HttpVersionChanged
                | Self::StatusSynthesized
        )
    }
}

/// Serde default for `transport_flags` when absent from a deserialized record.
/// Fidelity: a reader must not fabricate a transport claim that is not present
/// in the artifact — an absent field means "no flags observed", not
/// "reframed-by-snoop". Captures written by snoop always include the flags
/// explicitly; only pre-flag legacy artifacts deserialize to empty here.
fn default_transport_flags() -> Vec<String> {
    Vec::new()
}

pub use crate::shape_extractor::{
    analyze_request_json_with_registry, extract_bool_by_pointers, extract_f64_by_pointers,
    extract_string_by_pointers, extract_u64_by_pointers, extract_value_by_pointers,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_provider_scaffolds_validity() {
        let registry = ProviderRegistry::embedded_default();
        assert_eq!(
            registry.providers.len(),
            ProviderRegistry::EMBEDDED_PROVIDER_FILES.len()
        );

        let ids: Vec<&str> = registry.providers.iter().map(|p| p.id.as_str()).collect();
        assert!(ids.contains(&"anthropic"));
        assert!(ids.contains(&"openai"));
        assert!(ids.contains(&"openai-codex"));
        assert!(ids.contains(&"google_gemini"));
        assert!(ids.contains(&"google_cloudcode"));
        assert!(ids.contains(&"ollama"));
        assert!(ids.contains(&"deepseek"));
        assert!(ids.contains(&"mistral"));
        assert!(ids.contains(&"openrouter"));

        for p in &registry.providers {
            assert!(!p.id.is_empty());
            assert!(!p.name.is_empty());
            assert!(!p.version.is_empty());
        }
    }

    #[test]
    fn test_shape_extractor_dynamic_providers() {
        let headers = BTreeMap::from([("user-agent".to_string(), "claude-cli/1.0".to_string())]);
        let body = serde_json::json!({
            "model": "claude-3-5-sonnet-20241022",
            "max_tokens": 4096,
            "temperature": 0.7,
            "system": "You are a helpful assistant.",
            "messages": [{"role": "user", "content": "Hello"}]
        });

        let extractor = crate::shape_extractor::ShapeExtractor::new();
        let result = extractor.extract(Some(&body), &headers, "", "");
        assert_eq!(result.harness, "claude-code");
        assert_eq!(
            result.known_params.model.as_deref(),
            Some("claude-3-5-sonnet-20241022")
        );
        assert_eq!(result.known_params.max_tokens, Some(4096));
        assert_eq!(result.known_params.system_prompt_len, 28);
        assert_eq!(result.known_params.messages_count, 1);
        assert!(result.unknown_params.is_empty());
    }

    #[test]
    fn test_provider_target_base_url() {
        let registry = ProviderRegistry::embedded_default();
        let base_url = |id: &str| {
            registry
                .providers
                .iter()
                .find(|p| p.id == id)
                .unwrap()
                .target_base_url()
        };
        assert_eq!(base_url("anthropic"), "https://api.anthropic.com");
        assert_eq!(base_url("openai"), "https://api.openai.com");
        assert_eq!(
            base_url("google_gemini"),
            "https://generativelanguage.googleapis.com"
        );
        assert_eq!(base_url("ollama"), "http://127.0.0.1:11434");
        assert_eq!(base_url("deepseek"), "https://api.deepseek.com");
        assert_eq!(base_url("mistral"), "https://api.mistral.ai");
        assert_eq!(base_url("openrouter"), "https://openrouter.ai");
    }
}
