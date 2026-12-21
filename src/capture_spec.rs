//! Capture-target specification: which facets of an exchange get recorded.
//!
//! The normal operating profile (`full`, the default) preserves exact
//! behavior evidence: every shape facet, the secret-redacted body view, and
//! the unredacted raw HTTP entities and WebSocket journal. `CaptureSpec` makes
//! the recorded facets explicit and composable. Reduced profiles (`redacted`,
//! `shape`, `minimal`) stay available as explicit choices, and
//! [`CaptureSpec::evidence_limits`] names what each one does not preserve.

use std::fmt;
use std::str::FromStr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::{CaptureRecord, build_body_shape};
use crate::redact::{
    is_secret_key, is_secret_value, redact_carving, redact_json_value, redact_string_secrets,
};

/// Directory where replay-grade request bodies are written as sidecar files,
/// content-addressed by full sha256. Kept out of the capture jsonl so the
/// shape log stays compact while the body remains available for replay
/// prompt extraction.
pub use crate::capture_sink::BODY_SIDECAR_DIR;

/// Environment variable consulted when no `--capture` CLI flag is given.
pub const CAPTURE_TARGETS_ENV: &str = "SNOOP_TARGETS";

const ALL_TARGETS: &[&str] = &[
    "transport",
    "harness",
    "headers",
    "params",
    "bodyshape",
    "unknowns",
    "stream",
    "body",
    "http-raw",
    "ws-raw",
    "stdio-raw",
];

/// Which facets of an exchange are written to capture records.
///
/// - `transport`: method, URL, host, path, status, timing, transport flags
/// - `harness`: harness classification + model id
/// - `headers`: request/response header sets (always secret-redacted)
/// - `params`: extracted known parameters (model, max_tokens, temperature, …)
/// - `bodyshape`: structural digest of the request body (key set, per-message
///   roles and block types with len+sha256 digests, tool schema digests)
/// - `unknowns`: unrecognized top-level keys. Without `body`, each
///   value (including an entire RPC argument object) becomes a digest.
/// - `stream`: response byte count and SSE event-type histogram; the body
///   preview is digested unless `body` is also on
/// - `body`: verbatim request body (secret-redacted) and response preview —
///   required for `snoop replay`, off in the shape preset
/// - `http-raw`: exact, unredacted HTTP request and response entity sidecars.
///   On in `full` (the default); never implied by `body`.
/// - `ws-raw`: exact, unredacted WebSocket message payloads plus a session
///   journal. On in `full` (the default); never implied by `body`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSpec {
    pub transport: bool,
    pub harness: bool,
    pub headers: bool,
    pub params: bool,
    pub bodyshape: bool,
    pub unknowns: bool,
    pub stream: bool,
    pub body: bool,
    /// Redact secrets from response bodies, carvings and previews. On for
    /// `redacted`; `full` records them as captured and keeps exact entities.
    /// A merged spec that retains `http_raw` entities does not redact bodies.
    #[serde(default)]
    pub redact_bodies: bool,
    /// Exact, unredacted HTTP entity sidecars. Enabled by `full`.
    #[serde(default)]
    pub http_raw: bool,
    /// Exact, unredacted WebSocket message sidecars and session journal.
    /// Enabled by `full`.
    #[serde(default)]
    pub ws_raw: bool,
    /// Exact, unredacted stdio frame sidecars and session journal.
    /// Enabled by `full`.
    #[serde(default)]
    pub stdio_raw: bool,
}

impl CaptureSpec {
    /// Structural digests and parameters, without the verbatim body.
    pub fn shape() -> Self {
        Self {
            transport: true,
            harness: true,
            headers: true,
            params: true,
            bodyshape: true,
            unknowns: true,
            stream: true,
            body: false,
            redact_bodies: false,
            http_raw: false,
            ws_raw: false,
            stdio_raw: false,
        }
    }

    /// The normal operating profile and the default: every facet, including
    /// the secret-redacted body view (replay-grade) and the exact, unredacted
    /// HTTP entities, WebSocket journal, and stdio journal.
    pub fn full() -> Self {
        Self {
            redact_bodies: false,
            http_raw: true,
            ws_raw: true,
            stdio_raw: true,
            ..Self::redacted()
        }
    }

    /// Compatibility profile: standard facets and the secret-redacted body,
    /// without raw HTTP entities or the WebSocket journal. Exports from it
    /// report exact-body evidence as `capture_disabled`.
    pub fn redacted() -> Self {
        Self {
            body: true,
            redact_bodies: true,
            ..Self::shape()
        }
    }

    /// Human-readable statements of the evidence this spec does not preserve.
    /// Empty for `full`. Surfaced by the daemon health endpoint so a reduced
    /// profile cannot pass for the normal one.
    pub fn evidence_limits(&self) -> Vec<&'static str> {
        let mut limits = Vec::new();
        if !self.http_raw {
            limits.push(
                "http-raw off: exact HTTP request/response entities are not retained; exports report capture_disabled",
            );
        }
        if !self.ws_raw {
            limits.push(
                "ws-raw off: exact WebSocket messages and the session journal are not retained",
            );
        }
        if !self.stdio_raw {
            limits
                .push("stdio-raw off: exact stdio frames and the session journal are not retained");
        }
        if !self.body {
            limits.push("body off: no redacted request body view; `snoop replay` unavailable");
        }
        if !(self.transport
            && self.harness
            && self.headers
            && self.params
            && self.bodyshape
            && self.unknowns
            && self.stream)
        {
            limits.push("one or more shape facets off: records omit the corresponding fields");
        }
        limits
    }

    /// Just transport + params.
    pub fn minimal() -> Self {
        Self {
            transport: true,
            harness: false,
            headers: false,
            params: true,
            bodyshape: false,
            unknowns: false,
            stream: false,
            body: false,
            redact_bodies: false,
            http_raw: false,
            ws_raw: false,
            stdio_raw: false,
        }
    }

    /// Resolution order: explicit CLI spec → `SNOOP_TARGETS` env → `full`.
    pub fn resolve(cli: Option<&str>) -> Result<Self> {
        let env_val = std::env::var(CAPTURE_TARGETS_ENV).ok();
        match cli.or(env_val.as_deref()).map(str::trim) {
            Some(s) if !s.is_empty() => s.parse(),
            _ => Ok(Self::full()),
        }
    }

    /// Prune/transform a fully-built record according to this spec.
    /// Callers construct records as today; this is the single choke point.
    pub fn apply(&self, record: &mut CaptureRecord) {
        apply_body_shape(self, record);
        apply_body_redaction(self, record);
        apply_facet_projection(self, record);
        apply_digest(self, record);
    }
}

// ── Pipeline stages ─────────────────────────────────────────────
// Applied in order. Stage 1 must run before Stage 2 (body shape
// requires raw_body_json which Stage 2 clears).

/// Stage 1: Compute body shape digest before raw body is consumed. Prefers
/// derivation from the structural carving (ADR 0009); falls back to the
/// legacy builder for records captured without one.
fn apply_body_shape(spec: &CaptureSpec, record: &mut CaptureRecord) {
    record.request.body_shape = if spec.bodyshape {
        record
            .request
            .carving
            .as_ref()
            .map(crate::views::legacy::derive_body_shape)
            .or_else(|| record.request.raw_body_json.as_ref().map(build_body_shape))
    } else {
        None
    };
}

/// Stage 2: Handle raw body — redact in replay mode, or clear. Persistence
/// (sidecar offload) is `CaptureSink`'s job: `apply()` is transformation-only,
/// so it stays pure and testable with no file I/O behind the caller's back.
fn apply_body_redaction(spec: &CaptureSpec, record: &mut CaptureRecord) {
    // Provider-specific reasoning settings can contain arbitrary payloads.
    if let Some(thinking) = record.request.known_params.thinking.as_mut() {
        if !spec.body {
            if let Some(settings) = thinking.as_object_mut() {
                for (name, value) in settings {
                    if matches!(name.as_str(), "budget_tokens" | "thinkingBudget")
                        && value.is_number()
                    {
                        continue;
                    }
                    digest_parameter(value);
                }
            } else {
                digest_parameter(thinking);
            }
        } else if spec.redact_bodies {
            redact_json_value(thinking);
        }
    }
    if spec.redact_bodies {
        if let Some(c) = record.request.carving.as_mut() {
            redact_carving(c);
        }
        if let Some(c) = record.response.carving.as_mut() {
            redact_carving(c);
        }
    }
    if spec.body {
        if let Some(v) = record.request.raw_body_json.as_mut() {
            redact_json_value(v);
        }
        if spec.redact_bodies {
            if let Some(v) = record.response.raw_body_json.as_mut() {
                redact_json_value(v);
            }
        }
    } else {
        // A carving retains scalar values and can reconstruct the body. The
        // structural digest was already computed before reaching this stage.
        record.request.carving = None;
        record.response.carving = None;
        record.request.raw_body_json = None;
        record.request.body_ref = None;
        record.response.raw_body_json = None;
        record.response.body_ref = None;
    }
}

/// Stage 3: Project facets — clear fields not selected by the spec.
fn apply_facet_projection(spec: &CaptureSpec, record: &mut CaptureRecord) {
    if !spec.transport {
        record.request.method.clear();
        record.request.target_url.clear();
        record.request.target_host.clear();
        record.request.path.clear();
        record.request.client_target = None;
        record.request.target_port = None;
        record.request.raw_path.clear();
        record.request.raw_query = None;
        record.duration_ms = 0;
        record.transport_flags.clear();
        record.response.status = 0;
    }
    if spec.transport && !spec.http_raw {
        let request = &mut record.request;
        // Preserve the encoded path and benign queries. If a query includes
        // credentials, omit it from every copy of the target, not just raw_query.
        if request.raw_query.as_deref().is_some_and(|query| {
            url::form_urlencoded::parse(query.as_bytes()).any(|(name, value)| {
                is_secret_key(&name) || name.eq_ignore_ascii_case("key") || is_secret_value(&value)
            })
        }) {
            request.raw_query = None;
            for target in [&mut request.target_url, &mut request.path]
                .into_iter()
                .chain(request.client_target.iter_mut())
            {
                if let Some(start) = target.find('?') {
                    target.truncate(start);
                }
            }
        }
    }
    if !spec.harness {
        record.request.harness.clear();
        record.request.model.clear();
    }
    if !spec.headers {
        record.request.headers.clear();
        record.request.header_evidence.clear();
        record.response.headers.clear();
        record.response.header_evidence.clear();
        record.response.content_encoding = None;
        // Each HTTP boundary also has a copy of the header values. A raw
        // head requires its occurrence list, but minimal retains neither.
        if !spec.http_raw
            && let Some(b) = record.evidence.boundaries.as_mut()
        {
            use crate::models::{Duplicates, HeaderOrder, NameCase};
            for boundary in [
                &mut b.received_request,
                &mut b.forwarded_request,
                &mut b.upstream_response,
                &mut b.relayed_response,
            ] {
                boundary.headers = None;
                boundary.order = HeaderOrder::Unavailable;
                boundary.name_case = NameCase::Unavailable;
                boundary.duplicates = Duplicates::Unavailable;
            }
        }
    }
    if !spec.http_raw {
        record.request.http_raw_body_ref = None;
        record.request.http_raw_evidence = crate::models::EvidenceState::CaptureDisabled;
        record.response.http_raw_body_ref = None;
        record.response.http_raw_evidence = crate::models::EvidenceState::CaptureDisabled;
    }
    if !spec.params {
        record.request.known_params = Default::default();
    }
}

/// Stage 4: Digest unknown params and stream content.
fn apply_digest(spec: &CaptureSpec, record: &mut CaptureRecord) {
    if spec.unknowns {
        for (name, value) in &mut record.request.unknown_params {
            if !spec.body || (spec.redact_bodies && is_secret_key(name)) {
                digest_parameter(value);
            } else {
                if spec.redact_bodies {
                    redact_json_value(value);
                }
                digest_json_value(value, UNKNOWN_SCALAR_MAX_LEN);
            }
        }
    } else {
        record.request.unknown_params.clear();
    }
    if spec.stream {
        if !spec.body && !record.response.body_preview.is_empty() {
            record.response.body_preview = digest_marker(&record.response.body_preview);
        } else if spec.redact_bodies && !record.response.body_preview.is_empty() {
            if let Some(redacted) = redact_string_secrets(&record.response.body_preview) {
                record.response.body_preview = redacted;
            }
        }
    } else {
        record.response.body_preview.clear();
        record.response.bytes_len = 0;
        record.response.sse_events_count = 0;
        record.response.sse_event_counts.clear();
    }
}

impl Default for CaptureSpec {
    fn default() -> Self {
        Self::full()
    }
}

impl FromStr for CaptureSpec {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        match s {
            "shape" => return Ok(Self::shape()),
            "full" | "replay" => return Ok(Self::full()),
            "redacted" => return Ok(Self::redacted()),
            "minimal" => return Ok(Self::minimal()),
            _ => {}
        }

        // A leading preset can be extended: `redacted,ws-raw` keeps the
        // redacted body view and separately opts into raw message evidence.
        if let Some((preset, rest)) = s.split_once(',') {
            let base = match preset.trim() {
                "full" | "replay" => Some(Self::full()),
                "redacted" => Some(Self::redacted()),
                "shape" => Some(Self::shape()),
                "minimal" => Some(Self::minimal()),
                _ => None,
            };
            if let Some(mut base) = base {
                let extra: Self = rest.parse()?;
                base.transport |= extra.transport;
                base.harness |= extra.harness;
                base.headers |= extra.headers;
                base.params |= extra.params;
                base.bodyshape |= extra.bodyshape;
                base.unknowns |= extra.unknowns;
                base.stream |= extra.stream;
                base.body |= extra.body;
                base.redact_bodies |= extra.redact_bodies;
                base.http_raw |= extra.http_raw;
                base.ws_raw |= extra.ws_raw;
                base.stdio_raw |= extra.stdio_raw;
                // Asking for exact entities still means the normal profile.
                if base.http_raw {
                    base.redact_bodies = false;
                }
                return Ok(base);
            }
        }

        let mut spec = Self {
            transport: false,
            harness: false,
            headers: false,
            params: false,
            bodyshape: false,
            unknowns: false,
            stream: false,
            body: false,
            redact_bodies: false,
            http_raw: false,
            ws_raw: false,
            stdio_raw: false,
        };
        for token in s.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            match token {
                "transport" => spec.transport = true,
                "harness" => spec.harness = true,
                "headers" => spec.headers = true,
                "params" => spec.params = true,
                "bodyshape" => spec.bodyshape = true,
                "unknowns" => spec.unknowns = true,
                "stream" => spec.stream = true,
                "body" => spec.body = true,
                "http-raw" => spec.http_raw = true,
                "ws-raw" => spec.ws_raw = true,
                "stdio-raw" => spec.stdio_raw = true,
                other => bail!(
                    "unknown capture target '{}'. Valid presets: full, redacted, shape, minimal. Valid targets: {}",
                    other,
                    ALL_TARGETS.join(", ")
                ),
            }
        }
        Ok(spec)
    }
}

impl fmt::Display for CaptureSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == Self::shape() {
            return write!(f, "shape");
        }
        if *self == Self::full() {
            return write!(f, "full");
        }
        if *self == Self::redacted() {
            return write!(f, "redacted");
        }
        if *self == Self::minimal() {
            return write!(f, "minimal");
        }
        let mut parts = Vec::new();
        if self.transport {
            parts.push("transport");
        }
        if self.harness {
            parts.push("harness");
        }
        if self.headers {
            parts.push("headers");
        }
        if self.params {
            parts.push("params");
        }
        if self.bodyshape {
            parts.push("bodyshape");
        }
        if self.unknowns {
            parts.push("unknowns");
        }
        if self.stream {
            parts.push("stream");
        }
        if self.body {
            parts.push("body");
        }
        if self.http_raw {
            parts.push("http-raw");
        }
        if self.ws_raw {
            parts.push("ws-raw");
        }
        if self.stdio_raw {
            parts.push("stdio-raw");
        }
        write!(f, "{}", parts.join(","))
    }
}

/// Maximum inline string length in `unknown_params` when bodies are enabled.
const UNKNOWN_SCALAR_MAX_LEN: usize = 64;

/// `<len=N> sha256:XXXXXXXXXXXXXXXX` — the same marker idiom as
/// `redact.rs`, truncated to 16 hex chars to match `ContentDigest`.
pub fn digest_marker(s: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    format!("<len={}> sha256:{}", s.len(), &hex[..16])
}

/// A nested key or a numeric RPC argument can itself be the payload.
/// Hash the complete value, retaining the existing digest format for strings.
fn digest_parameter(value: &mut serde_json::Value) {
    let marker = match value.as_str() {
        Some(s) => digest_marker(s),
        None => digest_marker(&value.to_string()),
    };
    *value = marker.into();
}

/// Recursively replace long string values with digest markers. Structure
/// (keys, array shapes, scalars) is preserved for taxonomy discovery.
pub fn digest_json_value(v: &mut serde_json::Value, max_string_len: usize) {
    match v {
        serde_json::Value::String(s) if s.len() > max_string_len => {
            *v = serde_json::Value::String(digest_marker(s));
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                digest_json_value(item, max_string_len);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values_mut() {
                digest_json_value(val, max_string_len);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::KnownParams;
    use std::collections::BTreeMap;

    fn sample_body() -> serde_json::Value {
        serde_json::json!({
            "model": "claude-3-5-sonnet-20241022",
            "max_tokens": 1024,
            "system": "You are a helpful assistant with a long prompt.",
            "messages": [
                {"role": "user", "content": "hello world"},
                {"role": "assistant", "content": [{"type": "text", "text": "hi there"}]}
            ],
            "tools": [
                {"name": "read", "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}},
                {"type": "function", "function": {"name": "write", "parameters": {"type": "object"}}}
            ]
        })
    }

    /// `full` is the lossless profile: response bodies, carvings and unknown
    /// parameters are recorded as captured. `redacted` scrubs secrets from
    /// every field and sidecar it keeps.
    #[test]
    fn full_keeps_bodies_lossless_and_redacted_scrubs_them() {
        let secret_doc = serde_json::json!({
            "mcpServers": [{"headers": [{"name": "Authorization", "value": "Bearer scrub_me_1234567890"}]}],
            "api_key": "scrub_me_1234567890"
        });
        let carving = crate::carver::carve_json(&secret_doc);

        let mut full = sample_record();
        full.response.raw_body_json = Some(secret_doc.clone());
        full.request.unknown_params.insert(
            "headers".into(),
            serde_json::json!([{"name": "Authorization", "value": "Bearer scrub_me_1234567890"}]),
        );
        full.request.carving = Some(carving.clone());
        CaptureSpec::full().apply(&mut full);
        let rendered = serde_json::to_string(&full).unwrap();
        assert!(
            rendered.contains("scrub_me_1234567890"),
            "full records bodies as captured"
        );
        assert!(
            full.request.raw_body_json.is_some(),
            "full keeps the request body view inline"
        );

        let mut redacted = sample_record();
        redacted.response.raw_body_json = Some(secret_doc.clone());
        redacted.request.unknown_params.insert(
            "headers".into(),
            serde_json::json!([{"name": "Authorization", "value": "Bearer scrub_me_1234567890"}]),
        );
        redacted.request.carving = Some(carving);
        redacted.response.body_preview =
            "{\"authorization\": \"Bearer scrub_me_1234567890\"".into();
        CaptureSpec::redacted().apply(&mut redacted);
        let rendered = serde_json::to_string(&redacted).unwrap();
        assert!(
            !rendered.contains("scrub_me_1234567890"),
            "redacted leaves no secret: {rendered}"
        );
        assert!(rendered.contains("sha256:"));

        // The request JSON view was already redacted under `full` before Wave 7.
        let mut request = sample_record();
        request.request.raw_body_json = Some(secret_doc);
        CaptureSpec::full().apply(&mut request);
        let body = request.request.raw_body_json.unwrap();
        assert!(
            !serde_json::to_string(&body)
                .unwrap()
                .contains("scrub_me_1234567890")
        );
    }

    fn sample_record() -> CaptureRecord {
        let body = sample_body();
        CaptureRecord {
            evidence: Default::default(),
            exchange_id: String::new(),
            timestamp: "2026-08-05T00:00:00Z".to_string(),
            duration_ms: 123,
            request: crate::models::RequestLogRecord {
                method: "POST".to_string(),
                target_url: "https://api.anthropic.com/v1/messages".to_string(),
                target_host: "api.anthropic.com".to_string(),
                path: "/v1/messages".to_string(),
                headers: BTreeMap::from([("user-agent".to_string(), "claude-cli/1.0".to_string())]),
                harness: "claude-code".to_string(),
                model: "claude-3-5-sonnet-20241022".to_string(),
                known_params: KnownParams {
                    model: Some("claude-3-5-sonnet-20241022".to_string()),
                    max_tokens: Some(1024),
                    ..Default::default()
                },
                unknown_params: BTreeMap::from([
                    ("service_tier".to_string(), serde_json::json!("auto")),
                    (
                        "big_unknown".to_string(),
                        serde_json::json!("x".repeat(500)),
                    ),
                ]),
                raw_body_json: Some(body),
                body_ref: None,
                body_shape: None,
                carving: None,
                ..Default::default()
            },
            response: crate::models::ResponseLogRecord {
                status: 200,
                headers: BTreeMap::from([(
                    "content-type".to_string(),
                    "text/event-stream".to_string(),
                )]),
                body_preview: "preview".to_string(),
                bytes_len: 999,
                sse_events_count: 7,
                sse_event_counts: BTreeMap::from([("content_block_delta".to_string(), 5)]),
                body_ref: None,
                timing_ref: None,
                raw_body_json: None,
                carving: None,
                ..Default::default()
            },
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: String::new(),
            probe_id: None,
            transport_flags: vec!["reframed-by-snoop".to_string()],
        }
    }

    #[test]
    fn test_parse_presets_and_targets() {
        assert_eq!(
            "shape".parse::<CaptureSpec>().unwrap(),
            CaptureSpec::shape()
        );
        assert_eq!("full".parse::<CaptureSpec>().unwrap(), CaptureSpec::full());
        assert_eq!(
            "replay".parse::<CaptureSpec>().unwrap(),
            CaptureSpec::full()
        );
        assert_eq!(
            "minimal".parse::<CaptureSpec>().unwrap(),
            CaptureSpec::minimal()
        );
        assert_eq!(
            "redacted".parse::<CaptureSpec>().unwrap(),
            CaptureSpec::redacted()
        );
        // The old way to ask for raw evidence still means the normal profile.
        assert_eq!(
            "full,http-raw,ws-raw".parse::<CaptureSpec>().unwrap(),
            CaptureSpec::full()
        );
        assert_eq!(
            "redacted,http-raw,ws-raw,stdio-raw"
                .parse::<CaptureSpec>()
                .unwrap(),
            CaptureSpec::full()
        );

        let spec: CaptureSpec = "headers, params ,transport".parse().unwrap();
        assert!(spec.headers && spec.params && spec.transport);
        assert!(!spec.body && !spec.harness && !spec.stream);

        let err = "headers,bogus".parse::<CaptureSpec>().unwrap_err();
        assert!(err.to_string().contains("unknown capture target 'bogus'"));
    }

    #[test]
    fn test_display_roundtrip() {
        assert_eq!(CaptureSpec::shape().to_string(), "shape");
        assert_eq!(CaptureSpec::full().to_string(), "full");
        assert_eq!(CaptureSpec::minimal().to_string(), "minimal");
        assert_eq!(CaptureSpec::redacted().to_string(), "redacted");
        assert_eq!(
            "redacted,ws-raw"
                .parse::<CaptureSpec>()
                .unwrap()
                .to_string(),
            "transport,harness,headers,params,bodyshape,unknowns,stream,body,ws-raw"
        );
        let spec: CaptureSpec = "headers,params".parse().unwrap();
        let roundtrip: CaptureSpec = spec.to_string().parse().unwrap();
        assert_eq!(spec, roundtrip);
    }

    #[test]
    fn test_resolve_defaults_to_shape_without_env() {
        // Temporarily clear SNOOP_TARGETS so a polluted developer shell
        // can't silently skip the default-resolution assertion.
        let saved = std::env::var(CAPTURE_TARGETS_ENV).ok();
        unsafe {
            std::env::remove_var(CAPTURE_TARGETS_ENV);
        }
        let default = CaptureSpec::resolve(None).unwrap();
        let full = CaptureSpec::resolve(Some("full")).unwrap();
        if let Some(val) = saved {
            unsafe {
                std::env::set_var(CAPTURE_TARGETS_ENV, val);
            }
        }
        assert_eq!(default, CaptureSpec::full());
        assert_eq!(full, CaptureSpec::full());
        assert!(default.http_raw && default.ws_raw && default.stdio_raw && default.body);
        assert!(default.evidence_limits().is_empty());
    }

    #[test]
    fn reduced_profiles_name_their_evidence_limits() {
        let redacted = CaptureSpec::redacted().evidence_limits();
        assert_eq!(redacted.len(), 3);
        assert!(redacted[0].starts_with("http-raw off"));
        assert!(redacted[1].starts_with("ws-raw off"));
        assert!(redacted[2].starts_with("stdio-raw off"));
        assert!(CaptureSpec::shape().evidence_limits().len() == 4);
        assert!(CaptureSpec::minimal().evidence_limits().len() == 5);
    }

    #[test]
    fn test_apply_shape_drops_body_keeps_digest() {
        let mut record = sample_record();
        CaptureSpec::shape().apply(&mut record);

        assert!(record.request.raw_body_json.is_none());
        let shape = record.request.body_shape.expect("bodyshape digest present");
        assert_eq!(shape.messages.len(), 2);
        assert_eq!(shape.messages[0].role, "user");
        assert_eq!(shape.messages[1].blocks[0].block_type, "text");
        assert_eq!(shape.tools.len(), 2);
        assert_eq!(shape.tools[0].name, "read");
        assert_eq!(shape.tools[1].name, "write");
        assert!(shape.system.is_some());
        // No content survives anywhere in the digest.
        let serialized = serde_json::to_string(&shape).unwrap();
        assert!(!serialized.contains("helpful assistant"));
        assert!(!serialized.contains("hello world"));
    }

    #[test]
    fn test_bodyshape_digest_equality() {
        let a = build_body_shape(&sample_body());
        let b = build_body_shape(&sample_body());
        assert_eq!(a, b);

        let mut changed = sample_body();
        changed["system"] = serde_json::json!("A different system prompt entirely.");
        let c = build_body_shape(&changed);
        assert_ne!(a.body_digest, c.body_digest);
        assert_ne!(a.system, c.system);
        // Structure unchanged: same messages/tools.
        assert_eq!(a.messages, c.messages);
        assert_eq!(a.tools, c.tools);
    }

    #[test]
    fn test_apply_full_is_transformation_only() {
        // apply() is pure shaping: it redacts the inline body but performs
        // no file I/O — sidecar offload is CaptureSink's job.
        let mut record = sample_record();
        CaptureSpec::full().apply(&mut record);
        let body = record
            .request
            .raw_body_json
            .as_ref()
            .expect("inline body retained after apply(full)");
        assert_eq!(body["model"], "claude-3-5-sonnet-20241022");
        assert!(record.request.body_ref.is_none());
        // body_shape is still computed.
        assert!(record.request.body_shape.is_some());
        // Response preview is kept verbatim in replay-grade mode.
        assert_eq!(record.response.body_preview, "preview");
    }

    #[test]
    fn test_apply_full_redacts_secrets_embedded_in_body() {
        let mut record = sample_record();
        record.request.raw_body_json = Some(serde_json::json!({
            "model": "claude-x",
            "metadata": {"authorization": "Bearer sk-embedded-secret"}
        }));
        CaptureSpec::full().apply(&mut record);
        let body = record.request.raw_body_json.expect("inline body retained");
        let auth = body["metadata"]["authorization"].as_str().unwrap();
        assert!(auth.contains("sha256:"), "got: {}", auth);
        assert!(!auth.contains("sk-embedded-secret"));
    }

    #[test]
    fn test_apply_shape_digests_response_preview() {
        let mut record = sample_record();
        CaptureSpec::shape().apply(&mut record);
        assert!(
            record.response.body_preview.starts_with("<len=7> sha256:"),
            "got: {}",
            record.response.body_preview
        );
        // Counts and byte length survive; only the content is digested.
        assert_eq!(record.response.bytes_len, 999);
        assert_eq!(record.response.sse_events_count, 7);
    }

    #[test]
    fn test_apply_unknowns_clamps_long_scalars() {
        let mut record = sample_record();
        CaptureSpec::full().apply(&mut record);

        // With bodies enabled a short scalar is kept verbatim.
        assert_eq!(
            record.request.unknown_params["service_tier"],
            serde_json::json!("auto")
        );
        // Long string digested.
        let marker = record.request.unknown_params["big_unknown"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(marker.starts_with("<len=500> sha256:"), "got: {}", marker);
        assert!(!marker.contains('x'));

        // A short string can be an entire prompt or credential.
        let mut shape = sample_record();
        CaptureSpec::shape().apply(&mut shape);
        assert_eq!(
            shape.request.unknown_params["service_tier"],
            digest_marker("auto")
        );
        assert_eq!(shape.request.unknown_params["big_unknown"], marker);
    }

    #[test]
    fn test_apply_unknowns_off_clears() {
        let mut record = sample_record();
        let spec: CaptureSpec = "transport,params".parse().unwrap();
        spec.apply(&mut record);
        assert!(record.request.unknown_params.is_empty());
        assert!(record.request.body_shape.is_none());
    }

    #[test]
    fn test_apply_clears_disabled_facets() {
        let mut record = sample_record();
        CaptureSpec::minimal().apply(&mut record);

        // transport + params survive
        assert_eq!(record.request.method, "POST");
        assert_eq!(record.response.status, 200);
        assert_eq!(record.request.known_params.max_tokens, Some(1024));
        // everything else cleared
        assert!(record.request.headers.is_empty());
        assert!(record.response.headers.is_empty());
        assert!(record.request.harness.is_empty());
        assert!(record.request.model.is_empty());
        assert!(record.request.unknown_params.is_empty());
        assert!(record.request.raw_body_json.is_none());
        assert!(record.request.body_shape.is_none());
        assert_eq!(record.response.bytes_len, 0);
        assert_eq!(record.response.sse_events_count, 0);
        assert!(record.response.sse_event_counts.is_empty());
    }

    #[test]
    fn test_digest_json_value_nested() {
        let mut v = serde_json::json!({
            "short": "ok",
            "nested": {"long": "y".repeat(200)},
            "arr": ["z".repeat(100), 42, true]
        });
        digest_json_value(&mut v, UNKNOWN_SCALAR_MAX_LEN);
        assert_eq!(v["short"], "ok");
        assert!(
            v["nested"]["long"]
                .as_str()
                .unwrap()
                .starts_with("<len=200> sha256:")
        );
        assert!(
            v["arr"][0]
                .as_str()
                .unwrap()
                .starts_with("<len=100> sha256:")
        );
        assert_eq!(v["arr"][1], 42);
        assert_eq!(v["arr"][2], true);
    }
}
