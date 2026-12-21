//! Structural carver — capture-time layer 1 of the two-layer dissection design.
//!
//! Carves any request/response body into a tree of path-addressed, digested
//! [`Segment`]s using structural evidence only. Deliberately blind to headers,
//! host, path, and provider identity: attribution must not bias structure
//! (ADR 0009). Semantic judgment (volatility, correspondence, labels) lives in
//! regenerable read-time views, never here.
//!
//! Determinism contract: `carve_json(x)` serializes byte-identically for equal
//! inputs, independent of corpus state. Every threshold below is frozen per
//! [`CARVE_VERSION`]; changing any of them requires a version bump.
//!
//! Spec: docs/structural-carver-spec.md.

use crate::models::{ContentDigest, content_digest_of_str};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Version stamp for the carving heuristics. Bump on any behavioral change.
///
/// v1.1: added SSE (`text/event-stream`) per-event carving — `SseStream`/
/// `SseEvent` kinds, `carve_sse_bytes` entry point, and the pipeline SSE
/// path switching from `Opaque` roots to structured ones. JSON-body carving
/// is unchanged; deserialization of stored v1 carvings is unaffected (the
/// `SegmentKind` tag enum is purely additive), but binaries older than
/// v1.1 cannot deserialize carvings containing the new kinds.
pub const CARVE_VERSION: &str = "carve.v1.1";

/// Strings at or above this length become digested [`SegmentKind::TextBlob`]s;
/// shorter strings are retained inline as [`SegmentKind::ShortText`].
const TEXT_BLOB_THRESHOLD: usize = 64;

/// Minimum length for the all-hex id heuristic.
const HEX_ID_MIN_LEN: usize = 16;

/// The full structural decomposition of one body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Carving {
    pub carve_version: String,
    pub root: Segment,
}

impl Carving {
    /// Find the segment at an exact JSON-pointer path (root is `""`).
    pub fn segment_at(&self, path: &str) -> Option<&Segment> {
        fn walk<'s>(seg: &'s Segment, path: &str) -> Option<&'s Segment> {
            if seg.path == path {
                return Some(seg);
            }
            // Prune: children paths extend the parent's path.
            if !path.starts_with(&seg.path) {
                return None;
            }
            seg.children.iter().find_map(|c| walk(c, path))
        }
        walk(&self.root, path)
    }

    /// Reconstruct the exact original value at `path`, when every leaf under
    /// it is inline-representable. `None` if the path is absent or any leaf
    /// was digested away (`TextBlob`/`SchemaShaped`/`Opaque`).
    pub fn reconstruct_value(&self, path: &str) -> Option<serde_json::Value> {
        self.segment_at(path)?.reconstruct()
    }
}

/// One addressable unit in a carving.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Segment {
    /// JSON pointer from the body root (`""` for the root itself).
    pub path: String,
    pub kind: SegmentKind,
    /// Carved children, in key-sorted order for envelopes and index order for
    /// arrays. Empty for leaves, `SchemaShaped`, and `Opaque`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<Segment>,
}

impl Segment {
    /// See [`Carving::reconstruct_value`].
    pub fn reconstruct(&self) -> Option<serde_json::Value> {
        match &self.kind {
            SegmentKind::ShortText { value } => Some(serde_json::Value::String(value.clone())),
            SegmentKind::IdLike { value, .. } => Some(serde_json::Value::String(value.clone())),
            SegmentKind::NumberVal { value } => Some(serde_json::Value::Number(value.clone())),
            SegmentKind::BoolVal { value } => Some(serde_json::Value::Bool(*value)),
            SegmentKind::NullVal => Some(serde_json::Value::Null),
            SegmentKind::Envelope { keys, .. } => {
                let mut map = serde_json::Map::new();
                for (key, child) in keys.iter().zip(&self.children) {
                    map.insert(key.clone(), child.reconstruct()?);
                }
                Some(serde_json::Value::Object(map))
            }
            SegmentKind::Sequence { .. } | SegmentKind::MixedArray { .. } => {
                Some(serde_json::Value::Array(
                    self.children
                        .iter()
                        .map(Segment::reconstruct)
                        .collect::<Option<Vec<_>>>()?,
                ))
            }
            SegmentKind::TextBlob { .. }
            | SegmentKind::SchemaShaped { .. }
            | SegmentKind::Opaque { .. }
            | SegmentKind::SseStream { .. }
            | SegmentKind::SseEvent { .. } => None,
        }
    }

    /// The subtree content digest, when stored or recomputable from inline
    /// values. `None` only for `Opaque` (whose hash is raw-bytes, not JSON).
    pub fn content_digest(&self) -> Option<ContentDigest> {
        match &self.kind {
            SegmentKind::Envelope { digest, .. }
            | SegmentKind::Sequence { digest, .. }
            | SegmentKind::MixedArray { digest, .. }
            | SegmentKind::TextBlob { digest }
            | SegmentKind::IdLike { digest, .. }
            | SegmentKind::SchemaShaped { digest }
            | SegmentKind::SseEvent { digest, .. } => Some(digest.clone()),
            SegmentKind::ShortText { value } => Some(content_digest_of_str(value)),
            SegmentKind::NumberVal { .. } | SegmentKind::BoolVal { .. } | SegmentKind::NullVal => {
                self.reconstruct().map(|v| digest_of_value(&v))
            }
            // Raw-stream-bytes hash, not a JSON content digest — same
            // rationale as `Opaque`.
            SegmentKind::SseStream { .. } | SegmentKind::Opaque { .. } => None,
        }
    }
}

/// Structural classification of a subtree. Deliberately says nothing about
/// what any field is *for*.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum SegmentKind {
    /// A JSON object; `keys` is its sorted key list. `digest` covers the whole
    /// subtree for equality pruning and legacy-view derivation.
    Envelope {
        keys: Vec<String>,
        digest: ContentDigest,
    },
    /// An array of objects sharing a non-empty key intersection.
    /// `key_signature` is the sorted shared-key set — the structural stand-in
    /// for "these items are the same kind of thing".
    Sequence {
        len: usize,
        key_signature: Vec<String>,
        digest: ContentDigest,
    },
    /// An array without a coherent object signature (mixed types, empty, or
    /// no shared keys).
    MixedArray {
        len: usize,
        digest: ContentDigest,
    },
    /// A string at or above the blob threshold: digested, not inlined.
    TextBlob {
        digest: ContentDigest,
    },
    /// A short string, retained inline.
    ShortText {
        value: String,
    },
    /// A string matching a machine-identifier format profile. The value is
    /// retained (body ids already live in the raw sidecar; classification is
    /// the point, not concealment) alongside the digest.
    IdLike {
        format: IdFormat,
        value: String,
        digest: ContentDigest,
    },
    NumberVal {
        value: serde_json::Number,
    },
    BoolVal {
        value: bool,
    },
    NullVal,
    /// A subtree structurally recognized as a JSON Schema. Digested whole and
    /// not recursed into: a schema is a value, not structure.
    SchemaShaped {
        digest: ContentDigest,
    },
    /// A non-JSON body: length + sha256 of the raw bytes.
    Opaque {
        len: usize,
        sha256: String,
    },
    /// A `text/event-stream` body (carve.v1.1). Children are per-event
    /// [`SegmentKind::SseEvent`] segments at `/sse/{index}` in wire order.
    /// `len`/`sha256` identify the raw stream bytes exactly as the v1
    /// `Opaque` root did, so whole-stream equality comparisons keep working.
    SseStream {
        len: usize,
        sha256: String,
        events: usize,
    },
    /// One dispatched SSE event block. `event` is the wire event name (empty
    /// string for unnamed data-only streams); `digest` covers the reassembled
    /// data payload string. The child at `/sse/{index}/data` carves that
    /// payload: a JSON subtree when parseable, else a string classification
    /// (`ShortText`/`IdLike`/`TextBlob`). Never reassembled across events —
    /// chunk-shape vs event-shape reassembly is dialect semantics and stays
    /// out of the capture layer (ADR 0009).
    SseEvent {
        event: String,
        digest: ContentDigest,
    },
}

/// Machine-identifier format classes recognized by the carver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdFormat {
    Uuid,
    Ulid,
    Hex,
    Base64,
}

/// Carve a parsed JSON body.
pub fn carve_json(body: &serde_json::Value) -> Carving {
    Carving {
        carve_version: CARVE_VERSION.to_string(),
        root: carve_value(body, String::new()),
    }
}

/// Carve raw body bytes: parse as JSON when possible, else [`SegmentKind::Opaque`].
/// SSE (`text/event-stream`) bodies are *not* sniffed here — SSE framing is a
/// wire-format fact the caller (pipeline) knows from content-type; use
/// [`carve_sse_bytes`] explicitly for those. Sniffing would change output for
/// arbitrary non-JSON bodies that merely resemble SSE text.
pub fn carve_bytes(bytes: &[u8]) -> Carving {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(val) => carve_json(&val),
        Err(_) => Carving {
            carve_version: CARVE_VERSION.to_string(),
            root: Segment {
                path: String::new(),
                kind: SegmentKind::Opaque {
                    len: bytes.len(),
                    sha256: hex_sha256(bytes),
                },
                children: Vec::new(),
            },
        },
    }
}

// ---------------------------------------------------------------------------
// SSE (text/event-stream) carving — carve.v1.1
// ---------------------------------------------------------------------------

/// Carve a raw `text/event-stream` body into per-event segments.
///
/// Framing follows the WHATWG server-sent-events grammar, provider-blind:
/// * lines end with `LF`, `CRLF`, or a lone `CR`; a blank line dispatches the
///   pending event block,
/// * a line starting with `:` is a comment and ignored,
/// * `field: value` (one optional leading space after the colon is stripped;
///   a colon-less line is a value-less field),
/// * `event:` names the block (last one wins), `data:` lines accumulate and
///   join with `\n`,
/// * `id:`/`retry:` and unknown fields are connection-control noise — they
///   stay in the raw byte sidecar and are not mirrored into structure,
/// * a block is emitted iff it carried at least one `event:` or `data:` line
///   (this keeps carved event counts equal to the pipeline's
///   `sse_events_count` on every stream — the cheap cross-check),
/// * a final block unterminated by a blank line at EOF is still emitted: the
///   carving is a witness of what the wire carried, not an event-dispatch
///   emulation, and dropping it would hide visible bytes.
///
/// Output shape: `SseStream` root (raw-byte len + sha256 + event count, so
/// whole-stream identity survives exactly as the v1 `Opaque` root recorded
/// it), one `SseEvent` child per block at `/sse/{index}` (wire order), and
/// one data child at `/sse/{index}/data`: a carved JSON subtree when the
/// reassembled payload parses, else a string classification. Per-event only —
/// cross-event reassembly (chunk-shape vs event-shape) is dialect semantics
/// and forbidden here (ADR 0009). Deterministic and panic-free on arbitrary
/// bytes, including truncated streams and invalid UTF-8 (payloads and names
/// are carried through lossily; raw bytes remain in the sidecar).
pub fn carve_sse_bytes(bytes: &[u8]) -> Carving {
    carve_sse_blocks(bytes, parse_sse_events(bytes))
}

/// Carve a stream whose blocks the caller already split with
/// [`parse_sse_events`], so a capture path that also reads the blocks splits a
/// large stream once.
pub(crate) fn carve_sse_blocks(bytes: &[u8], blocks: Vec<SseEventBlock>) -> Carving {
    let event_count = blocks.len();
    let children = blocks
        .into_iter()
        .enumerate()
        .map(|(i, block)| carve_sse_event(i, block))
        .collect();
    Carving {
        carve_version: CARVE_VERSION.to_string(),
        root: Segment {
            path: String::new(),
            kind: SegmentKind::SseStream {
                len: bytes.len(),
                sha256: hex_sha256(bytes),
                events: event_count,
            },
            children,
        },
    }
}

/// One accumulated SSE event block on the wire.
pub(crate) struct SseEventBlock {
    pub(crate) event: String,
    /// Joined `data:` payload (newline-joined per the wire grammar).
    pub(crate) data: String,
    /// Whether the block carried any `data:` line at all. An event-only block
    /// is an observation with no data, not a block with empty data.
    pub(crate) has_data: bool,
    /// Whether a blank-line delimiter closed the block. False for a final
    /// block cut off at EOF.
    pub(crate) framing_complete: bool,
    /// Half-open byte span in the stream, delimiter included when present.
    pub(crate) byte_start: usize,
    pub(crate) byte_end: usize,
}

/// One line with its half-open byte span, terminator included.
struct SseLine<'a> {
    content: &'a [u8],
    start: usize,
    end: usize,
}

/// Split raw bytes into lines on LF, CRLF, or lone CR. A final line without
/// a terminator is still a line (partial-block-at-EOF handling). Spans carry
/// the terminator so event byte ranges reconstruct the wire exactly.
fn split_sse_lines(bytes: &[u8]) -> Vec<SseLine<'_>> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                lines.push(SseLine {
                    content: &bytes[start..i],
                    start,
                    end: i + 1,
                });
                i += 1;
                start = i;
            }
            b'\r' => {
                // CRLF is a single terminator: consume the LF with the CR.
                let end = if bytes.get(i + 1) == Some(&b'\n') {
                    i + 2
                } else {
                    i + 1
                };
                lines.push(SseLine {
                    content: &bytes[start..i],
                    start,
                    end,
                });
                i = end;
                start = i;
            }
            _ => i += 1,
        }
    }
    if start < bytes.len() {
        lines.push(SseLine {
            content: &bytes[start..],
            start,
            end: bytes.len(),
        });
    }
    lines
}

/// Split a stream into dispatched event blocks. Shared with the export
/// walker so capture and export never disagree about event boundaries.
pub(crate) fn parse_sse_events(bytes: &[u8]) -> Vec<SseEventBlock> {
    let mut blocks = Vec::new();
    let mut event = String::new();
    let mut data: Vec<String> = Vec::new();
    // True once the pending block carried an `event:` or `data:` line —
    // `id:`/`retry:`/comment-only blocks are connection noise, not events.
    let mut dispatchable = false;
    let mut has_data = false;
    let mut block_start: Option<usize> = None;
    let mut block_end = 0usize;

    macro_rules! flush {
        ($framing_complete:expr) => {{
            if dispatchable {
                blocks.push(SseEventBlock {
                    event: std::mem::take(&mut event),
                    data: data.join("\n"),
                    has_data,
                    framing_complete: $framing_complete,
                    byte_start: block_start.unwrap_or(block_end),
                    byte_end: block_end,
                });
            }
            data.clear();
            dispatchable = false;
            has_data = false;
            block_start = None;
        }};
    }

    for line in split_sse_lines(bytes) {
        block_start.get_or_insert(line.start);
        block_end = line.end;
        if line.content.is_empty() {
            flush!(true);
            continue;
        }
        if line.content[0] == b':' {
            continue; // comment line
        }
        // `field: value` — one optional leading space is stripped. A line
        // without a colon is a field with an empty value.
        let content = line.content;
        let (name, value) = match content.iter().position(|&b| b == b':') {
            Some(colon) => {
                let v = &content[colon + 1..];
                let v = v.strip_prefix(b" ").unwrap_or(v);
                (&content[..colon], v)
            }
            None => (content, &content[..0]),
        };
        let value = String::from_utf8_lossy(value).into_owned();
        match name {
            b"event" => {
                event = value; // last `event:` in a block wins (wire grammar)
                dispatchable = true;
            }
            b"data" => {
                data.push(value);
                dispatchable = true;
                has_data = true;
            }
            _ => {} // id / retry / unknown: connection-control noise
        }
    }
    // Unterminated final block at EOF is still part of what the wire carried.
    if dispatchable {
        blocks.push(SseEventBlock {
            event,
            data: data.join("\n"),
            has_data,
            framing_complete: false,
            byte_start: block_start.unwrap_or(block_end),
            byte_end: block_end,
        });
    }
    blocks
}

fn carve_sse_event(index: usize, block: SseEventBlock) -> Segment {
    let event_path = format!("/sse/{index}");
    let data_path = format!("/sse/{index}/data");
    let payload_segment = match serde_json::from_str::<serde_json::Value>(&block.data) {
        Ok(val) => carve_value(&val, data_path.clone()),
        Err(_) => Segment {
            path: data_path.clone(),
            kind: classify_string(&block.data),
            children: Vec::new(),
        },
    };
    Segment {
        path: event_path,
        kind: SegmentKind::SseEvent {
            event: block.event,
            digest: content_digest_of_str(&block.data),
        },
        children: vec![payload_segment],
    }
}

// ---------------------------------------------------------------------------
// Internal carving stages
// ---------------------------------------------------------------------------

fn carve_value(val: &serde_json::Value, path: String) -> Segment {
    match val {
        serde_json::Value::Object(obj) => {
            if is_schema_shaped(obj) {
                return Segment {
                    path,
                    kind: SegmentKind::SchemaShaped {
                        digest: digest_of_value(val),
                    },
                    children: Vec::new(),
                };
            }
            let mut keys: Vec<String> = obj.keys().cloned().collect();
            keys.sort();
            let children = keys
                .iter()
                .map(|k| carve_value(&obj[k], child_path(&path, k)))
                .collect();
            Segment {
                path,
                kind: SegmentKind::Envelope {
                    keys,
                    digest: digest_of_value(val),
                },
                children,
            }
        }
        serde_json::Value::Array(items) => {
            let children: Vec<Segment> = items
                .iter()
                .enumerate()
                .map(|(i, item)| carve_value(item, child_path(&path, &i.to_string())))
                .collect();
            let kind = match sequence_signature(items) {
                Some(key_signature) => SegmentKind::Sequence {
                    len: items.len(),
                    key_signature,
                    digest: digest_of_value(val),
                },
                None => SegmentKind::MixedArray {
                    len: items.len(),
                    digest: digest_of_value(val),
                },
            };
            Segment {
                path,
                kind,
                children,
            }
        }
        serde_json::Value::String(s) => Segment {
            path,
            kind: classify_string(s),
            children: Vec::new(),
        },
        serde_json::Value::Number(n) => Segment {
            path,
            kind: SegmentKind::NumberVal { value: n.clone() },
            children: Vec::new(),
        },
        serde_json::Value::Bool(b) => Segment {
            path,
            kind: SegmentKind::BoolVal { value: *b },
            children: Vec::new(),
        },
        serde_json::Value::Null => Segment {
            path,
            kind: SegmentKind::NullVal,
            children: Vec::new(),
        },
    }
}

/// Sorted intersection of item key sets, when every item is an object and the
/// intersection is non-empty. `None` means the array has no coherent signature.
fn sequence_signature(items: &[serde_json::Value]) -> Option<Vec<String>> {
    let mut iter = items.iter();
    let first = iter.next()?.as_object()?;
    let mut shared: Vec<&str> = first.keys().map(String::as_str).collect();
    for item in iter {
        let obj = item.as_object()?;
        shared.retain(|k| obj.contains_key(*k));
        if shared.is_empty() {
            return None;
        }
    }
    let mut signature: Vec<String> = shared.into_iter().map(str::to_string).collect();
    signature.sort();
    Some(signature)
}

/// Structural JSON-Schema recognition: `"type": "object"` plus an object-valued
/// `"properties"`. Conservative by design — a miss carves as a normal envelope,
/// which is still fully diffable.
fn is_schema_shaped(obj: &serde_json::Map<String, serde_json::Value>) -> bool {
    obj.get("type").and_then(|t| t.as_str()) == Some("object")
        && obj.get("properties").is_some_and(|p| p.is_object())
}

fn classify_string(s: &str) -> SegmentKind {
    if let Some(format) = id_format(s) {
        return SegmentKind::IdLike {
            format,
            value: s.to_string(),
            digest: content_digest_of_str(s),
        };
    }
    if s.len() >= TEXT_BLOB_THRESHOLD {
        SegmentKind::TextBlob {
            digest: content_digest_of_str(s),
        }
    } else {
        SegmentKind::ShortText {
            value: s.to_string(),
        }
    }
}

/// Ordered, conservative id-format checks. Plain words must never match:
/// every branch requires either fixed punctuation (uuid), a fixed length in a
/// restricted alphabet (ulid, hex), or mixed case *and* digits (base64).
fn id_format(s: &str) -> Option<IdFormat> {
    if is_uuid(s) {
        return Some(IdFormat::Uuid);
    }
    if is_ulid(s) {
        return Some(IdFormat::Ulid);
    }
    if s.len() >= HEX_ID_MIN_LEN && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(IdFormat::Hex);
    }
    if is_base64_id(s) {
        return Some(IdFormat::Base64);
    }
    None
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, c) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if *c != b'-' {
                    return false;
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

fn is_ulid(s: &str) -> bool {
    s.len() == 26
        && s.bytes().all(|b| {
            b.is_ascii_digit()
                || (b.is_ascii_uppercase() && !matches!(b, b'I' | b'L' | b'O' | b'U'))
        })
}

/// Base64-flavored ids: restricted alphabet, ≥ 22 chars, and — to exclude
/// ordinary words — at least one digit, one uppercase, and one lowercase.
fn is_base64_id(s: &str) -> bool {
    s.len() >= 22
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
        && s.bytes().any(|b| b.is_ascii_digit())
        && s.bytes().any(|b| b.is_ascii_uppercase())
        && s.bytes().any(|b| b.is_ascii_lowercase())
}

fn child_path(parent: &str, key: &str) -> String {
    let escaped = key.replace('~', "~0").replace('/', "~1");
    format!("{parent}/{escaped}")
}

fn digest_of_value(v: &serde_json::Value) -> ContentDigest {
    content_digest_of_str(&serde_json::to_string(v).unwrap_or_default())
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_format_rejects_ordinary_words() {
        assert_eq!(id_format("temperature"), None);
        assert_eq!(id_format("maxOutputTokens"), None);
        assert_eq!(id_format("claude-sonnet-4-6"), None);
        assert_eq!(id_format("streamGenerateContent"), None);
    }

    #[test]
    fn id_format_accepts_known_shapes() {
        assert_eq!(
            id_format("019a0000-0000-7000-8000-000000000001"),
            Some(IdFormat::Uuid)
        );
        assert_eq!(
            id_format("01ARZ3NDEKTSV4RRFFQ69G5FAV"),
            Some(IdFormat::Ulid)
        );
        assert_eq!(id_format("0123456789abcdef"), Some(IdFormat::Hex));
        // Base64-encoded payloads are machine-formatted data either way.
        assert_eq!(
            id_format("dGhpcyBpcyBub3QgcmVhbGx5"),
            Some(IdFormat::Base64)
        );
        assert_eq!(
            id_format("sk4ns7Qw9ZpLm2Xc8VbN1yTr"),
            Some(IdFormat::Base64)
        );
        // Restricted alphabet but no digits: reads as prose, not an id.
        assert_eq!(id_format("ThisIsJustCamelCaseProse"), None);
    }

    #[test]
    fn schema_detection_requires_both_markers() {
        let with_both = serde_json::json!({"type": "object", "properties": {}});
        let type_only = serde_json::json!({"type": "object"});
        let props_only = serde_json::json!({"properties": {}});
        assert!(is_schema_shaped(with_both.as_object().unwrap()));
        assert!(!is_schema_shaped(type_only.as_object().unwrap()));
        assert!(!is_schema_shaped(props_only.as_object().unwrap()));
    }

    #[test]
    fn sequence_signature_is_shared_subset() {
        let items = serde_json::json!([
            {"role": "user", "content": "a"},
            {"role": "assistant", "content": null, "tool_calls": []}
        ]);
        assert_eq!(
            sequence_signature(items.as_array().unwrap()),
            Some(vec!["content".to_string(), "role".to_string()])
        );
    }

    #[test]
    fn sequence_signature_rejects_disjoint_and_mixed() {
        let disjoint = serde_json::json!([{"a": 1}, {"b": 2}]);
        let mixed = serde_json::json!([{"a": 1}, 2]);
        assert_eq!(sequence_signature(disjoint.as_array().unwrap()), None);
        assert_eq!(sequence_signature(mixed.as_array().unwrap()), None);
    }
}
