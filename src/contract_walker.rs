//! Export-side pointer walker (capture manifest R1.2, R2.2, R2.3).
//!
//! The carving is the parity view: it collapses JSON-schema subtrees into a
//! single digested `SchemaShaped` segment and digests long strings, which is
//! right for comparing two wires and wrong for the contract database. The
//! database needs every pointer a provider accepted or rejected, including the
//! ones *inside* a schema — a provider that drops `additionalProperties`
//! drops it from inside `tools[].function.parameters`.
//!
//! So this walker deliberately shares none of the carver's collapse rules. It
//! enumerates every JSON pointer with its JSON type, from the root (`""`)
//! down, for a parsed body and for each SSE event's parsed data. It does share
//! the carver's SSE block parser, so capture and export can never disagree
//! about where one event ends and the next begins.

use crate::carver::parse_sse_events;
use crate::reported_model::NON_STREAM_EVENT_INDEX;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// JSON type of the value at a pointer, in the export's vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JsonType {
    Object,
    Array,
    String,
    Number,
    Boolean,
    Null,
}

impl JsonType {
    fn of(value: &Value) -> Self {
        match value {
            Value::Object(_) => JsonType::Object,
            Value::Array(_) => JsonType::Array,
            Value::String(_) => JsonType::String,
            Value::Number(_) => JsonType::Number,
            Value::Bool(_) => JsonType::Boolean,
            Value::Null => JsonType::Null,
        }
    }
}

/// One enumerated pointer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathObservation {
    /// `-1` for a non-stream body, otherwise the SSE event index.
    pub event_index: i64,
    /// RFC 6901 JSON pointer; `""` is the body root.
    pub path: String,
    pub json_type: JsonType,
}

/// Enumerate every pointer in a parsed non-stream body.
pub fn walk_json(value: &Value) -> Vec<PathObservation> {
    let mut out = Vec::new();
    walk_into(value, String::new(), NON_STREAM_EVENT_INDEX, &mut out);
    out
}

/// Enumerate every pointer inside each SSE event's parsed data.
///
/// Pointers address the event's data directly: the carving's synthetic
/// `/sse/{i}/data` wrapper never appears. Events whose data is not JSON (a
/// `[DONE]` terminator, a keep-alive) contribute no pointers; their text is
/// evidence recorded elsewhere, not a structure to enumerate.
pub fn walk_sse_bytes(bytes: &[u8]) -> Vec<PathObservation> {
    let mut out = Vec::new();
    for (index, block) in parse_sse_events(bytes).into_iter().enumerate() {
        if let Ok(value) = serde_json::from_str::<Value>(&block.data) {
            walk_into(&value, String::new(), index as i64, &mut out);
        }
    }
    out
}

fn walk_into(value: &Value, path: String, event_index: i64, out: &mut Vec<PathObservation>) {
    out.push(PathObservation {
        event_index,
        path: path.clone(),
        json_type: JsonType::of(value),
    });
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                walk_into(
                    child,
                    format!("{path}/{}", escape_token(key)),
                    event_index,
                    out,
                );
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                walk_into(child, format!("{path}/{index}"), event_index, out);
            }
        }
        _ => {}
    }
}

/// RFC 6901 reference-token escaping: `~` becomes `~0`, `/` becomes `~1`.
fn escape_token(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carver::{SegmentKind, carve_json};

    fn paths(observed: &[PathObservation]) -> Vec<&str> {
        observed.iter().map(|o| o.path.as_str()).collect()
    }

    fn type_at(observed: &[PathObservation], path: &str) -> Option<JsonType> {
        observed
            .iter()
            .find(|o| o.path == path)
            .map(|o| o.json_type)
    }

    fn tool_schema_body() -> Value {
        serde_json::json!({
            "model": "gpt-5",
            "tools": [{
                "type": "function",
                "function": {
                    "name": "get_weather",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "city": {"type": "string", "description": "City name"}
                        },
                        "required": ["city"],
                        "additionalProperties": false
                    }
                }
            }]
        })
    }

    /// R1.2's worked example: the audit needs the pointer *inside* the schema.
    #[test]
    fn tool_schema_interior_pointers_are_enumerated() {
        let observed = walk_json(&tool_schema_body());
        assert_eq!(
            type_at(
                &observed,
                "/tools/0/function/parameters/properties/city/type"
            ),
            Some(JsonType::String)
        );
        assert_eq!(
            type_at(
                &observed,
                "/tools/0/function/parameters/additionalProperties"
            ),
            Some(JsonType::Boolean)
        );
        assert_eq!(
            type_at(&observed, "/tools/0/function/parameters/required/0"),
            Some(JsonType::String)
        );
        assert_eq!(type_at(&observed, ""), Some(JsonType::Object));
        assert_eq!(type_at(&observed, "/tools"), Some(JsonType::Array));
    }

    /// The contrast that justifies a second walker: carving collapses the same
    /// subtree, so the export view cannot be derived from it.
    #[test]
    fn carving_collapses_what_the_walker_enumerates() {
        let body = tool_schema_body();
        let carving = carve_json(&body);
        let collapsed = carving
            .segment_at("/tools/0/function/parameters")
            .expect("schema subtree carved");
        assert!(
            matches!(collapsed.kind, SegmentKind::SchemaShaped { .. }),
            "expected the carver to collapse the schema, got {:?}",
            collapsed.kind
        );
        assert!(
            carving
                .segment_at("/tools/0/function/parameters/properties/city/type")
                .is_none(),
            "carving must not expose schema interiors"
        );
        assert!(
            walk_json(&body)
                .iter()
                .any(|o| o.path == "/tools/0/function/parameters/properties/city/type"),
            "the export walker must expose them"
        );
    }

    #[test]
    fn response_format_json_schema_interior_pointers_are_enumerated() {
        let body = serde_json::json!({
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "answer",
                    "strict": true,
                    "schema": {
                        "type": "object",
                        "properties": {
                            "answer": {"type": "string"},
                            "score": {"type": "number"}
                        },
                        "additionalProperties": false
                    }
                }
            }
        });
        let observed = walk_json(&body);
        assert_eq!(
            type_at(
                &observed,
                "/response_format/json_schema/schema/properties/answer/type"
            ),
            Some(JsonType::String)
        );
        assert_eq!(
            type_at(
                &observed,
                "/response_format/json_schema/schema/properties/score/type"
            ),
            Some(JsonType::String)
        );
        assert_eq!(
            type_at(&observed, "/response_format/json_schema/strict"),
            Some(JsonType::Boolean)
        );
        assert_eq!(
            type_at(
                &observed,
                "/response_format/json_schema/schema/additionalProperties"
            ),
            Some(JsonType::Boolean)
        );
    }

    #[test]
    fn every_json_type_is_reported() {
        let body = serde_json::json!({
            "o": {},
            "a": [],
            "s": "x",
            "n": 1.5,
            "b": false,
            "z": null
        });
        let observed = walk_json(&body);
        assert_eq!(type_at(&observed, "/o"), Some(JsonType::Object));
        assert_eq!(type_at(&observed, "/a"), Some(JsonType::Array));
        assert_eq!(type_at(&observed, "/s"), Some(JsonType::String));
        assert_eq!(type_at(&observed, "/n"), Some(JsonType::Number));
        assert_eq!(type_at(&observed, "/b"), Some(JsonType::Boolean));
        assert_eq!(type_at(&observed, "/z"), Some(JsonType::Null));
        // Empty containers contribute their own pointer and nothing else.
        assert_eq!(observed.len(), 7);
    }

    #[test]
    fn pointer_tokens_follow_rfc_6901_escaping() {
        let body = serde_json::json!({"a/b": 1, "c~d": 2});
        let observed = walk_json(&body);
        assert_eq!(type_at(&observed, "/a~1b"), Some(JsonType::Number));
        assert_eq!(type_at(&observed, "/c~0d"), Some(JsonType::Number));
    }

    #[test]
    fn long_strings_are_pointers_too_unlike_the_carving() {
        let long = "x".repeat(200);
        let body = serde_json::json!({"instructions": long});
        assert_eq!(
            type_at(&walk_json(&body), "/instructions"),
            Some(JsonType::String),
            "the walker records the pointer and type; the value lives in the raw sidecar"
        );
    }

    #[test]
    fn each_event_is_walked_under_its_own_index_without_the_sse_wrapper() {
        let wire = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"m1\"}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hi\"}}\n\n";
        let observed = walk_sse_bytes(wire);
        let first: Vec<_> = observed.iter().filter(|o| o.event_index == 0).collect();
        assert_eq!(
            paths(&first.iter().map(|o| (*o).clone()).collect::<Vec<_>>()),
            vec!["", "/message", "/message/model", "/type"]
        );
        assert!(
            observed.iter().all(|o| !o.path.starts_with("/sse/")),
            "the synthetic /sse/N/data wrapper must not leak into export pointers"
        );
        assert_eq!(
            type_at(
                &observed
                    .iter()
                    .filter(|o| o.event_index == 1)
                    .cloned()
                    .collect::<Vec<_>>(),
                "/delta/text"
            ),
            Some(JsonType::String)
        );
    }

    #[test]
    fn non_json_event_data_contributes_no_pointers() {
        let wire = b"data: {\"type\":\"ping\"}\n\ndata: [DONE]\n\n";
        let observed = walk_sse_bytes(wire);
        assert!(
            observed.iter().all(|o| o.event_index == 0),
            "the [DONE] terminator is not a structure: {observed:?}"
        );
    }

    #[test]
    fn json_type_serializes_in_the_export_vocabulary() {
        let observed = walk_json(&serde_json::json!({"a": 1}));
        let json = serde_json::to_string(&observed[0]).unwrap();
        assert_eq!(json, r#"{"event_index":-1,"path":"","json_type":"object"}"#);
    }
}
