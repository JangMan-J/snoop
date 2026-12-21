//! Stream terminator classification (capture manifest R2.4).
//!
//! The terminal condition of a stream is a semantic fact carried by its
//! events. The transport outcome — clean close, truncation, capture error —
//! stays in `transport_flags`. The two are recorded independently and neither
//! is derived from the other: a stream can carry `message_stop` and still be
//! cut off afterwards, and a cleanly closed stream can end with no terminator
//! at all.
//!
//! Terminator names are dialect knowledge, so they live here rather than in
//! the carver, which stays dialect-free (ADR 0009). Everything below reads an
//! already-built carving; nothing re-parses the wire.

use crate::carver::{Carving, SegmentKind};
use serde::{Deserialize, Serialize};

/// Terminators sent as bare `data:` text rather than JSON.
const TEXT_TERMINATORS: &[&str] = &["[DONE]"];

/// `/type` discriminators that terminate a JSON event stream.
const JSON_TERMINATOR_TYPES: &[&str] = &[
    "response.completed",
    "response.incomplete",
    "response.failed",
    "message_stop",
];

/// The terminal condition of a streamed response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamTerminator {
    /// A text terminator, recorded as its exact wire text (`[DONE]`).
    Text { value: String },
    /// A JSON terminator, recorded as the `/type` of the terminating event
    /// (`response.completed`, `response.incomplete`, `response.failed`, `message_stop`).
    JsonType { value: String },
}

/// Classify the terminal condition of an SSE carving.
///
/// Returns `None` for a non-SSE carving and for a stream that carries no
/// recognized terminator — including one truncated before its terminator
/// arrived. Events are scanned in wire order and the last recognized
/// terminator wins, so a terminator followed by transport truncation (whose
/// trailing fragment is itself an event) is still reported.
pub fn stream_terminator(carving: &Carving) -> Option<StreamTerminator> {
    if !matches!(carving.root.kind, SegmentKind::SseStream { .. }) {
        return None;
    }
    carving
        .root
        .children
        .iter()
        .filter_map(|event| event_terminator(carving, event))
        .next_back()
}

fn event_terminator(carving: &Carving, event: &crate::carver::Segment) -> Option<StreamTerminator> {
    let data_path = format!("{}/data", event.path);
    let data = event.children.iter().find(|c| c.path == data_path)?;
    match &data.kind {
        SegmentKind::ShortText { value } => {
            let text = value.trim();
            TEXT_TERMINATORS
                .contains(&text)
                .then(|| StreamTerminator::Text {
                    value: text.to_string(),
                })
        }
        SegmentKind::Envelope { .. } => {
            let type_seg = carving.segment_at(&format!("{data_path}/type"))?;
            let SegmentKind::ShortText { value } = &type_seg.kind else {
                return None;
            };
            JSON_TERMINATOR_TYPES
                .contains(&value.as_str())
                .then(|| StreamTerminator::JsonType {
                    value: value.clone(),
                })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carver::{carve_bytes, carve_sse_bytes};

    fn terminator_of(wire: &[u8]) -> Option<StreamTerminator> {
        stream_terminator(&carve_sse_bytes(wire))
    }

    #[test]
    fn text_terminator_is_recorded_with_its_exact_wire_text() {
        let wire = b"data: {\"id\":\"a\"}\n\ndata: [DONE]\n\n";
        assert_eq!(
            terminator_of(wire),
            Some(StreamTerminator::Text {
                value: "[DONE]".to_string()
            })
        );
    }

    #[test]
    fn anthropic_message_stop_is_recorded_as_a_json_type() {
        let wire = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\"}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        assert_eq!(
            terminator_of(wire),
            Some(StreamTerminator::JsonType {
                value: "message_stop".to_string()
            })
        );
    }

    #[test]
    fn responses_completed_is_recorded_as_a_json_type() {
        let wire = b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\"}}\n\n";
        assert_eq!(
            terminator_of(wire),
            Some(StreamTerminator::JsonType {
                value: "response.completed".to_string()
            })
        );
    }

    #[test]
    fn response_incomplete_is_recorded_as_a_json_type() {
        let wire = b"event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n";
        assert_eq!(
            terminator_of(wire),
            Some(StreamTerminator::JsonType {
                value: "response.incomplete".to_string()
            })
        );
    }

    #[test]
    fn response_failed_is_recorded_as_a_json_type() {
        let wire = b"event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"server_error\",\"message\":\"Generation failed\"}}}\n\n";
        assert_eq!(
            terminator_of(wire),
            Some(StreamTerminator::JsonType {
                value: "response.failed".to_string()
            })
        );
    }

    #[test]
    fn response_failed_requires_the_json_type_not_an_event_name_or_error() {
        for wire in [
            b"event: response.failed\ndata: {\"error\":{\"message\":\"Generation failed\"}}\n\n"
                .as_slice(),
            b"event: error\ndata: {\"type\":\"error\",\"message\":\"Bad request\"}\n\n".as_slice(),
            b"data: {\"type\":\"response.in_progress\",\"response\":{\"status\":\"failed\"}}\n\n"
                .as_slice(),
        ] {
            assert_eq!(terminator_of(wire), None);
        }
    }

    #[test]
    fn a_stream_without_a_terminator_is_null() {
        let wire = b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\"}\n\n";
        assert_eq!(terminator_of(wire), None);
    }

    #[test]
    fn truncation_before_the_terminator_is_null() {
        let wire = b"event: message_delta\ndata: {\"type\":\"message_de";
        assert_eq!(terminator_of(wire), None);
    }

    /// R2.4's independence requirement: the terminator survives a fragment
    /// arriving after it, which is what transport truncation leaves behind.
    #[test]
    fn terminator_followed_by_a_truncated_fragment_is_still_recorded() {
        let wire =
            b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\nevent: trailing\ndata: {\"ty";
        assert_eq!(
            terminator_of(wire),
            Some(StreamTerminator::JsonType {
                value: "message_stop".to_string()
            })
        );
    }

    #[test]
    fn a_mid_stream_type_that_is_not_a_terminator_is_ignored() {
        let wire = b"data: {\"type\":\"message_start\"}\n\ndata: {\"type\":\"ping\"}\n\n";
        assert_eq!(terminator_of(wire), None);
    }

    #[test]
    fn non_sse_carvings_have_no_terminator() {
        assert_eq!(
            stream_terminator(&carve_bytes(b"{\"type\":\"message_stop\"}")),
            None
        );
        assert_eq!(stream_terminator(&carve_bytes(b"not json")), None);
    }

    #[test]
    fn terminator_round_trips_through_serde() {
        let value = StreamTerminator::JsonType {
            value: "message_stop".to_string(),
        };
        let json = serde_json::to_string(&value).unwrap();
        assert_eq!(json, r#"{"kind":"json_type","value":"message_stop"}"#);
        assert_eq!(
            serde_json::from_str::<StreamTerminator>(&json).unwrap(),
            value
        );
    }
}
