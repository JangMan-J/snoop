//! Provider-reported model observations (capture manifest, `model` join key).
//!
//! The client-sent model lives on the request (`RequestLogRecord.model`). What
//! the provider *reports back* is separate evidence: an aliased request such as
//! `gpt-5` may be answered by `gpt-5-2026-xx`, and the two must both survive.
//! Every observation is retained with its source and pointer; disagreements are
//! never resolved here.
//!
//! The body rule is structural, not dialect-specific: any JSON pointer whose
//! last segment is `model` — or Gemini's spelling, `modelVersion` — and whose
//! value is a string is an observation, wherever it appears (`/model`,
//! `/response/model`, `/message/model`, `/response/modelVersion`, and the
//! same inside each SSE event's data). Header names are the one piece of
//! dialect knowledge and are listed explicitly below.
//!
//! Observations come from the parsed body, never from the carving: the carver
//! digests strings at or above its blob threshold, and a model identifier of
//! any length is still an observation.

use crate::carver::{SseEventBlock, parse_sse_events};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Response headers that carry a provider-reported model.
const MODEL_HEADERS: &[&str] = &["openai-model"];

/// `event_index` for an observation in a non-stream body.
pub const NON_STREAM_EVENT_INDEX: i64 = -1;

/// One provider-reported model observation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportedModel {
    /// The reported model identifier, exactly as sent.
    pub model: String,
    /// `body` for body and event-data observations; the header name for header
    /// observations.
    pub source: String,
    /// JSON pointer into the body or the event's data. Null for headers.
    #[serde(default)]
    pub pointer: Option<String>,
    /// `-1` for a non-stream body, otherwise the SSE event index.
    pub event_index: i64,
}

/// Collect every reported-model observation for one response: header
/// observations first, then body and per-event observations in wire order.
///
/// `body` is the decoded entity. With `stream` set it is split into SSE
/// events and each event's data is parsed on its own; otherwise it is parsed
/// as one JSON document. Unparseable data yields no body observation.
pub fn reported_models(
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    stream: bool,
) -> Vec<ReportedModel> {
    match body {
        Some(body) if stream => reported_models_from_events(headers, &parse_sse_events(body)),
        Some(body) => reported_models_from_document(
            headers,
            serde_json::from_slice::<Value>(body).ok().as_ref(),
        ),
        None => header_observations(headers),
    }
}

/// [`reported_models`] over a stream the caller already split, so a capture
/// path that also carves the blocks reads a large stream once.
pub(crate) fn reported_models_from_events(
    headers: &BTreeMap<String, String>,
    events: &[SseEventBlock],
) -> Vec<ReportedModel> {
    let mut out = header_observations(headers);
    for (index, block) in events.iter().enumerate() {
        if let Ok(data) = serde_json::from_str::<Value>(&block.data) {
            collect(&data, String::new(), index as i64, &mut out);
        }
    }
    out
}

/// [`reported_models`] over a body the caller already parsed; `None` when it
/// is not JSON.
pub(crate) fn reported_models_from_document(
    headers: &BTreeMap<String, String>,
    document: Option<&Value>,
) -> Vec<ReportedModel> {
    let mut out = header_observations(headers);
    if let Some(document) = document {
        collect(document, String::new(), NON_STREAM_EVENT_INDEX, &mut out);
    }
    out
}

fn header_observations(headers: &BTreeMap<String, String>) -> Vec<ReportedModel> {
    headers
        .iter()
        .filter(|(name, _)| {
            MODEL_HEADERS
                .iter()
                .any(|known| name.eq_ignore_ascii_case(known))
        })
        .filter(|(_, value)| !value.trim().is_empty())
        .map(|(name, value)| ReportedModel {
            model: value.trim().to_string(),
            source: name.to_ascii_lowercase(),
            pointer: None,
            event_index: NON_STREAM_EVENT_INDEX,
        })
        .collect()
}

fn collect(value: &Value, pointer: String, event_index: i64, out: &mut Vec<ReportedModel>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let child_pointer = format!("{pointer}/{}", escape_token(key));
                if key == "model" || key == "modelVersion" {
                    if let Value::String(model) = child {
                        out.push(ReportedModel {
                            model: model.clone(),
                            source: "body".to_string(),
                            pointer: Some(child_pointer.clone()),
                            event_index,
                        });
                    }
                }
                collect(child, child_pointer, event_index, out);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                collect(child, format!("{pointer}/{index}"), event_index, out);
            }
        }
        _ => {}
    }
}

/// RFC 6901 token escaping, matching the contract walker.
fn escape_token(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn body_model_is_observed_with_its_pointer() {
        let body = br#"{"model":"gpt-5-2026-01-01","object":"response"}"#;
        assert_eq!(
            reported_models(&BTreeMap::new(), Some(body), false),
            vec![ReportedModel {
                model: "gpt-5-2026-01-01".to_string(),
                source: "body".to_string(),
                pointer: Some("/model".to_string()),
                event_index: -1,
            }]
        );
    }

    #[test]
    fn nested_model_pointers_are_observed_wherever_they_appear() {
        let body = br#"{"response":{"model":"o4-2026-02-02"}}"#;
        let observed = reported_models(&BTreeMap::new(), Some(body), false);
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].pointer.as_deref(), Some("/response/model"));
        assert_eq!(observed[0].model, "o4-2026-02-02");
    }

    #[test]
    fn gemini_model_version_is_observed_with_its_pointer() {
        let wire = b"data: {\"response\":{\"modelVersion\":\"gemini-3.1-flash-lite\"}}\n\n";
        assert_eq!(
            reported_models(&BTreeMap::new(), Some(wire), true),
            vec![ReportedModel {
                model: "gemini-3.1-flash-lite".to_string(),
                source: "body".to_string(),
                pointer: Some("/response/modelVersion".to_string()),
                event_index: 0,
            }]
        );
    }

    #[test]
    fn header_observation_has_a_null_pointer_and_the_header_name_as_source() {
        let observed = reported_models(
            &headers(&[("OpenAI-Model", "gpt-5-2026-01-01")]),
            None,
            false,
        );
        assert_eq!(
            observed,
            vec![ReportedModel {
                model: "gpt-5-2026-01-01".to_string(),
                source: "openai-model".to_string(),
                pointer: None,
                event_index: -1,
            }]
        );
    }

    /// The manifest's rule: retain disagreements, do not pick one.
    #[test]
    fn disagreeing_observations_are_all_retained() {
        let observed = reported_models(
            &headers(&[("openai-model", "gpt-5-preview")]),
            Some(br#"{"model":"gpt-5-2026-01-01"}"#),
            false,
        );
        let models: Vec<_> = observed.iter().map(|o| o.model.as_str()).collect();
        assert_eq!(models, vec!["gpt-5-preview", "gpt-5-2026-01-01"]);
    }

    #[test]
    fn per_event_models_carry_their_event_index_and_inner_pointer() {
        let wire = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-x-2026\"}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\"}\n\nevent: done\ndata: {\"model\":\"claude-x-2026\"}\n\n";
        let observed = reported_models(&BTreeMap::new(), Some(wire), true);
        assert_eq!(
            observed,
            vec![
                ReportedModel {
                    model: "claude-x-2026".to_string(),
                    source: "body".to_string(),
                    pointer: Some("/message/model".to_string()),
                    event_index: 0,
                },
                ReportedModel {
                    model: "claude-x-2026".to_string(),
                    source: "body".to_string(),
                    pointer: Some("/model".to_string()),
                    event_index: 2,
                },
            ]
        );
    }

    #[test]
    fn a_non_string_model_is_not_an_observation() {
        let body = br#"{"model":7,"models":["a"]}"#;
        assert_eq!(reported_models(&BTreeMap::new(), Some(body), false), vec![]);
    }

    #[test]
    fn keys_merely_containing_model_are_not_observations() {
        let body = br#"{"model_version":"v3","modelId":"x"}"#;
        assert_eq!(reported_models(&BTreeMap::new(), Some(body), false), vec![]);
    }

    #[test]
    fn a_response_with_no_model_reports_nothing() {
        assert!(
            reported_models(
                &headers(&[("content-type", "application/json")]),
                Some(br#"{"id":"resp_1"}"#),
                false,
            )
            .is_empty()
        );
    }

    #[test]
    fn blank_header_values_are_not_observations() {
        assert!(reported_models(&headers(&[("openai-model", "   ")]), None, false).is_empty());
    }

    /// A model at or above the carver's 64-byte blob threshold is still an
    /// observation, in a JSON body and inside a stream event.
    #[test]
    fn long_models_are_observed_in_bodies_and_events() {
        let long = "m".repeat(70);
        let body = format!(r#"{{"model":"{long}"}}"#);
        let observed = reported_models(&BTreeMap::new(), Some(body.as_bytes()), false);
        assert_eq!(observed.len(), 1);
        assert_eq!(observed[0].model, long);

        let wire = format!(
            "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"model\":\"{long}\"}}}}\n\n"
        );
        let observed = reported_models(&BTreeMap::new(), Some(wire.as_bytes()), true);
        assert_eq!(
            observed,
            vec![ReportedModel {
                model: long,
                source: "body".to_string(),
                pointer: Some("/message/model".to_string()),
                event_index: 0,
            }]
        );
    }

    #[test]
    fn model_pointers_use_rfc6901_escaping() {
        let observed = reported_models(&BTreeMap::new(), Some(br#"{"a/b":{"model":"x"}}"#), false);
        assert_eq!(observed[0].pointer.as_deref(), Some("/a~1b/model"));
    }
}
