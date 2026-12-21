//! Conservative, read-time reconstruction of OpenAI Responses WebSocket lanes.
//!
//! The caller supplies complete JSON text messages in strict journal order and
//! retains the raw journal, including all messages we cannot pair. A named,
//! flattened `response.create` opts the session in; default-only and Realtime
//! sessions are not reconstructed. See the OpenAI WebSocket mode guide:
//! <https://developers.openai.com/api/docs/guides/websocket-mode>.
//!
//! Lane errors invalidate that lane retroactively, including completed turns.
//! An untagged error is connection-scoped and invalidates the entire session.
//! Even a tagged error with one pending request is deliberately not paired:
//! errors can reject queued requests without identifying which request failed.

use serde_json::Value;
use std::collections::{HashMap, VecDeque};

pub(crate) const DERIVATION_VERSION: &str = "snoop.ws-responses-lanes.v1";

pub(crate) struct Message {
    pub sequence: u64,
    pub client: bool,
    pub payload: Value,
}

#[derive(Debug)]
pub(crate) struct Turn {
    pub client_sequence: u64,
    pub server_sequences: Vec<u64>,
    pub stream_id: Option<String>,
    pub response_id: String,
    pub terminal: String,
}

#[derive(Default)]
struct Lane {
    pending: VecDeque<u64>,
    active: Option<Turn>,
    invalid: bool,
}

fn stream_id(payload: &Value) -> Result<Option<String>, ()> {
    match payload.get("stream_id") {
        None => Ok(None),
        Some(Value::String(id))
            if (1..=256).contains(&id.len())
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) =>
        {
            Ok(Some(id.clone()))
        }
        _ => Err(()),
    }
}

fn nonempty_string(value: &Value) -> Result<&str, ()> {
    value.as_str().filter(|s| !s.is_empty()).ok_or(())
}

// Only the correlation envelope is interpreted; event contents stay opaque.
// Unknown event types are raw-only rather than guessed to be response data.
fn response_event(kind: &str) -> bool {
    matches!(
        kind,
        "response.created"
            | "response.in_progress"
            | "response.completed"
            | "response.failed"
            | "response.incomplete"
            | "response.output_item.added"
            | "response.output_item.done"
            | "response.content_part.added"
            | "response.content_part.done"
            | "response.output_text.delta"
            | "response.output_text.done"
            | "response.output_text.annotation.added"
            | "response.refusal.delta"
            | "response.refusal.done"
            | "response.function_call_arguments.delta"
            | "response.function_call_arguments.done"
            | "response.reasoning_text.delta"
            | "response.reasoning_text.done"
            | "response.reasoning_summary_part.added"
            | "response.reasoning_summary_part.done"
            | "response.reasoning_summary_text.delta"
            | "response.reasoning_summary_text.done"
            | "response.web_search_call.in_progress"
            | "response.web_search_call.searching"
            | "response.web_search_call.completed"
            | "response.file_search_call.in_progress"
            | "response.file_search_call.searching"
            | "response.file_search_call.completed"
            | "response.code_interpreter_call.in_progress"
            | "response.code_interpreter_call.interpreting"
            | "response.code_interpreter_call.completed"
            | "response.code_interpreter_call_code.delta"
            | "response.code_interpreter_call_code.done"
    )
}

pub(crate) fn reconstruct(messages: &[Message]) -> Vec<Turn> {
    if !messages.iter().any(|message| {
        message.client
            && message.payload.get("type").and_then(Value::as_str) == Some("response.create")
            && message.payload.get("response").is_none()
            && matches!(stream_id(&message.payload), Ok(Some(_)))
    }) {
        return Vec::new();
    }

    let mut lanes: HashMap<Option<String>, Lane> = HashMap::new();
    // Retain every observed identity, even on invalid lanes, to catch later reuse.
    let mut owners: HashMap<String, Option<String>> = HashMap::new();
    let mut turns = Vec::new();
    for message in messages {
        let payload = &message.payload;
        let Some(kind) = payload.get("type").and_then(Value::as_str) else {
            return Vec::new();
        };
        let Ok(key) = stream_id(payload) else {
            return Vec::new();
        };
        if message.client {
            // A nested response is the Realtime shape, not Responses WS.
            if payload.get("response").is_some() {
                return Vec::new();
            }
            let lane = lanes.entry(key).or_default();
            if kind != "response.create" {
                lane.invalid = true;
            } else {
                lane.pending.push_back(message.sequence);
            }
            continue;
        }

        // No response-ID-only fallback, including for missing stream_id.
        if !lanes.contains_key(&key) || (kind == "error" && key.is_none()) {
            return Vec::new();
        }
        // Validate both identity locations, without silently ignoring bad types
        // or overwriting an earlier identity. Missing IDs are legal on deltas.
        let nested = match payload.get("response") {
            Some(response) => match response.get("id").map(nonempty_string) {
                Some(Ok(id)) => Some(id),
                _ => return Vec::new(),
            },
            None => None,
        };
        let direct = match payload.get("response_id").map(nonempty_string) {
            Some(Ok(id)) => Some(id),
            Some(Err(())) => return Vec::new(),
            None => None,
        };
        let reused = nested.is_some_and(|id| owners.contains_key(id));
        for id in [nested, direct].into_iter().flatten() {
            if let Some(owner) = owners.get(id) {
                if owner != &key {
                    lanes.get_mut(owner).unwrap().invalid = true;
                    lanes.get_mut(&key).unwrap().invalid = true;
                }
            } else {
                owners.insert(id.to_owned(), key.clone());
            }
        }

        let lane = lanes.get_mut(&key).unwrap();
        if kind == "error"
            || !response_event(kind)
            || (nested.is_some() && direct.is_some() && nested != direct)
        {
            lane.invalid = true;
        }
        if lane.invalid {
            continue;
        }
        if kind == "response.created" {
            if lane.active.is_some() || lane.pending.is_empty() || nested.is_none() || reused {
                lane.invalid = true;
                continue;
            }
            lane.active = Some(Turn {
                client_sequence: lane.pending.pop_front().unwrap(),
                server_sequences: vec![message.sequence],
                stream_id: key,
                response_id: nested.unwrap().to_owned(),
                terminal: String::new(),
            });
            continue;
        }
        let Some(active) = lane.active.as_mut() else {
            lane.invalid = true;
            continue;
        };
        if [nested, direct]
            .into_iter()
            .flatten()
            .any(|id| id != active.response_id)
        {
            lane.invalid = true;
            continue;
        }
        let terminal = matches!(
            kind,
            "response.completed" | "response.failed" | "response.incomplete"
        );
        if terminal && nested.is_none() {
            lane.invalid = true;
            continue;
        }
        active.server_sequences.push(message.sequence);
        if terminal {
            active.terminal = kind.to_owned();
            turns.push(lane.active.take().unwrap());
        }
    }
    turns.retain(|turn| !lanes[&turn.stream_id].invalid);
    turns.sort_by_key(|turn| turn.client_sequence);
    turns
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn message(client: bool, mut payload: Value, lane: Option<&str>) -> Message {
        if let Some(lane) = lane {
            payload["stream_id"] = json!(lane);
        }
        Message {
            sequence: 0,
            client,
            payload,
        }
    }

    fn request(lane: Option<&str>) -> Message {
        message(
            true,
            json!({"type":"response.create", "model":"test"}),
            lane,
        )
    }

    fn event(lane: Option<&str>, kind: &str, id: Option<&str>) -> Message {
        let mut payload = json!({"type":kind});
        if let Some(id) = id {
            payload["response"] = json!({"id":id});
        }
        message(false, payload, lane)
    }

    fn created(lane: Option<&str>, id: &str) -> Message {
        event(lane, "response.created", Some(id))
    }

    fn completed(lane: Option<&str>, id: &str) -> Message {
        event(lane, "response.completed", Some(id))
    }

    fn complete(lane: Option<&str>, id: &str) -> Vec<Message> {
        vec![request(lane), created(lane, id), completed(lane, id)]
    }

    fn run(mut messages: Vec<Message>) -> Vec<Turn> {
        for (index, message) in messages.iter_mut().enumerate() {
            message.sequence = (index as u64 + 1) * 10;
        }
        reconstruct(&messages)
    }

    #[test]
    fn interleaved_named_and_default_reverse_completion() {
        let turns = run(vec![
            request(Some("a")),
            request(None),
            request(Some("b")),
            created(Some("a"), "ra"),
            created(None, "rd"),
            created(Some("b"), "rb"),
            event(Some("a"), "response.output_text.delta", None),
            completed(Some("b"), "rb"),
            event(None, "response.output_text.delta", None),
            completed(None, "rd"),
            completed(Some("a"), "ra"),
        ]);
        assert_eq!(turns.len(), 3);
        assert_eq!(turns[0].client_sequence, 10);
        assert_eq!(turns[0].server_sequences, [40, 70, 110]);
        assert_eq!(turns[0].response_id, "ra");
        assert_eq!(turns[0].stream_id.as_deref(), Some("a"));
        assert_eq!(turns[1].client_sequence, 20);
        assert_eq!(turns[1].server_sequences, [50, 90, 100]);
        assert_eq!(turns[1].stream_id, None);
        assert_eq!(turns[2].client_sequence, 30);
        assert_eq!(turns[2].server_sequences, [60, 80]);
    }

    #[test]
    fn same_lane_queued_requests_and_later_lane_reuse_are_fifo() {
        let turns = run(vec![
            request(Some("a")),
            request(Some("a")),
            created(Some("a"), "r1"),
            completed(Some("a"), "r1"),
            created(Some("a"), "r2"),
            completed(Some("a"), "r2"),
            request(Some("a")),
            created(Some("a"), "r3"),
            completed(Some("a"), "r3"),
        ]);
        assert_eq!(turns.len(), 3);
        assert_eq!(turns[0].client_sequence, 10);
        assert_eq!(turns[1].client_sequence, 20);
        assert_eq!(turns[1].server_sequences, [50, 60]);
        assert_eq!(turns[2].client_sequence, 70);
    }

    #[test]
    fn all_terminal_types_require_nested_identity() {
        for kind in [
            "response.completed",
            "response.failed",
            "response.incomplete",
        ] {
            let turns = run(vec![
                request(Some("a")),
                created(Some("a"), "r"),
                event(Some("a"), kind, Some("r")),
            ]);
            assert_eq!(turns[0].terminal, kind);
            let mut terminal = event(Some("a"), kind, None);
            terminal.payload["response_id"] = json!("r");
            assert!(run(vec![request(Some("a")), created(Some("a"), "r"), terminal]).is_empty());
        }
    }

    #[test]
    fn missing_terminal_is_raw_only_without_losing_independent_turn() {
        let mut messages = vec![request(Some("a")), created(Some("a"), "ra")];
        messages.extend(complete(Some("b"), "rb"));
        let turns = run(messages);
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0].stream_id.as_deref(), Some("b"));
    }

    #[test]
    fn default_only_dialect_is_noop() {
        assert!(run(complete(None, "r")).is_empty());
        assert!(reconstruct(&[]).is_empty());
        assert_eq!(DERIVATION_VERSION, "snoop.ws-responses-lanes.v1");
    }

    #[test]
    fn invalid_stream_ids_fail_closed_on_either_direction() {
        for id in [
            json!(null),
            json!(0),
            json!(true),
            json!([]),
            json!({}),
            json!(""),
            json!("a b"),
            json!("a/b"),
            json!("é"),
            json!("a".repeat(257)),
        ] {
            for index in 0..3 {
                let mut messages = complete(Some("valid"), "r");
                messages[index].payload["stream_id"] = id.clone();
                assert!(run(messages).is_empty(), "id={id}, index={index}");
            }
        }
    }

    #[test]
    fn boundary_stream_ids_are_valid() {
        for id in ["aA09_.-".to_owned(), "z".repeat(256)] {
            assert_eq!(run(complete(Some(&id), "r")).len(), 1);
        }
    }

    #[test]
    fn missing_or_unknown_server_lane_never_uses_response_id_fallback() {
        for lane in [None, Some("unknown")] {
            let mut messages = complete(Some("a"), "r");
            messages.insert(2, event(lane, "response.output_text.delta", Some("r")));
            assert!(run(messages).is_empty());
        }
    }

    #[test]
    fn reused_response_id_invalidates_both_lanes_but_not_independent_lane() {
        let mut messages = complete(Some("a"), "shared");
        messages.extend(complete(Some("b"), "shared"));
        messages.extend(complete(Some("c"), "unique"));
        let turns = run(messages);
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0].stream_id.as_deref(), Some("c"));
    }

    #[test]
    fn response_id_cannot_be_reused_on_same_lane() {
        let mut messages = complete(Some("a"), "r");
        messages.extend(complete(Some("a"), "r"));
        assert!(run(messages).is_empty());
    }

    #[test]
    fn contradictory_identity_invalidates_affected_lanes_retroactively() {
        for field in ["response", "response_id"] {
            let mut messages = complete(Some("a"), "ra");
            messages.extend([request(Some("b")), created(Some("b"), "rb")]);
            let mut delta = event(Some("b"), "response.output_text.delta", None);
            delta.payload[field] = if field == "response" {
                json!({"id":"ra"})
            } else {
                json!("ra")
            };
            messages.extend([delta, completed(Some("b"), "rb")]);
            assert!(run(messages).is_empty());
        }
    }

    #[test]
    fn changed_or_conflicting_ids_are_not_overwritten() {
        for index in [1, 2] {
            for field in ["response", "response_id"] {
                let mut messages = complete(Some("a"), "r");
                messages[index].payload[field] = if field == "response" {
                    json!({"id":"other"})
                } else {
                    json!("other")
                };
                assert!(run(messages).is_empty());
            }
        }
    }

    #[test]
    fn missing_and_malformed_response_ids_fail_closed() {
        for value in [json!(null), json!(0), json!(""), json!([]), json!({})] {
            for field in ["response", "response_id"] {
                let mut messages = complete(Some("a"), "r");
                messages[1].payload[field] = if field == "response" {
                    json!({"id": value})
                } else {
                    value.clone()
                };
                assert!(run(messages).is_empty());
            }
        }
        for value in [json!(null), json!("r"), json!({})] {
            let mut messages = complete(Some("a"), "r");
            messages[1].payload["response"] = value;
            assert!(run(messages).is_empty());
        }
        let mut messages = complete(Some("a"), "r");
        messages[1]
            .payload
            .as_object_mut()
            .unwrap()
            .remove("response");
        assert!(run(messages).is_empty());
    }

    #[test]
    fn repeated_created_terminal_and_late_delta_invalidate_lane() {
        for duplicate in [
            created(Some("a"), "r"),
            completed(Some("a"), "r"),
            event(Some("a"), "response.output_text.delta", None),
        ] {
            let mut messages = complete(Some("a"), "r");
            messages.push(duplicate);
            // A later queued request cannot absorb data from the previous turn.
            messages.insert(1, request(Some("a")));
            assert!(run(messages).is_empty());
        }
        assert!(
            run(vec![
                request(Some("a")),
                created(Some("a"), "r"),
                created(Some("a"), "r2"),
                completed(Some("a"), "r2")
            ])
            .is_empty()
        );
    }

    #[test]
    fn unsolicited_data_and_missing_created_fail_closed() {
        assert!(
            run(vec![
                created(Some("a"), "r"),
                request(Some("a")),
                completed(Some("a"), "r")
            ])
            .is_empty()
        );
        assert!(run(vec![request(Some("a")), completed(Some("a"), "r")]).is_empty());
        let mut messages = complete(Some("a"), "r");
        messages.insert(1, event(Some("a"), "response.output_text.delta", None));
        assert!(run(messages).is_empty());
    }

    #[test]
    fn tagged_errors_invalidate_lane_even_with_one_or_multiple_pending() {
        for pending in 0..=2 {
            let mut messages = complete(Some("a"), "ra");
            for _ in 0..pending {
                messages.push(request(Some("a")));
            }
            messages.push(event(Some("a"), "error", None));
            messages.extend(complete(Some("b"), "rb"));
            let turns = run(messages);
            assert_eq!(turns.len(), 1);
            assert_eq!(turns[0].stream_id.as_deref(), Some("b"));
        }
    }

    #[test]
    fn untagged_error_is_connection_scoped_not_default_lane() {
        let mut messages = complete(Some("a"), "ra");
        messages.extend(complete(None, "rd"));
        messages.push(event(None, "error", None));
        assert!(run(messages).is_empty());
    }

    #[test]
    fn metadata_and_event_id_are_not_client_correlation() {
        let mut messages = vec![
            request(Some("a")),
            request(Some("a")),
            created(Some("a"), "r1"),
            completed(Some("a"), "r1"),
            created(Some("a"), "r2"),
            completed(Some("a"), "r2"),
        ];
        messages[0].payload["event_id"] = json!("client-first");
        messages[1].payload["event_id"] = json!("client-second");
        for message in &mut messages[2..] {
            message.payload["event_id"] = json!("client-second");
            message.payload["metadata"] =
                json!({"request_id":"client-second", "stream_id":"other"});
        }
        let turns = run(messages);
        assert_eq!(turns[0].client_sequence, 10);
        assert_eq!(turns[0].response_id, "r1");
        assert_eq!(turns[1].client_sequence, 20);
    }

    #[test]
    fn unrecognized_events_invalidate_lane() {
        for client in [false, true] {
            let mut messages = complete(Some("a"), "ra");
            messages.push(message(
                client,
                json!({"type":"response.unknown"}),
                Some("a"),
            ));
            messages.extend(complete(Some("b"), "rb"));
            let turns = run(messages);
            assert_eq!(turns.len(), 1);
            assert_eq!(turns[0].stream_id.as_deref(), Some("b"));
        }
    }

    #[test]
    fn malformed_type_or_mixed_realtime_shape_never_pairs() {
        for payload in [
            json!("text"),
            json!(null),
            json!([]),
            json!({}),
            json!({"type":false}),
            json!({"type":null}),
            json!({"type":"response.create", "response":{}}),
        ] {
            let mut messages = complete(Some("a"), "r");
            messages.push(message(true, payload, None));
            assert!(run(messages).is_empty());
        }
        for payload in [json!("text"), json!({}), json!({"type":3})] {
            let mut messages = complete(Some("a"), "r");
            messages.push(message(false, payload, None));
            assert!(run(messages).is_empty());
        }
    }
}
