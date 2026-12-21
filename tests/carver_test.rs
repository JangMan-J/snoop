//! Carver behavior tests + G0 determinism gate seed.
//!
//! Spec: docs/structural-carver-spec.md. The carver is capture-time layer 1:
//! deterministic, semantics-free, provider-blind. These tests assert structural
//! claims only — no test may assert that a field "is the temperature".

use snoop::carver::{CARVE_VERSION, Carving, IdFormat, SegmentKind, carve_bytes, carve_json};

fn anthropic_style_body() -> serde_json::Value {
    serde_json::json!({
        "model": "claude-sonnet-4-6",
        "max_tokens": 64000,
        "stream": true,
        "system": "You are a helpful assistant with a system prompt long enough to cross the text-blob threshold easily.",
        "messages": [
            {"role": "user", "content": "hello there"},
            {"role": "assistant", "content": [
                {"type": "text", "text": "hi, how can I help you today with your project?"}
            ]}
        ],
        "tools": [
            {
                "name": "read_file",
                "description": "Read a file",
                "input_schema": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"]
                }
            }
        ]
    })
}

fn cloudcode_style_body() -> serde_json::Value {
    serde_json::json!({
        "project": "synthetic-project",
        "model": "gemini-3.6-flash-low",
        "request": {
            "contents": [
                {"role": "user", "parts": [{"text": "hi"}]},
                {"role": "model", "parts": [{"text": "Hello! How can I help you today with anything at all, big or small?"}]}
            ],
            "systemInstruction": {"role": "user", "parts": [{"text": "You are Antigravity."}]},
            "generationConfig": {"maxOutputTokens": 65536, "temperature": 0.7}
        },
        "requestType": "agent",
        "userAgent": "antigravity",
        "requestId": "antigravity-1000000000000-0123456789ab"
    })
}

fn openai_tool_call_turn_body() -> serde_json::Value {
    serde_json::json!({
        "model": "gpt-5.6-sol",
        "messages": [
            {"role": "user", "content": "list files"},
            {"role": "assistant", "content": null, "tool_calls": [
                {"id": "call_abc123", "type": "function",
                 "function": {"name": "ls", "arguments": "{\"path\":\".\"}"}}
            ]},
            {"role": "tool", "tool_call_id": "call_abc123", "content": "a.txt b.txt"}
        ]
    })
}

#[test]
fn json_carving_is_deterministic() {
    for body in [
        anthropic_style_body(),
        cloudcode_style_body(),
        openai_tool_call_turn_body(),
    ] {
        assert_eq!(
            serde_json::to_value(carve_json(&body)).unwrap(),
            serde_json::to_value(carve_json(&body)).unwrap()
        );
    }
}
#[test]
fn sse_carving_round_trips_complete_and_partial_events() {
    for input in [
        "event: start\ndata: {}\n\n",
        "data: []\r\n\r\ndata: [DONE]\r\n\r\n",
        "data: {bad",
    ] {
        let carve =
            || serde_json::to_string(&snoop::carver::carve_sse_bytes(input.as_bytes())).unwrap();
        let a = carve();
        assert_eq!(a, carve());
        let back: Carving = serde_json::from_str(&a).unwrap();
        assert_eq!(a, serde_json::to_string(&back).unwrap());
    }
}
#[test]
fn g0_carving_reserializes_losslessly() {
    let carving = carve_json(&anthropic_style_body());
    let json = serde_json::to_string(&carving).expect("serialize");
    let back: Carving = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(
        json,
        serde_json::to_string(&back).expect("re-serialize"),
        "carving round-trip must be stable"
    );
    assert_eq!(carving.carve_version, CARVE_VERSION);
}

// ---------------------------------------------------------------------------
// Structural claims: anthropic-shaped dialect
// ---------------------------------------------------------------------------

#[test]
fn messages_array_carves_as_sequence_with_key_signature() {
    let carving = carve_json(&anthropic_style_body());
    let seg = carving.segment_at("/messages").expect("/messages segment");
    match &seg.kind {
        SegmentKind::Sequence {
            len, key_signature, ..
        } => {
            assert_eq!(*len, 2);
            assert_eq!(key_signature, &["content".to_string(), "role".to_string()]);
        }
        other => panic!("/messages should be Sequence, got {other:?}"),
    }
    assert_eq!(seg.children.len(), 2, "sequence items are carved");
}

#[test]
fn long_system_string_is_text_blob_with_digest() {
    let body = anthropic_style_body();
    let sys_len = body["system"].as_str().unwrap().len();
    let carving = carve_json(&body);
    let seg = carving.segment_at("/system").expect("/system segment");
    match &seg.kind {
        SegmentKind::TextBlob { digest } => assert_eq!(digest.len, sys_len),
        other => panic!("/system should be TextBlob, got {other:?}"),
    }
}

#[test]
fn tool_input_schema_is_schema_shaped_leaf() {
    let carving = carve_json(&anthropic_style_body());
    let seg = carving
        .segment_at("/tools/0/input_schema")
        .expect("input_schema segment");
    assert!(
        matches!(seg.kind, SegmentKind::SchemaShaped { .. }),
        "JSON-Schema-shaped subtree should be SchemaShaped, got {:?}",
        seg.kind
    );
    assert!(
        seg.children.is_empty(),
        "SchemaShaped is a value, not structure: no recursion"
    );
}

#[test]
fn scalars_carve_inline() {
    let carving = carve_json(&anthropic_style_body());
    match &carving.segment_at("/model").expect("/model").kind {
        SegmentKind::ShortText { value } => assert_eq!(value, "claude-sonnet-4-6"),
        other => panic!("/model should be ShortText, got {other:?}"),
    }
    match &carving.segment_at("/max_tokens").expect("/max_tokens").kind {
        SegmentKind::NumberVal { value } => assert_eq!(value.as_u64(), Some(64000)),
        other => panic!("/max_tokens should be NumberVal, got {other:?}"),
    }
    assert!(matches!(
        carving.segment_at("/stream").expect("/stream").kind,
        SegmentKind::BoolVal { value: true }
    ));
}

// ---------------------------------------------------------------------------
// Structural claims: cloudcode-shaped dialect (the gap the registry missed)
// ---------------------------------------------------------------------------

#[test]
fn nested_contents_sequence_is_found_without_provider_knowledge() {
    let carving = carve_json(&cloudcode_style_body());
    let seg = carving
        .segment_at("/request/contents")
        .expect("/request/contents segment");
    match &seg.kind {
        SegmentKind::Sequence {
            len, key_signature, ..
        } => {
            assert_eq!(*len, 2);
            assert_eq!(key_signature, &["parts".to_string(), "role".to_string()]);
        }
        other => panic!("/request/contents should be Sequence, got {other:?}"),
    }
    // Deep scalar reachable by path, no aliases involved.
    let mot = carving
        .segment_at("/request/generationConfig/maxOutputTokens")
        .expect("maxOutputTokens segment");
    assert!(matches!(mot.kind, SegmentKind::NumberVal { .. }));
}

#[test]
fn envelope_records_sorted_keys() {
    let carving = carve_json(&cloudcode_style_body());
    match &carving.root.kind {
        SegmentKind::Envelope { keys, .. } => {
            let mut sorted = keys.clone();
            sorted.sort();
            assert_eq!(keys, &sorted, "envelope keys must be sorted");
            assert!(keys.contains(&"request".to_string()));
        }
        other => panic!("root should be Envelope, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Structural claims: openai tool_calls turn (previously shape-invisible)
// ---------------------------------------------------------------------------

#[test]
fn tool_call_turn_is_structurally_visible() {
    let carving = carve_json(&openai_tool_call_turn_body());
    // Heterogeneous message objects still cohere on the shared key subset.
    let msgs = carving.segment_at("/messages").expect("/messages");
    match &msgs.kind {
        SegmentKind::Sequence {
            len, key_signature, ..
        } => {
            assert_eq!(*len, 3);
            assert_eq!(key_signature, &["content".to_string(), "role".to_string()]);
        }
        other => panic!("/messages should be Sequence, got {other:?}"),
    }
    // The tool_calls subtree is carved, not lost.
    let calls = carving
        .segment_at("/messages/1/tool_calls")
        .expect("tool_calls segment");
    match &calls.kind {
        SegmentKind::Sequence {
            len, key_signature, ..
        } => {
            assert_eq!(*len, 1);
            assert_eq!(
                key_signature,
                &["function".to_string(), "id".to_string(), "type".to_string()]
            );
        }
        other => panic!("tool_calls should be Sequence, got {other:?}"),
    }
    let name = carving
        .segment_at("/messages/1/tool_calls/0/function/name")
        .expect("function name segment");
    assert!(matches!(&name.kind, SegmentKind::ShortText { value } if value == "ls"));
}

// ---------------------------------------------------------------------------
// Leaf classification
// ---------------------------------------------------------------------------

#[test]
fn id_like_strings_are_classified_by_format() {
    let body = serde_json::json!({
        "u": "019a0000-0000-7000-8000-000000000001",
        "h": "0123456789abcdef01234567",
        "word": "temperature",
        "prose": "This string is deliberately longer than the sixty-four character text-blob threshold."
    });
    let carving = carve_json(&body);
    assert!(matches!(
        carving.segment_at("/u").unwrap().kind,
        SegmentKind::IdLike {
            format: IdFormat::Uuid,
            ..
        }
    ));
    assert!(matches!(
        carving.segment_at("/h").unwrap().kind,
        SegmentKind::IdLike {
            format: IdFormat::Hex,
            ..
        }
    ));
    assert!(matches!(
        carving.segment_at("/word").unwrap().kind,
        SegmentKind::ShortText { .. }
    ));
    assert!(matches!(
        carving.segment_at("/prose").unwrap().kind,
        SegmentKind::TextBlob { .. }
    ));
}

#[test]
fn mixed_and_empty_arrays_are_mixed_arrays() {
    let carving = carve_json(&serde_json::json!({"a": [1, {"b": 2}, "c"], "e": []}));
    assert!(matches!(
        carving.segment_at("/a").unwrap().kind,
        SegmentKind::MixedArray { len: 3, .. }
    ));
    assert!(matches!(
        carving.segment_at("/e").unwrap().kind,
        SegmentKind::MixedArray { len: 0, .. }
    ));
}

#[test]
fn null_and_scalar_roots_carve() {
    assert!(matches!(
        carve_json(&serde_json::Value::Null).root.kind,
        SegmentKind::NullVal
    ));
    assert!(matches!(
        carve_json(&serde_json::json!(42)).root.kind,
        SegmentKind::NumberVal { .. }
    ));
}

// ---------------------------------------------------------------------------
// Bytes entry point + pointer escaping
// ---------------------------------------------------------------------------

#[test]
fn non_json_bytes_carve_as_opaque() {
    let carving = carve_bytes(b"\x00\x01\x02 not json at all");
    match &carving.root.kind {
        SegmentKind::Opaque { len, sha256 } => {
            assert_eq!(*len, 19);
            assert_eq!(sha256.len(), 64);
        }
        other => panic!("non-JSON should be Opaque, got {other:?}"),
    }
}

#[test]
fn json_bytes_carve_as_json() {
    let carving = carve_bytes(br#"{"model":"m"}"#);
    assert!(carving.segment_at("/model").is_some());
}

#[test]
fn pointer_special_characters_are_escaped() {
    let body = serde_json::json!({"a/b": {"c~d": 1}});
    let carving = carve_json(&body);
    let seg = carving
        .segment_at("/a~1b/c~0d")
        .expect("escaped pointer segment");
    assert!(matches!(seg.kind, SegmentKind::NumberVal { .. }));
}

// ---------------------------------------------------------------------------
// Reconstruction: lossless for inline-representable subtrees
// ---------------------------------------------------------------------------

#[test]
fn small_scalar_subtrees_reconstruct_exactly() {
    let body = serde_json::json!({
        "thinking": {"type": "enabled", "budget_tokens": 16000},
        "stop_sequences": ["END", "STOP"]
    });
    let carving = carve_json(&body);
    assert_eq!(
        carving.reconstruct_value("/thinking"),
        Some(serde_json::json!({"type": "enabled", "budget_tokens": 16000}))
    );
    assert_eq!(
        carving.reconstruct_value("/stop_sequences"),
        Some(serde_json::json!(["END", "STOP"]))
    );
}

#[test]
fn digested_subtrees_refuse_reconstruction() {
    let body = anthropic_style_body(); // system is a TextBlob
    let carving = carve_json(&body);
    assert_eq!(carving.reconstruct_value("/system"), None);
    assert_eq!(carving.reconstruct_value("/nonexistent"), None);
    // A container with a digested leaf refuses as a whole.
    assert_eq!(carving.reconstruct_value(""), None);
}

#[test]
fn container_digests_match_legacy_convention() {
    use snoop::models::content_digest_of_value;
    let body = anthropic_style_body();
    let carving = carve_json(&body);
    let root_digest = carving.root.content_digest().expect("root digest");
    assert_eq!(root_digest, content_digest_of_value(&body));
    let msgs_digest = carving
        .segment_at("/messages")
        .unwrap()
        .content_digest()
        .expect("messages digest");
    assert_eq!(msgs_digest, content_digest_of_value(&body["messages"]));
}
