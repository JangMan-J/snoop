//! SSE per-event carving (carve.v1.1) — structural claims + G0 invariants.
//!
//! The carver is provider-blind: these tests assert framing facts and path
//! structure only. No test may assert that a field "is the usage" or that a
//! stream "is openai-shaped" beyond what the wire bytes literally say.

use snoop::carver::{CARVE_VERSION, Carving, SegmentKind, carve_sse_bytes};

const OPENAI_STYLE: &str = concat!(
    "data: {\"id\":\"chatcmpl-9f3a\",\"model\":\"gpt-5.6-sol\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hel\"},\"finish_reason\":null}]}\n",
    "\n",
    "data: {\"id\":\"chatcmpl-9f3a\",\"model\":\"gpt-5.6-sol\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo!\"},\"finish_reason\":null}]}\n",
    "\n",
    "data: {\"id\":\"chatcmpl-9f3a\",\"model\":\"gpt-5.6-sol\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n",
    "\n",
    "data: [DONE]\n",
    "\n",
);

const ANTHROPIC_STYLE: &str = concat!(
    "event: message_start\n",
    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01ABC\",\"role\":\"assistant\"}}\n",
    "\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello\"}}\n",
    "\n",
    ": keepalive\n",
    "event: ping\n",
    "data: {\"type\":\"ping\"}\n",
    "\n",
);

// ---------------------------------------------------------------------------
// Structural claims
// ---------------------------------------------------------------------------

#[test]
fn openai_style_stream_carves_per_event() {
    let carving = carve_sse_bytes(OPENAI_STYLE.as_bytes());
    assert_eq!(carving.carve_version, CARVE_VERSION);
    match &carving.root.kind {
        SegmentKind::SseStream {
            len,
            sha256,
            events,
        } => {
            assert_eq!(*len, OPENAI_STYLE.len());
            assert_eq!(sha256.len(), 64, "full raw-stream sha256");
            assert_eq!(*events, 4);
        }
        other => panic!("root should be SseStream, got {other:?}"),
    }
    // JSON payload carved as a subtree under /sse/{i}/data.
    match &carving.segment_at("/sse/0").unwrap().kind {
        SegmentKind::SseEvent { event, .. } => assert_eq!(event, ""),
        other => panic!("/sse/0 should be SseEvent, got {other:?}"),
    }
    match &carving
        .segment_at("/sse/0/data/choices/0/delta/content")
        .unwrap()
        .kind
    {
        SegmentKind::ShortText { value } => assert_eq!(value, "Hel"),
        other => panic!("delta content should be ShortText, got {other:?}"),
    }
    // Terminal sentinel is text, not JSON — classified, never guessed.
    match &carving.segment_at("/sse/3/data").unwrap().kind {
        SegmentKind::ShortText { value } => assert_eq!(value, "[DONE]"),
        other => panic!("sentinel should be ShortText, got {other:?}"),
    }
}

#[test]
fn anthropic_style_events_preserve_wire_names() {
    let carving = carve_sse_bytes(ANTHROPIC_STYLE.as_bytes());
    let names: Vec<&str> = (0..3)
        .map(
            |i| match &carving.segment_at(&format!("/sse/{i}")).unwrap().kind {
                SegmentKind::SseEvent { event, .. } => event.as_str(),
                other => panic!("expected SseEvent, got {other:?}"),
            },
        )
        .collect();
    assert_eq!(
        names,
        ["message_start", "content_block_delta", "ping"],
        "comment line must not become an event"
    );
}

#[test]
fn line_terminators_lf_crlf_cr_produce_identical_event_structure() {
    // Raw-byte identity (root len/sha256) rightly differs across encodings;
    // the parsed event structure must not.
    let lf = "event: a\ndata: {\"x\":1}\n\ndata: {\"y\":2}\n\n";
    let crlf = "event: a\r\ndata: {\"x\":1}\r\n\r\ndata: {\"y\":2}\r\n\r\n";
    let cr = "event: a\rdata: {\"x\":1}\r\rdata: {\"y\":2}\r\r";
    let structures: Vec<(usize, String)> = [lf, crlf, cr]
        .iter()
        .map(|s| {
            let root = &carve_sse_bytes(s.as_bytes()).root;
            let events = match &root.kind {
                SegmentKind::SseStream { events, .. } => *events,
                other => panic!("expected SseStream, got {other:?}"),
            };
            (events, serde_json::to_string(&root.children).unwrap())
        })
        .collect();
    assert_eq!(structures[0].0, 2, "LF event count");
    assert_eq!(structures[0], structures[1], "LF vs CRLF event structure");
    assert_eq!(
        structures[0], structures[2],
        "LF vs lone-CR event structure"
    );
}

#[test]
fn multiline_data_joins_with_newline_and_classifies_as_text() {
    let stream = "data: line one\ndata: line two\n\n";
    let carving = carve_sse_bytes(stream.as_bytes());
    match &carving.segment_at("/sse/0/data").unwrap().kind {
        SegmentKind::ShortText { value } => assert_eq!(value, "line one\nline two"),
        other => panic!("joined payload should be ShortText, got {other:?}"),
    }
}

#[test]
fn connection_control_fields_are_not_events() {
    // comment + retry + id only: zero events. A data line among them counts
    // exactly once, and the id value is not mirrored into structure.
    let noise = ": open\nretry: 3000\nid: 41\n\n";
    assert!(matches!(
        carve_sse_bytes(noise.as_bytes()).root.kind,
        SegmentKind::SseStream { events: 0, .. }
    ));

    let with_data = "id: 42\nevent: m\ndata: {\"a\":1}\n\n";
    let carving = carve_sse_bytes(with_data.as_bytes());
    match &carving.root.kind {
        SegmentKind::SseStream { events, .. } => assert_eq!(*events, 1),
        other => panic!("expected SseStream, got {other:?}"),
    }
    let json = serde_json::to_string(&carving).unwrap();
    assert!(!json.contains("\"42\""), "id must not leak into structure");
}

#[test]
fn name_only_and_empty_data_blocks_stay_visible() {
    // Both blocks carried dispatchable field lines on the wire, so both are
    // events — matching the pipeline's sse_events_count rule (the cross-check).
    let stream = "event: ping\n\ndata:\n\n";
    let carving = carve_sse_bytes(stream.as_bytes());
    match &carving.root.kind {
        SegmentKind::SseStream { events, .. } => assert_eq!(*events, 2),
        other => panic!("expected SseStream, got {other:?}"),
    }
    match &carving.segment_at("/sse/1/data").unwrap().kind {
        SegmentKind::ShortText { value } => assert_eq!(value, ""),
        other => panic!("empty payload should be ShortText(\"\"), got {other:?}"),
    }
}

#[test]
fn unterminated_final_block_is_emitted() {
    let stream = "data: {\"truncated";
    let carving = carve_sse_bytes(stream.as_bytes());
    match &carving.root.kind {
        SegmentKind::SseStream { events, .. } => assert_eq!(*events, 1),
        other => panic!("expected SseStream, got {other:?}"),
    }
    assert!(carving.segment_at("/sse/0/data").is_some());
}

#[test]
fn field_colon_whitespace_follows_wire_grammar() {
    // One optional leading space is stripped; a second space is payload.
    let stream = "data:  two spaces\n\n";
    let carving = carve_sse_bytes(stream.as_bytes());
    match &carving.segment_at("/sse/0/data").unwrap().kind {
        SegmentKind::ShortText { value } => assert_eq!(value, " two spaces"),
        other => panic!("got {other:?}"),
    }
    // Colon-less line: value-less field, not data.
    let bare = "datawithoutcolon\n\n";
    assert!(matches!(
        carve_sse_bytes(bare.as_bytes()).root.kind,
        SegmentKind::SseStream { events: 0, .. }
    ));
}

// ---------------------------------------------------------------------------
// G0 invariants: determinism, panic-freedom, compat
// ---------------------------------------------------------------------------

#[test]
fn invalid_utf8_and_arbitrary_bytes_never_panic_and_stay_deterministic() {
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"\x00\x01\x02\xff\xfe".to_vec(),
        b"data: \xff\xfe broken utf8\n\n".to_vec(),
        b"data: {\"a\":\xff}\n\n".to_vec(),
        b"event: \xff\n\n".to_vec(),
        b"data: line\ndata: \xff\ndata: more\n\n".to_vec(),
        b"\r\r\r".to_vec(),
        b"data:".to_vec(),
    ];
    for bytes in &cases {
        let a = serde_json::to_string(&carve_sse_bytes(bytes)).unwrap();
        let b = serde_json::to_string(&carve_sse_bytes(bytes)).unwrap();
        assert_eq!(a, b, "carve not deterministic for {bytes:?}");
        let back: Carving = serde_json::from_str(&a).unwrap();
        assert_eq!(
            serde_json::to_string(&back).unwrap(),
            a,
            "round-trip unstable for {bytes:?}"
        );
    }
}

#[test]
fn v1_carvings_still_deserialize() {
    // Literal v1-era serialized carvings: an Opaque-rooted SSE body (what
    // carve.v1 produced for streams) and a JSON-body carving.
    let v1_opaque = r#"{
        "carve_version": "carve.v1",
        "root": {
            "path": "",
            "kind": {"kind": "Opaque", "len": 12, "sha256": "abc"}
        }
    }"#;
    let carving: Carving = serde_json::from_str(v1_opaque).expect("v1 Opaque carving loads");
    assert!(matches!(
        carving.root.kind,
        SegmentKind::Opaque { len: 12, .. }
    ));

    let v1_json = r#"{
        "carve_version": "carve.v1",
        "root": {
            "path": "",
            "kind": {"kind": "Envelope", "keys": ["model"], "digest": {"len": 15, "sha256": "deadbeefdeadbeef"}},
            "children": [
                {"path": "/model", "kind": {"kind": "ShortText", "value": "claude-sonnet-4-6"}}
            ]
        }
    }"#;
    let carving: Carving = serde_json::from_str(v1_json).expect("v1 Envelope carving loads");
    assert_eq!(carving.root.children.len(), 1);
    assert_eq!(carving.carve_version, "carve.v1");
}

// ---------------------------------------------------------------------------
// View participation: SSE structure is visible to the annotation layers
// ---------------------------------------------------------------------------

#[test]
fn volatility_view_sees_sse_event_paths() {
    // Two streams with the same shape: one field churns per exchange, one is
    // stable. The view must learn the churn purely from the carvings — SSE
    // paths are addressable exactly like JSON-body paths.
    use snoop::views::volatility::{Stability, analyze};
    let mk = |id: &str| {
        let stream =
            format!("data: {{\"id\":\"{id}\",\"model\":\"gpt-5.6-sol\",\"delta\":\"hi\"}}\n\n");
        carve_sse_bytes(stream.as_bytes())
    };
    let carvings = [mk("id-aaa"), mk("id-bbb"), mk("id-ccc")];
    let view = analyze(carvings.iter());
    assert_eq!(
        view.stability_of("/sse/0/data/id"),
        Some(Stability::Volatile),
        "churning stream id must be learned volatile"
    );
    assert_eq!(
        view.stability_of("/sse/0/data/model"),
        Some(Stability::Stable),
        "stable stream field must stay unmasked"
    );
}
