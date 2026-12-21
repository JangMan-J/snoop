use snoop::models::{CaptureRecord, KnownParams, RequestLogRecord, ResponseLogRecord};
use snoop::viewport::{ClickTargetRect, MouseClick, ViewportDimensions, ViewportLayoutEngine};
use std::collections::BTreeMap;

#[test]
fn test_challenger2_viewport_extreme_dimensions() {
    let req = RequestLogRecord {
        method: "POST".to_string(),
        target_url: "https://api.openai.com/v1/chat/completions".to_string(),
        model: "gpt-4o".to_string(),
        harness: "codex".to_string(),
        known_params: KnownParams {
            model: Some("gpt-4o".to_string()),
            max_tokens: Some(4096),
            temperature: Some(0.7),
            system_prompt_len: 120,
            messages_count: 5,
            tools_count: 3,
            tools_list: vec![
                "search".to_string(),
                "bash".to_string(),
                "python".to_string(),
            ],
            stream: Some(true),
            thinking: Some(serde_json::json!({"type": "enabled", "budget_tokens": 1024})),
        },
        ..Default::default()
    };

    let record = CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2026-07-27T08:00:00Z".to_string(),
        duration_ms: 350,
        request: req,
        response: ResponseLogRecord {
            status: 200,
            headers: BTreeMap::new(),
            body_preview: "Hello, world!".to_string(),
            bytes_len: 13,
            sse_events_count: 1,
            sse_event_counts: BTreeMap::new(),
            body_ref: None,
            raw_body_json: None,
            timing_ref: None,
            carving: None,
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: vec![],
    };

    let dims_cases = vec![
        ViewportDimensions {
            width: 0,
            height: 0,
        },
        ViewportDimensions {
            width: 1,
            height: 1,
        },
        ViewportDimensions {
            width: 10,
            height: 5,
        },
        ViewportDimensions {
            width: 40,
            height: 10,
        },
        ViewportDimensions {
            width: 80,
            height: 24,
        },
        ViewportDimensions {
            width: 120,
            height: 40,
        },
        ViewportDimensions {
            width: 500,
            height: 200,
        },
        ViewportDimensions {
            width: 65535,
            height: 65535,
        },
    ];

    let engine = ViewportLayoutEngine::new();
    for dims in dims_cases {
        let scene = engine.compute_layout(&record, dims);
        assert!(
            !scene.lines.is_empty(),
            "Scene should produce lines for dims {:?}",
            dims
        );
        assert!(
            !scene.click_targets.is_empty(),
            "Scene should produce click targets for dims {:?}",
            dims
        );
    }
}

#[test]
fn test_challenger2_viewport_all_section_combinations() {
    let record = CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2026-07-27T08:00:00Z".to_string(),
        duration_ms: 100,
        request: RequestLogRecord::default(),
        response: ResponseLogRecord::default(),
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: vec![],
    };

    let dims = ViewportDimensions {
        width: 100,
        height: 35,
    };

    // Test all 64 permutations of open/closed sections
    for mask in 0..64 {
        let mut engine = ViewportLayoutEngine::new();
        for (i, section) in engine.open_sections.iter_mut().enumerate() {
            *section = (mask & (1 << i)) != 0;
        }

        let scene = engine.compute_layout(&record, dims);
        assert_eq!(
            scene.click_targets.len(),
            6,
            "Must generate exactly 6 click targets for 6 sections"
        );
        assert!(!scene.lines.is_empty());

        // Test toggle_all
        let mut engine_copy = engine.clone();
        engine_copy.toggle_all();
        let any_closed = engine.open_sections.iter().any(|&o| !o);
        for &s in &engine_copy.open_sections {
            assert_eq!(s, any_closed, "toggle_all did not set expected state");
        }
    }
}

#[test]
fn test_challenger2_viewport_massive_payload_stress() {
    let mut req = RequestLogRecord {
        target_url: format!(
            "https://api.example.com/v1/endpoint?param={}",
            "x".repeat(10000)
        ),
        model: "super-model-".repeat(100),
        harness: "harness-".repeat(100),
        ..Default::default()
    };

    let mut headers = BTreeMap::new();
    for i in 0..500 {
        headers.insert(format!("x-header-{}", i), format!("value-{}", i));
    }
    req.headers = headers;

    let mut unknown = BTreeMap::new();
    for i in 0..500 {
        unknown.insert(
            format!("custom_field_{}", i),
            serde_json::json!(format!("custom_val_{}", i)),
        );
    }
    req.unknown_params = unknown;

    let mut tools = Vec::new();
    for i in 0..200 {
        tools.push(format!("tool_name_long_identifier_{}", i));
    }
    req.known_params.tools_list = tools;
    req.known_params.tools_count = 200;
    req.known_params.thinking = Some(serde_json::json!({
        "mode": "complex_thinking_budget",
        "nested_explanation": "🔥 Unlimited thinking capacity 🚀 🎉 test unicode UTF-8 characters context",
        "long_text": "a".repeat(5000)
    }));

    let record = CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2026-07-27T08:00:00Z".to_string(),
        duration_ms: 99999,
        request: req,
        response: ResponseLogRecord {
            status: 500,
            headers: BTreeMap::new(),
            body_preview: "b".repeat(10000),
            bytes_len: 10000,
            sse_events_count: 500,
            sse_event_counts: BTreeMap::new(),
            body_ref: None,
            raw_body_json: None,
            timing_ref: None,
            carving: None,
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: vec![],
    };

    let mut engine = ViewportLayoutEngine::new();
    engine.open_sections = [true, true, true, true, true, true];

    let scene = engine.compute_layout(
        &record,
        ViewportDimensions {
            width: 80,
            height: 24,
        },
    );
    assert!(!scene.lines.is_empty());

    // Check click target handling
    let click = MouseClick { column: 5, row: 4 };
    let clicked_sec = engine.handle_click(click, &scene.click_targets);
    assert!(
        clicked_sec.is_some(),
        "Click on valid target row should return section index"
    );
}

#[test]
fn test_challenger2_viewport_click_bounds_handling() {
    let mut engine = ViewportLayoutEngine::new();
    let targets = vec![
        ClickTargetRect {
            section_index: 0,
            start_row: 1,
            end_row: 4,
        },
        ClickTargetRect {
            section_index: 1,
            start_row: 5,
            end_row: 8,
        },
        ClickTargetRect {
            section_index: 2,
            start_row: 9,
            end_row: 12,
        },
    ];

    // Click inside section 0
    let res0 = engine.handle_click(MouseClick { column: 10, row: 2 }, &targets);
    assert_eq!(res0, Some(0));

    // Click outside any section
    let res_none = engine.handle_click(
        MouseClick {
            column: 10,
            row: 20,
        },
        &targets,
    );
    assert_eq!(res_none, None);

    // Click on border row of section 1
    let res1 = engine.handle_click(MouseClick { column: 1, row: 5 }, &targets);
    assert_eq!(res1, Some(1));
}

#[test]
fn test_challenger2_live_log_discovery() {
    use snoop::live::find_latest_jsonl_log;

    // Test nonexistent directory
    let res_err = find_latest_jsonl_log("/nonexistent_directory_for_snoop_test_12345");
    assert!(
        res_err.is_err(),
        "Should return error for nonexistent directory"
    );

    // Test directory with jsonl files using tempdir
    let temp_dir = std::env::temp_dir().join("snoop_test_log_dir");
    let _ = std::fs::remove_dir_all(&temp_dir);
    let _ = std::fs::create_dir_all(&temp_dir);

    // Empty dir
    let res_empty = find_latest_jsonl_log(temp_dir.to_str().unwrap());
    assert!(
        res_empty.is_err(),
        "Should return error when no jsonl log files exist"
    );

    // Add jsonl files
    let log1 = temp_dir.join("capture_20260726_100000.jsonl");
    let log2 = temp_dir.join("capture_20260727_100000.jsonl");
    let _ = std::fs::write(&log1, "{}\n");
    let _ = std::fs::write(&log2, "{}\n");
    // Pin mtimes so the mtime-based "latest" selection is deterministic
    // regardless of filesystem mtime granularity.
    use std::time::{Duration, SystemTime};
    let times1 = std::fs::FileTimes::new().set_modified(SystemTime::UNIX_EPOCH);
    let times2 =
        std::fs::FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(60));
    let _ = std::fs::File::open(&log1).and_then(|f| f.set_times(times1));
    let _ = std::fs::File::open(&log2).and_then(|f| f.set_times(times2));

    let latest = find_latest_jsonl_log(temp_dir.to_str().unwrap()).unwrap();
    assert_eq!(
        latest, log2,
        "Should select the most-recently-modified log file"
    );

    // Cleanup
    let _ = std::fs::remove_dir_all(&temp_dir);
}
