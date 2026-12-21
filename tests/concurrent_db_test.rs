use snoop::db::EmpiricalDb;
use snoop::models::{CaptureRecord, KnownParams, RequestLogRecord, ResponseLogRecord};
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;
use std::thread;
use tempfile::NamedTempFile;

#[test]
fn empirical_stress_concurrent_db_ingestion_and_idempotence() {
    let tmp_db = NamedTempFile::new().unwrap();
    let db_path = Arc::new(tmp_db.path().to_path_buf());

    // 1. Initialize DB schema
    let _init_db = EmpiricalDb::open(&*db_path).expect("Failed to initialize DB");

    // 2. Spawn 10 concurrent threads inserting unique records
    let mut handles = vec![];
    for i in 0..10 {
        let db_p = Arc::clone(&db_path);
        let handle = thread::spawn(move || {
            let mut req_headers = BTreeMap::new();
            req_headers.insert("x-rec-id".to_string(), format!("rec-{}", i));

            let rec = CaptureRecord {
                evidence: Default::default(),
                exchange_id: String::new(),
                timestamp: "2026-07-26T00:00:00Z".to_string(),
                duration_ms: 100,
                provenance: None,
                recorder: None,
                ws: None,
                stdio: None,
                channel: String::new(),
                probe_id: None,
                transport_flags: vec!["reframed-by-snoop".to_string()],
                request: RequestLogRecord {
                    target_url: "https://api.anthropic.com/v1/messages".to_string(),
                    method: "POST".to_string(),
                    target_host: "api.anthropic.com".to_string(),
                    path: "/v1/messages".to_string(),
                    headers: req_headers,
                    harness: "curl".to_string(),
                    model: "claude-3-5-sonnet".to_string(),
                    known_params: KnownParams {
                        model: Some("claude-3-5-sonnet".to_string()),
                        max_tokens: Some(1000),
                        temperature: None,
                        system_prompt_len: 10,
                        messages_count: 1,
                        tools_count: 0,
                        tools_list: vec![],
                        thinking: None,
                        stream: Some(false),
                    },
                    raw_body_json: None,
                    body_ref: None,
                    unknown_params: BTreeMap::new(),
                    body_shape: None,
                    carving: None,
                    ..Default::default()
                },
                response: ResponseLogRecord {
                    status: 200,
                    headers: BTreeMap::new(),
                    body_preview: "{}".to_string(),
                    bytes_len: 2,
                    sse_events_count: 0,
                    sse_event_counts: BTreeMap::new(),
                    body_ref: None,
                    raw_body_json: None,
                    timing_ref: None,
                    carving: None,
                    ..Default::default()
                },
            };

            let jsonl_record = serde_json::to_string(&rec).unwrap();
            let mut tmp_file = NamedTempFile::new().unwrap();
            writeln!(tmp_file, "{}", jsonl_record).unwrap();
            tmp_file.flush().unwrap();
            let temp_path = tmp_file.into_temp_path();

            let mut db = EmpiricalDb::open(&*db_p).map_err(|e| format!("Open error: {}", e))?;
            let report = db
                .import_artifacts(&[&temp_path], false)
                .map_err(|e| format!("Import error: {}", e))?;
            Ok::<(usize, usize, usize), String>((
                report.imported_files,
                report.skipped_files,
                report.total_exchanges_inserted,
            ))
        });
        handles.push(handle);
    }

    let mut success_count = 0;
    let mut failures = vec![];
    for h in handles {
        match h.join().unwrap() {
            Ok((imported, skipped, count)) => {
                println!(
                    "Thread: imported={}, skipped={}, inserted={}",
                    imported, skipped, count
                );
                if count == 1 && imported == 1 {
                    success_count += 1;
                }
            }
            Err(e) => failures.push(e),
        }
    }

    println!(
        "Concurrent Ingestion: {}/10 succeeded. Failures: {:#?}",
        success_count, failures
    );
    assert_eq!(
        success_count, 10,
        "All 10 concurrent imports must succeed without SQLite locking errors"
    );
}
