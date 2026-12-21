//! Opt-in import of a real exporter bundle into an isolated reference database.
//!
//! This test checks `snoop.contract.v3` against the reference schema, not a production database.
//!
//! Required env (ignored unless `--ignored`):
//! - `SNOOP_CONTRACT_EXPORT` — exporter `export.ndjson`
//! - `SNOOP_CONTRACT_EVIDENCE_ROOT` — canonical artifact/output root. Artifact
//!   `path` values are relative to the bundle, so this is the export directory.
//! - `SNOOP_CONTRACT_IMPORT_DB` — fresh SQLite path under that root
//!
//! Optional: `SNOOP_CONTRACT_QUERY_SUMMARY` (defaults to `<db-stem>.query-summary.json`).
//!
//! Invocation after a capture RUN directory exists:
//! ```text
//! cd "$(git rev-parse --show-toplevel)" && \
//! SNOOP_CONTRACT_EXPORT=$RUN/export/export.ndjson \
//! SNOOP_CONTRACT_EVIDENCE_ROOT=$RUN/export \
//! SNOOP_CONTRACT_IMPORT_DB=$RUN/export/import.sqlite \
//! SNOOP_CONTRACT_QUERY_SUMMARY=$RUN/export/import.query-summary.json \
//! cargo test --test callback_contract_pipeline_test -- --ignored --nocapture
//! ```

use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

#[path = "support/contract_import.rs"]
mod contract_import;
use contract_import::import;

const SCHEMA: &str = include_str!("fixtures/contract-v3/schema.sql");

const JSON_COLUMNS: &[&str] = &[
    "reported_models",
    "headers",
    "terminal",
    "omissions",
    "provenance",
];

fn env_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var(name).unwrap_or_else(|_| panic!("missing {name}")))
}

fn is_live_db_path(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()) == Some("modelschemas.sqlite")
        || path.components().any(|c| c.as_os_str() == "llm-db")
}

fn sql_cell_to_json(column: &str, value: rusqlite::types::Value) -> Value {
    match value {
        rusqlite::types::Value::Null => Value::Null,
        rusqlite::types::Value::Integer(n) => json!(n),
        rusqlite::types::Value::Real(n) => json!(n),
        rusqlite::types::Value::Text(s) if JSON_COLUMNS.contains(&column) => {
            serde_json::from_str(&s).unwrap_or(Value::String(s))
        }
        rusqlite::types::Value::Text(s) => Value::String(s),
        rusqlite::types::Value::Blob(_) => Value::String("<blob>".into()),
    }
}

/// Resolve a not-yet-created output path under `root`. Does not create directories.
fn resolve_fresh_under_root(root: &Path, path: &Path) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err("empty output path".into());
    }
    if is_live_db_path(path) {
        return Err(format!(
            "refusing protected database path {}",
            path.display()
        ));
    }
    match path.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("refusing symlink {}", path.display()));
        }
        Ok(_) => {
            return Err(format!("refusing existing output {}", path.display()));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("stat {}: {err}", path.display())),
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("output path missing file name: {}", path.display()))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut cursor = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| err.to_string())?
            .join(parent)
    };
    let mut missing = Vec::new();
    loop {
        match cursor.symlink_metadata() {
            Ok(_) => break,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let name = cursor
                    .file_name()
                    .ok_or_else(|| format!("cannot resolve parent {}", cursor.display()))?
                    .to_os_string();
                if matches!(name.to_str(), Some(".") | Some("..")) {
                    return Err(
                        "output path must not use . or .. after the existing ancestor".into(),
                    );
                }
                missing.push(name);
                cursor = cursor
                    .parent()
                    .ok_or("output path has no existing ancestor")?
                    .to_path_buf();
            }
            Err(err) => return Err(format!("stat {}: {err}", cursor.display())),
        }
    }
    let mut resolved = cursor
        .canonicalize()
        .map_err(|err| format!("canonicalize {}: {err}", cursor.display()))?;
    for name in missing.into_iter().rev() {
        if Path::new(&name)
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err("output path must not use . or .. components".into());
        }
        resolved.push(name);
    }
    resolved.push(file_name);
    if is_live_db_path(&resolved) {
        return Err(format!(
            "refusing protected database path {}",
            resolved.display()
        ));
    }
    if !resolved.starts_with(root) {
        return Err(format!(
            "output {} is not under evidence root {}",
            resolved.display(),
            root.display()
        ));
    }
    Ok(resolved)
}

fn distinct_fresh_outputs(
    root: &Path,
    db: &Path,
    summary: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    let db = resolve_fresh_under_root(root, db)?;
    let summary = resolve_fresh_under_root(root, summary)?;
    if db == summary {
        return Err(format!(
            "database and summary must be distinct paths, both are {}",
            db.display()
        ));
    }
    Ok((db, summary))
}

fn load_records(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("ndjson: {e}: {line}")))
        .collect()
}

fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn field<'a>(record: &'a Value, name: &str) -> &'a str {
    record[name].as_str().unwrap_or_default()
}

/// Exchanges the bundle itself declares as live observations.
fn live_exchange_ids(records: &[Value]) -> BTreeSet<String> {
    records
        .iter()
        .filter(|record| {
            field(record, "kind") == "exchange"
                && field(record, "evidence_class") == "live-observation"
        })
        .map(|record| field(record, "exchange_id").to_string())
        .collect()
}

/// How many rows each live view must hold, derived from the input rows and
/// the view definitions in the reference schema rather than assumed to be
/// zero. A mock bundle yields zeros; a configured real-provider bundle
/// yields its eligible rows, so the same assertion serves both.
///
/// `request_facts` and `response_facts` are one row per observed pointer of a
/// live exchange (`response_facts` joins `stream_events` on the primary key,
/// so it cannot multiply rows). `catalog_facts` keeps only direct-origin
/// catalog rows, keyed by the host that served them; gateway listings never
/// become catalog facts. No host map is seeded or consulted.
fn expected_live_counts(records: &[Value]) -> (i64, i64, i64) {
    let live = live_exchange_ids(records);
    let of_kind = |kind: &str| -> i64 {
        records
            .iter()
            .filter(|record| {
                field(record, "kind") == kind && live.contains(field(record, "exchange_id"))
            })
            .count() as i64
    };

    let catalog = records
        .iter()
        .filter(|record| {
            field(record, "kind") == "model_catalog"
                && live.contains(field(record, "exchange_id"))
                && field(record, "origin") == "direct"
        })
        .count() as i64;

    (of_kind("request_path"), of_kind("response_path"), catalog)
}

/// Rows that reached a live view from an exchange the bundle did not declare
/// live. Always zero: attribution cannot be acquired by joining.
fn nonlive_rows_in_live_views(db: &Connection, records: &[Value]) -> i64 {
    let live = live_exchange_ids(records);
    let quoted: Vec<String> = live
        .iter()
        .map(|id| format!("'{}'", id.replace('\'', "''")))
        .collect();
    let set = if quoted.is_empty() {
        "''".to_string()
    } else {
        quoted.join(",")
    };
    [
        "live_request_facts",
        "live_response_facts",
        "live_catalog_facts",
    ]
    .iter()
    .map(|view| {
        count(
            db,
            &format!("SELECT count(*) FROM {view} WHERE exchange_id NOT IN ({set})"),
        )
    })
    .sum()
}

fn json_rows(db: &Connection, sql: &str) -> Vec<Value> {
    let mut stmt = db.prepare(sql).unwrap();
    let columns: Vec<String> = stmt
        .column_names()
        .iter()
        .map(|n| (*n).to_string())
        .collect();
    stmt.query_map([], |row| {
        let mut object = serde_json::Map::new();
        for (index, name) in columns.iter().enumerate() {
            let value: rusqlite::types::Value = row.get(index)?;
            object.insert(name.clone(), sql_cell_to_json(name, value));
        }
        Ok(Value::Object(object))
    })
    .unwrap()
    .collect::<rusqlite::Result<Vec<_>>>()
    .unwrap()
}

fn default_summary_path(db_path: &Path) -> PathBuf {
    let stem = db_path
        .file_stem()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("import"));
    db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(stem.with_extension("query-summary.json"))
}

#[test]
fn refuses_same_db_and_summary_path() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let path = root.join("import.sqlite");
    let err = distinct_fresh_outputs(&root, &path, &path).unwrap_err();
    assert!(err.contains("distinct"), "{err}");
}

#[test]
fn refuses_existing_output_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let existing = root.join("import.sqlite");
    fs::write(&existing, b"x").unwrap();
    let err = resolve_fresh_under_root(&root, &existing).unwrap_err();
    assert!(err.contains("existing"), "{err}");
}

#[test]
fn preserves_text_123_for_non_json_columns() {
    let text = rusqlite::types::Value::Text("123".into());
    assert_eq!(
        sql_cell_to_json("requested_model", text.clone()),
        json!("123")
    );
    assert_eq!(sql_cell_to_json("probe_id", text.clone()), json!("123"));
    assert_eq!(
        sql_cell_to_json(
            "reported_models",
            rusqlite::types::Value::Text("[1]".into())
        ),
        json!([1])
    );
}

#[test]
#[ignore = "set SNOOP_CONTRACT_EXPORT, SNOOP_CONTRACT_EVIDENCE_ROOT, SNOOP_CONTRACT_IMPORT_DB"]
fn import_real_exporter_bundle_into_isolated_reference_db() {
    let export = env_path("SNOOP_CONTRACT_EXPORT");
    let evidence_root = env_path("SNOOP_CONTRACT_EVIDENCE_ROOT")
        .canonicalize()
        .expect("SNOOP_CONTRACT_EVIDENCE_ROOT must exist");
    let db_requested = env_path("SNOOP_CONTRACT_IMPORT_DB");
    let summary_requested = std::env::var("SNOOP_CONTRACT_QUERY_SUMMARY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_summary_path(&db_requested));

    let (db_path, summary_path) =
        distinct_fresh_outputs(&evidence_root, &db_requested, &summary_requested)
            .unwrap_or_else(|err| panic!("{err}"));

    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    if let Some(parent) = summary_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }

    let records = load_records(&export);
    assert!(
        !records.is_empty(),
        "exporter bundle is empty: {}",
        export.display()
    );

    File::create_new(&db_path).unwrap_or_else(|err| {
        panic!("create_new database {}: {err}", db_path.display());
    });
    let mut db = Connection::open(&db_path).unwrap();
    db.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    db.execute_batch(SCHEMA).unwrap();
    import(&mut db, &evidence_root, &records).unwrap();

    let fk = count(&db, "SELECT count(*) FROM pragma_foreign_key_check");
    assert_eq!(fk, 0, "foreign_key_check");

    let live_request = count(&db, "SELECT count(*) FROM live_request_facts");
    let live_response = count(&db, "SELECT count(*) FROM live_response_facts");
    let live_catalog = count(&db, "SELECT count(*) FROM live_catalog_facts");
    // The live views must hold exactly the rows the bundle's own live
    // exchanges are eligible for: zero for a fixture bundle, and the eligible
    // rows for a configured real-provider bundle. Asserting zero
    // unconditionally would make this procedure unusable for the second case.
    let (expected_request, expected_response, expected_catalog) = expected_live_counts(&records);
    assert_eq!(
        live_request, expected_request,
        "live_request_facts must match the bundle's live request pointers"
    );
    assert_eq!(
        live_response, expected_response,
        "live_response_facts must match the bundle's live response pointers"
    );
    assert_eq!(
        live_catalog, expected_catalog,
        "live_catalog_facts must match the direct-origin catalog rows of live exchanges"
    );
    let nonlive_leak = nonlive_rows_in_live_views(&db, &records);
    assert_eq!(
        nonlive_leak, 0,
        "rows from non-live exchanges reached a live view"
    );

    let summary = json!({
        "importer": "snoop.contract.v3 reference importer",
        "consumer_decision": "none — reference run only",
        "export": export.display().to_string(),
        "evidence_root": evidence_root.display().to_string(),
        "database": db_path.display().to_string(),
        "foreign_key_violations": fk,
        "live_request_facts": live_request,
        "live_response_facts": live_response,
        "live_catalog_facts": live_catalog,
        "expected_live_request_facts": expected_request,
        "expected_live_response_facts": expected_response,
        "expected_live_catalog_facts": expected_catalog,
        "nonlive_rows_in_live_views": nonlive_leak,
        "live_exchanges": live_exchange_ids(&records).len(),
        "request_pointers": json_rows(
            &db,
            "SELECT exchange_id, path, json_extract(record, '$.json_type') AS json_type
             FROM request_observed ORDER BY exchange_id, path"
        ),
        "status_models_headers": json_rows(
            &db,
            "SELECT exchange_id, status,
                    json_extract(record, '$.requested_model') AS requested_model,
                    json_extract(record, '$.reported_models') AS reported_models,
                    json_extract(record, '$.headers') AS headers
             FROM exchanges ORDER BY exchange_id"
        ),
        "ordered_events": json_rows(
            &db,
            "SELECT s.exchange_id, s.event_index,
                    json_extract(s.record, '$.wire_event') AS wire_event,
                    json_extract(s.record, '$.data_type') AS data_type
             FROM stream_events s ORDER BY s.exchange_id, s.event_index"
        ),
        "terminal_and_transport": json_rows(
            &db,
            "SELECT exchange_id, transport, status,
                    json_extract(record, '$.terminal') AS terminal,
                    request_evidence, response_evidence,
                    json_extract(record, '$.omissions') AS omissions
             FROM exchanges ORDER BY exchange_id"
        ),
        "provenance": json_rows(
            &db,
            "SELECT exchange_id,
                    json_extract(record, '$.channel') AS channel,
                    json_extract(record, '$.probe_id') AS probe_id,
                    json_extract(record, '$.observed_at') AS observed_at,
                    json_extract(record, '$.derivation_version') AS derivation_version,
                    json_extract(record, '$.provenance') AS provenance
             FROM exchanges ORDER BY exchange_id"
        ),
        "artifact_digests": json_rows(
            &db,
            "SELECT artifact_id, path, bytes_len FROM capture_artifacts ORDER BY artifact_id"
        ),
    });

    let mut summary_file = File::create_new(&summary_path).unwrap_or_else(|err| {
        panic!("create_new summary {}: {err}", summary_path.display());
    });
    summary_file
        .write_all(serde_json::to_string_pretty(&summary).unwrap().as_bytes())
        .unwrap();
}

#[path = "support/synthetic_bundle.rs"]
mod synthetic_bundle;
use synthetic_bundle::root as fixture_root;
/// The synthetic bundle, and the same bundle relabeled in memory as a live
/// observation. Relabeling here builds a synthetic second case for the view
/// filters; it is not a way to reclassify real exported evidence.
fn fixture_records(evidence_class: &str) -> Vec<Value> {
    let path = fixture_root().join("export.ndjson");
    let mut records = load_records(&path);
    for record in &mut records {
        record["evidence_class"] = json!(evidence_class);
    }
    records
}

/// Schema-only database: catalog facts need no seeding. Direct-origin rows
/// are facts keyed by serving host; gateway-origin rows never are.
fn seeded_database() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    db
}

#[test]
fn mock_rows_stay_out_of_live_views_and_live_rows_appear_in_them() {
    // Mock bundle: eligible-row arithmetic yields zero, and the views agree.
    let mock = fixture_records("mock-serialization");
    let mut db = seeded_database();
    import(&mut db, &fixture_root(), &mock).unwrap();
    let (request, response, catalog) = expected_live_counts(&mock);
    assert_eq!((request, response, catalog), (0, 0, 0));
    assert_eq!(count(&db, "SELECT count(*) FROM live_request_facts"), 0);
    assert_eq!(count(&db, "SELECT count(*) FROM live_response_facts"), 0);
    assert_eq!(count(&db, "SELECT count(*) FROM live_catalog_facts"), 0);
    // The rows exist; only their evidence class keeps them out.
    assert!(count(&db, "SELECT count(*) FROM request_facts") > 0);
    assert_eq!(nonlive_rows_in_live_views(&db, &mock), 0);

    // Same bundle labeled live: the views now hold exactly the eligible rows.
    let live = fixture_records("live-observation");
    let mut db = seeded_database();
    import(&mut db, &fixture_root(), &live).unwrap();
    let (request, response, catalog) = expected_live_counts(&live);
    assert!(
        request > 0 && response > 0,
        "fixture must exercise pointers"
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM live_request_facts"),
        request
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM live_response_facts"),
        response
    );
    assert_eq!(
        count(&db, "SELECT count(*) FROM live_catalog_facts"),
        catalog
    );
    assert_eq!(nonlive_rows_in_live_views(&db, &live), 0);
}

#[test]
fn gateway_catalog_rows_never_count_as_live_catalog_facts() {
    let live = fixture_records("live-observation");
    let mut db = seeded_database();
    import(&mut db, &fixture_root(), &live).unwrap();

    let (_, _, catalog) = expected_live_counts(&live);
    let gateway_rows = live
        .iter()
        .filter(|record| {
            field(record, "kind") == "model_catalog" && field(record, "origin") != "direct"
        })
        .count();
    assert!(gateway_rows > 0, "fixture must contain gateway listings");
    // The expectation is derived with the view's own filters, so gateway
    // listings are excluded from it as well as from the view.
    assert_eq!(
        count(&db, "SELECT count(*) FROM live_catalog_facts"),
        catalog
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM live_catalog_facts WHERE exchange_id IN \
             (SELECT exchange_id FROM model_catalog_observed WHERE json_extract(record, '$.origin') <> 'direct')"
        ),
        0,
        "no gateway-origin row reaches catalog facts"
    );
}

#[cfg(unix)]
#[test]
fn refuses_symlink_output() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let target = root.join("target.sqlite");
    fs::write(&target, b"x").unwrap();
    let link = root.join("import.sqlite");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let err = resolve_fresh_under_root(&root, &link).unwrap_err();
    assert!(err.contains("symlink"), "{err}");
}
