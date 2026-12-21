//! CaptureStore — Deep module for empirical capture ingestion, storage, and querying.
//!
//! Unifies JSON/JSONL stream deserialization, legacy flat schema decoding,
//! recorded-path sidecar body resolution and SQLite transactional indexing
//! behind one cohesive repository seam.

use crate::models::{CaptureRecord, RunManifest};
use anyhow::Result;
use chrono::Utc;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

pub use crate::record_parser::{normalize_on_read, parse_legacy_flat_record, resolve_body_ref};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ArchiveReadReport {
    pub total_lines: usize,
    pub parsed_count: usize,
    pub skipped_count: usize,
    pub skipped_reasons: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CaptureArchive {
    pub path: String,
    pub records: Vec<CaptureRecord>,
    pub report: ArchiveReadReport,
}

impl CaptureArchive {
    /// Build a [`CaptureArchive`] from a `snoop.contract.v3` export bundle
    /// directory (`export.ndjson` + `bytes/<artifact_id>.*`). Records are
    /// filled only from the bundle's authorized sources — see
    /// `crate::bundle` for the frozen contract this implements and the
    /// exact fields left `None` (recorder-sidecar fields have no bundle
    /// equivalent). Per-exchange evidence gaps are available separately via
    /// `crate::bundle::BundleArchive::open(dir)?.limitations(exchange_id)`.
    pub fn from_bundle<P: AsRef<Path>>(dir: P) -> Result<Self> {
        crate::bundle::build_capture_archive(dir.as_ref())
    }

    /// Open and deserialize a capture file (.json or .jsonl), resolving sidecars.
    /// Delegates to [`CaptureArchive::from_bundle`] when `path` is a
    /// `snoop.contract.v3` bundle directory (`export.ndjson` + `bytes/`);
    /// that path never calls `resolve_body_ref` or otherwise treats bundle
    /// bytes as a capture-file sidecar. Plain capture-file behavior below is
    /// unchanged.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        if crate::bundle::looks_like_bundle(&path_buf) {
            return Self::from_bundle(&path_buf);
        }
        // A directory opens fine on Linux, but every `lines()` read then fails
        // with EISDIR and the loop below never ends.
        if path_buf.is_dir() {
            anyhow::bail!(
                "{} is a directory, not a capture file or contract bundle",
                path_buf.display()
            );
        }
        let path_str = path_buf.to_string_lossy().to_string();

        if let Ok(content) = std::fs::read_to_string(&path_buf) {
            let trimmed = content.trim();
            if let Ok(mut rec) = serde_json::from_str::<CaptureRecord>(trimmed) {
                normalize_on_read(&mut rec);
                return Ok(CaptureArchive {
                    path: path_str,
                    records: vec![rec],
                    report: ArchiveReadReport {
                        total_lines: 1,
                        parsed_count: 1,
                        skipped_count: 0,
                        skipped_reasons: Vec::new(),
                    },
                });
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if let Some(mut rec) = parse_legacy_flat_record(&val) {
                    normalize_on_read(&mut rec);
                    return Ok(CaptureArchive {
                        path: path_str,
                        records: vec![rec],
                        report: ArchiveReadReport {
                            total_lines: 1,
                            parsed_count: 1,
                            skipped_count: 0,
                            skipped_reasons: Vec::new(),
                        },
                    });
                }
            }
        }

        let file = File::open(&path_buf)?;
        let reader = BufReader::new(file);

        let mut records = Vec::new();
        let mut skipped_reasons = Vec::new();
        let mut total_lines = 0;

        for (idx, line_res) in reader.lines().enumerate() {
            total_lines += 1;
            let line_num = idx + 1;
            match line_res {
                Ok(line) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }

                    // 1. Try parsing current nested CaptureRecord
                    if let Ok(mut rec) = serde_json::from_str::<CaptureRecord>(trimmed) {
                        normalize_on_read(&mut rec);
                        records.push(rec);
                        continue;
                    }

                    // 2. Try parsing legacy flat record schema
                    if let Ok(flat_val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                        if let Some(mut rec) = parse_legacy_flat_record(&flat_val) {
                            normalize_on_read(&mut rec);
                            records.push(rec);
                            continue;
                        }
                    }

                    skipped_reasons
                        .push(format!("Line {}: unable to deserialize record", line_num));
                }
                Err(err) => {
                    skipped_reasons.push(format!("Line {}: IO read error: {}", line_num, err));
                }
            }
        }

        let parsed_count = records.len();
        let skipped_count = skipped_reasons.len();

        Ok(CaptureArchive {
            path: path_str,
            records,
            report: ArchiveReadReport {
                total_lines,
                parsed_count,
                skipped_count,
                skipped_reasons,
            },
        })
    }
}

#[derive(Debug, Clone)]
pub struct ImportReport {
    pub total_files: usize,
    pub imported_files: usize,
    pub skipped_files: usize,
    pub duplicates_in_batch: usize,
    pub total_exchanges_inserted: usize,
    pub failures: Vec<String>,
}

/// Unified Empirical Database and Capture Repository.
pub struct EmpiricalDb {
    pub conn: Connection,
}

pub type CaptureStore = EmpiricalDb;

impl EmpiricalDb {
    pub fn open<P: AsRef<Path>>(db_path: P) -> Result<Self> {
        let path = db_path.as_ref();
        if let Some(parent) = path.parent() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(parent).ok();
        }

        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(30))?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 30000;",
        )?;
        let mut db = Self { conn };
        let mut attempts = 0;
        loop {
            match db.migrate() {
                Ok(()) => break,
                Err(e) => {
                    attempts += 1;
                    if attempts >= 30 {
                        return Err(e);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
        Ok(db)
    }

    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        let mut db = Self { conn };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&mut self) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS capture_artifacts (
                capture_id TEXT PRIMARY KEY,
                file_path TEXT NOT NULL,
                content_digest TEXT NOT NULL UNIQUE,
                schema_version TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                imported_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                capture_id TEXT NOT NULL REFERENCES capture_artifacts(capture_id),
                harness_name TEXT NOT NULL,
                harness_version TEXT,
                executable_path TEXT NOT NULL,
                started_at TEXT NOT NULL,
                manifest_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS exchanges (
                exchange_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL REFERENCES runs(run_id),
                sequence_no INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                method TEXT NOT NULL,
                url TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                model_id TEXT NOT NULL,
                transport_flags TEXT NOT NULL,
                request_headers_json TEXT NOT NULL,
                request_body_json TEXT,
                response_headers_json TEXT NOT NULL,
                response_body_json TEXT
            );

            CREATE TABLE IF NOT EXISTS experiments (
                experiment_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                control_run_id TEXT NOT NULL REFERENCES runs(run_id),
                treatment_run_id TEXT NOT NULL REFERENCES runs(run_id),
                declared_lever TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS diff_results (
                diff_id TEXT PRIMARY KEY,
                experiment_id TEXT NOT NULL REFERENCES experiments(experiment_id),
                policy_name TEXT NOT NULL,
                field_pointer TEXT NOT NULL,
                control_value TEXT,
                treatment_value TEXT,
                delta_kind TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS attribution_assertions (
                assertion_id TEXT PRIMARY KEY,
                experiment_id TEXT NOT NULL REFERENCES experiments(experiment_id),
                rule_id TEXT NOT NULL,
                rule_version TEXT NOT NULL,
                status TEXT NOT NULL,
                source_category TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                evaluated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS assertion_evidence (
                assertion_id TEXT NOT NULL REFERENCES attribution_assertions(assertion_id),
                diff_id TEXT NOT NULL REFERENCES diff_results(diff_id),
                PRIMARY KEY (assertion_id, diff_id)
            );

            CREATE TABLE IF NOT EXISTS import_failures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL,
                line_number INTEGER NOT NULL,
                reason TEXT NOT NULL,
                failed_at TEXT NOT NULL
            );
            ",
        )?;

        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
            params![Utc::now().to_rfc3339()],
        )?;

        // v2: run labels were the wire's self-declaration under older
        // fingerprint rules. Recompute from stored data with the same
        // precedence as import: provenance > wire identity from headers.
        let v2_applied: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 2)",
            [],
            |r| r.get(0),
        )?;
        if !v2_applied {
            let rows: Vec<(String, String, Option<String>)> = tx
                .prepare(
                    "SELECT r.run_id, r.manifest_json,
                            (SELECT e.request_headers_json FROM exchanges e
                              WHERE e.run_id = r.run_id ORDER BY e.sequence_no LIMIT 1)
                     FROM runs r",
                )?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<std::result::Result<_, _>>()?;
            for (run_id, manifest_json, headers_json) in rows {
                let from_provenance = serde_json::from_str::<RunManifest>(&manifest_json)
                    .ok()
                    .map(|m| m.harness_name)
                    .filter(|s| !s.is_empty());
                let label = match from_provenance {
                    Some(name) => name,
                    None => {
                        let headers: BTreeMap<String, String> = headers_json
                            .and_then(|h| serde_json::from_str(&h).ok())
                            .unwrap_or_default();
                        crate::shape_extractor::detect_harness_from_headers(&headers)
                    }
                };
                tx.execute(
                    "UPDATE runs SET harness_name = ?1 WHERE run_id = ?2",
                    params![label, run_id],
                )?;
            }
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (2, ?1)",
                params![Utc::now().to_rfc3339()],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    pub fn import_archive(
        &mut self,
        archive: &CaptureArchive,
        file_path: &str,
        content_digest: &str,
        file_size: u64,
    ) -> Result<Option<usize>> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM capture_artifacts WHERE content_digest = ?1",
                params![content_digest],
                |row| row.get(0),
            )
            .unwrap_or(0);

        if count > 0 {
            tx.rollback()?;
            return Ok(None);
        }

        let inserted =
            Self::import_archive_in_tx(&tx, archive, file_path, content_digest, file_size)?;
        tx.commit()?;
        Ok(Some(inserted))
    }

    pub fn import_archive_in_tx(
        tx: &rusqlite::Transaction<'_>,
        archive: &CaptureArchive,
        file_path: &str,
        content_digest: &str,
        file_size: u64,
    ) -> Result<usize> {
        let capture_id = format!("cap_{}", uuid::Uuid::now_v7());
        let run_id = format!("run_{}", uuid::Uuid::now_v7());
        let now_str = Utc::now().to_rfc3339();

        let res = tx.execute(
            "INSERT INTO capture_artifacts (capture_id, file_path, content_digest, schema_version, file_size, imported_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                capture_id,
                file_path,
                content_digest,
                "snoop.v2",
                file_size,
                now_str
            ],
        );

        if let Err(rusqlite::Error::SqliteFailure(err, _)) = res {
            if err.code == rusqlite::ErrorCode::ConstraintViolation {
                return Ok(0);
            }
        }

        // Run identity: provenance (snoop ran the harness) beats channel
        // (operator named it) beats the wire's self-declaration.
        let harness_name = archive
            .records
            .first()
            .map(|r| {
                r.provenance
                    .as_ref()
                    .map(|p| p.harness_name.as_str())
                    .filter(|s| !s.is_empty())
                    .or(Some(r.channel.as_str()).filter(|s| !s.is_empty()))
                    .unwrap_or(r.request.harness.as_str())
            })
            .unwrap_or("unknown");

        let started_at = archive
            .records
            .first()
            .and_then(|r| r.provenance.as_ref().map(|p| p.started_at.as_str()))
            .or_else(|| archive.records.first().map(|r| r.timestamp.as_str()))
            .unwrap_or(&now_str);

        let manifest_json = archive
            .records
            .first()
            .and_then(|r| r.provenance.as_ref())
            .map(|p| serde_json::to_string(p).unwrap_or_default())
            .unwrap_or_else(|| "{}".to_string());

        tx.execute(
            "INSERT INTO runs (run_id, capture_id, harness_name, harness_version, executable_path, started_at, manifest_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                run_id,
                capture_id,
                harness_name,
                Option::<String>::None,
                "snoop",
                started_at,
                manifest_json
            ],
        )?;

        let mut inserted_count = 0;
        for (seq, rec) in archive.records.iter().enumerate() {
            let exchange_id = format!("ex_{}", uuid::Uuid::now_v7());
            let req_headers_json = serde_json::to_string(&rec.request.headers).unwrap_or_default();
            let req_body_json = rec
                .request
                .raw_body_json
                .as_ref()
                .map(|b| serde_json::to_string(b).unwrap_or_default());
            let resp_headers_json =
                serde_json::to_string(&rec.response.headers).unwrap_or_default();
            let resp_body_json = Some(rec.response.body_preview.clone());
            let flags_json = serde_json::to_string(&rec.transport_flags).unwrap_or_default();

            tx.execute(
                "INSERT INTO exchanges (
                    exchange_id, run_id, sequence_no, timestamp, duration_ms,
                    method, url, http_status, model_id, transport_flags,
                    request_headers_json, request_body_json, response_headers_json, response_body_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    exchange_id,
                    run_id,
                    seq as i64,
                    rec.timestamp,
                    rec.duration_ms,
                    rec.request.method,
                    rec.request.target_url,
                    rec.response.status as i64,
                    rec.request.model,
                    flags_json,
                    req_headers_json,
                    req_body_json,
                    resp_headers_json,
                    resp_body_json,
                ],
            )?;
            inserted_count += 1;
        }

        Ok(inserted_count)
    }

    pub fn import_artifacts<P: AsRef<Path>>(
        &mut self,
        paths: &[P],
        dry_run: bool,
    ) -> Result<ImportReport> {
        let mut report = ImportReport {
            total_files: paths.len(),
            imported_files: 0,
            skipped_files: 0,
            duplicates_in_batch: 0,
            total_exchanges_inserted: 0,
            failures: Vec::new(),
        };

        let mut batch_digests: HashSet<String> = HashSet::new();

        for p in paths {
            let path_ref = p.as_ref();
            let path_str = path_ref.to_string_lossy().to_string();

            if !path_ref.exists() {
                report
                    .failures
                    .push(format!("{}: file does not exist", path_str));
                continue;
            }

            let mut file = match File::open(path_ref) {
                Ok(f) => f,
                Err(e) => {
                    report
                        .failures
                        .push(format!("{}: open error: {}", path_str, e));
                    continue;
                }
            };

            let mut buffer = Vec::new();
            if let Err(e) = file.read_to_end(&mut buffer) {
                report
                    .failures
                    .push(format!("{}: read error: {}", path_str, e));
                continue;
            }

            let file_size = buffer.len() as u64;
            let mut hasher = Sha256::new();
            hasher.update(&buffer);
            let content_digest = format!("{:x}", hasher.finalize());

            if batch_digests.contains(&content_digest) {
                report.duplicates_in_batch += 1;
                continue;
            }

            let count: i64 = self
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM capture_artifacts WHERE content_digest = ?1",
                    params![content_digest],
                    |row| row.get(0),
                )
                .unwrap_or(0);

            if count > 0 {
                report.skipped_files += 1;
                continue;
            }

            let archive = match CaptureArchive::open(path_ref) {
                Ok(a) => a,
                Err(e) => {
                    report
                        .failures
                        .push(format!("{}: parse error: {}", path_str, e));
                    continue;
                }
            };

            if dry_run {
                report.imported_files += 1;
                batch_digests.insert(content_digest);
                report.total_exchanges_inserted += archive.records.len();
                continue;
            }

            match self.import_archive(&archive, &path_str, &content_digest, file_size) {
                Ok(Some(count)) => {
                    report.imported_files += 1;
                    batch_digests.insert(content_digest);
                    report.total_exchanges_inserted += count;
                }
                Ok(None) => {
                    report.skipped_files += 1;
                }
                Err(e) => {
                    report
                        .failures
                        .push(format!("{}: import error: {}", path_str, e));
                }
            }
        }

        Ok(report)
    }

    pub fn query(&self, sql: &str) -> Result<Vec<Vec<String>>> {
        let mut stmt = self.conn.prepare(sql)?;
        let col_count = stmt.column_count();

        let rows = stmt.query_map([], |row| {
            let mut row_vec = Vec::with_capacity(col_count);
            for idx in 0..col_count {
                let val: rusqlite::types::Value = row.get(idx)?;
                let str_repr = match val {
                    rusqlite::types::Value::Null => "NULL".to_string(),
                    rusqlite::types::Value::Integer(i) => i.to_string(),
                    rusqlite::types::Value::Real(r) => r.to_string(),
                    rusqlite::types::Value::Text(t) => t,
                    rusqlite::types::Value::Blob(b) => format!("<blob len={}>", b.len()),
                };
                row_vec.push(str_repr);
            }
            Ok(row_vec)
        })?;

        let mut result = Vec::new();
        for r in rows {
            result.push(r?);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{RequestLogRecord, ResponseLogRecord};
    use std::collections::BTreeMap;

    #[test]
    fn test_store_in_memory_import_and_query() {
        let mut db = CaptureStore::in_memory().unwrap();
        let archive = CaptureArchive {
            path: "test.jsonl".to_string(),
            records: vec![CaptureRecord {
                evidence: Default::default(),
                exchange_id: String::new(),
                timestamp: "2026-08-13T20:00:00Z".to_string(),
                duration_ms: 42,
                request: RequestLogRecord {
                    method: "POST".to_string(),
                    target_url: "https://api.anthropic.com/v1/messages".to_string(),
                    target_host: "api.anthropic.com".to_string(),
                    path: "/v1/messages".to_string(),
                    headers: BTreeMap::new(),
                    harness: "pi".to_string(),
                    model: "claude-3-7-sonnet".to_string(),
                    known_params: Default::default(),
                    unknown_params: Default::default(),
                    raw_body_json: Some(serde_json::json!({"model": "claude-3-7-sonnet"})),
                    body_ref: None,
                    body_shape: None,
                    carving: None,
                    ..Default::default()
                },
                response: ResponseLogRecord::default(),
                provenance: None,
                recorder: None,
                ws: None,
                stdio: None,
                channel: String::new(),
                probe_id: None,
                transport_flags: vec![],
            }],
            report: ArchiveReadReport {
                total_lines: 1,
                parsed_count: 1,
                skipped_count: 0,
                skipped_reasons: vec![],
            },
        };

        let inserted = db
            .import_archive(&archive, "test.jsonl", "hash123", 100)
            .unwrap();
        assert_eq!(inserted, Some(1));

        let rows = db
            .query("SELECT harness_name, executable_path FROM runs")
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0], "pi");
    }

    #[test]
    fn test_migration_v2_relabels_runs_from_stored_headers() {
        let mut db = CaptureStore::in_memory().unwrap();
        // Simulate a pre-v2 database: a run labeled under the old collapsed
        // fingerprint, whose stored headers say claude-cli.
        db.conn
            .execute_batch(
                "DELETE FROM schema_migrations WHERE version = 2;
                 INSERT INTO capture_artifacts VALUES ('c1','f','d1','snoop.v2',1,'t');
                 INSERT INTO runs VALUES ('r1','c1','Claude Code / pi',NULL,'snoop','t','{}');
                 INSERT INTO exchanges VALUES ('e1','r1',0,'t',1,'POST','u',200,'m','[]',
                   '{\"user-agent\":\"claude-cli/2.1.220 (external, cli)\"}',NULL,'{}',NULL);
                 INSERT INTO runs VALUES ('r2','c1','Bun/1.4.0',NULL,'snoop','t',
                   '{\"capture_schema\":\"snoop.v2\",\"capture_id\":\"c\",\"run_id\":\"r2\",\"started_at\":\"t\",\"harness_name\":\"pi\",\"harness_version\":null,\"executable_path\":\"pi\",\"args\":[],\"cwd\":\"/\",\"environment_snapshot\":{},\"extensions\":[],\"redaction_policy\":\"hash_secrets_v1\"}');",
            )
            .unwrap();

        db.migrate().unwrap();

        let rows = db
            .query("SELECT run_id, harness_name FROM runs ORDER BY run_id")
            .unwrap();
        assert_eq!(rows[0], vec!["r1".to_string(), "claude-code".to_string()]);
        // Provenance wins over the wire label.
        assert_eq!(rows[1], vec!["r2".to_string(), "pi".to_string()]);
    }
}
