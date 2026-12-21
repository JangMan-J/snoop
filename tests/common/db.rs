#![allow(dead_code)]

use rusqlite::Connection;
use std::path::Path;

pub fn query_db<P: AsRef<Path>>(db_path: P, sql: &str) -> Vec<Vec<String>> {
    let conn = Connection::open(db_path).expect("Failed to open SQLite database for query");
    let mut stmt = conn.prepare(sql).expect("Failed to prepare SQL statement");
    let col_count = stmt.column_count();
    let mut rows = stmt.query([]).expect("Failed to execute SQL query");

    let mut results = Vec::new();
    while let Ok(Some(row)) = rows.next() {
        let mut row_vec = Vec::new();
        for i in 0..col_count {
            let val: rusqlite::types::Value = row.get(i).unwrap_or(rusqlite::types::Value::Null);
            let s = match val {
                rusqlite::types::Value::Null => "null".to_string(),
                rusqlite::types::Value::Integer(n) => n.to_string(),
                rusqlite::types::Value::Real(f) => f.to_string(),
                rusqlite::types::Value::Text(t) => t,
                rusqlite::types::Value::Blob(b) => format!("<blob {} bytes>", b.len()),
            };
            row_vec.push(s);
        }
        results.push(row_vec);
    }
    results
}

pub fn assert_db_count<P: AsRef<Path>>(db_path: P, table: &str, expected: usize) {
    let conn = Connection::open(db_path).expect("Failed to open SQLite database");
    let sql = format!("SELECT COUNT(*) FROM {}", table);
    let count: i64 = conn
        .query_row(&sql, [], |r| r.get(0))
        .unwrap_or_else(|e| panic!("Failed to count rows in table {}: {}", table, e));
    assert_eq!(
        count as usize, expected,
        "Table {} count mismatch: expected {}, got {}",
        table, expected, count
    );
}

pub fn assert_db_exchange_count<P: AsRef<Path>>(db_path: P, expected: usize) {
    assert_db_count(db_path, "exchanges", expected);
}
