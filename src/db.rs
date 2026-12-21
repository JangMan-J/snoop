//! Backward-compatible re-export shim for `crate::store`.
//!
//! SQLite migrations, schema management, and batch empirical imports
//! are consolidated behind `crate::store::CaptureStore`.

pub use crate::store::*;
