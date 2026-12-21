//! Backward-compatible re-export shim for `crate::semantic_diff`.
//!
//! Architectural deepening consolidated all structural, header, JSON, positional,
//! and semantic bipartite diffing behind `crate::semantic_diff::DiffEngine` (ADR-0007).

pub use crate::semantic_diff::*;
