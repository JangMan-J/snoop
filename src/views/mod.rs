//! Read-time annotation views over carvings (layer 2 of ADR 0009).
//!
//! Views are regenerable artifacts computed from carvings and the corpus.
//! They never modify capture records; a wrong annotation is a bad view to
//! regenerate, never a corrupted record.

pub mod correspondence;
pub mod legacy;
pub mod tool_contract;
pub mod volatility;
