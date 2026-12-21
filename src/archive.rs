//! Backward-compatible re-export shim for `crate::store`.
//!
//! Capture archive parsing, legacy flat record decoding, and sidecar hydration
//! are consolidated behind `crate::store::CaptureStore`.

pub use crate::store::*;
