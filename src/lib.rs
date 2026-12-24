#![allow(clippy::collapsible_if)]
// contract_export's `exchange` row is a single large `json!({...})` literal
// (v3 added duration_us/duration_resolution/duration_basis); the default
// macro recursion limit is no longer enough to expand it.
#![recursion_limit = "256"]

pub mod archive;
pub mod bundle;
pub mod capture_help;
pub mod capture_sink;
pub mod capture_spec;
pub mod carver;
pub mod connection_handler;
pub mod contract_export;
pub mod contract_walker;
pub mod control_api;
pub mod corpus;
pub mod daemon_lifecycle;
pub mod db;
pub mod diff;
#[cfg(target_os = "linux")]
pub mod envoy_ext_proc;
#[cfg(target_os = "linux")]
pub mod envoy_sni;
#[cfg(target_os = "linux")]
pub mod envoy_sni_host;
#[cfg(target_os = "linux")]
pub mod envoy_tap;
pub mod harness;
pub mod harness_runner;
pub mod interceptor;
pub mod live;
pub mod log_streamer;
pub mod map;
pub mod models;
pub mod parity_audit;
pub mod peer_identity;
pub mod pi_store;
pub mod pipeline;
pub mod provenance;
pub mod provider_matcher;
pub mod provider_sync;
pub mod proxy;
pub mod record_parser;
pub mod redact;
pub mod replay;
pub mod reported_model;
pub mod semantic_diff;
#[cfg(target_os = "linux")]
pub mod setup;
pub mod shape_extractor;
pub mod stdio;
pub mod store;
pub mod stub;
pub mod terminator;
pub mod tls_authority;
pub mod upstream;
pub mod viewport;
pub mod views;
#[cfg(target_os = "linux")]
pub mod watch;
#[cfg(target_os = "linux")]
pub mod watch_picker;
pub mod websocket;
mod ws_reconstruct;
