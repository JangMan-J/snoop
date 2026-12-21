use crate::capture_spec::CaptureSpec;
use crate::proxy::{ChannelAllocation, ChannelAllocations, ChannelRouter};
use anyhow::Result;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Shared control-plane service.
///
/// Owns the mutation of channel allocation state and the JSON responses for
/// the `/__snoop/` control routes. `ConnectionHandler` delegates here after
/// it has already framed the initial HTTP request, so the control plane never
/// has to read sockets.
pub struct ControlApi {
    pub(crate) primary_port: u16,
    pub(crate) pool_size: usize,
    pub(crate) pool_ports: Arc<Mutex<Vec<u16>>>,
    pub(crate) allocations: Arc<Mutex<ChannelAllocations>>,
    pub(crate) capture_spec: CaptureSpec,
    pub(crate) base_dir: String,
    pub(crate) channel_router: Arc<ChannelRouter>,
    /// Shared with the capture sink: records persisted and persistence
    /// failures (JSONL, raw sidecars, timing, WS journal) since start.
    pub(crate) records_written: Arc<AtomicU64>,
    pub(crate) write_errors: Arc<AtomicU64>,
}

impl ControlApi {
    pub async fn handle(
        &self,
        stream: &mut TcpStream,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<()> {
        let (status, json_body) = self.route_control(method, path, body);
        let json_str = serde_json::to_string(&json_body).unwrap_or_else(|_| "{}".to_string());
        let response = format!(
            "HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status,
            json_str.len(),
            json_str
        );
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await?;
        Ok(())
    }

    fn route_control(&self, method: &str, path: &str, body: &[u8]) -> (u16, serde_json::Value) {
        match (method, path) {
            ("GET", "/__snoop/health") => (
                200,
                serde_json::json!({
                    "pid": std::process::id(),
                    "port": self.primary_port,
                    "ports": self.all_ports(),
                    "capture_spec": self.capture_spec.to_string(),
                    // Per-facet state so a reduced profile cannot pass for the
                    // normal one: raw evidence is explicit, not inferred from a name.
                    "capture_facets": self.capture_spec,
                    "evidence_limits": self.capture_spec.evidence_limits(),
                    // A failure to write the capture log itself cannot be
                    // recorded in that log; this counter keeps it visible.
                    "records_written": self.records_written.load(Ordering::Relaxed),
                    "capture_write_errors": self.write_errors.load(Ordering::Relaxed),
                    "pool_size": self.pool_size,
                    // Daemon identity: lets `snoop start`/`status` detect a
                    // stale test binary squatting on the port.
                    "binary": std::env::current_exe()
                        .ok()
                        .map(|p| p.to_string_lossy().to_string()),
                }),
            ),
            ("GET", "/__snoop/channels") => (200, self.list_channels()),
            ("POST", "/__snoop/channels") => self.allocate_channel(body),
            ("DELETE", p) if p.starts_with("/__snoop/channels/") => {
                let id = p.trim_start_matches("/__snoop/channels/");
                self.release_channel(id)
            }
            _ => (
                404,
                serde_json::json!({"error": format!("unknown control endpoint: {} {}", method, path)}),
            ),
        }
    }

    fn all_ports(&self) -> Vec<u16> {
        let mut ports = vec![self.primary_port];
        let pool = self.pool_ports.lock().unwrap_or_else(|e| e.into_inner());
        ports.extend(pool.iter().copied());
        ports
    }

    fn list_channels(&self) -> serde_json::Value {
        let allocs = self.allocations.lock().unwrap_or_else(|e| e.into_inner());
        let chans: Vec<serde_json::Value> = allocs
            .channels
            .iter()
            .map(|(name, a)| {
                serde_json::json!({
                    "channel": name,
                    "port": a.port,
                    "log_dir": a.log_dir,
                    "record_count": a.record_count,
                    "created_at": a.created_at,
                })
            })
            .collect();
        serde_json::json!({ "channels": chans })
    }

    fn allocate_channel(&self, body: &[u8]) -> (u16, serde_json::Value) {
        let req: serde_json::Value =
            serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
        let channel = req
            .get("channel")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let log_dir_override = req
            .get("log_dir")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        // A malformed manifest is refused rather than dropped: the caller
        // asked for attributed capture and must not get anonymous records.
        let manifest = match req.get("manifest").filter(|v| !v.is_null()) {
            Some(value) => {
                match serde_json::from_value::<crate::models::RunManifest>(value.clone()) {
                    Ok(manifest) => Some(Box::new(manifest)),
                    Err(err) => {
                        return (
                            400,
                            serde_json::json!({"error": format!("invalid manifest: {err}")}),
                        );
                    }
                }
            }
            None => None,
        };

        let mut allocs = self.allocations.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(ref name) = channel {
            if let Some(a) = allocs.channels.get(name) {
                // Reusing a channel cannot re-attribute its traffic to a
                // different run.
                if manifest.is_some() {
                    return (
                        409,
                        serde_json::json!({"error": format!("channel {name} is already allocated")}),
                    );
                }
                return (
                    200,
                    serde_json::json!({
                        "port": a.port,
                        "channel": name,
                        "log_dir": a.log_dir,
                        "created_at": a.created_at,
                    }),
                );
            }
        }

        let port = match allocs.free_ports.pop() {
            Some(p) => p,
            None => {
                return (
                    503,
                    serde_json::json!({
                        "error": "pool exhausted",
                        "pool_size": self.pool_size,
                    }),
                );
            }
        };

        let name = channel.unwrap_or_else(|| format!("ch_{}", uuid::Uuid::now_v7()));
        let log_dir = match &log_dir_override {
            Some(d) => {
                self.channel_router.register_custom_dir(&name, d);
                d.clone()
            }
            None => format!("{}/{}/{}", self.base_dir, port, name),
        };
        let _ = self.channel_router.jsonl_path(port, &name);

        let created_at = chrono::Utc::now().to_rfc3339();
        let provenance = manifest.is_some();
        let allocation = ChannelAllocation {
            port,
            log_dir: log_dir.clone(),
            record_count: 0,
            created_at: created_at.clone(),
            manifest,
        };
        allocs.channels.insert(name.clone(), allocation);

        (
            200,
            serde_json::json!({
                "port": port,
                "channel": name,
                "log_dir": log_dir,
                "created_at": created_at,
                // Lets a client detect an older daemon that ignores manifests.
                "provenance": provenance,
            }),
        )
    }

    fn release_channel(&self, id: &str) -> (u16, serde_json::Value) {
        let mut allocs = self.allocations.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(a) = allocs.channels.remove(id) {
            self.channel_router.evict(a.port, id);
            self.channel_router.unregister_custom_dir(id);
            allocs.free_ports.push(a.port);
            (
                200,
                serde_json::json!({ "released": true, "channel": id, "port": a.port }),
            )
        } else {
            (
                404,
                serde_json::json!({ "error": format!("no such channel: {}", id) }),
            )
        }
    }
}
