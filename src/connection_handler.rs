use crate::control_api::ControlApi;
use crate::models::{HeaderEvidence, ProviderRegistry};
use crate::proxy::{extract_channel, is_control_path};
use anyhow::Result;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

pub use crate::capture_sink::CaptureSink;
use crate::capture_sink::RecordSink;
use crate::pipeline::{IngressAssembler, IngressEnvelope, IngressParts};
pub use crate::tls_authority::{CaMaterial, TlsAuthority};

/// Backward-compatible type alias for CaptureSink.
pub type CaptureRecorder = CaptureSink;

/// Per-connection data-plane adapter.
///
/// Owns HTTP framing, CONNECT/TLS, self-forward policy, upstream routing, and
/// capture persistence for one accepted TCP connection. The accept loop stays
/// in `ProxyServer`; control-plane mutation stays in `ControlApi`.
pub struct ConnectionHandler {
    pub(crate) primary_port: u16,
    pub(crate) pool_ports: Arc<Mutex<Vec<u16>>>,
    pub(crate) ca: CaMaterial,
    pub(crate) recorder: Arc<CaptureRecorder>,
    /// S1 seam for routed requests (ADR 0012).
    pub(crate) ingress: Arc<dyn IngressAssembler>,
    /// S5 seam for finalized records (ADR 0012). Defaults to `recorder`;
    /// the concrete sink stays for allocations and the WS journal.
    pub(crate) record_sink: Arc<dyn RecordSink>,
    pub(crate) control: Arc<ControlApi>,
    pub(crate) ws: crate::websocket::WsRelay,
}

impl ConnectionHandler {
    pub async fn handle(
        &self,
        mut stream: TcpStream,
        client: &crate::upstream::UpstreamClient,
        port: u16,
    ) -> Result<()> {
        // Client end of this loopback connection: resolved lazily to a
        // harness only when no channel header/allocation names one.
        let peer_port = stream.peer_addr().ok().map(|a| a.port());
        let (
            method,
            path,
            request_headers,
            header_evidence,
            host_header,
            body_bytes,
            received_head,
            chunked,
        ) = Self::read_full_http_request(&mut stream).await?;

        if method.is_empty() {
            return Ok(());
        }

        if port == self.primary_port && is_control_path(&path) {
            return self
                .control
                .handle(&mut stream, &method, &path, &body_bytes)
                .await;
        }

        if method == "CONNECT" {
            return self
                .handle_connect(stream, client, port, &path, peer_port)
                .await;
        }

        self.handle_http(
            &mut stream,
            client,
            &method,
            &path,
            &request_headers,
            header_evidence,
            host_header,
            body_bytes,
            port,
            peer_port,
            received_head,
            chunked,
        )
        .await
    }

    /// TLS bridge: establishes a MITM TLS tunnel, then delegates to
    /// `serve_http_stream` for the HTTP routing layer.
    async fn handle_connect(
        &self,
        mut stream: TcpStream,
        client: &crate::upstream::UpstreamClient,
        port: u16,
        path: &str,
        peer_port: Option<u16>,
    ) -> Result<()> {
        let connect_host = path.split(':').next().unwrap_or(path);
        let connect_port = path
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(443);

        if self.is_own_addr(connect_host, connect_port) {
            return self
                .refuse_self_forward(
                    &mut stream,
                    &format!("{connect_host}:{connect_port}"),
                    "CONNECT",
                    path,
                )
                .await;
        }

        // Only TLS-intercept hosts snoop actually captures (provider API
        // hosts). Everything else — OAuth/token endpoints, model-catalog
        // fetches, telemetry — is blind-tunneled so the client sees the real
        // upstream certificate and auth flows are never broken by the snoop
        // CA. Set SNOOP_MITM_ALL=1 to restore intercept-everything behavior.
        let mitm_all = std::env::var("SNOOP_MITM_ALL")
            .map(|v| v == "1")
            .unwrap_or(false);
        // `snoop watch` daemons capture only the watched endpoints, and only
        // while the window is active; everything else is tunneled untouched.
        #[cfg(target_os = "linux")]
        let watched = crate::watch::daemon_filter().map(|filter| filter.captures(connect_host));
        #[cfg(not(target_os = "linux"))]
        let watched = None;
        let capture = watched.unwrap_or_else(|| {
            mitm_all || ProviderRegistry::global().is_capture_host(connect_host)
        });
        if !capture {
            return Self::tunnel_passthrough(stream, connect_host, connect_port).await;
        }

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        stream.flush().await?;

        let target_host = connect_host.to_string();
        if let Ok(server_config) = self.ca.get_or_create_leaf_config(&target_host) {
            let acceptor = TlsAcceptor::from(server_config);
            match acceptor.accept(stream).await {
                Ok(mut tls_stream) => {
                    let _ = self
                        .serve_http_stream(&mut tls_stream, client, port, &target_host, peer_port)
                        .await;
                    let _ = tls_stream.shutdown().await;
                }
                Err(e) => {
                    eprintln!(
                        "\x1b[33m[snoop proxy]\x1b[0m TLS handshake failed for {}: {}",
                        target_host, e
                    );
                }
            }
        } else {
            eprintln!(
                "\x1b[31m[snoop proxy]\x1b[0m Failed to create leaf server config for {}",
                target_host
            );
        }

        Ok(())
    }

    /// Blind byte-level CONNECT relay: no TLS termination and no inner HTTP
    /// exchange to capture. A refused tunnel is setup failure only, never a
    /// fabricated request/model/body record. Used for non-provider hosts so
    /// their genuine certificates pass
    /// through untouched.
    async fn tunnel_passthrough(mut stream: TcpStream, host: &str, port: u16) -> Result<()> {
        match TcpStream::connect((host, port)).await {
            Ok(mut upstream) => {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                stream.flush().await?;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                Ok(())
            }
            Err(e) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                let _ = stream.flush().await;
                anyhow::bail!("passthrough connect to {host}:{port} failed: {e}")
            }
        }
    }

    /// HTTP routing layer: processes HTTP requests over an established stream.
    /// Independent of transport — works over plain TCP or decrypted TLS.
    async fn serve_http_stream<S>(
        &self,
        stream: &mut S,
        client: &crate::upstream::UpstreamClient,
        port: u16,
        target_host: &str,
        peer_port: Option<u16>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut first_request = true;
        loop {
            let read_result = if first_request {
                Self::read_full_http_request(stream).await
            } else {
                match tokio::time::timeout(
                    Duration::from_secs(2),
                    Self::read_full_http_request(stream),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => break,
                }
            };

            let (
                inner_method,
                inner_path,
                inner_headers,
                inner_header_evidence,
                inner_host,
                inner_body,
                inner_received_head,
                inner_chunked,
            ) = match read_result {
                Ok(res) => res,
                Err(_) => break,
            };

            if inner_method.is_empty() {
                break;
            }
            first_request = false;

            let wants_close = inner_headers
                .get("connection")
                .map(|v| v.eq_ignore_ascii_case("close"))
                .unwrap_or(false);

            let target_host_final = inner_host.unwrap_or_else(|| target_host.to_string());
            let full_url = format!("https://{}{}", target_host_final, inner_path);
            let channel = self.resolve_effective_channel(&inner_headers, port, peer_port);

            if crate::websocket::is_upgrade(&inner_headers) {
                // The connection becomes a WebSocket session; the relay owns
                // it until either side closes.
                let envelope = self.assemble_ingress(
                    &inner_method,
                    &inner_path,
                    &full_url,
                    &target_host_final,
                    &inner_headers,
                    inner_header_evidence,
                    Vec::new(),
                    inner_received_head,
                    inner_chunked,
                    port,
                    &channel,
                );
                let _ = self.relay_websocket(stream, envelope, inner_body).await;
                break;
            }

            let envelope = self.assemble_ingress(
                &inner_method,
                &inner_path,
                &full_url,
                &target_host_final,
                &inner_headers,
                inner_header_evidence,
                inner_body,
                inner_received_head,
                inner_chunked,
                port,
                &channel,
            );
            if self
                .forward_and_respond(stream, client, envelope)
                .await
                .is_err()
                || wants_close
            {
                break;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_http<S>(
        &self,
        stream: &mut S,
        client: &crate::upstream::UpstreamClient,
        method: &str,
        path: &str,
        request_headers: &BTreeMap<String, String>,
        header_evidence: Vec<HeaderEvidence>,
        host_header: Option<String>,
        body_bytes: Vec<u8>,
        port: u16,
        peer_port: Option<u16>,
        received_head: Vec<u8>,
        chunked: bool,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut upstream_url = if path.starts_with("https://") || path.starts_with("http://") {
            path.to_string()
        } else if path.starts_with("/https://") || path.starts_with("/http://") {
            path[1..].to_string()
        } else if let Some(rest) = path
            .strip_prefix("/http:/")
            .filter(|rest| !rest.starts_with('/'))
        {
            // Some clients normalize `/http://host/...` to `/http:/host/...`.
            // Route both forms alike while retaining the original wire path.
            format!("http://{rest}")
        } else if let Some(rest) = path
            .strip_prefix("/https:/")
            .filter(|rest| !rest.starts_with('/'))
        {
            format!("https://{rest}")
        } else if let Some(h) = &host_header {
            if !self.is_own_host(h) {
                if h.contains("127.0.0.1") || h.contains("localhost") {
                    format!("http://{}{}", h, path)
                } else {
                    format!("https://{}{}", h, path)
                }
            } else {
                match self.resolve_self_upstream(path, request_headers, &body_bytes) {
                    Some(u) => u,
                    None => {
                        return self.refuse_self_forward(stream, h, method, path).await;
                    }
                }
            }
        } else {
            let req_json: Option<serde_json::Value> = serde_json::from_slice(&body_bytes).ok();
            let detected = ProviderRegistry::global().detect_provider(
                request_headers,
                None,
                Some(path),
                req_json.as_ref(),
            );
            let base_url = detected
                .map(|p| p.target_base_url())
                .or_else(|| {
                    ProviderRegistry::global()
                        .providers
                        .first()
                        .map(|p| p.target_base_url())
                })
                .unwrap_or_else(|| "http://127.0.0.1".to_string());
            format!("{}{}", base_url, path)
        };

        if let Ok(self_check) = url::Url::parse(&upstream_url) {
            let self_host = self_check.host_str().unwrap_or("");
            let self_port = self_check.port_or_known_default().unwrap_or(0);
            if self.is_own_addr(self_host, self_port) {
                let inner_path = match self_check.query() {
                    Some(q) => format!("{}?{}", self_check.path(), q),
                    None => self_check.path().to_string(),
                };
                match self.resolve_self_upstream(&inner_path, request_headers, &body_bytes) {
                    Some(resolved) => upstream_url = resolved,
                    None => {
                        return self
                            .refuse_self_forward(
                                stream,
                                &format!("{self_host}:{self_port}"),
                                method,
                                path,
                            )
                            .await;
                    }
                }
            }
        }

        let parsed_url = url::Url::parse(&upstream_url).ok();
        let target_host = parsed_url
            .as_ref()
            .and_then(|u| u.host_str())
            .unwrap_or_else(|| host_header.as_deref().unwrap_or("127.0.0.1"))
            .to_string();
        let channel = self.resolve_effective_channel(request_headers, port, peer_port);
        if crate::websocket::is_upgrade(request_headers) {
            let envelope = self.assemble_ingress(
                method,
                path,
                &upstream_url,
                &target_host,
                request_headers,
                header_evidence,
                Vec::new(),
                received_head,
                chunked,
                port,
                &channel,
            );
            return self.relay_websocket(stream, envelope, body_bytes).await;
        }
        let envelope = self.assemble_ingress(
            method,
            path,
            &upstream_url,
            &target_host,
            request_headers,
            header_evidence,
            body_bytes,
            received_head,
            chunked,
            port,
            &channel,
        );
        self.forward_and_respond(stream, client, envelope).await
    }

    /// Assemble one routed request through the S1 seam (ADR 0012).
    #[allow(clippy::too_many_arguments)]
    fn assemble_ingress(
        &self,
        method: &str,
        path: &str,
        upstream_url: &str,
        target_host: &str,
        request_headers: &BTreeMap<String, String>,
        header_evidence: Vec<HeaderEvidence>,
        body: Vec<u8>,
        received_head: Vec<u8>,
        chunked: bool,
        port: u16,
        channel: &str,
    ) -> IngressEnvelope {
        self.ingress.assemble(IngressParts {
            method: method.to_string(),
            path: path.to_string(),
            upstream_url: upstream_url.to_string(),
            target_host: target_host.to_string(),
            headers: request_headers.clone(),
            header_evidence,
            body,
            received_head,
            request_chunked: chunked,
            port,
            channel: channel.to_string(),
        })
    }

    /// Hand an `Upgrade: websocket` request to the relay. `leftover` is any
    /// client bytes read past the upgrade headers (normally empty).
    async fn relay_websocket<S>(
        &self,
        stream: &mut S,
        envelope: IngressEnvelope,
        leftover: Vec<u8>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let IngressEnvelope {
            exchange,
            port,
            channel,
        } = envelope;
        let target = crate::websocket::CaptureTarget {
            sink: &self.recorder,
            record_sink: self.record_sink.as_ref(),
            port,
            channel: &channel,
        };
        self.ws.run(stream, exchange, leftover, target).await
    }

    async fn forward_and_respond<S>(
        &self,
        stream: &mut S,
        client: &crate::upstream::UpstreamClient,
        envelope: IngressEnvelope,
    ) -> Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        // Held until the record is written: daemon shutdown ends the upstream
        // read early and waits for this exchange's record.
        let _active = self.ws.track();
        let pipeline =
            crate::pipeline::RequestPipeline::new(client.clone()).with_stop(self.ws.stop_signal());
        let IngressEnvelope {
            exchange,
            port,
            channel,
        } = envelope;
        // `RequestPipeline` turns upstream and downstream transport failures
        // into an evidence-bearing record. Do not let an awaited relay error
        // skip persistence after client delivery has begun.
        match pipeline.run(stream, exchange).await {
            Ok((record, artifacts)) => {
                self.record_sink
                    .write_with_artifacts(&record, artifacts.as_ref(), port, &channel);
            }
            Err(error) => eprintln!("[snoop proxy] pipeline record construction failed: {error}"),
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    async fn read_full_http_request<S>(
        stream: &mut S,
    ) -> Result<(
        String,
        String,
        BTreeMap<String, String>,
        Vec<HeaderEvidence>,
        Option<String>,
        Vec<u8>,
        Vec<u8>,
        bool,
    )>
    where
        S: AsyncRead + Unpin,
    {
        let mut buffer = Vec::new();
        let mut tmp = [0u8; 16384];

        let header_offset = loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                if buffer.is_empty() {
                    return Ok((
                        "".into(),
                        "".into(),
                        BTreeMap::new(),
                        Vec::new(),
                        None,
                        Vec::new(),
                        Vec::new(),
                        false,
                    ));
                }
                break None;
            }
            buffer.extend_from_slice(&tmp[..n]);

            let mut headers_buf = [httparse::EMPTY_HEADER; 128];
            let mut req_parse = httparse::Request::new(&mut headers_buf);
            if let Ok(httparse::Status::Complete(offset)) = req_parse.parse(&buffer) {
                break Some(offset);
            }
        };

        let header_offset = match header_offset {
            Some(o) => o,
            None => {
                return Ok((
                    "".into(),
                    "".into(),
                    BTreeMap::new(),
                    Vec::new(),
                    None,
                    Vec::new(),
                    Vec::new(),
                    false,
                ));
            }
        };

        let mut headers_buf = [httparse::EMPTY_HEADER; 128];
        let mut req_parse = httparse::Request::new(&mut headers_buf);
        req_parse.parse(&buffer)?;

        let method = req_parse.method.unwrap_or("GET").to_string();
        let path = req_parse.path.unwrap_or("/").to_string();

        // `httparse` provides normalized semantic header values; evidence is
        // reconstructed from the complete raw header block below so optional
        // whitespace, duplicate fields, and name casing remain observable.
        let header_evidence = Self::header_occurrences_from_raw(&buffer[..header_offset]);
        let mut request_headers = BTreeMap::new();
        let mut host_header: Option<String> = None;
        let mut content_length: usize = 0;
        let mut chunked = false;

        for h in req_parse.headers.iter() {
            if !h.name.is_empty() {
                let original_name = h.name.to_string();
                let name = original_name.to_ascii_lowercase();
                let evidence_value = String::from_utf8_lossy(h.value).to_string();
                let val = evidence_value.trim().to_string();
                if name == "host" {
                    host_header = Some(val.clone());
                } else if name == "content-length" {
                    content_length = val.parse().unwrap_or(0);
                } else if name == "transfer-encoding" && val.to_lowercase().contains("chunked") {
                    chunked = true;
                }
                request_headers.insert(name, val);
            }
        }

        let body_bytes = if chunked {
            let mut raw = buffer[header_offset..].to_vec();
            loop {
                if let Some(decoded) = Self::dechunk(&raw) {
                    break decoded;
                }
                let mut chunk_buf = vec![0u8; 16384];
                let n = stream.read(&mut chunk_buf).await?;
                if n == 0 {
                    break Self::dechunk(&raw).unwrap_or(raw);
                }
                raw.extend_from_slice(&chunk_buf[..n]);
            }
        } else {
            let mut body_bytes = buffer[header_offset..].to_vec();
            while body_bytes.len() < content_length {
                let needed = content_length - body_bytes.len();
                let read_chunk = needed.min(16384);
                let mut chunk_buf = vec![0u8; read_chunk];
                let n = stream.read(&mut chunk_buf).await?;
                if n == 0 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let n2 = stream.read(&mut chunk_buf).await?;
                    if n2 == 0 {
                        eprintln!(
                            "\x1b[33m[snoop proxy]\x1b[0m Body truncated: read {}/{} bytes",
                            body_bytes.len(),
                            content_length
                        );
                        break;
                    }
                    body_bytes.extend_from_slice(&chunk_buf[..n2]);
                    continue;
                }
                body_bytes.extend_from_slice(&chunk_buf[..n]);
            }
            body_bytes
        };

        let received_head = buffer[..header_offset].to_vec();
        Ok((
            method,
            path,
            request_headers,
            header_evidence,
            host_header,
            body_bytes,
            received_head,
            chunked,
        ))
    }

    /// Extract raw HTTP/1 field occurrences from the accepted header block.
    /// The evidence/relay boundary is the bytes after the first `:` and before
    /// CRLF: leading and trailing OWS remain exact here, while httparse's map
    /// intentionally trims them for routing. This handles one physical field
    /// line per occurrence; httparse rejects obsolete folded header lines.
    fn header_occurrences_from_raw(header_block: &[u8]) -> Vec<HeaderEvidence> {
        header_block
            .split_inclusive(|byte| *byte == b'\n')
            .skip(1)
            .filter_map(|line| {
                let line = line.strip_suffix(b"\n").unwrap_or(line);
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                let colon = line.iter().position(|byte| *byte == b':')?;
                let name = String::from_utf8_lossy(&line[..colon]).to_string();
                (!name.is_empty()).then(|| HeaderEvidence {
                    name,
                    value: String::from_utf8_lossy(&line[colon + 1..]).to_string(),
                })
            })
            .collect()
    }

    pub(crate) fn dechunk(raw: &[u8]) -> Option<Vec<u8>> {
        fn find_crlf(buf: &[u8]) -> Option<usize> {
            buf.windows(2).position(|w| w == b"\r\n")
        }
        let mut out = Vec::new();
        let mut i = 0;
        loop {
            let rest = raw.get(i..)?;
            let line_end = find_crlf(rest)?;
            let size_str = std::str::from_utf8(&rest[..line_end]).ok()?;
            let size_token = size_str.split(';').next()?.trim();
            let size = usize::from_str_radix(size_token, 16).ok()?;
            i += line_end + 2;
            if size == 0 {
                return Some(out);
            }
            let end = i.checked_add(size)?.checked_add(2)?;
            if end > raw.len() {
                return None;
            }
            out.extend_from_slice(&raw[i..i + size]);
            i = end;
        }
    }

    fn split_host_port(h: &str) -> (&str, u16) {
        if let Some(rest) = h.strip_prefix('[') {
            if let Some((host, port)) = rest.split_once(']') {
                let port = port.trim_start_matches(':').parse::<u16>().unwrap_or(80);
                return (host, port);
            }
            return (h, 80);
        }
        match h.rsplit_once(':') {
            Some((host, port)) => match port.parse::<u16>() {
                Ok(p) => (host, p),
                Err(_) => (h, 80),
            },
            None => (h, 80),
        }
    }

    fn is_own_host(&self, h: &str) -> bool {
        let (host, port) = Self::split_host_port(h);
        self.is_own_addr(host, port)
    }

    fn resolve_self_upstream(
        &self,
        path: &str,
        request_headers: &BTreeMap<String, String>,
        body_bytes: &[u8],
    ) -> Option<String> {
        let req_json: Option<serde_json::Value> = serde_json::from_slice(body_bytes).ok();
        let detected = ProviderRegistry::global().detect_provider(
            request_headers,
            None,
            Some(path),
            req_json.as_ref(),
        )?;
        Some(format!("{}{}", detected.target_base_url(), path))
    }

    async fn refuse_self_forward<S>(
        &self,
        stream: &mut S,
        target: &str,
        method: &str,
        path: &str,
    ) -> Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        eprintln!(
            "\x1b[1;33m[snoop proxy]\x1b[0m Refusing self-forward to {} ({} {})",
            target, method, path
        );
        let body = serde_json::json!({
            "error": format!("refusing to forward request to the snoop daemon itself ({target})")
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await?;
        Ok(())
    }

    fn all_ports(&self) -> Vec<u16> {
        let mut ports = vec![self.primary_port];
        ports.extend(self.pool_ports.lock().unwrap().iter().copied());
        ports
    }

    fn is_own_addr(&self, host: &str, port: u16) -> bool {
        let loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
        loopback && self.all_ports().contains(&port)
    }

    /// Channel precedence: explicit header > port allocation > peer process
    /// identity (Linux /proc) > "default".
    fn resolve_effective_channel(
        &self,
        headers: &BTreeMap<String, String>,
        port: u16,
        peer_port: Option<u16>,
    ) -> String {
        let header_channel = extract_channel(headers);
        if header_channel != "default" {
            return header_channel;
        }

        {
            let allocs = self.recorder.allocations.lock().unwrap();
            for (name, alloc) in &allocs.channels {
                if alloc.port == port {
                    return name.clone();
                }
            }
        }

        peer_port
            .and_then(crate::peer_identity::identify_peer)
            .unwrap_or_else(|| "default".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_sink::RecordSink;
    use crate::capture_spec::CaptureSpec;
    use crate::models::CaptureRecord;
    use crate::pipeline::TransportArtifacts;
    use crate::pipeline::{IngressAssembler, IngressEnvelope, IngressParts, ProxyIngressAssembler};
    use crate::upstream::UpstreamClient;
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct MemoryWrite {
        record: CaptureRecord,
        body: Option<Vec<u8>>,
        port: u16,
        channel: String,
    }

    struct SwappedIngress;

    impl IngressAssembler for SwappedIngress {
        fn assemble(&self, mut parts: IngressParts) -> IngressEnvelope {
            parts.path = "/swapped-ingress".to_string();
            ProxyIngressAssembler.assemble(parts)
        }
    }

    #[derive(Default)]
    struct InMemoryRecordSink {
        writes: StdMutex<Vec<MemoryWrite>>,
    }

    impl RecordSink for InMemoryRecordSink {
        fn write_with_artifacts(
            &self,
            record: &CaptureRecord,
            artifacts: Option<&TransportArtifacts>,
            port: u16,
            channel: &str,
        ) {
            self.writes.lock().unwrap().push(MemoryWrite {
                record: record.clone(),
                body: artifacts.map(|a| a.body.clone()),
                port,
                channel: channel.to_string(),
            });
        }
    }

    async fn spawn_json_upstream() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 4096];
            let _ = stream.read(&mut buf).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                )
                .await
                .unwrap();
        });
        port
    }

    #[tokio::test]
    async fn handler_records_land_in_a_swapped_in_memory_sink() {
        let dir = tempfile::tempdir().unwrap();
        let base_dir = dir.path().join("logs").to_string_lossy().to_string();
        let allocations = Arc::new(Mutex::new(crate::proxy::ChannelAllocations::default()));
        let channel_router = Arc::new(crate::proxy::ChannelRouter::new(base_dir.clone()));
        let concrete = Arc::new(CaptureSink::new(
            CaptureSpec::full(),
            4242,
            base_dir.clone(),
            Arc::clone(&allocations),
            Arc::clone(&channel_router),
        ));
        let memory = Arc::new(InMemoryRecordSink::default());
        let control = Arc::new(ControlApi {
            primary_port: 4242,
            pool_size: 0,
            pool_ports: Arc::new(Mutex::new(Vec::new())),
            allocations: Arc::clone(&allocations),
            capture_spec: CaptureSpec::full(),
            base_dir: base_dir.clone(),
            channel_router: Arc::clone(&channel_router),
            records_written: Arc::clone(&concrete.records_written),
            write_errors: Arc::clone(&concrete.write_errors),
        });
        let handler = ConnectionHandler {
            primary_port: 4242,
            pool_ports: Arc::new(Mutex::new(Vec::new())),
            ca: TlsAuthority::in_memory().unwrap(),
            recorder: concrete,
            ingress: Arc::new(SwappedIngress),
            record_sink: memory.clone(),
            control,
            ws: crate::websocket::WsRelay::new().unwrap(),
        };
        let upstream_port = spawn_json_upstream().await;
        let client = UpstreamClient::new(false).unwrap();
        let mut downstream: Vec<u8> = Vec::new();
        let envelope = handler.ingress.assemble(IngressParts {
            method: "POST".to_string(),
            path: "/unit".to_string(),
            upstream_url: format!("http://127.0.0.1:{upstream_port}/unit"),
            target_host: "127.0.0.1".to_string(),
            headers: BTreeMap::new(),
            header_evidence: Vec::new(),
            body: br#"{"q":1}"#.to_vec(),
            received_head: b"POST /unit HTTP/1.1\r\n\r\n".to_vec(),
            request_chunked: false,
            port: 4242,
            channel: "grok".to_string(),
        });
        handler
            .forward_and_respond(&mut downstream, &client, envelope)
            .await
            .unwrap();

        assert!(downstream.starts_with(b"HTTP/1.1 200"));
        let writes = memory.writes.lock().unwrap();
        assert_eq!(writes.len(), 1);
        let write = &writes[0];
        assert_eq!(write.record.response.status, 200);
        assert_eq!(write.record.request.path, "/swapped-ingress");
        assert_eq!(write.body.as_deref(), Some(br#"{"ok":true}"#.as_slice()));
        assert_eq!(write.port, 4242);
        assert_eq!(write.channel, "grok");
    }
}
