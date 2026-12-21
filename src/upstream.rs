//! Upstream forwarding transport.
//!
//! The proxy forwards client requests upstream through hyper-util's legacy
//! `Client` with a snoop connector ([`SnoopConnector`]) that dials TCP,
//! performs TLS (ALPN `h2` then `http/1.1`, invalid certificates accepted
//! exactly as the previous reqwest client did), and wraps the resulting IO
//! in [`TeeIo`], which records the exact bytes written above TLS and parses
//! HTTP/1 request heads per connection.
//!
//! # Correlation
//!
//! Each connection's tap travels in the connection's
//! `hyper_util::client::legacy::connect::Connected::extra` metadata, which
//! the legacy client copies into every response's extensions
//! (`hyper-util-0.1.20/src/client/legacy/client.rs:344-346`, "If the
//! Connector included 'extra' info, add to Response"). After a request
//! completes, [`UpstreamResponse::forwarded`] is resolved from the
//! response's own [`TapHandle`]: the next unclaimed head on that exact
//! connection. No address matching, no cross-connection FIFO.
//!
//! This is sound under keep-alive pooling and concurrency because HTTP/1
//! without pipelining is strictly request/response ordered per connection
//! (hyper's dispatcher sends one request at a time:
//! `hyper-1.11.0/src/proto/h1/dispatch.rs:358`), so the next unclaimed head
//! on the response's connection is always this exchange's head. If no head
//! is queued (connection error before the write, h2 negotiated, or any
//! other ambiguity), the observation falls back to `Uncorrelated` and the
//! recorder must emit `reconstructed` -- never guess.
//!
//! # Framing
//!
//! The tee must not misread a request body as a head: after each parsed
//! head it reads the framing hyper wrote (`Content-Length`, else chunked
//! `Transfer-Encoding`) and skips exactly the body bytes before looking for
//! the next head. Bodies containing `CRLFCRLF` or request-line-like text
//! therefore never desynchronize the parser.
//!
//! # Vendored-source citations
//!
//! - `Connected::extra` chaining into response extensions:
//!   `hyper-util-0.1.20/src/client/legacy/connect/mod.rs:188-197` and
//!   `client.rs:344-346`.
//! - `HttpConnector`'s `TcpStream::connected()` attaching `HttpInfo` is the
//!   prior art this replaces (per-connection correlation without addresses):
//!   `hyper-util-0.1.20/src/client/legacy/connect/http.rs:569-580`.
//! - Empty request bodies send no `Content-Length`
//!   (`hyper-1.11.0/src/proto/h1/dispatch.rs:358-367`), while known-length
//!   bodies get an automatic `Content-Length`
//!   (`hyper-1.11.0/src/proto/h1/role.rs:1446-1454`, "we can just set the
//!   Content-Length automatically"). Both match the previous reqwest wire
//!   behavior, minus reqwest's extra `accept: */*` (documented in
//!   `docs/upstream-transport.md`).
//! - Default ALPN `["h2", "http/1.1"]` mirrors hyper-rustls:
//!   `hyper-rustls-0.27.9/src/connector/builder.rs:275`.
//! - Client upgrades surface via `hyper::upgrade::on`, implemented for
//!   `http::Response<B>`: `hyper-1.11.0/src/upgrade.rs:106,351`.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Uri, Version};
use http_body_util::{BodyExt, Full};
use hyper::rt::{Read, Write};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioExecutor;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use tower_service::Service;

/// Connect timeout for the upstream TCP dial + TLS handshake (matches the
/// previous reqwest `connect_timeout(30s)`).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Idle gap allowed between upstream response reads, including the first
/// response byte (matches the previous reqwest `read_timeout(120s)`).
pub const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// What the tap observed for one forwarded exchange.
#[derive(Debug, Clone)]
pub enum ForwardedObservation {
    /// Exact HTTP/1 head bytes hyper wrote above TLS (start line through the
    /// terminating empty line, no body).
    Http1Head(Vec<u8>),
    /// The connection negotiated HTTP/2: head bytes are HPACK frames, not
    /// observable as `message/http-head`.
    Http2,
    /// No correlated head (connection failed before the write, or any other
    /// ambiguity). The recorder must fall back to `reconstructed`.
    Uncorrelated,
}

/// Error sending an upstream request.
#[derive(Debug)]
pub enum UpstreamError {
    /// Invalid method, URL, header name/value, or upgrade state.
    InvalidRequest(String),
    /// TCP/TLS establishment failed (includes connect timeout).
    Connect(String),
    /// The hyper client failed (includes idle read timeout on headers).
    Http(String),
    /// A response body read failed or timed out (maps to `interrupted`).
    Body(String),
}

impl fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(e) | Self::Connect(e) | Self::Http(e) | Self::Body(e) => {
                write!(f, "{e}")
            }
        }
    }
}

impl std::error::Error for UpstreamError {}

// ---------------------------------------------------------------------------
// Per-connection tap: incremental head parser with body skipping
// ---------------------------------------------------------------------------

/// Body bytes to skip before the next head may start.
#[derive(Debug)]
enum BodySkip {
    None,
    /// `Content-Length` remainder.
    Exact(u64),
    /// Chunked remainder.
    Chunked(ChunkSkip),
}

/// Incremental chunked-body skip state.
#[derive(Debug)]
enum ChunkSkip {
    /// Reading a chunk-size line.
    Size,
    /// Skipping `n` data bytes plus the trailing CRLF.
    Data(u64),
}

#[derive(Debug)]
struct ConnTap {
    /// Written bytes not yet assigned to a head or skipped body.
    pending: Vec<u8>,
    skip: BodySkip,
    /// Complete tapped heads in wire order.
    heads: Vec<Vec<u8>>,
    /// Heads already claimed by exchanges.
    consumed: usize,
    /// ALPN negotiated h2: bytes are HTTP/2 frames, never parsed.
    negotiated_h2: bool,
    /// Set when the connection provably stopped carrying HTTP/1 heads
    /// (see `NONE_STATE_CAP`): further claims return `None` so the
    /// recorder falls back to `reconstructed` instead of misattributing.
    dead: bool,
    /// Offset up to which `pending` is already known to hold no head or
    /// chunk-size terminator, so incremental writes never rescan from
    /// scratch (O(n) total instead of O(n^2) on long-lived connections).
    scan_hint: usize,
}

/// Bytes of non-head traffic tolerated in `BodySkip::None` before the tap
/// gives up on a connection. Hyper-written request heads are a few KB;
/// 1 MB is 250x headroom. Past it the traffic is either an absurd head
/// or a hijacked (e.g. WebSocket-relay) stream whose later bytes must
/// never become phantom heads.
const NONE_STATE_CAP: usize = 1024 * 1024;

impl ConnTap {
    fn feed(&mut self, bytes: &[u8]) {
        if self.negotiated_h2 || self.dead {
            return;
        }
        self.pending.extend_from_slice(bytes);
        loop {
            // Take the skip state out so chunked termination can reset
            // it without aliasing the borrow.
            let skip = std::mem::replace(&mut self.skip, BodySkip::None);
            match skip {
                BodySkip::None => {
                    let start = self.scan_hint.min(self.pending.len());
                    let Some(end) = find_head_end_from(&self.pending, start) else {
                        self.scan_hint = self.pending.len().saturating_sub(3);
                        if self.pending.len() > NONE_STATE_CAP {
                            // Not an HTTP/1 head stream (or an absurd one):
                            // stop parsing rather than grow unboundedly or
                            // misattribute relay bytes as heads.
                            self.dead = true;
                            self.pending.clear();
                        }
                        break;
                    };
                    let head: Vec<u8> = self.pending.drain(..end).collect();
                    self.scan_hint = 0;
                    self.skip = framing_of(&head);
                    self.heads.push(head);
                }
                BodySkip::Exact(mut n) => {
                    let take = n.min(self.pending.len() as u64) as usize;
                    self.pending.drain(..take);
                    self.scan_hint = 0;
                    n -= take as u64;
                    if n > 0 {
                        self.skip = BodySkip::Exact(n);
                        break;
                    }
                    // skip stays None: body fully consumed.
                }
                BodySkip::Chunked(mut state) => {
                    match skip_chunked(&mut self.pending, &mut state) {
                        ChunkStep::NeedMore => {
                            self.skip = BodySkip::Chunked(state);
                            break;
                        }
                        ChunkStep::Progress => {
                            self.scan_hint = 0;
                            self.skip = BodySkip::Chunked(state);
                        }
                        ChunkStep::BodyEnd => {
                            self.scan_hint = 0;
                            // skip stays None: terminal chunk consumed.
                        }
                        ChunkStep::Poison => {
                            self.dead = true;
                            self.pending.clear();
                            break;
                        }
                    }
                }
            }
        }
    }

    fn claim(&mut self) -> Option<Vec<u8>> {
        if self.dead {
            return None;
        }
        if self.consumed < self.heads.len() {
            let head = self.heads[self.consumed].clone();
            self.consumed += 1;
            Some(head)
        } else {
            None
        }
    }
}

/// One incremental chunked-body step.
#[derive(Debug, PartialEq, Eq)]
enum ChunkStep {
    /// Need more bytes before any progress.
    NeedMore,
    /// Consumed a chunk-size line or a data chunk; more body may follow.
    Progress,
    /// Consumed the terminal zero-size chunk plus its closing empty line.
    BodyEnd,
    /// The body framing is absurd (e.g. a kilobyte-long chunk-size line):
    /// poison the tap so later bytes can never become phantom heads.
    Poison,
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Advance one chunked-body step. A zero-size chunk's terminating empty
/// line ends the body (`BodyEnd`); an unparseable chunk size stops this
/// connection's parsing (drains the buffer) rather than risk
/// misattributing bytes to heads.
fn skip_chunked(pending: &mut Vec<u8>, state: &mut ChunkSkip) -> ChunkStep {
    match state {
        ChunkSkip::Size => {
            // The size line always starts at pending[0] in this state,
            // so search from the start: skipping ahead could pass the
            // line's own terminator and misparse a later CRLF as the
            // size. Size lines are a few bytes; an over-long one
            // poisons the tap rather than growing or rescanning forever.
            if pending.len() > 1024 && find_crlf(pending).is_none() {
                return ChunkStep::Poison;
            }
            let Some(line_end) = find_crlf(pending) else {
                return ChunkStep::NeedMore;
            };
            let size_str = pending[..line_end]
                .iter()
                .take_while(|&&b| b != b';')
                .copied()
                .collect::<Vec<u8>>();
            let size_str = String::from_utf8_lossy(&size_str);
            let Ok(size) = u64::from_str_radix(size_str.trim(), 16) else {
                pending.clear();
                return ChunkStep::NeedMore;
            };
            if size == 0 {
                // Terminal chunk: consume the size line and its closing
                // empty line atomically, so a split write cannot leave a
                // bare CRLF to misparse as a chunk size.
                if pending.len() >= line_end + 4 && pending[line_end + 2..line_end + 4] == *b"\r\n"
                {
                    pending.drain(..line_end + 4);
                    return ChunkStep::BodyEnd;
                }
                return ChunkStep::NeedMore;
            }
            pending.drain(..line_end + 2);
            *state = ChunkSkip::Data(size);
            ChunkStep::Progress
        }
        ChunkSkip::Data(n) => {
            let need = (*n) as usize + 2;
            if pending.len() < need {
                return ChunkStep::NeedMore;
            }
            pending.drain(..need);
            *state = ChunkSkip::Size;
            ChunkStep::Progress
        }
    }
}

/// Locate the end (one past the terminating CRLFCRLF) of the first complete
/// head in `buf`, searching from `from`. Hyper always writes CRLF line
/// endings, so only CRLFCRLF terminates a tapped head.
fn find_head_end_from(buf: &[u8], from: usize) -> Option<usize> {
    let from = from.min(buf.len());
    buf[from..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| from + i + 4)
}

/// Framing for the body following `head` (hyper-written, so well-formed):
/// chunked `Transfer-Encoding` wins over `Content-Length` per RFC 9112.
fn framing_of(head: &[u8]) -> BodySkip {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(_)) = req.parse(head) else {
        return BodySkip::None;
    };
    let mut chunked = false;
    let mut length: Option<u64> = None;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding")
            && String::from_utf8_lossy(h.value)
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        } else if h.name.eq_ignore_ascii_case("content-length") {
            // Hyper writes a single valid Content-Length; take the last
            // valid value and ignore unparseable ones defensively.
            if let Ok(n) = std::str::from_utf8(h.value)
                .unwrap_or("")
                .trim()
                .parse::<u64>()
            {
                length = Some(n);
            }
        }
    }
    if chunked {
        BodySkip::Chunked(ChunkSkip::Size)
    } else if let Some(n) = length {
        if n == 0 {
            BodySkip::None
        } else {
            BodySkip::Exact(n)
        }
    } else {
        BodySkip::None
    }
}

/// Handle to one connection's tap. Cloned into the connection's
/// `Connected::extra`, so every response carries its own connection's tap
/// and correlation needs no address matching.
#[derive(Debug, Clone)]
pub struct TapHandle {
    tap: Arc<Mutex<ConnTap>>,
    /// Local address of the underlying TCP connection (debugging aid; NOT
    /// used for correlation).
    pub local_addr: Option<SocketAddr>,
}

impl TapHandle {
    fn new(negotiated_h2: bool, local_addr: Option<SocketAddr>) -> Self {
        Self {
            tap: Arc::new(Mutex::new(ConnTap {
                pending: Vec::new(),
                skip: BodySkip::None,
                heads: Vec::new(),
                consumed: 0,
                negotiated_h2,
                dead: false,
                scan_hint: 0,
            })),
            local_addr,
        }
    }

    /// True when the connection negotiated HTTP/2 (heads unavailable).
    pub fn is_h2(&self) -> bool {
        self.tap.lock().map(|t| t.negotiated_h2).unwrap_or(false)
    }

    /// Claim the next unclaimed head on this connection, if any.
    pub fn claim_next_head(&self) -> Option<Vec<u8>> {
        self.tap.lock().ok()?.claim()
    }
}

// ---------------------------------------------------------------------------
// Tee IO: records plaintext bytes written, delegates everything else
// ---------------------------------------------------------------------------

enum TeeInner {
    Plain(TcpStream),
    // TLS streams are large; box to keep the enum small (clippy::large_enum_variant).
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

/// IO wrapper the connector returns: hyper's HTTP/1 writer writes request
/// bytes through here, so every head hyper serializes is tapped above TLS.
pub struct TeeIo {
    inner: TeeInner,
    tap: TapHandle,
}

impl TeeIo {
    fn feed(&self, bytes: &[u8]) {
        if let Ok(mut tap) = self.tap.tap.lock() {
            tap.feed(bytes);
        }
    }
}

impl Read for TeeIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        // Same conversion hyper-util's `TokioIo` performs
        // (`hyper-util-0.1.20/src/rt/tokio.rs:151-171`): lend the
        // cursor's uninitialized tail to tokio, then advance past what
        // the read filled in.
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match match &mut self.inner {
                TeeInner::Plain(s) => Pin::new(s).poll_read(cx, &mut tbuf),
                TeeInner::Tls(s) => Pin::new(s).poll_read(cx, &mut tbuf),
            } {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                other => return other,
            }
        };
        unsafe {
            buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl Write for TeeIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        let n = match match &mut self.inner {
            TeeInner::Plain(s) => Pin::new(s).poll_write(cx, buf),
            TeeInner::Tls(s) => Pin::new(s).poll_write(cx, buf),
        } {
            Poll::Ready(Ok(n)) => n,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        self.feed(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<Result<usize, std::io::Error>> {
        let n = match match &mut self.inner {
            TeeInner::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            TeeInner::Tls(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        } {
            Poll::Ready(Ok(n)) => n,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        // Attribute the written bytes to the head buffers in order.
        let mut remaining = n;
        for b in bufs {
            if remaining == 0 {
                break;
            }
            let take = remaining.min(b.len());
            self.feed(&b[..take]);
            remaining -= take;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        match &mut self.inner {
            TeeInner::Plain(s) => Pin::new(s).poll_flush(cx),
            TeeInner::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        match &mut self.inner {
            TeeInner::Plain(s) => Pin::new(s).poll_shutdown(cx),
            TeeInner::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }
}

impl Connection for TeeIo {
    fn connected(&self) -> Connected {
        let mut connected = Connected::new().extra(self.tap.clone());
        if self.tap.is_h2() {
            connected = connected.negotiated_h2();
        }
        connected
    }
}

// ---------------------------------------------------------------------------
// Connector: TCP dial + TLS with snoop's trust policy
// ---------------------------------------------------------------------------

/// Accepts any server certificate, exactly as the previous reqwest client's
/// `danger_accept_invalid_certs(true)` did. Signature verification is
/// skipped alongside chain validation: without a trust anchor the
/// signature check is meaningless, and skipping it can only let more
/// upstreams through, never fewer.
#[derive(Debug)]
struct AcceptAnyCert;

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

/// Snoop's upstream connector: dials TCP, performs TLS, tees plaintext
/// writes. `http1_only` forces ALPN `http/1.1` (WebSocket upgrades must
/// never negotiate h2); otherwise ALPN offers `h2` then `http/1.1` like
/// hyper-rustls's default.
#[derive(Clone)]
pub struct SnoopConnector {
    tls: Arc<ClientConfig>,
    tls_http1_only: Arc<ClientConfig>,
    http1_only: bool,
}

impl SnoopConnector {
    pub fn new(http1_only: bool) -> Result<Self, UpstreamError> {
        let build = |alpn: Vec<Vec<u8>>| {
            // Same provider family the previous reqwest stack used
            // (rustls with aws-lc-rs); the process default is already
            // installed from crate features, so `builder()` resolves it.
            let mut config = ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                .with_no_client_auth();
            config.alpn_protocols = alpn;
            Ok::<_, UpstreamError>(Arc::new(config))
        };
        Ok(Self {
            tls: build(vec![b"h2".to_vec(), b"http/1.1".to_vec()])?,
            tls_http1_only: build(vec![b"http/1.1".to_vec()])?,
            http1_only,
        })
    }

    fn tls_config(&self) -> Arc<ClientConfig> {
        if self.http1_only {
            Arc::clone(&self.tls_http1_only)
        } else {
            Arc::clone(&self.tls)
        }
    }
}

impl Service<Uri> for SnoopConnector {
    type Response = TeeIo;
    type Error = UpstreamError;
    type Future = Pin<Box<dyn Future<Output = Result<TeeIo, UpstreamError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let tls = self.tls_config();
        Box::pin(async move {
            let https = match uri.scheme_str() {
                Some("http") => false,
                Some("https") => true,
                other => {
                    return Err(UpstreamError::InvalidRequest(format!(
                        "unsupported upstream scheme: {other:?}"
                    )));
                }
            };
            let host = uri
                .host()
                .ok_or_else(|| UpstreamError::InvalidRequest("upstream URL has no host".into()))?
                .to_string();
            let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
            let addr = format!("{host}:{port}");
            let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr.as_str()))
                .await
                .map_err(|_| UpstreamError::Connect(format!("connect timeout to {addr}")))?
                .map_err(|e| UpstreamError::Connect(format!("connect to {addr}: {e}")))?;
            let local_addr = stream.local_addr().ok();
            if !https {
                let tap = TapHandle::new(false, local_addr);
                return Ok(TeeIo {
                    inner: TeeInner::Plain(stream),
                    tap,
                });
            }
            let server_name = ServerName::try_from(host.clone())
                .map_err(|e| UpstreamError::Connect(format!("invalid SNI name {host}: {e}")))?
                .to_owned();
            let connector = TlsConnector::from(tls);
            let tls_stream =
                tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, stream))
                    .await
                    .map_err(|_| UpstreamError::Connect(format!("tls timeout to {addr}")))?
                    .map_err(|e| UpstreamError::Connect(format!("tls to {addr}: {e}")))?;
            let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
            let tap = TapHandle::new(negotiated_h2, local_addr);
            Ok(TeeIo {
                inner: TeeInner::Tls(Box::new(tls_stream)),
                tap,
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Client: request building, timeouts, correlation
// ---------------------------------------------------------------------------

/// Upstream response: the hyper response plus the tap observation for the
/// forwarded request that produced it.
pub struct UpstreamResponse {
    pub response: hyper::Response<hyper::body::Incoming>,
    pub forwarded: ForwardedObservation,
}

impl UpstreamResponse {
    pub fn status(&self) -> http::StatusCode {
        self.response.status()
    }

    pub fn version(&self) -> Version {
        self.response.version()
    }

    pub fn headers(&self) -> &http::HeaderMap {
        self.response.headers()
    }

    pub fn extensions(&self) -> &http::Extensions {
        self.response.extensions()
    }
}

/// The proxy's upstream HTTP client. Never follows redirects, never
/// decompresses: raw encoded entity bytes stream through untouched.
#[derive(Clone)]
pub struct UpstreamClient {
    inner: hyper_util::client::legacy::Client<SnoopConnector, Full<Bytes>>,
}

/// S2 transport seam (ADR 0012): one request in, one upstream response
/// (plus its forwarded-head tap observation) out. The hyper tap client
/// below is the production implementation; cassette, stub, and test
/// transports plug in here without touching the pipeline.
pub trait UpstreamTransport: Send + Sync {
    fn send<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        headers: &'a [(String, String)],
        body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, UpstreamError>> + Send + 'a>>;
}

impl UpstreamTransport for UpstreamClient {
    fn send<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        headers: &'a [(String, String)],
        body: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<UpstreamResponse, UpstreamError>> + Send + 'a>> {
        Box::pin(UpstreamClient::send(self, method, url, headers, body))
    }
}

impl UpstreamClient {
    /// `http1_only` forces HTTP/1.1 (WebSocket upgrade path).
    pub fn new(http1_only: bool) -> Result<Self, UpstreamError> {
        let connector = SnoopConnector::new(http1_only)?;
        let inner =
            hyper_util::client::legacy::Client::builder(TokioExecutor::new()).build(connector);
        Ok(Self { inner })
    }

    /// Send one request. `headers` are the already-stripped occurrences in
    /// snoop's forward order (duplicates preserved); hyper adds `host` and
    /// framing (`content-length`) itself, which the tap observes honestly.
    /// `body` travels with a known length, so hyper frames it with
    /// `Content-Length` and never chunks.
    pub async fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<UpstreamResponse, UpstreamError> {
        let request = build_request(method, url, headers, body)?;
        let response = tokio::time::timeout(IDLE_READ_TIMEOUT, self.inner.request(request))
            .await
            .map_err(|_| {
                UpstreamError::Http("upstream read timeout waiting for response headers".into())
            })?
            .map_err(|e| UpstreamError::Http(format!("upstream request failed: {e}")))?;
        Ok(correlate(response))
    }
}

fn rewrite_upstream_override(url: &str) -> (String, Option<String>) {
    let Ok(raw_override) = std::env::var("SNOOP_UPSTREAM_OVERRIDE") else {
        return (url.to_string(), None);
    };
    let trimmed = raw_override.trim();
    if trimmed.is_empty() {
        return (url.to_string(), None);
    }
    let (Ok(mut parsed), Ok(base)) = (url::Url::parse(url), url::Url::parse(trimmed)) else {
        return (url.to_string(), None);
    };
    let orig_host = parsed.host_str().unwrap_or("");
    if orig_host == "127.0.0.1" || orig_host == "localhost" || orig_host.ends_with(".ts.net") {
        return (url.to_string(), None);
    }
    let orig_full = url.to_string();
    let _ = parsed.set_scheme(base.scheme());
    let _ = parsed.set_host(base.host_str());
    let _ = parsed.set_port(base.port());
    (parsed.to_string(), Some(orig_full))
}

/// Build the hyper request hyper will serialize: headers appended in
/// snoop's forward order (duplicates preserved; names normalized to
/// lowercase by `http`, exactly as reqwest did through the same type).
fn build_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Vec<u8>,
) -> Result<http::Request<Full<Bytes>>, UpstreamError> {
    let (effective_url, orig_url) = rewrite_upstream_override(url);
    let mut builder = http::Request::builder()
        .method(method)
        .uri(effective_url.as_str())
        .version(Version::HTTP_11);
    for (name, value) in headers {
        if orig_url.is_some() && name.eq_ignore_ascii_case("host") {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    if let Some(orig) = orig_url {
        builder = builder.header("x-snoop-original-url", orig.as_str());
    }
    builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| UpstreamError::InvalidRequest(format!("invalid upstream request: {e}")))
}

/// Resolve the forwarded-request observation from the response's own tap
/// handle. Falls back to `Uncorrelated` on any ambiguity -- the recorder
/// then emits `reconstructed`, never a guess.
fn correlate(response: hyper::Response<hyper::body::Incoming>) -> UpstreamResponse {
    let forwarded = response
        .extensions()
        .get::<TapHandle>()
        .map(|tap| {
            if tap.is_h2() {
                ForwardedObservation::Http2
            } else {
                match tap.claim_next_head() {
                    Some(head) => ForwardedObservation::Http1Head(head),
                    None => ForwardedObservation::Uncorrelated,
                }
            }
        })
        .unwrap_or(ForwardedObservation::Uncorrelated);
    UpstreamResponse {
        response,
        forwarded,
    }
}

/// S4 stream-relay seam (ADR 0012): a source of response body chunks in
/// wire order. Pipeline relay loops consume only this trait, so a
/// cassette, journal replay, or finer-grained timing source can feed
/// them without hyper in the loop. `granularity` names what one
/// `next_chunk` call represents for timing evidence; it is recorded in
/// the timing sidecar verbatim.
pub trait BodyChunkSource: Send {
    fn next_chunk<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, UpstreamError>> + Send + 'a>>;

    fn granularity(&self) -> &str {
        "transport-read"
    }
}

/// Production chunk source: hyper body frames with the idle-read
/// timeout and trailer skipping of [`next_body_chunk`].
pub struct HyperBodyChunkSource {
    body: hyper::body::Incoming,
}

impl HyperBodyChunkSource {
    pub fn new(body: hyper::body::Incoming) -> Self {
        Self { body }
    }
}

impl BodyChunkSource for HyperBodyChunkSource {
    fn next_chunk<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, UpstreamError>> + Send + 'a>> {
        Box::pin(next_body_chunk(&mut self.body))
    }
}

/// Next response body chunk with the idle-read timeout applied: 120s
/// without a frame ends the read as interrupted, matching the previous
/// reqwest `read_timeout` semantics. Returns `Ok(None)` at clean EOF.
/// Trailer frames carry no entity bytes and are skipped internally, so
/// both relay loops observe exactly the data-byte stream the previous
/// client surfaced.
pub async fn next_body_chunk(
    body: &mut hyper::body::Incoming,
) -> Result<Option<Bytes>, UpstreamError> {
    let frame = loop {
        let frame = tokio::time::timeout(IDLE_READ_TIMEOUT, body.frame())
            .await
            .map_err(|_| UpstreamError::Body("upstream idle read timeout".into()))?;
        let Some(frame) = frame else {
            return Ok(None);
        };
        let frame =
            frame.map_err(|e| UpstreamError::Body(format!("upstream body read failed: {e}")))?;
        if frame.is_data() {
            break frame;
        }
        // Trailers: no entity bytes; wait for data or EOF.
    };
    match frame.into_data() {
        Ok(bytes) => Ok(Some(bytes)),
        // Trailers carry no entity bytes; keep waiting for data/EOF.
        Err(_) => Ok(Some(Bytes::new())),
    }
}

/// Tokio-compatible wrapper around hyper's upgraded connection.
/// `hyper::upgrade::Upgraded` implements only hyper's own `Read`/`Write`
/// traits (`hyper-1.11.0/src/upgrade.rs:166-204`); the WS relay loop needs
/// tokio's `AsyncRead`/`AsyncWrite`. Writes delegate directly (identical
/// signatures); reads lend the tokio buffer's unfilled tail to hyper's
/// `ReadBuf`, mirroring hyper-util's `TokioIo` in reverse
/// (`hyper-util-0.1.20/src/rt/tokio.rs:151-171`).
pub struct TokioUpgraded(Pin<Box<hyper::upgrade::Upgraded>>);

impl TokioUpgraded {
    pub async fn from_response(
        response: hyper::Response<hyper::body::Incoming>,
    ) -> Result<Self, hyper::Error> {
        hyper::upgrade::on(response)
            .await
            .map(|up| Self(Box::pin(up)))
    }
}

impl tokio::io::AsyncRead for TokioUpgraded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        // SAFETY: `unfilled_mut` lends the buffer's uninitialized tail;
        // hyper's `poll_read` only appends initialized bytes there, and
        // `advance` below claims exactly what hyper reported filled.
        let n = unsafe {
            let mut hbuf = hyper::rt::ReadBuf::uninit(buf.unfilled_mut());
            let before = hbuf.filled().len();
            match hyper::rt::Read::poll_read(self.0.as_mut(), cx, hbuf.unfilled()) {
                Poll::Ready(Ok(())) => hbuf.filled().len() - before,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for TokioUpgraded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        hyper::rt::Write::poll_write(self.0.as_mut(), cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<Result<usize, std::io::Error>> {
        hyper::rt::Write::poll_write_vectored(self.0.as_mut(), cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        hyper::rt::Write::poll_flush(self.0.as_mut(), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        hyper::rt::Write::poll_shutdown(self.0.as_mut(), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tap_parses_sequential_heads_with_content_length_bodies() {
        let mut tap = ConnTap {
            pending: Vec::new(),
            skip: BodySkip::None,
            heads: Vec::new(),
            consumed: 0,
            negotiated_h2: false,
            dead: false,
            scan_hint: 0,
        };
        // Two pipelined-style writes: head + body containing CRLFCRLF and a
        // fake request line must not produce phantom heads.
        let body1 = b"POST /x HTTP/1.1\r\nfake: yes\r\n\r\nGET /evil HTTP/1.1\r\n\r\n";
        let head1 = format!(
            "POST http://h:1/x HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n",
            body1.len()
        );
        let head2 = "GET http://h:1/y HTTP/1.1\r\nHost: h\r\n\r\n";
        // Feed byte-at-a-time to prove incremental parsing.
        let all = [head1.as_bytes(), &body1[..], head2.as_bytes()].concat();
        for chunk in all.chunks(7) {
            tap.feed(chunk);
        }
        assert_eq!(tap.heads.len(), 2);
        assert_eq!(tap.heads[0], head1.as_bytes());
        assert_eq!(tap.heads[1], head2.as_bytes());
        let mut tap_handle_like = tap;
        assert!(tap_handle_like.claim().is_some());
        assert!(tap_handle_like.claim().is_some());
        assert!(tap_handle_like.claim().is_none());
    }

    #[test]
    fn tap_skips_chunked_bodies() {
        let mut tap = ConnTap {
            pending: Vec::new(),
            skip: BodySkip::None,
            heads: Vec::new(),
            consumed: 0,
            negotiated_h2: false,
            dead: false,
            scan_hint: 0,
        };
        let head1 = "POST http://h:1/x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
        let chunks = "4\r\nwiki\r\n5\r\npedia\r\n0\r\n\r\n";
        let head2 = "GET http://h:1/y HTTP/1.1\r\nHost: h\r\n\r\n";
        let all = [head1.as_bytes(), chunks.as_bytes(), head2.as_bytes()].concat();
        for chunk in all.chunks(3) {
            tap.feed(chunk);
        }
        assert_eq!(tap.heads.len(), 2);
        assert_eq!(tap.heads[1], head2.as_bytes());
    }

    #[test]
    fn h2_connections_never_parse() {
        let mut tap = ConnTap {
            pending: Vec::new(),
            skip: BodySkip::None,
            heads: Vec::new(),
            consumed: 0,
            negotiated_h2: true,
            dead: false,
            scan_hint: 0,
        };
        tap.feed(b"GET http://h:1/y HTTP/1.1\r\nHost: h\r\n\r\n");
        assert!(tap.heads.is_empty());
    }
}
