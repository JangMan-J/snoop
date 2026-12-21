# Upstream transport: hyper-util client with tap connector

[The upstream client](../src/upstream.rs) uses hyper-util for HTTP forwarding and WebSocket upgrades. CLI requests and replay use reqwest separately. The [recorder contract](behavior-evidence-v3.md) defines the evidence collected by this connector. [Recorder tests](../tests/v3_recorder_test.rs) check it against a controlled upstream.

## Design

### Connector (`src/upstream.rs: SnoopConnector`)

A `tower_service::Service<Uri>` returning `TeeIo`. For each destination
it dials TCP (`CONNECT_TIMEOUT` 30 s covering dial + TLS handshake),
then for `https` performs a TLS handshake with SNI, ALPN `["h2",
"http/1.1"]` (mirroring hyper-rustls's default,
`hyper-rustls-0.27.9/src/connector/builder.rs:275`), and a
certificate verifier that accepts any chain. `http1_only` (WS path)
offers ALPN `["http/1.1"]` only.

### Tee (`TeeIo` + `ConnTap`)

`TeeIo` wraps the plaintext stream (TCP or post-handshake TLS) and
implements hyper's `Read`/`Write` (read conversion mirrors hyper-util's
`TokioIo`, `hyper-util-0.1.20/src/rt/tokio.rs:151-171`). Every written
byte range feeds the connection's `ConnTap`, which incrementally parses
`CRLFCRLF`-terminated heads and skips exactly the body bytes hyper
framed (`Content-Length`, else chunked) before looking for the next
head. Bodies containing `CRLFCRLF` or request-line-like text can never
desynchronize it. Incremental scan hints keep long-lived connections
O(n); past 1 MB of non-head traffic the tap poisons itself (claims
return `None` → recorder falls back to `reconstructed`) so hijacked
streams (WS relay bytes also flow through the tap) can never become
phantom heads.

### Correlation (no address matching)

The tap handle travels in the connection's `Connected::extra`, which
the legacy client copies into every response's extensions
(`hyper-util-0.1.20/src/client/legacy/connect/mod.rs:188-197`,
`client.rs:344-346`). After each request the client pops the next
unclaimed head from the response's *own* connection tap. Sound under
pooling and concurrency because hyper's HTTP/1 dispatcher serves one
request at a time per connection (strict request/response order, no
pipelining). Any ambiguity (no queued head, h2, connect failure)
yields `Uncorrelated` → `reconstructed`, never a guess. The
`capture_connection` back-channel (`connect/capture.rs`) was evaluated
and not needed: response extensions already carry exactly this.

### Framing the library writes (why the tap sees what it sees)

- Empty bodies send no `Content-Length`
  (`hyper-1.11.0/src/proto/h1/dispatch.rs:358-367`, `is_end_stream` →
  `None`); known-length bodies get an automatic `Content-Length`
  (`hyper-1.11.0/src/proto/h1/role.rs:1446-1454`). Same wire result as
  reqwest, which framed identically.
- `host` is added by the legacy client (`set_host`, default on).
- Header names are normalized to lowercase through `http::HeaderMap`
  (default lowercase writer; title-case off unless
  `http1_title_case_headers` is set, which snoop does not).
- Upgrades surface via `hyper::upgrade::on`, implemented for
  `http::Response<B>` (`hyper-1.11.0/src/upgrade.rs:106,351`), wrapped
  for tokio in `TokioUpgraded` exactly as reqwest does
  (`reqwest-0.13.4/src/async_impl/upgrade.rs`, a `TokioIo` newtype).
- Response trailer frames carry no entity bytes and are skipped inside
  the idle-timed read, so both relay loops observe the data-byte stream.

## Intended behavior changes (with evidence)

1. **No `accept: */*`.** reqwest added `accept: */*` to every request;
   hyper adds nothing. Tapped heads now show only `host` and
   `content-length` as `library-added`. Evidence:
   `forwarded_request_observed_head_is_byte_equal_with_library_transformations`
   asserts byte equality with the controlled upstream *and* the absence
   of `accept`.
2. **WS connect timeout 30 s (was 15 s).** The old WS client set
   `connect_timeout(15)`; the shared connector uses 30 s for both
   paths. More lenient, same semantics otherwise.
3. **WS handshake reads now idle-time-out at 120 s (was unbounded).**
   The old WS client set no read timeout; the 101 response headers now
   share the 120 s idle budget. Sessions that established still live
   indefinitely (frame relay has no deadline).
4. **DNS is sequential, not happy-eyeballs.** `TcpStream::connect`
   resolves and tries addresses in order; reqwest raced v4/v6. Same
   destinations reached, possibly slower failover in exotic DNS setups.
5. **Matrix: `complete` survives unpersisted observed-derived
   forwarded rows.** Frozen text leaves persistence-failed /
   capture-disabled as "per boundary" with forwarded "complete when
   observed (library changes are derived from the tapped head versus
   snoop's list), otherwise partial". A completely-derived list keeps
   `complete` when its artifact is gated or lost; reconstructed-derived
   rows stay `partial`. Minimal change in `src/contract_export.rs` and
   `tests/support/contract_import.rs` (both accept complete|partial for
   forwarded-request in those two states); source binding still checks
   the list element-wise.

Everything else is preserved: streaming SSE relay with backpressure
(chunks relayed as they arrive; proven by
`sse_relays_incrementally_before_upstream_finishes`, where the client
observes event 1 while the upstream still holds the stream), capture
stop → `stream-truncated-by-capture-stop`, upstream errors →
`interrupted` evidence and prefixes, client abandon → downstream
failure flags, raw encoded bytes end to end (no decompression, no
redirects), 30 s connect / 120 s idle budgets, `forward_occurrences`
header set and ordering, `STRIPPED_HEADERS`, WS HTTP/1.1-only upgrades
with the refused-upgrade HTTP path, and version-based
`negotiated-response` for upstream responses.

## Test list

- `src/upstream.rs` unit: sequential heads with hostile bodies fed
  byte-at-a-time, chunked skipping, h2 non-parsing (3 tests).
- `tests/upstream_transport_test.rs` (13 tests): plain + TLS
  byte-equality, hostile-body pool correlation (incl. single pooled
  connection assertion), 6-way concurrent correlation, duplicates /
  mixed case / library-added, HTTP/1.1 + h2 version recording with h2
  forwarded `unavailable`, SSE incrementality, gzip exactness,
  truncation, capture stop, client abandon, redaction spot check.
- Updated: `tests/v3_recorder_test.rs` forwarded + WS handshake
  expectations (observed, byte-equal); `phase1_evidence_proxy_test.rs`
  pipeline construction.
- Full `cargo test` (see final report), `cargo fmt --check`,
  `cargo clippy --all-targets -- -D warnings`.

## Limitations

- **h2 forwarded heads are `unavailable`.** Frames are HPACK, not
  observable as `message/http-head`. Named contract limitation; the
  response still records `HTTP/2` via `negotiated-response`.
- **No proxy/CONNECT upstream.** The connector dials the origin
  directly; a `CONNECT`-method request-line or non-http(s) scheme is
  rejected (→ snoop-origin 502), as before.
- **No `100-continue`.** Snoop never sends `Expect`, so hyper never
  pauses for interim responses (same as reqwest).
- **No request retries beyond the client's default.** Unstarted
  requests on reused connections may be retried once by the pool
  (`retry_canceled_requests`, same default reqwest used); a retried
  request writes its head once, on its final connection, so the tap
  cannot double-count.
- **Connection errors → synthesized 502** with `NoEntity`, unchanged.
- **Trailers are dropped** from entity evidence (they carry no entity
  bytes); zero-length data frames keep prior accounting
  (`empty_reads: recorded` on buffered, `dropped` on SSE paths).
- **Tap memory is bounded** by the 1 MB poison cap per connection;
  pooled idle connections hold only parsed heads (few KB).
