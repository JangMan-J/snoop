#![allow(unused_imports)]
//! RequestPipeline — deep module for one HTTP request-response exchange.
//!
//! Owns the per-request shaping pipeline: decompression, JSON parsing,
//! provider detection, parameter extraction, header hygiene, upstream
//! forwarding, SSE stream parsing, and capture record construction.
//!
//! The pipeline returns a raw `CaptureRecord`; the caller (`ProxyServer`)
//! owns `capture_spec.apply()` and `write_log_record()` so sidecar-file
//! creation stays adjacent to the channel-aware JSONL write.

use crate::models::{
    Boundaries, Boundary, BoundaryHeader, BoundaryState, CaptureRecord, ChunkArrival, Duplicates,
    DurationBasis, EvidenceState, HeaderEvidence, HeaderOrder, HttpVersionSource, NameCase,
    ObservationPoint, RecordEvidence, RequestLogRecord, ResponseLogRecord, TimingLog,
    Transformation, TransformationCode, TransformationsState,
};
use crate::redact::{redact_header_value, redact_headers};
use crate::upstream::{
    BodyChunkSource, ForwardedObservation, HyperBodyChunkSource, UpstreamError, UpstreamResponse,
};
use anyhow::Result;
use base64::Engine;
use chrono::Utc;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// The request to process — already dechunked, with resolved upstream URL.
pub struct Exchange {
    pub method: String,
    pub path: String,
    pub upstream_url: String,
    pub target_host: String,
    pub headers: BTreeMap<String, String>,
    /// Original ingress occurrences, used for upstream relay before
    /// `shape_request` produces the separate redacted capture view.
    pub header_evidence: Vec<HeaderEvidence>,
    pub body: Vec<u8>,
    /// Exact request head bytes as accepted from the client (start line
    /// through the terminating empty line), captured in
    /// `connection_handler` before TLS/plain framing is discarded. Backs the
    /// `received-request` boundary (contract v3).
    pub received_head: Vec<u8>,
    /// Whether the client declared `Transfer-Encoding: chunked` on this
    /// request. Backs the `forwarded-request` `body-dechunked` transformation.
    pub request_chunked: bool,
}

/// Routed ingress facts, before they become an [`Exchange`]: one already
/// framed and routed request (method/path resolved to an upstream URL by
/// the ingress adapter), plus where its record belongs (`port`, `channel`).
pub struct IngressParts {
    pub method: String,
    pub path: String,
    pub upstream_url: String,
    pub target_host: String,
    pub headers: BTreeMap<String, String>,
    pub header_evidence: Vec<HeaderEvidence>,
    pub body: Vec<u8>,
    pub received_head: Vec<u8>,
    pub request_chunked: bool,
    pub port: u16,
    pub channel: String,
}

/// One assembled ingress unit: the pipeline's [`Exchange`] plus the
/// routing facts the sink needs (`port`, `channel`).
pub struct IngressEnvelope {
    pub exchange: Exchange,
    pub port: u16,
    pub channel: String,
}

/// S1 ingress seam (ADR 0012): turn routed ingress parts into an
/// [`IngressEnvelope`]. The proxy connection handler is the production
/// adapter today; a future Envoy tap importer assembles the same
/// envelope from tap observations instead of socket reads.
pub trait IngressAssembler: Send + Sync {
    fn assemble(&self, parts: IngressParts) -> IngressEnvelope;
}

/// The proxy's assembler: a field-for-field move, no reshaping. All
/// routing decisions (upstream URL, target host, channel) are made by
/// the connection handler before assembly.
pub struct ProxyIngressAssembler;

impl IngressAssembler for ProxyIngressAssembler {
    fn assemble(&self, parts: IngressParts) -> IngressEnvelope {
        IngressEnvelope {
            exchange: Exchange {
                method: parts.method,
                path: parts.path,
                upstream_url: parts.upstream_url,
                target_host: parts.target_host,
                headers: parts.headers,
                header_evidence: parts.header_evidence,
                body: parts.body,
                received_head: parts.received_head,
                request_chunked: parts.request_chunked,
            },
            port: parts.port,
            channel: parts.channel,
        }
    }
}

/// Transport artifacts kept outside the JSONL record until the capture sink
/// persists them. `body` is the decoded compatibility payload for existing
/// replay/body consumers; `raw_response_body` alone is the exact upstream
/// transfer-decoded entity. Synthetic proxy responses never populate it.
pub struct TransportArtifacts {
    /// Exact transfer-decoded request entity, before content decoding.
    pub request_body: Vec<u8>,
    /// Historical response sidecar payload, retained for replay compatibility.
    pub body: Vec<u8>,
    /// Exact upstream response entity. `None` means no upstream entity exists
    /// (for example, a snoop-synthesized 502), not an empty entity.
    pub raw_response_body: Option<Vec<u8>>,
    /// Completeness of `raw_response_body` before persistence.
    pub response_evidence: EvidenceState,
    pub timing: TimingLog,
    /// Raw bytes for the four `exchange_boundary` artifacts (contract v3),
    /// gated behind `http-raw` by `CaptureSink::write_with_artifacts`. `None`
    /// on records that carry no boundaries (WS turns, which inherit their
    /// handshake's).
    pub boundary_artifacts: Option<BoundaryArtifacts>,
}

/// Raw bytes backing the four `exchange_boundary` artifacts for one exchange.
/// Persisted by `CaptureSink::write_with_artifacts` only under `http-raw`;
/// kept off the `CaptureRecord` itself so a disabled facet never touches the
/// JSONL line with unredacted wire bytes.
pub struct BoundaryArtifacts {
    /// Exact request head bytes, as received (`received-request`).
    pub received_head: Vec<u8>,
    /// `snoop.header-occurrences.v1` JSON of the exact occurrence list
    /// snoop forwards upstream (`forwarded-request` when reconstructed).
    pub forwarded_occurrences: Vec<u8>,
    /// Exact head bytes hyper wrote above TLS (`forwarded-request` when
    /// observed at `upstream-socket-head`). `None` unless observed.
    pub forwarded_head: Option<Vec<u8>>,
    /// Same artifact format for the reqwest `HeaderMap` occurrences
    /// (`upstream-response`). `None` when no upstream response exists.
    pub upstream_occurrences: Option<Vec<u8>>,
    /// Exact response head bytes snoop wrote to the client
    /// (`relayed-response`).
    pub relayed_head: Vec<u8>,
}

/// Internal result of streaming an SSE response: the aggregate fields for the
/// record plus the raw byte stream, per-chunk timing, and a truncation flag.
struct SseOutcome {
    raw_body: Vec<u8>,
    timing: TimingLog,
    upstream_interrupted: bool,
    /// The daemon began shutting down before the upstream entity ended.
    capture_stopped: bool,
    downstream_flags: Vec<String>,
    /// Exact bytes of the response head snoop wrote to the client.
    relayed_head: Vec<u8>,
}

/// Daemon shutdown signal shared with the WebSocket relay. `None` (library
/// callers and tests) never stops a read early.
pub type CaptureStop = Option<tokio::sync::watch::Receiver<bool>>;

/// The next upstream body chunk (`Ok(None)` at clean EOF), an `Err` when
/// the read fails or idles out, or `None` once shutdown was requested.
async fn next_chunk_or_stop<C: BodyChunkSource + ?Sized>(
    source: &mut C,
    stop: &mut CaptureStop,
) -> Option<Result<Option<bytes::Bytes>, crate::upstream::UpstreamError>> {
    match stop {
        Some(stop) => {
            if *stop.borrow() {
                return None;
            }
            tokio::select! {
                next = source.next_chunk() => Some(next),
                _ = stop.wait_for(|stopped| *stopped) => None,
            }
        }
        None => Some(source.next_chunk().await),
    }
}

/// Deep module: one interface, five internal stages (decompress → parse →
/// forward → stream response → construct capture record).
pub struct RequestPipeline {
    transport: Arc<dyn crate::upstream::UpstreamTransport>,
    stop: CaptureStop,
}

impl RequestPipeline {
    pub fn new(client: crate::upstream::UpstreamClient) -> Self {
        Self::with_transport(Arc::new(client))
    }

    /// Pipeline over any S2 transport seam implementation (ADR 0012):
    /// cassette, stub, or a future no-forwarding ingress's transport.
    pub fn with_transport(transport: Arc<dyn crate::upstream::UpstreamTransport>) -> Self {
        Self {
            transport,
            stop: None,
        }
    }

    /// End an in-flight upstream body read when the daemon shuts down, so the
    /// exchange is recorded as interrupted by capture stop instead of lost.
    pub fn with_stop(mut self, stop: tokio::sync::watch::Receiver<bool>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// Process an exchange without allowing a downstream delivery failure to
    /// suppress its capture. Raw entities are collected before any client body
    /// write, and every completed upstream response produces a record.
    pub async fn run<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        exchange: Exchange,
    ) -> Result<(CaptureRecord, Option<TransportArtifacts>)> {
        let start_instant = Instant::now();
        let ingress_timestamp = Utc::now().to_rfc3339();
        let exchange_id = uuid::Uuid::now_v7().to_string();
        let Exchange {
            method,
            path,
            upstream_url,
            target_host,
            headers,
            header_evidence,
            body,
            received_head,
            request_chunked,
        } = exchange;
        // Exchange header evidence is raw only until this point. Clone it for
        // relay, then let shaping redact the serializable record view.
        let forward_headers = header_evidence.clone();
        // The exact ordered occurrence list snoop forwards upstream
        // (`forwarded-request` boundary evidence, contract v3): resolved once
        // so the actual upstream send and the recorded evidence never diverge.
        let forward_occurrences_list = forward_occurrences(&headers, &forward_headers);
        let request = shape_request(
            &method,
            &path,
            &upstream_url,
            &target_host,
            &headers,
            &body,
            header_evidence,
        );
        let upstream_resp = self
            .transport
            .send(
                &method,
                &upstream_url,
                &send_headers(&forward_occurrences_list),
                body.clone(),
            )
            .await;
        Self::respond(
            stream,
            request,
            body,
            upstream_resp,
            start_instant,
            ingress_timestamp,
            exchange_id,
            self.stop.clone(),
            received_head,
            forward_occurrences_list,
            request_chunked,
        )
        .await
    }

    /// Finalize an already-issued upstream request, including a refused WS
    /// upgrade. Sharing this path preserves evidence without sending twice.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn respond<S: AsyncWrite + Unpin>(
        stream: &mut S,
        mut request: RequestLogRecord,
        body: Vec<u8>,
        upstream_resp: std::result::Result<UpstreamResponse, UpstreamError>,
        start_instant: Instant,
        ingress_timestamp: String,
        exchange_id: String,
        stop: CaptureStop,
        received_head: Vec<u8>,
        forward_occurrences_list: Vec<HeaderEvidence>,
        request_chunked: bool,
    ) -> Result<(CaptureRecord, Option<TransportArtifacts>)> {
        request.http_raw_evidence = request_entity_evidence(&request.headers, &body);
        let method = request.method.clone();

        // -- v3 boundary evidence: received + forwarded (common to every
        // outcome, since a request is always accepted and always attempted
        // upstream regardless of what happens next). --
        let received_boundary = received_request_boundary(&received_head, &request.header_evidence);
        // The tap observation travels with the response; a send error (or
        // any ambiguous correlation) falls back to `reconstructed`, never a
        // guess.
        let observation = match &upstream_resp {
            Ok(resp) => resp.forwarded.clone(),
            Err(_) => ForwardedObservation::Uncorrelated,
        };
        let (forwarded_boundary, forwarded_head) = resolve_forwarded_boundary(
            &forward_occurrences_list,
            request_chunked,
            false,
            &observation,
        );
        let (_, forwarded_kept) =
            forwarded_request_boundary(&forward_occurrences_list, request_chunked);
        let forwarded_occurrences_json = header_occurrences_artifact(
            &exchange_id,
            "forwarded-request",
            "snoop-to-client-library",
            None,
            None,
            &forwarded_kept,
        );

        let (
            response,
            flags,
            artifacts,
            upstream_boundary,
            relayed_boundary,
            relayed_head,
            upstream_occurrences_json,
        ) = match upstream_resp {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let upstream_version = resp.version();
                let upstream_occurrences: Vec<(String, Vec<u8>)> = resp
                    .headers()
                    .iter()
                    .map(|(name, value)| (name.as_str().to_string(), value.as_bytes().to_vec()))
                    .collect();
                let upstream_boundary =
                    upstream_response_boundary(&upstream_occurrences, upstream_version, status);
                let upstream_occurrences_json = Some(header_occurrences_artifact(
                    &exchange_id,
                    "upstream-response",
                    "client-library-headermap",
                    http_version_string(upstream_version),
                    Some(status),
                    &upstream_occurrences,
                ));
                let response_headers = collect_response_headers(resp.headers());
                let response_relay_headers = collect_response_relay_headers(resp.headers());
                let response_header_evidence = collect_response_header_evidence(resp.headers());
                let content_encoding = response_content_encoding(resp.headers());
                let upstream_length = resp
                    .headers()
                    .get("content-length")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse::<u64>().ok());
                let is_sse = resp
                    .headers()
                    .get("content-type")
                    .and_then(|value| value.to_str().ok())
                    .map(|value| value.to_ascii_lowercase().contains("text/event-stream"))
                    .unwrap_or(false);

                if is_sse {
                    let outcome = Self::stream_sse_response(
                        stream,
                        status,
                        HyperBodyChunkSource::new(resp.response.into_body()),
                        start_instant,
                        &response_relay_headers,
                        stop,
                    )
                    .await;
                    let (decoded, decoded_encoding, derivation) = decode_content_encoded_entity(
                        content_encoding.as_deref(),
                        &outcome.raw_body,
                    );
                    let (sse_events_count, sse_event_counts) = sse_metrics(&decoded);
                    let mut flags = vec!["sse".to_string(), "reframed-by-snoop".to_string()];
                    if outcome.capture_stopped {
                        flags.push("stream-truncated-by-capture-stop".to_string());
                    } else if outcome.upstream_interrupted {
                        flags.push("stream-truncated-by-transport-error".to_string());
                    }
                    flags.extend(outcome.downstream_flags);
                    let evidence =
                        response_entity_evidence(&method, status, outcome.upstream_interrupted);
                    let relay_transformations = relay_response_transformations(
                        &upstream_occurrences,
                        BODY_RELAY_DROPPED,
                        Some(upstream_version),
                        true,
                        Some(TransformationCode::AddedTransferEncodingChunked),
                    );
                    let relayed_boundary = relayed_response_boundary(
                        &outcome.relayed_head,
                        status,
                        relay_transformations,
                    );
                    // Split once: the stream can be tens of megabytes.
                    let blocks = crate::carver::parse_sse_events(&decoded);
                    let reported_models = crate::reported_model::reported_models_from_events(
                        &response_headers,
                        &blocks,
                    );
                    let carving = crate::carver::carve_sse_blocks(&decoded, blocks);
                    let stream_terminator = crate::terminator::stream_terminator(&carving);
                    let body_preview =
                        response_body_preview(&request.headers, &response_headers, &decoded);
                    let response = ResponseLogRecord {
                        status,
                        headers: response_headers,
                        header_evidence: response_header_evidence,
                        content_encoding,
                        decoded_body_encoding: decoded_encoding,
                        decoded_body_derivation: derivation,
                        body_preview,
                        bytes_len: outcome.raw_body.len(),
                        sse_events_count,
                        sse_event_counts,
                        body_ref: None,
                        http_raw_body_ref: None,
                        http_raw_evidence: evidence,
                        timing_ref: None,
                        raw_body_json: None,
                        carving: Some(carving),
                        stream_terminator,
                        reported_models,
                    };
                    let raw_response_body =
                        (evidence != EvidenceState::NoEntity).then_some(outcome.raw_body.clone());
                    let artifacts = TransportArtifacts {
                        request_body: body.clone(),
                        // Keep replay/body consumers on the decoded compatibility
                        // representation; raw_response_body alone is wire evidence.
                        body: decoded,
                        raw_response_body,
                        response_evidence: evidence,
                        timing: outcome.timing,
                        boundary_artifacts: None,
                    };
                    (
                        response,
                        flags,
                        Some(artifacts),
                        upstream_boundary,
                        relayed_boundary,
                        outcome.relayed_head,
                        upstream_occurrences_json,
                    )
                } else {
                    let (raw_body, timing, upstream_interrupted, capture_stopped) =
                        read_response_entity(
                            HyperBodyChunkSource::new(resp.response.into_body()),
                            start_instant,
                            stop,
                        )
                        .await;
                    let (decoded, decoded_encoding, derivation) =
                        decode_content_encoded_entity(content_encoding.as_deref(), &raw_body);
                    let response_evidence =
                        response_entity_evidence(&method, status, upstream_interrupted);
                    // Some upstreams omit Content-Type even for SSE. Preserve that
                    // absence and infer only from unambiguous response framing, never
                    // from the request's stream flag. Relay behavior stays buffered.
                    let inferred_sse = response_headers
                        .get("content-type")
                        .is_none_or(|value| value.trim().is_empty())
                        && untyped_sse_body(&decoded);
                    let mut flags = vec![
                        if inferred_sse { "sse" } else { "http" }.to_string(),
                        "reframed-by-snoop".to_string(),
                    ];
                    if inferred_sse {
                        flags.push("sse-inferred-absent-content-type".to_string());
                    }
                    if capture_stopped {
                        flags.push("stream-truncated-by-capture-stop".to_string());
                    } else if upstream_interrupted {
                        flags.push(if inferred_sse {
                            "stream-truncated-by-transport-error".to_string()
                        } else {
                            "upstream-body-interrupted".to_string()
                        });
                    }
                    let buffered = write_buffered_response(
                        stream,
                        status,
                        &response_relay_headers,
                        &raw_body,
                        upstream_interrupted,
                        upstream_length,
                    )
                    .await;
                    flags.extend(buffered.flags);
                    let framing = if buffered.used_content_length {
                        TransformationCode::AddedContentLength
                    } else {
                        TransformationCode::AddedTransferEncodingChunked
                    };
                    let relay_transformations = relay_response_transformations(
                        &upstream_occurrences,
                        BODY_RELAY_DROPPED,
                        Some(upstream_version),
                        true,
                        Some(framing),
                    );
                    let relayed_boundary = relayed_response_boundary(
                        &buffered.relayed_head,
                        status,
                        relay_transformations,
                    );
                    let resp_json = serde_json::from_slice::<serde_json::Value>(&decoded).ok();
                    let (carving, reported_models) = if inferred_sse {
                        let blocks = crate::carver::parse_sse_events(&decoded);
                        let reported = crate::reported_model::reported_models_from_events(
                            &response_headers,
                            &blocks,
                        );
                        (crate::carver::carve_sse_blocks(&decoded, blocks), reported)
                    } else {
                        let carving = resp_json
                            .as_ref()
                            .map(crate::carver::carve_json)
                            .unwrap_or_else(|| crate::carver::carve_bytes(&decoded));
                        let reported = crate::reported_model::reported_models_from_document(
                            &response_headers,
                            resp_json.as_ref(),
                        );
                        (carving, reported)
                    };
                    let (sse_events_count, sse_event_counts) = if inferred_sse {
                        sse_metrics(&decoded)
                    } else {
                        (0, BTreeMap::new())
                    };
                    let stream_terminator = crate::terminator::stream_terminator(&carving);
                    let body_preview =
                        response_body_preview(&request.headers, &response_headers, &decoded);
                    let response = ResponseLogRecord {
                        status,
                        headers: response_headers,
                        header_evidence: response_header_evidence,
                        content_encoding,
                        decoded_body_encoding: decoded_encoding,
                        decoded_body_derivation: derivation,
                        body_preview,
                        bytes_len: raw_body.len(),
                        sse_events_count,
                        sse_event_counts,
                        body_ref: None,
                        http_raw_body_ref: None,
                        http_raw_evidence: response_evidence,
                        timing_ref: None,
                        raw_body_json: resp_json,
                        reported_models,
                        carving: Some(carving),
                        stream_terminator,
                    };
                    let raw_response_body =
                        (response_evidence != EvidenceState::NoEntity).then_some(raw_body.clone());
                    let artifacts = TransportArtifacts {
                        request_body: body.clone(),
                        // Existing body_ref consumers receive the explicit decoded
                        // compatibility view, never a newly exposed wire encoding.
                        body: decoded,
                        raw_response_body,
                        response_evidence,
                        timing,
                        boundary_artifacts: None,
                    };
                    let relayed_head = buffered.relayed_head;
                    (
                        response,
                        flags,
                        Some(artifacts),
                        upstream_boundary,
                        relayed_boundary,
                        relayed_head,
                        upstream_occurrences_json,
                    )
                }
            }
            Err(err) => {
                let err_msg = format!("{{\"error\":\"{}\"}}", err);
                let mut flags = vec![
                    "http".to_string(),
                    "reframed-by-snoop".to_string(),
                    "synthesized-response".to_string(),
                    "snoop-origin".to_string(),
                ];
                let (synthetic_flags, relayed_head) = write_synthetic_502(stream, &err_msg).await;
                flags.extend(synthetic_flags);
                let relayed_boundary = relayed_response_boundary(
                    &relayed_head,
                    502,
                    vec![Transformation {
                        code: TransformationCode::StatusSynthesized,
                        header_name: None,
                    }],
                );
                let response = ResponseLogRecord {
                    status: 502,
                    headers: BTreeMap::new(),
                    header_evidence: Vec::new(),
                    content_encoding: None,
                    decoded_body_encoding: Some("identity".to_string()),
                    decoded_body_derivation: Some("http-content-decoding.v1".to_string()),
                    body_preview: err_msg.clone(),
                    bytes_len: err_msg.len(),
                    sse_events_count: 0,
                    sse_event_counts: BTreeMap::new(),
                    body_ref: None,
                    http_raw_body_ref: None,
                    http_raw_evidence: EvidenceState::NoEntity,
                    timing_ref: None,
                    raw_body_json: None,
                    carving: None,
                    stream_terminator: None,
                    // Snoop-origin 502: no provider spoke, so nothing is reported.
                    reported_models: Vec::new(),
                };
                let artifacts = TransportArtifacts {
                    request_body: body.clone(),
                    body: err_msg.into_bytes(),
                    raw_response_body: None,
                    response_evidence: EvidenceState::NoEntity,
                    timing: TimingLog {
                        granularity: "synthesized".to_string(),
                        version: 1,
                        chunks: Vec::new(),
                    },
                    boundary_artifacts: None,
                };
                (
                    response,
                    flags,
                    Some(artifacts),
                    Boundary::not_applicable(),
                    relayed_boundary,
                    relayed_head,
                    None,
                )
            }
        };

        let boundary_artifacts = BoundaryArtifacts {
            received_head,
            forwarded_occurrences: forwarded_occurrences_json,
            forwarded_head,
            upstream_occurrences: upstream_occurrences_json,
            relayed_head,
        };
        let mut artifacts = artifacts;
        if let Some(a) = artifacts.as_mut() {
            a.boundary_artifacts = Some(boundary_artifacts);
        }

        let elapsed_us = start_instant.elapsed().as_micros() as u64;
        let evidence = RecordEvidence {
            duration_us: Some(elapsed_us),
            duration_basis: Some(DurationBasis::PipelineStartToRecord),
            response_timing: EvidenceState::Unknown,
            response_timing_empty_reads: None,
            boundaries: Some(Boundaries {
                received_request: received_boundary,
                forwarded_request: forwarded_boundary,
                upstream_response: upstream_boundary,
                relayed_response: relayed_boundary,
            }),
        };

        let probe_id = crate::proxy::extract_probe_id(&request.headers);
        let record = CaptureRecord {
            evidence,
            exchange_id,
            timestamp: ingress_timestamp,
            duration_ms: elapsed_us / 1000,
            request,
            response,
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: String::new(),
            probe_id,
            transport_flags: flags,
        };
        Ok((record, artifacts))
    }

    /// Relay SSE entity bytes as HTTP chunks. Bytes and arrival timing are
    /// captured before delivery, so any header/write/flush error remains
    /// visible in the finalized record rather than escaping through `?`.
    async fn stream_sse_response<S: AsyncWrite + Unpin, C: BodyChunkSource>(
        stream: &mut S,
        status: u16,
        source: C,
        start_instant: Instant,
        response_headers: &[(String, String)],
        mut stop: CaptureStop,
    ) -> SseOutcome {
        let mut downstream_flags = Vec::new();
        let mut response_head = format!("HTTP/1.1 {} {}\r\n", status, status_reason(status));
        for (name, value) in response_headers {
            response_head.push_str(&format!("{}: {}\r\n", name, value));
        }
        response_head.push_str("Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n");
        let mut downstream_failed = match stream.write_all(response_head.as_bytes()).await {
            Ok(()) => false,
            Err(_) => {
                downstream_flags.push("downstream-header-write-error".to_string());
                true
            }
        };

        let granularity = source.granularity().to_string();
        let mut source = source;
        let mut raw_body = Vec::new();
        let mut chunks = Vec::new();
        let mut upstream_interrupted = false;
        let mut capture_stopped = false;
        loop {
            let Some(next) = next_chunk_or_stop(&mut source, &mut stop).await else {
                capture_stopped = true;
                upstream_interrupted = true;
                break;
            };
            let chunk = match next {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(_) => {
                    upstream_interrupted = true;
                    break;
                }
            };
            if chunk.is_empty() {
                continue;
            }
            raw_body.extend_from_slice(&chunk);
            chunks.push(ChunkArrival {
                offset_us: start_instant.elapsed().as_micros() as u64,
                len: chunk.len(),
            });
            if !downstream_failed {
                let framed = format!("{:X}\r\n", chunk.len());
                if stream.write_all(framed.as_bytes()).await.is_err()
                    || stream.write_all(&chunk).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                {
                    downstream_flags.push("downstream-body-write-error".to_string());
                    downstream_failed = true;
                } else if stream.flush().await.is_err() {
                    downstream_flags.push("downstream-flush-error".to_string());
                    downstream_failed = true;
                }
            }
        }
        // Only a clean upstream EOF may terminate the reframed response.
        // Otherwise the client must also observe incomplete HTTP framing.
        if !downstream_failed && !upstream_interrupted {
            if stream.write_all(b"0\r\n\r\n").await.is_err() {
                downstream_flags.push("downstream-body-write-error".to_string());
            } else if stream.flush().await.is_err() {
                downstream_flags.push("downstream-flush-error".to_string());
            }
        }
        SseOutcome {
            raw_body,
            timing: TimingLog {
                granularity,
                version: 1,
                chunks,
            },
            upstream_interrupted,
            capture_stopped,
            downstream_flags,
            relayed_head: response_head.into_bytes(),
        }
    }
}

/// Returns (entity bytes, timing, interrupted, stopped by capture shutdown).
async fn read_response_entity<C: BodyChunkSource>(
    source: C,
    start_instant: Instant,
    mut stop: CaptureStop,
) -> (Vec<u8>, TimingLog, bool, bool) {
    let granularity = source.granularity().to_string();
    let mut source = source;
    let mut body_bytes = Vec::new();
    let mut chunks = Vec::new();
    let mut interrupted = false;
    let mut stopped = false;
    loop {
        let Some(next) = next_chunk_or_stop(&mut source, &mut stop).await else {
            interrupted = true;
            stopped = true;
            break;
        };
        match next {
            Ok(Some(chunk)) => {
                body_bytes.extend_from_slice(&chunk);
                chunks.push(ChunkArrival {
                    offset_us: start_instant.elapsed().as_micros() as u64,
                    len: chunk.len(),
                });
            }
            Ok(None) => break,
            Err(_) => {
                interrupted = true;
                break;
            }
        }
    }
    (
        body_bytes,
        TimingLog {
            granularity,
            version: 1,
            chunks,
        },
        interrupted,
        stopped,
    )
}

/// Outcome of writing a buffered (non-SSE) relayed response: downstream flags,
/// the exact head bytes snoop wrote (`relayed-response` boundary evidence),
/// and whether framing used `Content-Length` (vs. `Transfer-Encoding:
/// chunked`), which decides the `added-content-length` /
/// `added-transfer-encoding-chunked` transformation.
struct BufferedRelayOutcome {
    flags: Vec<String>,
    relayed_head: Vec<u8>,
    used_content_length: bool,
}

async fn write_buffered_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
    interrupted: bool,
    upstream_length: Option<u64>,
) -> BufferedRelayOutcome {
    let mut response_head = format!("HTTP/1.1 {} {}\r\n", status, status_reason(status));
    for (name, value) in headers {
        response_head.push_str(&format!("{}: {}\r\n", name, value));
    }
    // Plain downstream connections serve one request. Never advertise the
    // upstream connection's persistence on this independently owned socket.
    response_head.push_str("Connection: close\r\n");
    // Preserve a failed upstream's declared length. If it was chunked,
    // relay the prefix without a terminating chunk rather than minting a
    // successful Content-Length equal to the bytes received so far.
    let content_length = if interrupted {
        upstream_length
    } else {
        Some(body.len() as u64)
    };
    let mut framed_prefix = Vec::new();
    if let Some(len) = content_length {
        response_head.push_str(&format!("Content-Length: {len}\r\n\r\n"));
    } else {
        response_head.push_str("Transfer-Encoding: chunked\r\n\r\n");
        if !body.is_empty() {
            framed_prefix.extend_from_slice(format!("{:X}\r\n", body.len()).as_bytes());
            framed_prefix.extend_from_slice(body);
            framed_prefix.extend_from_slice(b"\r\n");
        }
    }
    let wire_body = if content_length.is_some() {
        body
    } else {
        &framed_prefix
    };
    let relayed_head = response_head.into_bytes();
    let used_content_length = content_length.is_some();
    if stream.write_all(&relayed_head).await.is_err() {
        return BufferedRelayOutcome {
            flags: vec!["downstream-header-write-error".to_string()],
            relayed_head,
            used_content_length,
        };
    }
    if stream.write_all(wire_body).await.is_err() {
        return BufferedRelayOutcome {
            flags: vec!["downstream-body-write-error".to_string()],
            relayed_head,
            used_content_length,
        };
    }
    if stream.flush().await.is_err() {
        return BufferedRelayOutcome {
            flags: vec!["downstream-flush-error".to_string()],
            relayed_head,
            used_content_length,
        };
    }
    BufferedRelayOutcome {
        flags: Vec::new(),
        relayed_head,
        used_content_length,
    }
}

async fn write_synthetic_502<S: AsyncWrite + Unpin>(
    stream: &mut S,
    body: &str,
) -> (Vec<String>, Vec<u8>) {
    let head = format!(
        "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len(),
    );
    let relayed_head = head.into_bytes();
    if stream.write_all(&relayed_head).await.is_err() {
        return (
            vec!["downstream-header-write-error".to_string()],
            relayed_head,
        );
    }
    if stream.write_all(body.as_bytes()).await.is_err() {
        return (
            vec!["downstream-body-write-error".to_string()],
            relayed_head,
        );
    }
    if stream.flush().await.is_err() {
        return (vec!["downstream-flush-error".to_string()], relayed_head);
    }
    (Vec::new(), relayed_head)
}

fn request_entity_evidence(headers: &BTreeMap<String, String>, body: &[u8]) -> EvidenceState {
    if let Some(content_length) = headers.get("content-length") {
        return match content_length.trim().parse::<usize>() {
            Ok(expected) if expected == body.len() => EvidenceState::Complete,
            Ok(_) | Err(_) => EvidenceState::Interrupted,
        };
    }
    if headers
        .get("transfer-encoding")
        .map(|value| value.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        return EvidenceState::Complete;
    }
    if body.is_empty() {
        EvidenceState::NoEntity
    } else {
        // EOF-delimited request bodies are not accepted by this HTTP/1 parser;
        // nonempty bytes without a framing declaration are therefore suspect.
        EvidenceState::Interrupted
    }
}

fn response_entity_evidence(method: &str, status: u16, interrupted: bool) -> EvidenceState {
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        EvidenceState::NoEntity
    } else if interrupted {
        EvidenceState::Interrupted
    } else {
        EvidenceState::Complete
    }
}

pub(crate) fn decode_content_encoded_entity(
    content_encoding: Option<&str>,
    raw: &[u8],
) -> (Vec<u8>, Option<String>, Option<String>) {
    use std::io::Read;
    let Some(encoding) = content_encoding else {
        return (
            raw.to_vec(),
            Some("identity".to_string()),
            Some("http-content-decoding.v1".to_string()),
        );
    };
    let mut decoded = raw.to_vec();
    for encoding in encoding.split(',').map(str::trim).rev() {
        let normalized = encoding.to_ascii_lowercase();
        let mut next = Vec::new();
        let result = match normalized.as_str() {
            "identity" | "" => Ok(()),
            "gzip" | "x-gzip" => flate2::read::GzDecoder::new(decoded.as_slice())
                .read_to_end(&mut next)
                .map(|_| ()),
            "deflate" => flate2::read::ZlibDecoder::new(decoded.as_slice())
                .read_to_end(&mut next)
                .map(|_| ()),
            "br" => brotli::Decompressor::new(decoded.as_slice(), 4096)
                .read_to_end(&mut next)
                .map(|_| ()),
            "zstd" => zstd::stream::decode_all(decoded.as_slice()).map(|bytes| {
                next = bytes;
            }),
            _ => return (raw.to_vec(), None, None),
        };
        if result.is_err() {
            return (raw.to_vec(), None, None);
        }
        if !matches!(normalized.as_str(), "identity" | "") {
            decoded = next;
        }
    }
    (
        decoded,
        Some("identity".to_string()),
        Some("http-content-decoding.v1".to_string()),
    )
}

// A missing media type is not enough to assert SSE. Require SSE-only lines
// and at least one complete data frame with JSON or the standard terminator.
fn untyped_sse_body(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if !text
        .trim_start_matches('\u{feff}')
        .split(['\r', '\n'])
        .all(|line| {
            line.is_empty()
                || line.starts_with(':')
                || ["event:", "data:", "id:", "retry:"]
                    .iter()
                    .any(|prefix| line.starts_with(prefix))
        })
    {
        return false;
    }
    crate::carver::parse_sse_events(bytes).iter().any(|event| {
        event.has_data
            && event.framing_complete
            && (event.data.trim() == "[DONE]"
                || serde_json::from_str::<serde_json::Value>(&event.data).is_ok())
    })
}

fn sse_metrics(bytes: &[u8]) -> (usize, BTreeMap<String, u64>) {
    let mut count = 0;
    let mut counts = BTreeMap::new();
    let mut current_event = String::new();
    let mut in_block = false;
    for line in String::from_utf8_lossy(bytes).lines() {
        let line = line.trim();
        if line.is_empty() {
            current_event.clear();
            in_block = false;
        } else if let Some(event) = line.strip_prefix("event:") {
            current_event = event.trim().to_string();
            if !in_block {
                count += 1;
                *counts.entry(current_event.clone()).or_insert(0) += 1;
                in_block = true;
            }
        } else if line.strip_prefix("data:").is_some() && !in_block {
            count += 1;
            let event = if current_event.is_empty() {
                "data"
            } else {
                &current_event
            };
            *counts.entry(event.to_string()).or_insert(0) += 1;
            in_block = true;
        }
    }
    (count, counts)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Shape one request into its capture record: decompress, parse, carve
/// (structural, provider-blind — ADR 0009), derive legacy views, redact
/// headers. Shared by the HTTP pipeline and the WebSocket relay so the
/// request schema lives in one place.
pub(crate) fn shape_request(
    method: &str,
    path: &str,
    upstream_url: &str,
    target_host: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    mut header_evidence: Vec<HeaderEvidence>,
) -> RequestLogRecord {
    let (decoded_body, decoded_body_encoding, decoded_body_derivation) =
        decode_content_encoded_entity(headers.get("content-encoding").map(String::as_str), body);
    let req_json = parse_body(&decoded_body);

    let carving = req_json.as_ref().map(crate::carver::carve_json);
    let known_params = carving
        .as_ref()
        .map(|c| crate::views::legacy::derive_known_params(c, path))
        .unwrap_or_default();
    let unknown_params = req_json
        .as_ref()
        .map(crate::views::legacy::derive_unknown_params)
        .unwrap_or_default();
    let harness = crate::shape_extractor::detect_harness_from_headers(headers);
    let model_id = known_params
        .model
        .clone()
        .unwrap_or_else(|| "Unknown".to_string());

    if header_evidence.is_empty() {
        header_evidence = headers
            .iter()
            .map(|(name, value)| HeaderEvidence {
                name: name.clone(),
                value: redact_header_value(name, value),
            })
            .collect();
    } else {
        for header in &mut header_evidence {
            header.value = redact_header_value(&header.name, &header.value);
        }
    }
    let parsed = url::Url::parse(upstream_url).ok();
    let raw_path = parsed
        .as_ref()
        .map(|u| u.path().to_string())
        .unwrap_or_else(|| path.split('?').next().unwrap_or(path).to_string());
    let raw_query = parsed
        .as_ref()
        .and_then(|u| u.query().map(str::to_string))
        .or_else(|| path.split_once('?').map(|(_, q)| q.to_string()));
    RequestLogRecord {
        method: method.to_string(),
        target_url: upstream_url.to_string(),
        target_host: target_host.to_string(),
        path: path.to_string(),
        headers: redact_headers(headers),
        decoded_body_encoding,
        decoded_body_derivation,
        header_evidence,
        client_target: Some(path.to_string()),
        target_port: parsed.as_ref().and_then(|u| u.port_or_known_default()),
        raw_path,
        raw_query,
        harness,
        model: model_id,
        known_params,
        unknown_params,
        raw_body_json: req_json,
        body_ref: None,
        http_raw_body_ref: None,
        http_raw_evidence: EvidenceState::Unknown,
        body_shape: None,
        carving,
    }
}

/// Headers stripped before forwarding upstream.
pub(crate) const STRIPPED_HEADERS: &[&str] = &[
    "accept-encoding",
    "content-length",
    "transfer-encoding",
    "x-snoop-channel",
    "x-snoop-probe-id",
    "host",
];

/// Parse the body as JSON; fall back to storing raw bytes as a string so
/// `capture_spec.apply()` still writes a sidecar for non-JSON bodies.
fn parse_body(decoded: &[u8]) -> Option<serde_json::Value> {
    serde_json::from_slice(decoded).ok().or_else(|| {
        if decoded.is_empty() {
            None
        } else {
            Some(serde_json::Value::String(
                String::from_utf8_lossy(decoded).into_owned(),
            ))
        }
    })
}

/// A minimal HTTP/1.1 reason phrase for a status code. Covers the codes
/// snoop actually relays; unknown codes get an empty phrase (clients accept
/// a bare status line).
pub(crate) fn status_reason(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

/// Build a reqwest request with hop/internal headers stripped.
/// The exact ordered occurrence list to forward: `forward_headers` when the
/// caller supplied ingress evidence, else every collapsed-map entry (tests
/// and other callers that bypass `connection_handler`'s raw-head capture).
/// Shared by `build_request` and the `forwarded-request` boundary evidence so
/// the actual upstream send and the recorded evidence never diverge.
pub(crate) fn forward_occurrences(
    headers: &BTreeMap<String, String>,
    forward_headers: &[HeaderEvidence],
) -> Vec<HeaderEvidence> {
    if forward_headers.is_empty() {
        headers
            .iter()
            .map(|(name, value)| HeaderEvidence {
                name: name.clone(),
                value: value.clone(),
            })
            .collect()
    } else {
        // Ingress evidence keeps the bytes exactly as received, including
        // leading/trailing optional whitespace (RFC 9110 \u00a75.5), so the
        // `received-request` boundary can state the wire form verbatim. That
        // OWS is not part of the field value, so it is trimmed here, once,
        // for the list snoop actually forwards \u2014 otherwise it would
        // duplicate onto the wire alongside the space every serializer adds
        // after `:` (e.g. `Upgrade:  websocket`, not `Upgrade: websocket`).
        forward_headers
            .iter()
            .map(|h| HeaderEvidence {
                name: h.name.clone(),
                value: h.value.trim_matches([' ', '\t']).to_string(),
            })
            .collect()
    }
}

/// The stripped ordered occurrence list snoop actually forwards: hop and
/// snoop-internal headers removed, duplicates and raw credential values
/// preserved for authentication. Hyper adds `host` and framing
/// (`content-length`) itself; the tap observes those additions honestly.
fn send_headers(occurrences: &[HeaderEvidence]) -> Vec<(String, String)> {
    occurrences
        .iter()
        .filter(|header| {
            !STRIPPED_HEADERS
                .iter()
                .any(|stripped| header.name.eq_ignore_ascii_case(stripped))
        })
        .map(|header| (header.name.clone(), header.value.clone()))
        .collect()
}

// -- v3 boundary evidence ----------------------------------------------
// Frozen contract: docs/behavior-evidence-v3.md.
// `forwarded-request` is `observed` at `upstream-socket-head` whenever the
// tap correlated a head to this exchange (HTTP/1), `unavailable` when the
// connection negotiated h2, and `reconstructed` when correlation is
// ambiguous -- never a guess.

const CREDENTIAL_HEADER_NAMES: &[&str] = &["cookie", "set-cookie"];

/// True when a boundary-header value must be omitted (credential-named,
/// credential-shaped, or an already-redacted `sha256:` marker) \u2014 the same
/// policy `contract_export.rs`'s v2 header projection applies.
fn unsafe_header_value(lower_name: &str, value: &str) -> bool {
    crate::redact::is_secret_key(lower_name)
        || CREDENTIAL_HEADER_NAMES.contains(&lower_name)
        || crate::redact::is_secret_value(value)
        || value.contains("sha256:")
}

/// Safe boundary-header projection from an already-UTF-8 value: lowercase
/// name, OWS-trimmed value, `None` value when the credential policy matches.
/// Names are always lowercased and never nulled: `BoundaryHeader.name` is a
/// plain `String` in the frozen recorder interface, so a name that fails the
/// RFC 9110 tchar check (never observed from `httparse`-derived evidence or
/// an `http::HeaderName` in practice) is still emitted lowercase rather than
/// omitted \u2014 a documented, conservative gap against the general contract text.
fn boundary_header_from_str(lower_name: &str, value: &str) -> BoundaryHeader {
    let trimmed = value.trim_matches(|c| c == ' ' || c == '\t');
    // `None` is reserved for non-UTF-8 bytes (models::BoundaryHeader); a
    // credential keeps a digest marker so the exporter can name the
    // omission reason `unsafe-value` rather than `non-utf8-value`.
    let value = if unsafe_header_value(lower_name, trimmed) {
        Some(crate::capture_spec::digest_marker(trimmed))
    } else {
        Some(trimmed.to_string())
    };
    BoundaryHeader {
        name: lower_name.to_string(),
        value,
    }
}

/// Safe boundary-header projection from raw bytes: `None` value when the
/// bytes are not valid UTF-8 (`non-utf8-value`, contract v3), else the same
/// credential policy as `boundary_header_from_str`.
fn boundary_header_from_bytes(name: &str, value: &[u8]) -> BoundaryHeader {
    let lower = name.to_ascii_lowercase();
    match std::str::from_utf8(value) {
        Ok(s) => boundary_header_from_str(&lower, s),
        Err(_) => BoundaryHeader {
            name: lower,
            value: None,
        },
    }
}

/// The HTTP version token from a request/status line, or `None` when it is
/// not one of the two versions this HTTP/1 proxy can observe.
fn http_version_from_request_line(head: &[u8]) -> Option<String> {
    let line_end = head.iter().position(|&b| b == b'\n')?;
    let mut line = &head[..line_end];
    line = line.strip_suffix(b"\r").unwrap_or(line);
    let text = std::str::from_utf8(line).ok()?;
    match text.rsplit(' ').next()? {
        "HTTP/1.0" => Some("HTTP/1.0".to_string()),
        "HTTP/1.1" => Some("HTTP/1.1".to_string()),
        _ => None,
    }
}

pub(crate) fn http_version_string(v: http::Version) -> Option<&'static str> {
    match v {
        http::Version::HTTP_10 => Some("HTTP/1.0"),
        http::Version::HTTP_11 => Some("HTTP/1.1"),
        http::Version::HTTP_2 => Some("HTTP/2"),
        _ => None,
    }
}

/// Extract raw header field occurrences (name, exact value bytes) from an
/// exact HTTP head byte block, one per physical field line (skips the start
/// line). Mirrors `connection_handler::header_occurrences_from_raw` but keeps
/// bytes instead of a lossy string, for boundaries that must detect
/// non-UTF-8 values.
fn header_occurrences_from_head(head: &[u8]) -> Vec<(String, Vec<u8>)> {
    head.split_inclusive(|byte| *byte == b'\n')
        .skip(1)
        .filter_map(|line| {
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let colon = line.iter().position(|byte| *byte == b':')?;
            let name = String::from_utf8_lossy(&line[..colon]).to_string();
            (!name.is_empty()).then(|| (name, line[colon + 1..].to_vec()))
        })
        .collect()
}

/// `application/x-snoop-header-occurrences+json` artifact bytes: compact,
/// members in the exact fixed order the contract specifies, no trailing
/// newline. Hand-built (not via `serde_json::Value`, whose map does not
/// guarantee member order) so the byte-exact format is an invariant of this
/// function rather than of a dependency's default behavior.
pub(crate) fn header_occurrences_artifact(
    exchange_id: &str,
    boundary: &str,
    observation_point: &str,
    http_version: Option<&str>,
    status: Option<u16>,
    occurrences: &[(String, Vec<u8>)],
) -> Vec<u8> {
    let mut s = String::new();
    s.push_str("{\"schema\":\"snoop.header-occurrences.v1\",\"exchange_id\":");
    s.push_str(&serde_json::to_string(exchange_id).unwrap_or_default());
    s.push_str(",\"boundary\":");
    s.push_str(&serde_json::to_string(boundary).unwrap_or_default());
    s.push_str(",\"observation_point\":");
    s.push_str(&serde_json::to_string(observation_point).unwrap_or_default());
    s.push_str(",\"http_version\":");
    match http_version {
        Some(v) => s.push_str(&serde_json::to_string(v).unwrap_or_default()),
        None => s.push_str("null"),
    }
    s.push_str(",\"status\":");
    match status {
        Some(v) => s.push_str(&v.to_string()),
        None => s.push_str("null"),
    }
    s.push_str(",\"occurrences\":[");
    for (i, (name, value)) in occurrences.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str("{\"name\":");
        s.push_str(&serde_json::to_string(name).unwrap_or_default());
        s.push_str(",\"value_b64\":\"");
        s.push_str(&base64::engine::general_purpose::STANDARD.encode(value));
        s.push_str("\"}");
    }
    s.push_str("]}");
    s.into_bytes()
}

/// `received-request`: observed at the client socket, wire order/case,
/// duplicates preserved. `headers` reuses the same redaction
/// (`redact_header_value`, via `shape_request`'s `header_evidence`) already
/// applied to the record's request evidence, per the frozen contract text for
/// this boundary; it is not the general null-on-credential safe projection
/// used by the other three boundaries.
pub(crate) fn received_request_boundary(
    received_head: &[u8],
    header_evidence: &[HeaderEvidence],
) -> Boundary {
    let http_version = http_version_from_request_line(received_head);
    let http_version_source = http_version
        .as_ref()
        .map(|_| HttpVersionSource::RequestLine);
    let headers = header_evidence
        .iter()
        .map(|h| BoundaryHeader {
            name: h.name.to_ascii_lowercase(),
            value: Some(h.value.clone()),
        })
        .collect();
    Boundary {
        state: BoundaryState::Observed,
        observation_point: Some(ObservationPoint::ClientSocketHead),
        http_version,
        http_version_source,
        status: None,
        order: HeaderOrder::WireOrder,
        name_case: NameCase::WireCase,
        duplicates: Duplicates::Preserved,
        artifact: None,
        headers: Some(headers),
        transformations: Vec::new(),
        transformations_state: TransformationsState::NotApplicable,
    }
}

const PROXY_CONTROL_HEADERS: &[&str] = &["x-snoop-channel", "x-snoop-probe-id"];

fn forwarded_removed_code(name: &str) -> Option<TransformationCode> {
    let lower = name.to_ascii_lowercase();
    if PROXY_CONTROL_HEADERS.contains(&lower.as_str()) {
        return Some(TransformationCode::RemovedProxyControl);
    }
    match lower.as_str() {
        "host" => Some(TransformationCode::RemovedHost),
        "accept-encoding" => Some(TransformationCode::RemovedAcceptEncoding),
        "content-length" => Some(TransformationCode::RemovedContentLength),
        "transfer-encoding" => Some(TransformationCode::RemovedTransferEncoding),
        _ => None,
    }
}

/// `forwarded-request`: reconstructed at the snoop-to-reqwest boundary (no
/// connector tap). Returns the boundary plus the exact kept occurrence list
/// (name, value bytes), reused to build the artifact JSON.
pub(crate) fn forwarded_request_boundary(
    occurrences: &[HeaderEvidence],
    request_chunked: bool,
) -> (Boundary, Vec<(String, Vec<u8>)>) {
    let mut kept = Vec::new();
    let mut transformations = Vec::new();
    for header in occurrences {
        if let Some(code) = forwarded_removed_code(&header.name) {
            transformations.push(Transformation {
                code,
                header_name: Some(header.name.to_ascii_lowercase()),
            });
        } else {
            kept.push((header.name.clone(), header.value.clone().into_bytes()));
        }
    }
    if request_chunked {
        transformations.push(Transformation {
            code: TransformationCode::BodyDechunked,
            header_name: None,
        });
    }
    let headers = kept
        .iter()
        .map(|(n, v)| boundary_header_from_bytes(n, v))
        .collect();
    let boundary = Boundary {
        state: BoundaryState::Reconstructed,
        observation_point: Some(ObservationPoint::SnoopToClientLibrary),
        http_version: None,
        http_version_source: None,
        status: None,
        order: HeaderOrder::OccurrenceListOrder,
        name_case: NameCase::Unavailable,
        duplicates: Duplicates::Preserved,
        artifact: None,
        headers: Some(headers),
        transformations,
        transformations_state: TransformationsState::Partial,
    };
    (boundary, kept)
}

/// `forwarded-request`: `observed` at the upstream socket head (HTTP/1
/// tap hit), `unavailable` (h2 negotiated), or `reconstructed` (ambiguous
/// correlation -- never a guess). Returns the boundary plus the exact
/// tapped head bytes when observed. `strip_ws_extensions` is true on the
/// WebSocket handshake path, where snoop removes the extension offer
/// before forwarding.
pub(crate) fn resolve_forwarded_boundary(
    occurrences: &[HeaderEvidence],
    request_chunked: bool,
    strip_ws_extensions: bool,
    observation: &ForwardedObservation,
) -> (Boundary, Option<Vec<u8>>) {
    match observation {
        ForwardedObservation::Http1Head(head) => {
            let boundary = observed_forwarded_request_boundary(
                occurrences,
                head,
                request_chunked,
                strip_ws_extensions,
            );
            (boundary, Some(head.clone()))
        }
        ForwardedObservation::Http2 => (
            Boundary {
                state: BoundaryState::Unavailable,
                observation_point: None,
                http_version: None,
                http_version_source: None,
                status: None,
                order: HeaderOrder::Unavailable,
                name_case: NameCase::Unavailable,
                duplicates: Duplicates::Unavailable,
                artifact: None,
                headers: None,
                transformations: Vec::new(),
                transformations_state: TransformationsState::Partial,
            },
            None,
        ),
        ForwardedObservation::Uncorrelated => {
            let (boundary, _) = forwarded_request_boundary(occurrences, request_chunked);
            (boundary, None)
        }
    }
}

/// `forwarded-request` observed at `upstream-socket-head`: the exact head
/// bytes hyper wrote, wire order/case, duplicates preserved, version from
/// the request line. Library changes versus snoop's own occurrence list
/// are `library-added` (tapped header with no snoop-side namesake) and
/// `name-lowercased` (same header, case changed by the library's
/// `HeaderMap`), both carrying the lowercase header name.
pub(crate) fn observed_forwarded_request_boundary(
    occurrences: &[HeaderEvidence],
    head: &[u8],
    request_chunked: bool,
    strip_ws_extensions: bool,
) -> Boundary {
    let mut kept: Vec<(String, Vec<u8>)> = Vec::new();
    let mut transformations = Vec::new();
    for header in occurrences {
        let lower = header.name.to_ascii_lowercase();
        if strip_ws_extensions && lower == "sec-websocket-extensions" {
            transformations.push(Transformation {
                code: TransformationCode::RemovedWsExtensions,
                header_name: Some(lower),
            });
        } else if let Some(code) = forwarded_removed_code(&header.name) {
            transformations.push(Transformation {
                code,
                header_name: Some(lower),
            });
        } else {
            kept.push((header.name.clone(), header.value.clone().into_bytes()));
        }
    }
    if request_chunked {
        transformations.push(Transformation {
            code: TransformationCode::BodyDechunked,
            header_name: None,
        });
    }
    // Multiset match, in tapped order: each tapped occurrence consumes one
    // snoop-side occurrence with the same lowercase name. A consumed entry
    // whose case changed is `name-lowercased`; a tapped header with no
    // namesake is `library-added` (e.g. hyper's `host`, `content-length`).
    let tapped = header_occurrences_from_head(head);
    let mut unmatched: Vec<(String, Vec<u8>)> = kept;
    for (name, _) in &tapped {
        let lower = name.to_ascii_lowercase();
        match unmatched
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case(&lower))
        {
            Some(i) => {
                let (kept_name, _) = unmatched.remove(i);
                if kept_name != *name {
                    transformations.push(Transformation {
                        code: TransformationCode::NameLowercased,
                        header_name: Some(lower),
                    });
                }
            }
            None => transformations.push(Transformation {
                code: TransformationCode::LibraryAdded,
                header_name: Some(lower),
            }),
        }
    }
    let headers = tapped
        .iter()
        .map(|(n, v)| boundary_header_from_bytes(n, v))
        .collect();
    let http_version = http_version_from_request_line(head);
    let http_version_source = http_version
        .as_ref()
        .map(|_| HttpVersionSource::RequestLine);
    Boundary {
        state: BoundaryState::Observed,
        observation_point: Some(ObservationPoint::UpstreamSocketHead),
        http_version,
        http_version_source,
        status: None,
        order: HeaderOrder::WireOrder,
        name_case: NameCase::WireCase,
        duplicates: Duplicates::Preserved,
        artifact: None,
        headers: Some(headers),
        transformations,
        transformations_state: TransformationsState::Complete,
    }
}

/// `upstream-response`: observed at reqwest's `HeaderMap`, library order and
/// lowercasing, never wire order. `Boundary::not_applicable()` when no
/// upstream response exists (send error \u2192 snoop-origin 502).
pub(crate) fn upstream_response_boundary(
    occurrences: &[(String, Vec<u8>)],
    version: http::Version,
    status: u16,
) -> Boundary {
    let headers = occurrences
        .iter()
        .map(|(n, v)| boundary_header_from_bytes(n, v))
        .collect();
    let http_version = http_version_string(version).map(str::to_string);
    let http_version_source = http_version
        .as_ref()
        .map(|_| HttpVersionSource::NegotiatedResponse);
    Boundary {
        state: BoundaryState::Observed,
        observation_point: Some(ObservationPoint::ClientLibraryHeadermap),
        http_version,
        http_version_source,
        status: Some(status),
        order: HeaderOrder::LibraryMapOrder,
        name_case: NameCase::LibraryLowercased,
        duplicates: Duplicates::Preserved,
        artifact: None,
        headers: Some(headers),
        transformations: Vec::new(),
        transformations_state: TransformationsState::NotApplicable,
    }
}

/// Hop-by-hop names the buffered/SSE relay path unconditionally drops from
/// `collect_response_relay_headers`.
pub(crate) const BODY_RELAY_DROPPED: &[(&str, TransformationCode)] = &[
    ("content-length", TransformationCode::RemovedContentLength),
    (
        "transfer-encoding",
        TransformationCode::RemovedTransferEncoding,
    ),
    ("connection", TransformationCode::RemovedConnection),
    ("keep-alive", TransformationCode::RemovedKeepAlive),
];

/// `relayed-response` transformations relative to `upstream-response`: named
/// removals for headers the relay path drops (`dropped`), `non-utf8-value-dropped`
/// for any other upstream occurrence whose value is not UTF-8, then the
/// framing/reason-phrase/version facts snoop's relay always states for an
/// upstream-origin response.
pub(crate) fn relay_response_transformations(
    upstream_occurrences: &[(String, Vec<u8>)],
    dropped: &[(&str, TransformationCode)],
    upstream_version: Option<http::Version>,
    added_connection_close: bool,
    framing: Option<TransformationCode>,
) -> Vec<Transformation> {
    let mut out = Vec::new();
    for (name, value) in upstream_occurrences {
        let lower = name.to_ascii_lowercase();
        if let Some((_, code)) = dropped.iter().find(|(n, _)| *n == lower) {
            out.push(Transformation {
                code: *code,
                header_name: Some(lower),
            });
        } else if std::str::from_utf8(value).is_err() {
            out.push(Transformation {
                code: TransformationCode::NonUtf8ValueDropped,
                header_name: Some(lower),
            });
        }
    }
    if added_connection_close {
        out.push(Transformation {
            code: TransformationCode::AddedConnectionClose,
            header_name: Some("connection".to_string()),
        });
    }
    // `added-*` codes are named in the frozen contract: they carry the
    // header snoop added.
    if let Some(code) = framing {
        let name = match code {
            TransformationCode::AddedContentLength => "content-length",
            _ => "transfer-encoding",
        };
        out.push(Transformation {
            code,
            header_name: Some(name.to_string()),
        });
    }
    out.push(Transformation {
        code: TransformationCode::ReasonPhraseReplaced,
        header_name: None,
    });
    if let Some(v) = upstream_version {
        if v != http::Version::HTTP_11 {
            out.push(Transformation {
                code: TransformationCode::HttpVersionChanged,
                header_name: None,
            });
        }
    }
    out
}

/// `relayed-response`: observed at the client socket, the exact head bytes
/// snoop wrote. Always `HTTP/1.1`/`written-by-snoop`: snoop's relay never
/// writes another status-line version.
pub(crate) fn relayed_response_boundary(
    relayed_head: &[u8],
    status: u16,
    transformations: Vec<Transformation>,
) -> Boundary {
    let headers = header_occurrences_from_head(relayed_head)
        .into_iter()
        .map(|(n, v)| boundary_header_from_bytes(&n, &v))
        .collect();
    Boundary {
        state: BoundaryState::Observed,
        observation_point: Some(ObservationPoint::ClientSocketHead),
        http_version: Some("HTTP/1.1".to_string()),
        http_version_source: Some(HttpVersionSource::WrittenBySnoop),
        status: Some(status),
        order: HeaderOrder::WireOrder,
        name_case: NameCase::WireCase,
        duplicates: Duplicates::Preserved,
        artifact: None,
        headers: Some(headers),
        transformations,
        transformations_state: TransformationsState::Complete,
    }
}

/// Collect relay-safe response headers. Framing is regenerated by the proxy,
/// while Content-Encoding remains because the exact encoded entity is relayed.
pub(crate) fn collect_response_headers(headers: &http::HeaderMap) -> BTreeMap<String, String> {
    let mut resp_headers = BTreeMap::new();
    for (name, value) in headers {
        let name = name.as_str().to_ascii_lowercase();
        if name == "content-length" || name == "transfer-encoding" {
            continue;
        }
        if let Ok(value) = value.to_str() {
            resp_headers.insert(name, value.to_string());
        }
    }
    resp_headers
}

/// Relay response header occurrences without redaction. `HeaderMap` retains
/// duplicate values but may normalize names; capture evidence must never be
/// used for this path because it contains redacted credential values.
fn collect_response_relay_headers(headers: &http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            let name = name.as_str();
            if matches!(
                name,
                "content-length" | "transfer-encoding" | "connection" | "keep-alive"
            ) {
                return None;
            }
            value
                .to_str()
                .ok()
                .map(|value| (name.to_string(), value.to_string()))
        })
        .collect()
}

/// Ordered response header occurrences for evidence. This deliberately does
/// not share the relay map: duplicate values remain observable and secrets are
/// redacted before serialization.
pub(crate) fn collect_response_header_evidence(headers: &http::HeaderMap) -> Vec<HeaderEvidence> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            value.to_str().ok().map(|value| HeaderEvidence {
                name: name.as_str().to_string(),
                value: redact_header_value(name.as_str(), value),
            })
        })
        .collect()
}

fn response_content_encoding(headers: &http::HeaderMap) -> Option<String> {
    headers
        .get("content-encoding")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

/// Build a body preview string (truncated to 1000 chars, or binary marker).
pub(crate) fn body_preview_from_bytes(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        truncate_preview(s)
    } else {
        format!("<binary data {} bytes>", bytes.len())
    }
}

fn truncate_preview(s: &str) -> String {
    if s.len() > 1000 {
        let mut end = 1000;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}... (truncated)", &s[..end])
    } else {
        s.to_string()
    }
}

fn header_ci<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Preview a response entity, summarizing 5-byte ConnectRPC envelope streams
/// (`[flags: u8][len: u32_be][payload]`) when ConnectRPC headers are present
/// and the raw bytes are binary-framed. Sidecar bytes remain untouched.
fn response_body_preview(
    req_headers: &BTreeMap<String, String>,
    resp_headers: &BTreeMap<String, String>,
    bytes: &[u8],
) -> String {
    let connect_encoding = header_ci(resp_headers, "connect-content-encoding")
        .or_else(|| header_ci(req_headers, "connect-content-encoding"));
    let is_connect = connect_encoding.is_some()
        || header_ci(req_headers, "connect-protocol-version").is_some()
        || header_ci(resp_headers, "content-type")
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/connect+"))
        || header_ci(req_headers, "content-type")
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/connect+"));
    if is_connect
        && !bytes.is_empty()
        && (std::str::from_utf8(bytes).is_err() || bytes.contains(&0))
    {
        if let Some(summary) = summarize_connect_rpc_frames(bytes, connect_encoding) {
            return truncate_preview(&summary);
        }
    }
    body_preview_from_bytes(bytes)
}

fn summarize_connect_rpc_frames(bytes: &[u8], connect_encoding: Option<&str>) -> Option<String> {
    use std::io::Read;
    const MAX_FRAME_DECOMPRESS_BYTES: u64 = 256 * 1024;
    let is_gzip = connect_encoding
        .map(|e| e.eq_ignore_ascii_case("gzip") || e.eq_ignore_ascii_case("x-gzip"))
        .unwrap_or(false);

    let mut offset = 0usize;
    let mut frame_count = 0usize;
    let mut trailer: Option<String> = None;
    let mut snippets: Vec<String> = Vec::new();

    while offset + 5 <= bytes.len() {
        let flags = bytes[offset];
        if flags > 0x03 {
            break;
        }
        let len = u32::from_be_bytes([
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
        ]) as usize;
        if offset + 5 + len > bytes.len() {
            break;
        }
        let payload = &bytes[offset + 5..offset + 5 + len];
        offset += 5 + len;
        frame_count += 1;

        let mut decoded_buf = Vec::new();
        let frame_bytes: &[u8] = if (flags & 0x01) != 0 && is_gzip {
            let mut dec = flate2::read::GzDecoder::new(payload).take(MAX_FRAME_DECOMPRESS_BYTES);
            if dec.read_to_end(&mut decoded_buf).is_ok() {
                &decoded_buf
            } else {
                payload
            }
        } else {
            payload
        };

        if (flags & 0x02) != 0 {
            if let Ok(text) = std::str::from_utf8(frame_bytes) {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    trailer = Some(trimmed.to_string());
                }
            }
        } else if snippets.len() < 12 {
            collect_printable_spans(frame_bytes, &mut snippets, 12);
        }
    }

    if frame_count == 0 {
        return None;
    }
    let mut summary = format!("<connect-rpc: {frame_count} frames, {}B", bytes.len());
    if offset < bytes.len() {
        summary.push_str(&format!(" (+{}B trailing)", bytes.len() - offset));
    }
    if !snippets.is_empty() {
        summary.push_str("; text=");
        summary.push_str(&serde_json::to_string(&snippets).unwrap_or_default());
    }
    if let Some(tr) = trailer {
        summary.push_str("; trailer=");
        summary.push_str(&tr);
    }
    summary.push('>');
    Some(summary)
}

fn collect_printable_spans(bytes: &[u8], out: &mut Vec<String>, limit: usize) {
    let mut start: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        let printable = (0x20..=0x7e).contains(&b);
        match (start, printable) {
            (None, true) => start = Some(idx),
            (Some(s), false) => {
                if idx - s >= 4 {
                    if let Ok(span) = std::str::from_utf8(&bytes[s..idx]) {
                        let trimmed = span.trim();
                        if trimmed.len() >= 4 && !out.iter().any(|e| e == trimmed) {
                            out.push(trimmed.to_string());
                            if out.len() >= limit {
                                return;
                            }
                        }
                    }
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        if bytes.len() - s >= 4 && out.len() < limit {
            if let Ok(span) = std::str::from_utf8(&bytes[s..]) {
                let trimmed = span.trim();
                if trimmed.len() >= 4 && !out.iter().any(|e| e == trimmed) {
                    out.push(trimmed.to_string());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::{BodyChunkSource, UpstreamError};
    use bytes::Bytes;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;

    struct ScriptedChunkSource {
        chunks: VecDeque<Bytes>,
    }

    impl BodyChunkSource for ScriptedChunkSource {
        fn next_chunk<'a>(
            &'a mut self,
        ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, UpstreamError>> + Send + 'a>>
        {
            Box::pin(async move { Ok(self.chunks.pop_front()) })
        }

        fn granularity(&self) -> &str {
            "scripted-test"
        }
    }

    #[tokio::test]
    async fn sse_relay_runs_on_a_swapped_chunk_source() {
        let source = ScriptedChunkSource {
            chunks: VecDeque::from([
                Bytes::from_static(b"data: {\"x\":"),
                Bytes::from_static(b"1}\n\n"),
            ]),
        };
        let mut downstream: Vec<u8> = Vec::new();
        let outcome = RequestPipeline::stream_sse_response(
            &mut downstream,
            200,
            source,
            Instant::now(),
            &[],
            None,
        )
        .await;
        assert_eq!(outcome.raw_body, b"data: {\"x\":1}\n\n");
        assert_eq!(outcome.timing.granularity, "scripted-test");
        let lens: Vec<usize> = outcome.timing.chunks.iter().map(|c| c.len).collect();
        assert_eq!(lens, [11, 4]);
        let text = String::from_utf8(downstream).unwrap();
        assert!(text.contains("B\r\ndata: {\"x\":\r\n"), "{text:?}");
        assert!(text.contains("4\r\n1}\n\n\r\n"), "{text:?}");
    }
}
