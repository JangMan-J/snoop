//! Work 4: bundle-only inputs for comparison/attribution/parity tools.
//!
//! Every test here runs its tool from one or two `snoop.contract.v3`
//! bundles ALONE: captures are built with `http_raw_body_ref` sidecars and
//! full v3 boundary evidence, exported with
//! [`snoop::contract_export::export_capture_with`], and the capture
//! directory is deleted before the tool runs on the bundle. The shared
//! helper [`export_then_delete`] enforces that ordering (it asserts the
//! capture path is gone) so a test cannot accidentally compare through
//! the original capture directory.
//!
//! Covered behavior per tool:
//!
//! - `snoop diff` (positional and `--semantic`/`--match-by`): a known field
//!   difference still reports a `Modified` delta naming both bundle paths;
//!   bundle-unavailable evidence (body, sidecars, boundaries) reports
//!   `Unknown` with a machine-readable limitation instead of
//!   Added/Removed; response `header_evidence` from `library-map-order`
//!   observations never claims wire order, while `wire-order`
//!   `received-request` order differences still surface (and the old
//!   positional behavior stays available via
//!   `strict_header_evidence_order`).
//! - `snoop map`: attribution over two bundles proves the configured lever
//!   and marks undecidable evidence `Unknown`; reports carry limitations.
//! - `snoop correspond`: sourced carving pairs label bundle provenance
//!   (`bundle:<path>:<exchange_id>`) through aggregation.
//! - `snoop parity`: bundle inputs report header order/case/duplicates and
//!   `http_version` from the actual boundary quality fields instead of the
//!   blanket V0 `Unobservable`s; capture-path tables are unchanged
//!   (covered by the pre-existing inline tests plus the full suite).
//! - Derived views: a gzip-decoded response stays labelled with its
//!   `decoded_body_derivation` (`http-content-decoding.v1`) through the
//!   bridge and diff.

#[path = "support/v3_synthetic.rs"]
mod v3;

use snoop::archive::CaptureArchive;
use snoop::contract_export::{EvidenceClass, ExportOptions, export_capture_with};
use snoop::diff::{DiffEngine, DiffPolicy};
use snoop::map::{AttributionEngine, RuleSet};
use snoop::models::{
    BodyRef, Boundaries, Boundary, BoundaryState, CaptureRecord, ContentDigest, Duplicates,
    DurationBasis, EmptyReads, EvidenceState, HeaderOrder, HttpVersionSource, NameCase,
    ObservationPoint, RecordEvidence, RequestLogRecord, ResponseLogRecord, TransformationCode,
    TransformationsState,
};
use snoop::parity_audit::ParityAuditEngine;
use snoop::semantic_diff::DeltaKind;
use snoop::views::correspondence::{aggregate_sourced, correspond_with_sources};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

const MODEL: &str = "fixture-model";
const HOST: &str = "api.fixture.test";
const PATH: &str = "/v1/responses";

fn headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// One complete exchange: wire sidecars for both bodies, complete response
/// timing, and all four boundaries (`received-request` observed wire-order,
/// `forwarded-request` reconstructed, `upstream-response` observed
/// library-map-order, `relayed-response` observed).
#[allow(clippy::too_many_arguments)]
fn complete_record(
    dir: &Path,
    id: &str,
    channel: &str,
    req: &[u8],
    resp: &[u8],
    recv_entries: &[(&str, &[u8])],
    up_entries: &[(&str, &[u8])],
) -> CaptureRecord {
    let timing = v3::timing_sidecar(
        dir,
        &format!("{id}-response.timing.json"),
        id,
        &[(1_000, resp.len())],
    );
    CaptureRecord {
        exchange_id: id.to_string(),
        timestamp: "2026-09-27T00:00:00.000Z".to_string(),
        duration_ms: 42,
        request: RequestLogRecord {
            method: "POST".to_string(),
            target_url: format!("http://{HOST}{PATH}"),
            target_host: HOST.to_string(),
            target_port: Some(443),
            path: PATH.to_string(),
            raw_path: PATH.to_string(),
            headers: headers(&[("content-type", "application/json")]),
            http_raw_body_ref: Some(v3::sidecar(dir, &format!("{id}-request.json"), req)),
            http_raw_evidence: EvidenceState::Complete,
            model: MODEL.to_string(),
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: headers(&[("content-type", "application/json")]),
            bytes_len: resp.len(),
            http_raw_body_ref: Some(v3::sidecar(dir, &format!("{id}-response.json"), resp)),
            http_raw_evidence: EvidenceState::Complete,
            timing_ref: Some(timing),
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: channel.to_string(),
        probe_id: None,
        transport_flags: vec![],
        evidence: RecordEvidence {
            duration_us: Some(42_500),
            duration_basis: Some(DurationBasis::PipelineStartToRecord),
            response_timing: EvidenceState::Complete,
            response_timing_empty_reads: Some(EmptyReads::Recorded),
            boundaries: Some(Boundaries {
                received_request: v3::received_request_boundary(
                    dir,
                    id,
                    "POST /v1/responses HTTP/1.1",
                    "HTTP/1.1",
                    recv_entries,
                ),
                forwarded_request: v3::forwarded_request_boundary(
                    dir,
                    id,
                    &[("content-type", b"application/json")],
                    vec![v3::named_transformation(
                        TransformationCode::RemovedHost,
                        "host",
                    )],
                ),
                upstream_response: v3::upstream_response_boundary(
                    dir, id, "HTTP/1.1", 200, up_entries,
                ),
                relayed_response: v3::relayed_response_boundary(
                    dir,
                    id,
                    "HTTP/1.1 200 OK",
                    200,
                    &[("content-type", b"application/json")],
                    vec![v3::named_transformation(
                        TransformationCode::AddedContentLength,
                        "content-length",
                    )],
                ),
            }),
        },
    }
}

fn default_bodies(id: &str, dir: &Path) -> CaptureRecord {
    complete_record(
        dir,
        id,
        "w4probe",
        br#"{"model":"fixture-model","stream":false,"input":"hello"}"#,
        br#"{"id":"resp_1","model":"fixture-model","output":[{"type":"message","text":"hi"}]}"#,
        &[
            ("Host", b"api.fixture.test"),
            ("Content-Type", b"application/json"),
        ],
        &[("content-type", b"application/json")],
    )
}

/// Build captures via `build` in a temp dir, export the capture to a second
/// temp dir, then delete the capture dir. Returns the bundle tempdir
/// (keep alive) and the bundle directory path. Panics when the capture
/// directory survives, so tests cannot compare through the original dir.
fn export_then_delete(
    build: impl FnOnce(&Path) -> Vec<CaptureRecord>,
) -> (tempfile::TempDir, PathBuf) {
    let cap = tempfile::tempdir().unwrap();
    let records = build(cap.path());
    let cap_file = cap.path().join("capture.jsonl");
    let mut text = String::new();
    for r in &records {
        text.push_str(&serde_json::to_string(r).unwrap());
        text.push('\n');
    }
    std::fs::write(&cap_file, text).unwrap();
    let bun = tempfile::tempdir().unwrap();
    let summary = export_capture_with(
        &cap_file,
        &bun.path().join("export.ndjson"),
        ExportOptions::with_evidence_class(EvidenceClass::MockSerialization),
    )
    .unwrap();
    assert_eq!(summary.exchanges, records.len());
    let cap_path = cap.path().to_path_buf();
    drop(cap);
    assert!(
        !cap_path.exists(),
        "capture dir must be gone before the bundle-only run"
    );
    let bundle_dir = bun.path().to_path_buf();
    (bun, bundle_dir)
}

fn bundle_exchanges(bundle_dir: &Path) -> Vec<String> {
    snoop::bundle::BundleArchive::open(bundle_dir)
        .unwrap()
        .exchange_ids()
        .to_vec()
}

// ---------------------------------------------------------------------------
// snoop diff
// ---------------------------------------------------------------------------

#[test]
fn diff_reports_a_known_field_delta_from_two_bundles_alone() {
    let id = "019a0000-0000-7000-8000-0000000000a1";
    let (_keep_a, dir_a) =
        export_then_delete(|d| {
            vec![complete_record(
            d,
            id,
            "w4probe",
            br#"{"model":"fixture-model","stream":false,"input":"hello"}"#,
            br#"{"id":"resp_1","model":"fixture-model","output":[{"type":"message","text":"hi"}]}"#,
            &[("Host", b"api.fixture.test"), ("Content-Type", b"application/json")],
            &[("content-type", b"application/json")],
        )]
        });
    let (_keep_b, dir_b) = export_then_delete(|d| {
        vec![complete_record(
            d,
            id,
            "w4probe",
            br#"{"model":"fixture-model","stream":false,"input":"hello"}"#,
            br#"{"id":"resp_1","model":"fixture-model","output":[{"type":"message","text":"bye"}]}"#,
            &[("Host", b"api.fixture.test"), ("Content-Type", b"application/json")],
            &[("content-type", b"application/json")],
        )]
    });
    assert_eq!(bundle_exchanges(&dir_a), vec![id.to_string()]);

    let report = DiffEngine::diff_archives(&dir_a, &dir_b, &DiffPolicy::default()).unwrap();
    // Outputs name their inputs.
    assert_eq!(report.left_path, dir_a.to_string_lossy());
    assert_eq!(report.right_path, dir_b.to_string_lossy());

    let delta = report
        .deltas
        .iter()
        .find(|d| d.pointer == "/exchange/0/response/raw_body_json/output/0/text")
        .expect("expected the known text delta");
    assert_eq!(delta.delta_kind, DeltaKind::Modified);
    assert_eq!(delta.left_value, Some(serde_json::json!("hi")));
    assert_eq!(delta.right_value, Some(serde_json::json!("bye")));
    assert!(delta.limitation.is_none());
    assert!(
        report
            .deltas
            .iter()
            .all(|d| d.delta_kind != DeltaKind::Unknown),
        "fully evidenced bundles must not report unknowns"
    );
    // Consulted gaps are surfaced and name the input bundles + exchange.
    assert!(
        report
            .limitations
            .iter()
            .any(|l| l.kind == "forwarded-request-reconstructed"
                && l.exchange_id == id
                && (l.bundle_path == dir_a.to_string_lossy()
                    || l.bundle_path == dir_b.to_string_lossy())),
        "expected reconstructed-forwarded limitations, got {:?}",
        report.limitations
    );
}

#[test]
fn diff_marks_bundle_unavailable_bodies_unknown_not_removed() {
    let id = "019a0000-0000-7000-8000-0000000000b1";
    let (_keep_a, dir_a) = export_then_delete(|d| vec![default_bodies(id, d)]);
    // Treatment: request NoEntity, response capture-disabled (mirrors the
    // pinned E5 combination, which the exporter accepts).
    let (_keep_b, dir_b) = export_then_delete(|d| {
        vec![CaptureRecord {
            exchange_id: id.to_string(),
            timestamp: "2026-09-27T00:00:00.000Z".to_string(),
            duration_ms: 42,
            request: RequestLogRecord {
                method: "POST".to_string(),
                target_url: format!("http://{HOST}{PATH}"),
                target_host: HOST.to_string(),
                target_port: Some(443),
                path: PATH.to_string(),
                raw_path: PATH.to_string(),
                headers: headers(&[("content-type", "application/json")]),
                http_raw_body_ref: None,
                http_raw_evidence: EvidenceState::NoEntity,
                model: MODEL.to_string(),
                ..Default::default()
            },
            response: ResponseLogRecord {
                status: 400,
                headers: headers(&[("content-type", "application/json")]),
                bytes_len: 0,
                http_raw_body_ref: None,
                http_raw_evidence: EvidenceState::CaptureDisabled,
                ..Default::default()
            },
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: "w4probe".to_string(),
            probe_id: None,
            transport_flags: vec![],
            evidence: RecordEvidence {
                duration_us: Some(42_500),
                duration_basis: Some(DurationBasis::PipelineStartToRecord),
                response_timing: EvidenceState::CaptureDisabled,
                response_timing_empty_reads: None,
                boundaries: Some(Boundaries {
                    received_request: v3::received_request_boundary(
                        d,
                        id,
                        "POST /v1/responses HTTP/1.1",
                        "HTTP/1.1",
                        &[("Host", b"api.fixture.test")],
                    ),
                    forwarded_request: v3::forwarded_request_boundary(
                        d,
                        id,
                        &[("content-type", b"application/json")],
                        Vec::new(),
                    ),
                    upstream_response: v3::upstream_response_boundary(
                        d,
                        id,
                        "HTTP/1.1",
                        400,
                        &[("content-type", b"application/json")],
                    ),
                    relayed_response: Boundary {
                        state: BoundaryState::CaptureDisabled,
                        observation_point: Some(ObservationPoint::ClientSocketHead),
                        http_version: Some("HTTP/1.1".to_string()),
                        http_version_source: Some(HttpVersionSource::WrittenBySnoop),
                        status: Some(400),
                        order: HeaderOrder::WireOrder,
                        name_case: NameCase::WireCase,
                        duplicates: Duplicates::Preserved,
                        artifact: None,
                        headers: Some(v3::boundary_headers(&[(
                            "content-type",
                            b"application/json",
                        )])),
                        transformations: Vec::new(),
                        transformations_state: TransformationsState::Complete,
                    },
                }),
            },
        }]
    });

    for semantic in [false, true] {
        let report = if semantic {
            DiffEngine::diff_archives_semantic(
                &dir_a,
                &dir_b,
                &DiffPolicy::default(),
                snoop::semantic_diff::MatchMode::Auto,
            )
            .unwrap()
        } else {
            DiffEngine::diff_archives(&dir_a, &dir_b, &DiffPolicy::default()).unwrap()
        };
        for ptr in [
            "/exchange/0/request/raw_body_json",
            "/exchange/0/response/raw_body_json",
        ] {
            let pointer = if semantic {
                ptr.replacen("/exchange/0", "/matched_pair/0", 1)
            } else {
                ptr.to_string()
            };
            let delta = report
                .deltas
                .iter()
                .find(|d| d.pointer == pointer)
                .unwrap_or_else(|| panic!("expected a delta at {pointer} (semantic={semantic})"));
            assert_eq!(
                delta.delta_kind,
                DeltaKind::Unknown,
                "unavailable bundle body must be unknown, not a delta (semantic={semantic})"
            );
            let reason = delta.limitation.as_deref().unwrap_or("");
            assert!(
                reason.contains(&dir_b.to_string_lossy().to_string()) && reason.contains(id),
                "unknown must name bundle path + exchange id, got {reason:?}"
            );
        }
        assert!(
            report
                .limitations
                .iter()
                .any(|l| l.kind == "body-unavailable"
                    && l.exchange_id == id
                    && l.bundle_path == dir_b.to_string_lossy()),
            "expected a body-unavailable limitation, got {:?}",
            report.limitations
        );
    }
}

#[test]
fn diff_never_claims_wire_order_for_library_map_headers() {
    let id = "019a0000-0000-7000-8000-0000000000c1";
    let req = br#"{"model":"fixture-model","stream":false}"#;
    let resp = br#"{"id":"resp_1"}"#;
    // Same upstream headers, different occurrence order.
    let (_keep_a, dir_a) = export_then_delete(|d| {
        vec![complete_record(
            d,
            id,
            "w4probe",
            req,
            resp,
            &[
                ("Host", b"api.fixture.test"),
                ("Content-Type", b"application/json"),
            ],
            &[("content-type", b"application/json"), ("x-extra", b"1")],
        )]
    });
    let (_keep_b, dir_b) = export_then_delete(|d| {
        vec![complete_record(
            d,
            id,
            "w4probe",
            req,
            resp,
            &[
                ("Host", b"api.fixture.test"),
                ("Content-Type", b"application/json"),
            ],
            &[("x-extra", b"1"), ("content-type", b"application/json")],
        )]
    });
    let report = DiffEngine::diff_archives(&dir_a, &dir_b, &DiffPolicy::default()).unwrap();
    assert!(
        report
            .deltas
            .iter()
            .all(|d| !d.pointer.contains("header_evidence")
                && !d.pointer.contains("/response/headers")),
        "library-map-order occurrence differences must not surface, got {:?}",
        report.deltas
    );

    // Wire-order received-request order differences are real signal and
    // must still surface positionally.
    let (_keep_c, dir_c) = export_then_delete(|d| {
        vec![complete_record(
            d,
            id,
            "w4probe",
            req,
            resp,
            &[
                ("Content-Type", b"application/json"),
                ("Host", b"api.fixture.test"),
            ],
            &[("content-type", b"application/json")],
        )]
    });
    let report2 = DiffEngine::diff_archives(&dir_a, &dir_c, &DiffPolicy::default()).unwrap();
    assert!(
        report2
            .deltas
            .iter()
            .any(|d| d.pointer.contains("/request/header_evidence")),
        "wire-order received differences must surface, got {:?}",
        report2.deltas
    );

    // The old positional behavior stays available behind the flag.
    let strict = DiffPolicy {
        strict_header_evidence_order: true,
        ..DiffPolicy::default()
    };
    let report3 = DiffEngine::diff_archives(&dir_a, &dir_b, &strict).unwrap();
    assert!(
        report3
            .deltas
            .iter()
            .any(|d| d.pointer.contains("/response/header_evidence")),
        "strict order flag must restore positional comparison, got {:?}",
        report3.deltas
    );
}

#[test]
fn diff_treats_bundle_missing_recorder_views_as_unknown_not_absent() {
    let id = "019a0000-0000-7000-8000-0000000000d1";
    let req = br#"{"model":"fixture-model","stream":false,"input":"hello"}"#;
    let resp = br#"{"id":"resp_1","model":"fixture-model"}"#;
    // Legacy-style capture: inline bodies plus recorder sidecar refs, no
    // boundary evidence. Built in a live dir so the sidecar files exist.
    let cap_dir = tempfile::tempdir().unwrap();
    std::fs::write(cap_dir.path().join("req.json"), req).unwrap();
    std::fs::write(cap_dir.path().join("resp.json"), resp).unwrap();
    std::fs::write(cap_dir.path().join("timing.json"), "{}").unwrap();
    let digest_of = |name: &str| {
        let bytes = std::fs::read(cap_dir.path().join(name)).unwrap();
        ContentDigest {
            len: bytes.len(),
            sha256: v3::hex_sha256(&bytes),
        }
    };
    let extraction = snoop::shape_extractor::ShapeExtractor::new().extract(
        Some(&serde_json::from_slice(req).unwrap()),
        &headers(&[("content-type", "application/json"), ("host", HOST)]),
        HOST,
        PATH,
    );
    let capture = CaptureRecord {
        exchange_id: id.to_string(),
        timestamp: "2026-09-27T00:00:00.000Z".to_string(),
        duration_ms: 42,
        request: RequestLogRecord {
            method: "POST".to_string(),
            target_url: format!("http://{HOST}{PATH}"),
            target_host: HOST.to_string(),
            target_port: Some(443),
            path: PATH.to_string(),
            raw_path: PATH.to_string(),
            headers: headers(&[("content-type", "application/json"), ("host", HOST)]),
            harness: extraction.harness.clone(),
            model: MODEL.to_string(),
            known_params: extraction.known_params.clone(),
            unknown_params: extraction.unknown_params.clone(),
            raw_body_json: Some(serde_json::from_slice(req).unwrap()),
            body_ref: Some(BodyRef {
                path: cap_dir
                    .path()
                    .join("req.json")
                    .to_string_lossy()
                    .to_string(),
                digest: digest_of("req.json"),
            }),
            http_raw_body_ref: None,
            http_raw_evidence: EvidenceState::Complete,
            body_shape: extraction.body_shape.clone(),
            carving: None,
            ..Default::default()
        },
        response: ResponseLogRecord {
            status: 200,
            headers: headers(&[("content-type", "application/json")]),
            body_preview: std::str::from_utf8(resp).unwrap().to_string(),
            bytes_len: resp.len(),
            body_ref: Some(BodyRef {
                path: cap_dir
                    .path()
                    .join("resp.json")
                    .to_string_lossy()
                    .to_string(),
                digest: digest_of("resp.json"),
            }),
            http_raw_body_ref: None,
            http_raw_evidence: EvidenceState::Complete,
            timing_ref: Some(BodyRef {
                path: cap_dir
                    .path()
                    .join("timing.json")
                    .to_string_lossy()
                    .to_string(),
                digest: digest_of("timing.json"),
            }),
            raw_body_json: Some(serde_json::from_slice(resp).unwrap()),
            carving: None,
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: "w4probe".to_string(),
        probe_id: None,
        transport_flags: vec!["reframed-by-snoop".to_string()],
        evidence: Default::default(),
    };
    let cap_file = cap_dir.path().join("capture.jsonl");
    std::fs::write(
        &cap_file,
        format!("{}\n", serde_json::to_string(&capture).unwrap()),
    )
    .unwrap();

    let (_keep_b, dir_b) = export_then_delete(|d| {
        vec![complete_record(
            d,
            id,
            "w4probe",
            req,
            resp,
            &[
                ("Host", HOST.as_bytes()),
                ("Content-Type", b"application/json"),
            ],
            &[("content-type", b"application/json")],
        )]
    });

    let report = DiffEngine::diff_archives(&cap_file, &dir_b, &DiffPolicy::default()).unwrap();
    // The legacy capture omits `evidence` wholesale (`is_legacy` skip):
    // that whole-subtree presence delta is honest — the missing side is
    // the capture, not bundle-unavailable evidence — so it stays Added.
    let evidence = report
        .deltas
        .iter()
        .find(|d| d.pointer == "/exchange/0/evidence")
        .expect("expected the legacy-evidence presence delta");
    assert_eq!(evidence.delta_kind, DeltaKind::Added);
    assert!(evidence.limitation.is_none());
    for ptr in [
        "/exchange/0/request/body_ref",
        "/exchange/0/response/body_ref",
        "/exchange/0/response/timing_ref",
        "/exchange/0/transport_flags/0",
    ] {
        let delta = report
            .deltas
            .iter()
            .find(|d| d.pointer == ptr)
            .unwrap_or_else(|| panic!("expected a delta at {ptr}"));
        assert_eq!(
            delta.delta_kind,
            DeltaKind::Unknown,
            "{ptr} compares against a bundle-missing recorder view and must be unknown"
        );
        assert!(
            delta
                .limitation
                .as_deref()
                .is_some_and(|r| r.contains(&dir_b.to_string_lossy().to_string())
                    && r.contains(id)),
            "{ptr} unknown must name the bundle + exchange"
        );
    }
}

// ---------------------------------------------------------------------------
// snoop map
// ---------------------------------------------------------------------------

#[test]
fn map_attributes_a_lever_from_two_bundles_alone() {
    let id = "019a0000-0000-7000-8000-0000000000e1";
    let body_for = |max: u32| {
        format!(r#"{{"model":"{MODEL}","max_tokens":{max},"input":"hello"}}"#).into_bytes()
    };
    let resp = br#"{"id":"resp_1"}"#;
    let recv: &[(&str, &[u8])] = &[
        ("Host", b"api.fixture.test"),
        ("Content-Type", b"application/json"),
    ];
    let up: &[(&str, &[u8])] = &[("content-type", b"application/json")];
    let (_keep_c, dir_c) = export_then_delete(|d| {
        vec![complete_record(
            d,
            id,
            "w4probe",
            &body_for(128000),
            resp,
            recv,
            up,
        )]
    });
    let (_keep_t, dir_t) = export_then_delete(|d| {
        vec![complete_record(
            d,
            id,
            "w4probe",
            &body_for(64000),
            resp,
            recv,
            up,
        )]
    });

    let report =
        AttributionEngine::evaluate_experiment(&dir_c, &dir_t, &RuleSet::default()).unwrap();
    assert_eq!(report.control_path, dir_c.to_string_lossy());
    assert_eq!(report.treatment_path, dir_t.to_string_lossy());
    // One assertion per compared surface: the lever proves, the
    // authorized derived surfaces (shape digests, known-params) are
    // unmapped and stay Unknown rather than attributing to a rule.
    let lever = report
        .assertions
        .iter()
        .find(|a| a.pointer.ends_with("/request/raw_body_json/max_tokens"))
        .expect("expected the max_tokens assertion");
    assert_eq!(lever.status, snoop::map::AssertionStatus::Proven);
    assert_eq!(lever.evidence_delta.delta_kind, DeltaKind::Modified);
    assert_eq!(lever.source_ref, "pi-anthropic-jang.levers.maxTokens");
    assert!(
        report.assertions.iter().all(|a| {
            a.status == snoop::map::AssertionStatus::Proven
                || a.status == snoop::map::AssertionStatus::Unknown
        }),
        "no attribution may contradict from bundle evidence"
    );
    assert!(
        !report.limitations.is_empty(),
        "attribution must surface consulted bundle limitations"
    );
}

#[test]
fn map_marks_bundle_unavailable_evidence_unknown() {
    let id = "019a0000-0000-7000-8000-0000000000e2";
    let req = br#"{"model":"fixture-model"}"#;
    let resp = br#"{"id":"resp_1"}"#;
    let recv: &[(&str, &[u8])] = &[
        ("Host", b"api.fixture.test"),
        ("Content-Type", b"application/json"),
    ];
    let up: &[(&str, &[u8])] = &[("content-type", b"application/json")];
    let (_keep_c, dir_c) =
        export_then_delete(|d| vec![complete_record(d, id, "w4probe", req, resp, recv, up)]);
    // Treatment response has no authorized source.
    let (_keep_t, dir_t) = export_then_delete(|d| {
        vec![complete_record(d, id, "w4probe", req, b"", recv, up).tap_response_unavailable(d, id)]
    });

    let rules_dir = tempfile::tempdir().unwrap();
    let rules_path = rules_dir.path().join("rules.json");
    std::fs::write(
        &rules_path,
        serde_json::to_string(&serde_json::json!({
            "version": "w4-test",
            "rules": [{
                "rule_id": "r-resp",
                "rule_version": "v1",
                "target_pointer": "/response/raw_body_json",
                "source_category": "test",
                "source_ref": "test.ref",
                "expected_treatment_value": null
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let ruleset = AttributionEngine::load_ruleset(&rules_path).unwrap();
    let report = AttributionEngine::evaluate_experiment(&dir_c, &dir_t, &ruleset).unwrap();
    // The rule-mapped response delta is undecidable (its evidence is
    // bundle-unavailable), so it must be Unknown — and its delta kind
    // must be Unknown too, not merely an unmapped-rule status.
    let mapped = report
        .assertions
        .iter()
        .find(|a| a.rule_id == "r-resp")
        .expect("expected the r-resp assertion");
    assert_eq!(mapped.status, snoop::map::AssertionStatus::Unknown);
    assert_eq!(mapped.evidence_delta.delta_kind, DeltaKind::Unknown);
    assert!(
        report
            .assertions
            .iter()
            .all(|a| a.status == snoop::map::AssertionStatus::Unknown),
        "undecidable bundle evidence must not prove or contradict"
    );
    assert!(
        report
            .limitations
            .iter()
            .any(|l| l.kind == "body-unavailable"),
        "got {:?}",
        report.limitations
    );
}

/// Replace the response sidecars with an unavailable response (no entity
/// artifact, capture-disabled evidence). Helper trait to keep the test
/// body readable.
trait UnavailableResponse {
    fn tap_response_unavailable(self, dir: &Path, id: &str) -> CaptureRecord;
}

impl UnavailableResponse for CaptureRecord {
    fn tap_response_unavailable(mut self, _dir: &Path, _id: &str) -> CaptureRecord {
        self.response.http_raw_body_ref = None;
        self.response.http_raw_evidence = EvidenceState::CaptureDisabled;
        self.response.timing_ref = None;
        self.response.bytes_len = 0;
        self.evidence.response_timing = EvidenceState::CaptureDisabled;
        self.evidence.response_timing_empty_reads = None;
        self
    }
}

// ---------------------------------------------------------------------------
// snoop correspond
// ---------------------------------------------------------------------------

const SYSTEM_PROMPT: &str = "You are a rigorous assistant. Keep every answer concise, complete, \
     and grounded in the provided context.";

#[test]
fn correspond_labels_bundle_provenance_through_aggregation() {
    let id = "019a0000-0000-7000-8000-0000000000f1";
    let left_req = serde_json::json!({
        "model": "claude-sonnet-4-6",
        "max_tokens": 64000,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": "compare these two files"}]
    });
    let right_req = serde_json::json!({
        "project": "synthetic-project",
        "model": "gemini-3.6-flash-low",
        "request": {
            "contents": [{"role": "user", "parts": [{"text": "compare these two files"}]}],
            "systemInstruction": {"role": "user", "parts": [{"text": SYSTEM_PROMPT}]},
            "generationConfig": {"maxOutputTokens": 64000}
        },
        "requestType": "agent"
    });
    let resp = br#"{"status":"ok"}"#;
    let recv: &[(&str, &[u8])] = &[
        ("Host", b"api.fixture.test"),
        ("Content-Type", b"application/json"),
    ];
    let up: &[(&str, &[u8])] = &[("content-type", b"application/json")];
    let (_keep_l, dir_l) = export_then_delete(|d| {
        vec![complete_record(
            d,
            id,
            "w4probe",
            &serde_json::to_vec(&left_req).unwrap(),
            resp,
            recv,
            up,
        )]
    });
    let (_keep_r, dir_r) = export_then_delete(|d| {
        vec![complete_record(
            d,
            id,
            "w4probe",
            &serde_json::to_vec(&right_req).unwrap(),
            resp,
            recv,
            up,
        )]
    });

    let left = CaptureArchive::open(&dir_l).unwrap();
    let right = CaptureArchive::open(&dir_r).unwrap();
    // Recomputed carvings come only from authorized views: no recorder
    // sidecar refs survive the bridge.
    for rec in left.records.iter().chain(right.records.iter()) {
        assert!(rec.request.body_ref.is_none());
        assert!(rec.response.body_ref.is_none());
        assert!(rec.request.carving.is_some());
    }
    let (pairs, stats) = snoop::diff::DiffEngine::pair_corpora_with_mode(
        &left,
        &right,
        snoop::diff::PairMode::Positional,
    );
    assert_eq!(stats.pairs_formed, 2);
    let left_source = format!("bundle:{}:{id}", dir_l.display());
    let right_source = format!("bundle:{}:{id}", dir_r.display());
    let views = pairs.into_iter().map(|(l, r)| {
        correspond_with_sources(
            &l,
            &r,
            Some(left_source.clone()),
            Some(right_source.clone()),
        )
    });
    let report = aggregate_sourced(views, 1);
    assert!(
        report.axes.iter().any(|a| a.left_path == "/system"
            && a.right_path == "/request/systemInstruction/parts/0/text"),
        "system prompt axis must align, got {:?}",
        report.axes
    );
    assert_eq!(report.left_source.as_deref(), Some(left_source.as_str()));
    assert_eq!(report.right_source.as_deref(), Some(right_source.as_str()));
}

// ---------------------------------------------------------------------------
// snoop parity
// ---------------------------------------------------------------------------

#[test]
fn parity_reports_bundle_boundary_quality_not_blanket_unobservables() {
    let id = "019a0000-0000-7000-8000-000000000103";
    let req = br#"{"model":"fixture-model","stream":false}"#;
    let resp = br#"{"id":"resp_1"}"#;
    let recv: &[(&str, &[u8])] = &[
        ("Host", b"api.fixture.test"),
        ("Content-Type", b"application/json"),
    ];
    let up: &[(&str, &[u8])] = &[("content-type", b"application/json")];
    let (_keep_pi, dir_pi) =
        export_then_delete(|d| vec![complete_record(d, id, "pi", req, resp, recv, up)]);
    let (_keep_fp, dir_fp) =
        export_then_delete(|d| vec![complete_record(d, id, "fp", req, resp, recv, up)]);

    let report = ParityAuditEngine::audit_paths(&dir_pi, &dir_fp).unwrap();
    assert_eq!(report.pi_archive, dir_pi.to_string_lossy());
    assert_eq!(report.first_party_archive, dir_fp.to_string_lossy());
    // No blanket V0 wording for the quality-derived dimensions.
    for dim in [
        "request.headers.order",
        "request.headers.case",
        "request.headers.duplicates",
        "transport.http_version",
    ] {
        assert!(
            !report.blockers.iter().any(|b| b.dimension == dim
                && (b.reason.contains("header order lost")
                    || b.reason.contains("header case lost")
                    || b.reason.contains("header duplicates collapsed")
                    || b.reason.contains("HTTP version not captured"))),
            "bundle input must not use the blanket V0 reason for {dim}"
        );
    }
    // Forwarded-request is reconstructed: order/case/duplicates stay
    // unobservable, but the reason cites the actual boundary quality.
    let order: Vec<_> = report
        .blockers
        .iter()
        .filter(|b| b.dimension == "request.headers.order")
        .collect();
    assert!(
        order
            .iter()
            .any(|b| b.reason.contains("forwarded-request") && b.reason.contains("wire-order")),
        "expected quality-derived order blockers, got {:?}",
        report.blockers
    );
    let versions: Vec<_> = report
        .blockers
        .iter()
        .filter(|b| b.dimension == "transport.http_version")
        .collect();
    assert!(
        versions
            .iter()
            .any(|b| b.reason.contains("forwarded-request")),
        "expected quality-derived http_version blockers, got {:?}",
        report.blockers
    );
    // Limitations name the input bundles.
    assert!(
        report
            .limitations
            .iter()
            .any(|l| l.bundle_path == dir_pi.to_string_lossy())
            && report
                .limitations
                .iter()
                .any(|l| l.bundle_path == dir_fp.to_string_lossy()),
        "got {:?}",
        report.limitations
    );
}

// ---------------------------------------------------------------------------
// Derived views stay labelled
// ---------------------------------------------------------------------------

#[test]
fn derived_decoding_views_stay_labelled_through_diff() {
    let id = "019a0000-0000-7000-8000-000000000104";
    let req = br#"{"model":"fixture-model","stream":false}"#;
    let plain = br#"{"id":"resp_1","model":"fixture-model"}"#;
    let wire = gzip(plain);
    let build = |d: &Path| {
        let timing = v3::timing_sidecar(
            d,
            &format!("{id}-response.timing.json"),
            id,
            &[(1_000, wire.len())],
        );
        vec![CaptureRecord {
            exchange_id: id.to_string(),
            timestamp: "2026-09-27T00:00:00.000Z".to_string(),
            duration_ms: 42,
            request: RequestLogRecord {
                method: "POST".to_string(),
                target_url: format!("http://{HOST}{PATH}"),
                target_host: HOST.to_string(),
                target_port: Some(443),
                path: PATH.to_string(),
                raw_path: PATH.to_string(),
                headers: headers(&[("content-type", "application/json")]),
                http_raw_body_ref: Some(v3::sidecar(d, &format!("{id}-request.json"), req)),
                http_raw_evidence: EvidenceState::Complete,
                model: MODEL.to_string(),
                ..Default::default()
            },
            response: ResponseLogRecord {
                status: 200,
                headers: headers(&[
                    ("content-type", "application/json"),
                    ("content-encoding", "gzip"),
                ]),
                content_encoding: Some("gzip".to_string()),
                bytes_len: wire.len(),
                http_raw_body_ref: Some(v3::sidecar(d, &format!("{id}-response.gz"), &wire)),
                http_raw_evidence: EvidenceState::Complete,
                timing_ref: Some(timing),
                ..Default::default()
            },
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: "w4probe".to_string(),
            probe_id: None,
            transport_flags: vec![],
            evidence: RecordEvidence {
                duration_us: Some(42_500),
                duration_basis: Some(DurationBasis::PipelineStartToRecord),
                response_timing: EvidenceState::Complete,
                response_timing_empty_reads: Some(EmptyReads::Recorded),
                boundaries: Some(Boundaries {
                    received_request: v3::received_request_boundary(
                        d,
                        id,
                        "POST /v1/responses HTTP/1.1",
                        "HTTP/1.1",
                        &[
                            ("Host", b"api.fixture.test"),
                            ("Content-Type", b"application/json"),
                        ],
                    ),
                    forwarded_request: v3::forwarded_request_boundary(
                        d,
                        id,
                        &[("content-type", b"application/json")],
                        vec![v3::named_transformation(
                            TransformationCode::RemovedHost,
                            "host",
                        )],
                    ),
                    upstream_response: v3::upstream_response_boundary(
                        d,
                        id,
                        "HTTP/1.1",
                        200,
                        &[
                            ("content-type", b"application/json"),
                            ("content-encoding", b"gzip"),
                        ],
                    ),
                    relayed_response: v3::relayed_response_boundary(
                        d,
                        id,
                        "HTTP/1.1 200 OK",
                        200,
                        &[("content-type", b"application/json")],
                        vec![v3::named_transformation(
                            TransformationCode::AddedContentLength,
                            "content-length",
                        )],
                    ),
                }),
            },
        }]
    };
    let (_keep_a, dir_a) = export_then_delete(build);
    // The authorized decoded view is labelled derived, never raw bytes.
    let bundle = snoop::bundle::BundleArchive::open(&dir_a).unwrap();
    assert!(matches!(
        bundle.body_source(id, snoop::bundle::Side::Response).unwrap(),
        snoop::bundle::BodySource::Decoded {
            derivation_version,
            ..
        } if derivation_version == "http-content-decoding.v1"
    ));
    let archive = CaptureArchive::open(&dir_a).unwrap();
    assert_eq!(
        archive.records[0]
            .response
            .decoded_body_derivation
            .as_deref(),
        Some("http-content-decoding.v1")
    );
    assert_eq!(
        archive.records[0].response.raw_body_json,
        Some(serde_json::from_slice(plain).unwrap())
    );
    // Identical derived views diff clean; the derivation label is compared
    // as evidence, not stripped.
    let report = DiffEngine::diff_archives(&dir_a, &dir_a, &DiffPolicy::default()).unwrap();
    assert!(report.deltas.is_empty(), "{:?}", report.deltas);
}
