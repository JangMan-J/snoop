//! Correspondence view: axes self-align from scenario-paired captures.
//!
//! The same scenario captured against two dialects shares values (the prompt
//! text, the token budget) at different paths. Value/digest coincidence with
//! two-sided uniqueness is the evidence; no alias table is consulted.

use snoop::carver::{Carving, carve_json};
use snoop::views::correspondence::correspond;

const SYSTEM_PROMPT: &str = "You are a rigorous assistant. Keep every answer concise, complete, \
     and grounded in the provided context.";

/// Scenario captured against an anthropic-shaped dialect.
fn left_body() -> serde_json::Value {
    serde_json::json!({
        "model": "claude-sonnet-4-6",
        "max_tokens": 64000,
        "stream": true,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": "compare these two files"}]
    })
}

/// The same scenario captured against a cloudcode-shaped dialect.
fn right_body() -> serde_json::Value {
    serde_json::json!({
        "project": "synthetic-project",
        "model": "gemini-3.6-flash-low",
        "request": {
            "contents": [{"role": "user", "parts": [{"text": "compare these two files"}]}],
            "systemInstruction": {"role": "user", "parts": [{"text": SYSTEM_PROMPT}]},
            "generationConfig": {"maxOutputTokens": 64000}
        },
        "requestType": "agent"
    })
}

#[test]
fn scenario_paired_captures_align_axes() {
    let left = carve_json(&left_body());
    let right = carve_json(&right_body());
    let view = correspond(&left, &right);

    let axis = |l: &str, r: &str| {
        view.axes
            .iter()
            .find(|a| a.left_path == l && a.right_path == r)
    };

    // The system prompt digest aligns /system with the nested parts text.
    let sys =
        axis("/system", "/request/systemInstruction/parts/0/text").expect("system prompt axis");
    assert!(sys.confidence > 0.9, "blob digest evidence is strong");

    // The token budget aligns across dialect envelopes.
    assert!(
        axis("/max_tokens", "/request/generationConfig/maxOutputTokens").is_some(),
        "max-tokens axis learned from equal value"
    );

    // The user message aligns content with parts text.
    assert!(
        axis("/messages/0/content", "/request/contents/0/parts/0/text").is_some(),
        "message text axis learned"
    );
}

#[test]
fn identity_and_ambiguous_matches_are_excluded() {
    let left = carve_json(&left_body());
    let right = carve_json(&right_body());
    let view = correspond(&left, &right);

    // Identical paths are trivial; the view reports drifted axes only.
    assert!(view.axes.iter().all(|a| a.left_path != a.right_path));

    // Both sides carry the role "user" twice on the right (contents +
    // systemInstruction): ambiguous, so no axis may claim it.
    assert!(
        view.axes.iter().all(|a| a.left_path != "/messages/0/role"),
        "ambiguous value must not produce an axis"
    );

    // Booleans are never evidence.
    assert!(view.axes.iter().all(|a| a.left_path != "/stream"));
}

#[test]
fn view_is_deterministic() {
    let left = carve_json(&left_body());
    let right = carve_json(&right_body());
    let a = serde_json::to_string(&correspond(&left, &right)).unwrap();
    let b = serde_json::to_string(&correspond(&left, &right)).unwrap();
    assert_eq!(a, b);
}

// ---------------------------------------------------------------------------
// Corpus-level aggregation (plan T1)
// ---------------------------------------------------------------------------

use snoop::views::correspondence::{AxisCandidate, AxisEvidence, CorrespondenceView, aggregate};

fn axis(left: &str, right: &str, confidence: f64) -> AxisCandidate {
    AxisCandidate {
        left_path: left.to_string(),
        right_path: right.to_string(),
        evidence: AxisEvidence::EqualString {
            value: "same-value".to_string(),
        },
        confidence,
    }
}

fn view_of(axes: Vec<AxisCandidate>) -> CorrespondenceView {
    CorrespondenceView {
        view_version: "views.correspondence.v1".to_string(),
        axes,
    }
}

#[test]
fn aggregate_ranks_recurring_axes_over_singletons() {
    // Three pairs: (a->x) recurs in all three, (b->y) in two, (c->z) in one.
    let pairs = vec![
        view_of(vec![
            axis("/a", "/x", 0.5),
            axis("/b", "/y", 0.5),
            axis("/c", "/z", 0.5),
        ]),
        view_of(vec![axis("/a", "/x", 0.9), axis("/b", "/y", 0.5)]),
        view_of(vec![axis("/a", "/x", 0.5)]),
    ];
    let report = aggregate(pairs, 2);

    assert_eq!(report.pairs_total, 3);
    assert_eq!(report.min_support, 2);
    assert_eq!(report.axes.len(), 3, "singletons are listed, not dropped");

    // Recurring axis ranks first, supported.
    let top = &report.axes[0];
    assert_eq!(top.left_path, "/a");
    assert_eq!(top.right_path, "/x");
    assert_eq!(top.pairs_seen, 3);
    assert!(top.supported);
    assert!((top.support - 1.0).abs() < 1e-9);
    // Confidence stats across the three occurrences: 0.5, 0.9, 0.5.
    assert!((top.min_confidence - 0.5).abs() < 1e-9);
    assert!((top.mean_confidence - 19.0 / 30.0).abs() < 1e-9);
    assert_eq!(top.evidence.strings, 3);

    // Two-of-three axis: supported, ranks below the 3-of-3 axis.
    let second = &report.axes[1];
    assert_eq!(second.left_path, "/b");
    assert_eq!(second.pairs_seen, 2);
    assert!(second.supported);
    assert!((second.support - 2.0 / 3.0).abs() < 1e-9);

    // One-of-three axis: weak — listed but never ranks as supported.
    let last = &report.axes[2];
    assert_eq!(last.left_path, "/c");
    assert_eq!(last.pairs_seen, 1);
    assert!(!last.supported, "singleton axis is weak");

    assert!(report.conflicts.is_empty());
}

#[test]
fn aggregate_tallies_evidence_kinds_per_axis() {
    let blob = AxisCandidate {
        left_path: "/a".to_string(),
        right_path: "/x".to_string(),
        evidence: AxisEvidence::EqualBlobDigest {
            sha256: "deadbeef".to_string(),
        },
        confidence: 0.95,
    };
    let pairs = vec![
        view_of(vec![blob.clone()]),
        view_of(vec![axis("/a", "/x", 0.5)]),
        view_of(vec![axis("/a", "/x", 0.5)]),
    ];
    let report = aggregate(pairs, 2);
    let a = &report.axes[0];
    assert_eq!(a.evidence.blobs, 1);
    assert_eq!(a.evidence.strings, 2);
    assert_eq!(a.evidence.total(), 3);
    assert_eq!(a.pairs_seen, 3);
}

#[test]
fn aggregate_flags_conflicts_and_never_merges() {
    // /a aligns with /x in the first two pairs but with /z in the next two:
    // two mutually exclusive hypotheses — flagged, never averaged.
    let pairs = vec![
        view_of(vec![axis("/a", "/x", 0.5), axis("/b", "/y", 0.5)]),
        view_of(vec![axis("/a", "/x", 0.5)]),
        view_of(vec![axis("/a", "/z", 0.5)]),
        view_of(vec![axis("/a", "/z", 0.5), axis("/c", "/w", 0.5)]),
    ];
    let report = aggregate(pairs, 2);

    assert_eq!(
        report.conflicts.len(),
        1,
        "exactly one ambiguous left path, got {:?}",
        report.conflicts
    );
    let conflict = &report.conflicts[0];
    assert_eq!(conflict.side, "left");
    assert_eq!(conflict.path, "/a");
    assert_eq!(conflict.partners, vec!["/x", "/z"]);

    // Both mappings survive as separate (non-merged) axes, each supported.
    let ax = |l: &str, r: &str| {
        report
            .axes
            .iter()
            .find(|a| a.left_path == l && a.right_path == r)
    };
    assert_eq!(ax("/a", "/x").map(|a| a.pairs_seen), Some(2));
    assert_eq!(ax("/a", "/z").map(|a| a.pairs_seen), Some(2));
    assert!(ax("/a", "/x").unwrap().supported);
    assert!(ax("/a", "/z").unwrap().supported);
    // The stable axis is untouched by the /a conflict.
    assert_eq!(ax("/b", "/y").map(|a| a.pairs_seen), Some(1));
}

#[test]
fn aggregate_is_deterministic_and_order_independent() {
    let pairs = vec![
        view_of(vec![axis("/a", "/x", 0.5), axis("/b", "/y", 0.5)]),
        view_of(vec![axis("/a", "/x", 0.9), axis("/c", "/z", 0.3)]),
        view_of(vec![axis("/a", "/x", 0.5)]),
    ];
    let first = serde_json::to_string(&aggregate(pairs.clone(), 2)).unwrap();
    let second = serde_json::to_string(&aggregate(pairs.clone(), 2)).unwrap();
    assert_eq!(first, second, "same input, same output");

    // Reversed pair order must not change the report.
    let mut reversed = pairs.clone();
    reversed.reverse();
    let third = serde_json::to_string(&aggregate(reversed, 2)).unwrap();
    assert_eq!(first, third, "aggregation is order-independent");
}

#[test]
fn aggregate_empty_and_singleton_corpora_are_safe() {
    let empty = aggregate(Vec::new(), 2);
    assert_eq!(empty.pairs_total, 0);
    assert!(empty.axes.is_empty());
    assert!(empty.conflicts.is_empty());

    let single = aggregate(vec![view_of(vec![axis("/a", "/x", 0.5)])], 2);
    assert_eq!(single.pairs_total, 1);
    assert_eq!(single.axes.len(), 1);
    assert!(!single.axes[0].supported);
}

// ---------------------------------------------------------------------------
// Archive pairing for corpus aggregation (plan T1, CLI `snoop correspond`)
// ---------------------------------------------------------------------------

use snoop::models::CaptureRecord;
use snoop::semantic_diff::engine::DiffEngine;
use snoop::store::{ArchiveReadReport, CaptureArchive};

/// One archived exchange with request+response carvings of the given bodies.
fn archived_record(
    harness: &str,
    host: &str,
    path: &str,
    req_body: serde_json::Value,
    resp_body: serde_json::Value,
) -> CaptureRecord {
    CaptureRecord {
        evidence: Default::default(),
        exchange_id: String::new(),
        timestamp: "2026-08-16T21:00:00Z".to_string(),
        duration_ms: 0,
        request: snoop::models::RequestLogRecord {
            method: "POST".to_string(),
            target_url: format!("https://{host}{path}"),
            target_host: host.to_string(),
            path: path.to_string(),
            headers: Default::default(),
            harness: harness.to_string(),
            model: "test-model".to_string(),
            known_params: Default::default(),
            unknown_params: Default::default(),
            raw_body_json: Some(req_body.clone()),
            body_ref: None,
            body_shape: None,
            carving: Some(carve_json(&req_body)),
            ..Default::default()
        },
        response: snoop::models::ResponseLogRecord {
            raw_body_json: Some(resp_body.clone()),
            carving: Some(carve_json(&resp_body)),
            ..Default::default()
        },
        provenance: None,
        recorder: None,
        ws: None,
        stdio: None,
        channel: String::new(),
        probe_id: None,
        transport_flags: Vec::new(),
    }
}

fn in_memory_archive(records: Vec<CaptureRecord>) -> CaptureArchive {
    CaptureArchive {
        path: "memory.jsonl".to_string(),
        report: ArchiveReadReport {
            total_lines: records.len(),
            parsed_count: records.len(),
            skipped_count: 0,
            skipped_reasons: Vec::new(),
        },
        records,
    }
}

fn scenario_body(i: u64) -> serde_json::Value {
    serde_json::json!({
        "requestId": format!("req-{:04x}", i),
        "system": "same system prompt",
        "messages": [{"role": "user", "content": "same question"}]
    })
}

#[test]
fn pair_corpora_pairs_positionally_within_groups() {
    // Group /v1/messages: left has 3 exchanges, right has 2 — pairs form up
    // to the shorter side; the extra left exchange is reported unpaired.
    // Group /v1beta:other: right-only — all right carvings unpaired there.
    let mk = |i: u64, path: &str| {
        archived_record(
            "pi",
            "api.example.com",
            path,
            scenario_body(i),
            serde_json::json!({"id": format!("resp-{i}")}),
        )
    };
    let left = in_memory_archive(vec![
        mk(0, "/v1/messages"),
        mk(1, "/v1/messages"),
        mk(2, "/v1/messages"),
    ]);
    let right = in_memory_archive(vec![
        mk(10, "/v1/messages"),
        mk(11, "/v1/messages"),
        mk(20, "/v1beta:other"),
    ]);

    let (pairs, stats) = DiffEngine::pair_corpora(&left, &right);
    assert_eq!(stats.groups, 2, "two distinct exchange shapes");
    assert_eq!(
        stats.pairs_formed, 4,
        "2 req pairs + 2 resp pairs from the /v1/messages group"
    );
    assert_eq!(
        stats.unpaired_left, 2,
        "one extra left request + one extra left response in /v1/messages"
    );
    assert_eq!(
        stats.unpaired_right, 2,
        "the right-only /v1beta:other group: req + resp carvings unpaired"
    );

    // Pairing is deterministic and positional: the first carved pair is the
    // first left exchange against the first right exchange.
    let (first_left, first_right) = &pairs[0];
    assert_eq!(
        serde_json::to_string(first_left).unwrap(),
        serde_json::to_string(&carve_json(&scenario_body(0))).unwrap()
    );
    assert_eq!(
        serde_json::to_string(first_right).unwrap(),
        serde_json::to_string(&carve_json(&scenario_body(10))).unwrap()
    );
}

#[test]
fn pair_corpora_keeps_disjoint_groups_unpaired() {
    // Two corpora of the same scenario shape: positional pairing, then
    // aggregation ranks the recurring axis (system prompt) over the churn.
    let bodies: Vec<serde_json::Value> = (0..4)
        .map(|i| {
            serde_json::json!({
                "requestId": format!("req-{i}"),
                "system": "same system prompt",
                "messages": [{"role": "user", "content": "same question"}]
            })
        })
        .collect();
    let left = in_memory_archive(
        bodies
            .iter()
            .cloned()
            .map(|b| {
                archived_record(
                    "anthropic",
                    "api.anthropic.com",
                    "/v1/messages",
                    b,
                    serde_json::json!({"id": "resp"}),
                )
            })
            .collect(),
    );
    let right = in_memory_archive(
        bodies
            .iter()
            .cloned()
            .map(|b| {
                archived_record(
                    "openai",
                    "api.openai.com",
                    "/v1/chat/completions",
                    b,
                    serde_json::json!({"id": "resp"}),
                )
            })
            .collect(),
    );

    // Different hosts/paths: the two archives do not share a group, so no
    // pairs form — caller-supplied pairing must not invent alignments.
    let (pairs, stats) = DiffEngine::pair_corpora(&left, &right);
    assert_eq!(stats.groups, 2);
    assert_eq!(pairs.len(), 0, "disjoint groups pair nothing");

    // Same host+path but different harness: also disjoint groups — harness
    // is part of the comparable-exchange key.
    let right_same = in_memory_archive(
        bodies
            .iter()
            .cloned()
            .map(|b| {
                archived_record(
                    "pi",
                    "api.anthropic.com",
                    "/v1/messages",
                    b,
                    serde_json::json!({"id": "resp"}),
                )
            })
            .collect(),
    );
    let (pairs, _) = DiffEngine::pair_corpora(&left, &right_same);
    assert!(pairs.is_empty(), "harness mismatch keeps groups disjoint");
}

// ---------------------------------------------------------------------------
// CLI round-trip: `snoop correspond` over carving-bearing archives
// ---------------------------------------------------------------------------

#[test]
fn cli_correspond_roundtrips_on_generated_archives() {
    // Two archives of the same scenario in different dialects: positional
    // pairing forms 4 carving pairs (2 req + 2 resp), and the stable
    // system-prompt axis (different paths, same blob) recurs in every pair.
    let tmp = tempfile::tempdir().unwrap();
    let left_body = |i: u64| {
        serde_json::json!({
            "requestId": format!("req-{i}"),
            "system": "same system prompt",
            "max_tokens": 64000,
        })
    };
    let right_body = |i: u64| {
        serde_json::json!({
            "requestId": format!("req-{i}"),
            "request": {
                "systemInstruction": {"parts": [{"text": "same system prompt"}]},
                "generationConfig": {"maxOutputTokens": 64000}
            }
        })
    };
    let mk = |i: u64, req: serde_json::Value| {
        archived_record(
            "pi",
            "api.anthropic.com",
            "/v1/messages",
            req,
            serde_json::json!({"id": format!("resp-{i}")}),
        )
    };
    let left_path = tmp.path().join("left.jsonl");
    let right_path = tmp.path().join("right.jsonl");
    let mut left_lines = String::new();
    let mut right_lines = String::new();
    for i in 0..2 {
        left_lines.push_str(&serde_json::to_string(&mk(i, left_body(i))).unwrap());
        left_lines.push('\n');
        right_lines.push_str(&serde_json::to_string(&mk(10 + i, right_body(10 + i))).unwrap());
        right_lines.push('\n');
    }
    std::fs::write(&left_path, left_lines).unwrap();
    std::fs::write(&right_path, right_lines).unwrap();

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(["correspond"])
        .arg(&left_path)
        .arg(&right_path)
        .output()
        .expect("run snoop correspond");
    assert!(
        out.status.success(),
        "cli exit nonzero: {:?}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("cli prints one JSON doc");

    assert_eq!(doc["pairing"]["pairs_formed"], 4);
    assert_eq!(doc["pairing"]["unpaired_left"], 0);
    assert_eq!(doc["pairing"]["unpaired_right"], 0);

    let axes = doc["correspondence"]["axes"].as_array().unwrap();
    // The system prompt aligns across dialect paths and recurs in every
    // request pair (pairs_seen == 2).
    let sys = axes
        .iter()
        .find(|a| a["left_path"] == "/system")
        .expect("system prompt axis present");
    assert_eq!(sys["right_path"], "/request/systemInstruction/parts/0/text");
    assert!(sys["pairs_seen"].as_u64().unwrap() >= 2, "axis recurs");
    assert_eq!(sys["supported"], true);
    // The max-tokens budget aligns across dialect envelopes too.
    assert!(
        axes.iter().any(|a| a["left_path"] == "/max_tokens"),
        "max_tokens axis present"
    );
    // The churning requestId path must NOT align: requestId differs per
    // exchange, so it never produces a two-sided unique match.
    assert!(
        axes.iter().all(|a| a["left_path"] != "/requestId"),
        "churn is not axis evidence"
    );
}

#[test]
fn cli_correspond_help_routes_to_subcommand_not_harness_runner() {
    // Regression: `correspond` must be a clap subcommand (reserved), never
    // absorbed by the convenience fallback that treats unknown first args as
    // external commands to execute (`snoop pi -p "hi"`).
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(["correspond", "--help"])
        .output()
        .expect("run snoop correspond --help");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("Align equivalent fields across two capture files"),
        "expected correspond help, got: {stdout}"
    );
    assert!(
        !stdout.contains("Executing correspond"),
        "help must not route to the harness runner"
    );
}

// ---------------------------------------------------------------------------
// Pairing modes (cross-dialect shared-blob + positional)
// ---------------------------------------------------------------------------

use snoop::semantic_diff::engine::PairMode;

/// A long system prompt (>= 64 chars) so the carver digests it as a TextBlob.
const LONG_PROMPT: &str = "You are a rigorous assistant. Keep every answer \
     concise, complete, and grounded in the provided context.";

/// OpenAI-dialect request body carrying `LONG_PROMPT` at /system.
fn openai_dialect_body(i: u64) -> serde_json::Value {
    serde_json::json!({
        "model": "gpt-5.6-sol",
        "max_tokens": 32768,
        "requestId": format!("req-{i}"),
        "system": LONG_PROMPT,
        "messages": [{"role": "user", "content": "compare these files"}]
    })
}

/// Cloudcode-dialect request body carrying the same `LONG_PROMPT` at a
/// different path (/request/systemInstruction/parts/0/text).
fn cloudcode_dialect_body(i: u64) -> serde_json::Value {
    serde_json::json!({
        "project": "synthetic-project",
        "model": "gemini-3.6-flash-low",
        "request": {
            "contents": [{"role": "user", "parts": [{"text": "compare these files"}]}],
            "systemInstruction": {"parts": [{"text": LONG_PROMPT}]},
            "generationConfig": {"maxOutputTokens": 65536},
        },
        "requestId": format!("req-{i}"),
    })
}

/// Build two archives in different dialects: openai-shaped on the left,
/// cloudcode-shaped on the right, different hosts/paths so group mode cannot
/// pair them. Response bodies share a long assistant-reply TextBlob so both
/// request and response carvings pair in shared-blob mode.
fn cross_dialect_archives(n: usize) -> (CaptureArchive, CaptureArchive) {
    const LONG_REPLY: &str = "Here is the detailed explanation you asked for. \
         It covers the core algorithm, the trade-offs, and a worked example \
         with concrete numbers for clarity and reproducibility.";
    let left = in_memory_archive(
        (0..n)
            .map(|i| {
                archived_record(
                    "pi",
                    "api.openai.com",
                    "/v1/chat/completions",
                    openai_dialect_body(i as u64),
                    serde_json::json!({"id": format!("resp-{i}"), "reply": LONG_REPLY}),
                )
            })
            .collect(),
    );
    let right = in_memory_archive(
        (0..n)
            .map(|i| {
                archived_record(
                    "antigravity",
                    "cloudcode-pa.googleapis.com",
                    "/v1internal:streamGenerateContent?alt=sse",
                    cloudcode_dialect_body(i as u64),
                    serde_json::json!({"id": format!("resp-{i}"), "text": LONG_REPLY}),
                )
            })
            .collect(),
    );
    (left, right)
}

#[test]
fn shared_blob_pairs_cross_dialect_archives() {
    // The headline: two dialects at different hosts/paths share no groups, so
    // group mode forms 0 pairs; shared-blob mode links the exchanges by the
    // identical system-prompt TextBlob and forms all pairs.
    let (left, right) = cross_dialect_archives(3);

    let (group_pairs, group_stats) = DiffEngine::pair_corpora(&left, &right);
    assert_eq!(
        group_pairs.len(),
        0,
        "group mode cannot pair different hosts"
    );
    assert_eq!(group_stats.shared_groups, 0);

    let (pairs, stats) = DiffEngine::pair_corpora_with_mode(&left, &right, PairMode::SharedBlob);
    assert_eq!(
        pairs.len(),
        6,
        "3 req pairs + 3 resp pairs via shared blobs"
    );
    assert_eq!(stats.pairs_formed, 6);
    assert_eq!(stats.unpaired_left, 0);
    assert_eq!(stats.unpaired_right, 0);
    assert_eq!(stats.mode, PairMode::SharedBlob);

    // Pairing is deterministic: run twice, identical pair sequence.
    let (pairs2, _) = DiffEngine::pair_corpora_with_mode(&left, &right, PairMode::SharedBlob);
    let ser = |p: &(Carving, Carving)| {
        format!(
            "{}/{}",
            serde_json::to_string(&p.0).unwrap(),
            serde_json::to_string(&p.1).unwrap()
        )
    };
    let a: Vec<String> = pairs.iter().map(ser).collect();
    let b: Vec<String> = pairs2.iter().map(ser).collect();
    assert_eq!(a, b, "shared-blob pairing must be deterministic");
}

#[test]
fn shared_blob_axis_learning_payoff() {
    // The acceptance: after shared-blob pairing, correspondence learns the
    // cross-dialect axis linking the two paths that carry the same prompt.
    let (left, right) = cross_dialect_archives(3);
    let (pairs, _) = DiffEngine::pair_corpora_with_mode(&left, &right, PairMode::SharedBlob);
    let views = pairs.iter().map(|(l, r)| correspond(l, r));
    let report = snoop::views::correspondence::aggregate(views, 2);

    let axes = &report.axes;
    assert!(
        axes.iter().any(|a| a.left_path == "/system"
            && a.right_path == "/request/systemInstruction/parts/0/text"
            && a.pairs_seen == 3
            && a.supported),
        "the system-prompt axis must be learned across dialects, got: {axes:?}"
    );
}

#[test]
fn shared_blob_pairs_one_to_one_with_unpaired_remainder() {
    // Two left exchanges share the same prompt as one right exchange: only
    // one pair forms, the other left exchange is reported unpaired.
    const LONG_REPLY: &str = "Here is the detailed explanation you asked for. \
         It covers the core algorithm, the trade-offs, and a worked example \
         with concrete numbers for clarity and reproducibility.";
    let mk_left = |i: u64| {
        archived_record(
            "pi",
            "api.openai.com",
            "/v1/chat/completions",
            openai_dialect_body(i),
            serde_json::json!({"id": format!("resp-{i}"), "reply": LONG_REPLY}),
        )
    };
    let left = in_memory_archive(vec![mk_left(0), mk_left(1)]);
    let right = in_memory_archive(vec![archived_record(
        "antigravity",
        "cloudcode-pa.googleapis.com",
        "/v1internal:streamGenerateContent?alt=sse",
        cloudcode_dialect_body(0),
        serde_json::json!({"id": "resp-0", "text": LONG_REPLY}),
    )]);

    let (pairs, stats) = DiffEngine::pair_corpora_with_mode(&left, &right, PairMode::SharedBlob);
    assert_eq!(pairs.len(), 2, "one req pair + one resp pair");
    assert_eq!(
        stats.unpaired_left, 2,
        "one extra left req + one extra left resp"
    );
    assert_eq!(stats.unpaired_right, 0);
}

#[test]
fn shared_blob_requires_shared_blob_evidence() {
    // No shared TextBlob digests (short, distinct strings): no linkage
    // evidence, no pairs — shared-blob mode must not invent alignments.
    let left = in_memory_archive(vec![archived_record(
        "pi",
        "api.openai.com",
        "/v1/chat/completions",
        serde_json::json!({"system": "short A", "messages": [{"content": "hi"}]}),
        serde_json::json!({"id": "resp"}),
    )]);
    let right = in_memory_archive(vec![archived_record(
        "antigravity",
        "cloudcode-pa.googleapis.com",
        "/v1internal:streamGenerateContent?alt=sse",
        serde_json::json!({"system": "short B", "contents": [{"text": "hi"}]}),
        serde_json::json!({"id": "resp"}),
    )]);

    let (pairs, stats) = DiffEngine::pair_corpora_with_mode(&left, &right, PairMode::SharedBlob);
    assert_eq!(pairs.len(), 0, "no shared blobs -> no linkage evidence");
    assert_eq!(stats.pairs_formed, 0);
    assert_eq!(stats.unpaired_left, 2);
    assert_eq!(stats.unpaired_right, 2);
}

#[test]
fn positional_pairs_to_shorter_side() {
    // Positional: zip request carvings and response carvings in archive
    // order up to the shorter side; remainder unpaired.
    let left = in_memory_archive(
        (0..3)
            .map(|i| {
                archived_record(
                    "pi",
                    "api.openai.com",
                    "/v1/chat/completions",
                    openai_dialect_body(i),
                    serde_json::json!({"id": format!("resp-{i}")}),
                )
            })
            .collect(),
    );
    let right = in_memory_archive(
        (0..2)
            .map(|i| {
                archived_record(
                    "antigravity",
                    "cloudcode-pa.googleapis.com",
                    "/v1internal:streamGenerateContent?alt=sse",
                    cloudcode_dialect_body(i),
                    serde_json::json!({"id": format!("resp-{i}")}),
                )
            })
            .collect(),
    );

    let (pairs, stats) = DiffEngine::pair_corpora_with_mode(&left, &right, PairMode::Positional);
    assert_eq!(pairs.len(), 4, "2 req pairs + 2 resp pairs");
    assert_eq!(
        stats.unpaired_left, 2,
        "one extra left req + one extra left resp"
    );
    assert_eq!(stats.unpaired_right, 0);
    assert_eq!(stats.mode, PairMode::Positional);
}

#[test]
fn group_mode_default_stats_carry_mode_and_shared_groups() {
    // Group mode (the default) keeps today's pairing numbers and now reports
    // the mode + shared-group count.
    let left = in_memory_archive(vec![
        archived_record(
            "pi",
            "api.anthropic.com",
            "/v1/messages",
            scenario_body(0),
            serde_json::json!({"id": "resp-0"}),
        ),
        archived_record(
            "pi",
            "api.anthropic.com",
            "/v1/messages",
            scenario_body(1),
            serde_json::json!({"id": "resp-1"}),
        ),
    ]);
    let right = in_memory_archive(vec![archived_record(
        "pi",
        "api.anthropic.com",
        "/v1/messages",
        scenario_body(10),
        serde_json::json!({"id": "resp-10"}),
    )]);

    let (pairs, stats) = DiffEngine::pair_corpora(&left, &right);
    assert_eq!(pairs.len(), 2, "1 req pair + 1 resp pair (group mode)");
    assert_eq!(stats.mode, PairMode::Group);
    assert_eq!(stats.shared_groups, 1);
    assert_eq!(stats.unpaired_left, 2);
}

#[test]
fn cli_correspond_pair_by_shared_blob_roundtrip() {
    // CLI e2e: --pair-by shared-blob over cross-dialect archives forms the
    // pairs group mode cannot and prints the cross-dialect axis; the hint
    // field is null (pairs formed) for shared-blob and present for a group
    // run over the same archives.
    let tmp = tempfile::tempdir().unwrap();
    let left_path = tmp.path().join("left.jsonl");
    let right_path = tmp.path().join("right.jsonl");
    let (left, right) = cross_dialect_archives(2);
    let mut left_lines = String::new();
    let mut right_lines = String::new();
    for rec in &left.records {
        left_lines.push_str(&serde_json::to_string(rec).unwrap());
        left_lines.push('\n');
    }
    for rec in &right.records {
        right_lines.push_str(&serde_json::to_string(rec).unwrap());
        right_lines.push('\n');
    }
    std::fs::write(&left_path, left_lines).unwrap();
    std::fs::write(&right_path, right_lines).unwrap();

    // Group mode over disjoint archives: 0 pairs + hint.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(["correspond"])
        .arg(&left_path)
        .arg(&right_path)
        .output()
        .expect("run snoop correspond (group)");
    assert!(out.status.success());
    let group_doc: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(group_doc["pairing"]["pairs_formed"], 0);
    assert_eq!(group_doc["pairing"]["shared_groups"], 0);
    assert!(
        group_doc["hint"].is_string(),
        "group mode over disjoint archives must hint at --pair-by shared-blob"
    );

    // Shared-blob mode: pairs + axis, no hint.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(["correspond", "--pair-by", "shared-blob"])
        .arg(&left_path)
        .arg(&right_path)
        .output()
        .expect("run snoop correspond --pair-by shared-blob");
    assert!(out.status.success());
    let doc: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(doc["pairing"]["pairs_formed"], 4);
    assert_eq!(doc["pairing"]["mode"], "shared-blob");
    assert!(
        doc["hint"].is_null(),
        "hint only fires when no pairs formed"
    );
    let axes = doc["correspondence"]["axes"].as_array().unwrap();
    assert!(
        axes.iter().any(|a| a["left_path"] == "/system"
            && a["right_path"] == "/request/systemInstruction/parts/0/text"),
        "cross-dialect axis must be learned via the CLI, got: {axes:?}"
    );

    // Unknown mode: hard error.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_snoop"))
        .args(["correspond", "--pair-by", "bogus"])
        .arg(&left_path)
        .arg(&right_path)
        .output()
        .expect("run snoop correspond --pair-by bogus");
    assert!(!out.status.success(), "unknown pair-by mode must fail");
}
