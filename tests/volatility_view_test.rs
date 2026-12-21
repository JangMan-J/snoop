//! G3 gate: the volatility view classifies churning ids/timestamps as
//! Volatile with zero registry hints — purely from observation.

use snoop::carver::carve_json;
use snoop::views::volatility::{Stability, analyze};

fn exchange_body(i: u64) -> serde_json::Value {
    serde_json::json!({
        "project": "synthetic-project",
        "model": "gemini-3.6-flash-low",
        "request": {
            "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
            "generationConfig": {"maxOutputTokens": 65536},
            "sessionId": format!("019a0000-0000-7000-8000-{i:012x}"),
        },
        "requestType": "agent",
        "userAgent": "antigravity",
        "requestId": format!("antigravity-{}-abcd{i:08x}", 1_000_000_000_000 + i),
        "sentAtMs": 1_000_000_000_000u64 + i
    })
}

#[test]
fn g3_ids_and_timestamps_self_identify_as_volatile() {
    let bodies: Vec<_> = (0..6).map(exchange_body).collect();
    let carvings: Vec<_> = bodies.iter().map(carve_json).collect();
    let view = analyze(carvings.iter());

    assert_eq!(view.group_size, 6);

    // Churn self-identifies — no hints, no format registry.
    assert_eq!(view.stability_of("/requestId"), Some(Stability::Volatile));
    assert_eq!(
        view.stability_of("/request/sessionId"),
        Some(Stability::Volatile)
    );
    assert_eq!(view.stability_of("/sentAtMs"), Some(Stability::Volatile));

    // Semantic payload stays stable.
    assert_eq!(view.stability_of("/model"), Some(Stability::Stable));
    assert_eq!(
        view.stability_of("/request/generationConfig/maxOutputTokens"),
        Some(Stability::Stable)
    );
    assert_eq!(
        view.stability_of("/request/contents/0/parts/0/text"),
        Some(Stability::Stable)
    );

    // Containers of volatile leaves churn too (subtree digests differ) —
    // the root envelope must not read as stable.
    assert_eq!(view.stability_of(""), Some(Stability::Volatile));
}

#[test]
fn g3_mixed_paths_are_neither_stable_nor_volatile() {
    // Same body twice, then one change: 2 distinct fingerprints over 3 obs.
    let a = exchange_body(1);
    let b = exchange_body(1);
    let mut c = exchange_body(1);
    c["model"] = serde_json::json!("gemini-3.7-flash-tiered");
    let carvings: Vec<_> = [&a, &b, &c].iter().map(|v| carve_json(v)).collect();
    let view = analyze(carvings.iter());
    assert_eq!(view.stability_of("/model"), Some(Stability::Mixed));
}
