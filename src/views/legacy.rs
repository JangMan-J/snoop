//! Legacy-view derivation: `KnownParams` / `BodyShape` from a `Carving`.
//!
//! Backward-compatibility shim for the registry era (gates G1/G2 of
//! docs/structural-carver-spec.md). The pointer lists below are the *union*
//! of the old fallback pointers and every alias that appeared in
//! `providers/*.json` — a static seed owned by the view layer, not a
//! per-provider registry consulted at capture time.

use crate::carver::{Carving, Segment, SegmentKind};
use crate::models::{
    BlockShape, BodyShape, ContentDigest, KnownParams, MessageShape, ToolShape,
    content_digest_of_str,
};
use crate::shape_extractor::model_from_path;

const MODEL_PATHS: &[&str] = &["/model"];
const MAX_TOKENS_PATHS: &[&str] = &[
    "/max_tokens",
    "/max_completion_tokens",
    "/max_output_tokens",
    "/generationConfig/maxOutputTokens",
    "/request/generationConfig/maxOutputTokens",
    "/options/num_predict",
];
const TEMPERATURE_PATHS: &[&str] = &[
    "/temperature",
    "/generationConfig/temperature",
    "/request/generationConfig/temperature",
    "/options/temperature",
];
const STREAM_PATHS: &[&str] = &["/stream", "/generationConfig/stream"];
const THINKING_PATHS: &[&str] = &[
    "/thinking",
    "/reasoning_effort",
    "/reasoning",
    "/generationConfig/thinkingConfig",
    "/request/generationConfig/thinkingConfig",
    "/options/think",
];
const MESSAGES_PATHS: &[&str] = &["/messages", "/input", "/contents", "/request/contents"];
/// Declaration-style tool arrays are checked before plain `/tools`: when
/// `/tools/0/functionDeclarations` exists, `/tools` is its envelope, not the
/// tool list.
const TOOLS_PATHS: &[&str] = &[
    "/request/tools/0/functionDeclarations",
    "/tools/0/functionDeclarations",
    "/tools",
];
const SYSTEM_OBJECT_PATHS: &[&str] = &[
    "/instructions",
    "/systemInstruction",
    "/request/systemInstruction",
];

/// Derive the legacy `KnownParams` from a carving. `url_path` feeds the
/// models-in-path fallback (Vertex / AI Studio style URLs).
pub fn derive_known_params(carving: &Carving, url_path: &str) -> KnownParams {
    let messages = first_array(carving, MESSAGES_PATHS);
    let flattened_tools = collect_carved_tools(carving);
    KnownParams {
        model: first_str(carving, MODEL_PATHS)
            .map(str::to_string)
            .or_else(|| model_from_path(url_path)),
        max_tokens: MAX_TOKENS_PATHS.iter().find_map(|p| u64_at(carving, p)),
        temperature: TEMPERATURE_PATHS.iter().find_map(|p| f64_at(carving, p)),
        stream: STREAM_PATHS.iter().find_map(|p| bool_at(carving, p)),
        thinking: THINKING_PATHS
            .iter()
            .find_map(|p| carving.reconstruct_value(p)),
        system_prompt_len: derive_system_prompt_len(carving),
        messages_count: messages.map_or(0, |seq| seq.children.len()),
        tools_count: flattened_tools.len(),
        tools_list: flattened_tools.into_iter().filter_map(|(n, _)| n).collect(),
    }
}

/// Derive the legacy `BodyShape` from a carving. Reproduces the registry-era
/// shape exactly for `/messages`-style bodies and extends the same shape to
/// dialects the old builder was blind to (`contents`, `input`, envelopes).
pub fn derive_body_shape(carving: &Carving) -> BodyShape {
    let top_level_keys = match &carving.root.kind {
        SegmentKind::Envelope { keys, .. } => keys.clone(),
        _ => Vec::new(),
    };

    let system = carving
        .segment_at("/system")
        .or_else(|| {
            SYSTEM_OBJECT_PATHS
                .iter()
                .find_map(|p| carving.segment_at(p))
        })
        .and_then(Segment::content_digest);

    let messages = first_array(carving, MESSAGES_PATHS)
        .map(|seq| {
            seq.children
                .iter()
                .map(|item| MessageShape {
                    role: str_child(item, "role").unwrap_or("unknown").to_string(),
                    blocks: child(item, "content")
                        .or_else(|| child(item, "parts"))
                        .map(message_blocks)
                        .unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();

    let tools = collect_carved_tools(carving)
        .into_iter()
        .map(|(name, schema_digest)| ToolShape {
            name: name.unwrap_or_else(|| "unknown".to_string()),
            schema_digest,
        })
        .collect();

    BodyShape {
        top_level_keys,
        system,
        messages,
        tools,
        body_digest: carving
            .root
            .content_digest()
            .unwrap_or_else(|| content_digest_of_str("")),
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn push_carved_tool(
    item: &Segment,
    namespace: Option<&str>,
    out: &mut Vec<(Option<String>, Option<ContentDigest>)>,
) {
    if str_child(item, "type") == Some("namespace") {
        if let Some(inner) = child(item, "tools").filter(|s| {
            matches!(
                s.kind,
                SegmentKind::Sequence { .. } | SegmentKind::MixedArray { .. }
            )
        }) {
            let ns = str_child(item, "name").filter(|s| !s.is_empty());
            for sub in &inner.children {
                push_carved_tool(sub, ns, out);
            }
            return;
        }
    }
    let function = child(item, "function").unwrap_or(item);
    let raw_name = str_child(item, "name").or_else(|| str_child(function, "name"));
    let qualified = raw_name.map(|n| match namespace {
        Some(ns) if !ns.is_empty() => format!("{ns}.{n}"),
        _ => n.to_string(),
    });
    let schema_digest = child(function, "input_schema")
        .or_else(|| child(function, "parameters"))
        .or_else(|| child(function, "parametersJsonSchema"))
        .or_else(|| child(function, "format"))
        .and_then(Segment::content_digest);
    out.push((qualified, schema_digest));
}

fn collect_carved_tools(carving: &Carving) -> Vec<(Option<String>, Option<ContentDigest>)> {
    let mut out = Vec::new();
    if let Some(arr) = first_array(carving, TOOLS_PATHS) {
        for item in &arr.children {
            push_carved_tool(item, None, &mut out);
        }
    }
    if let Some(input) = carving.segment_at("/input").filter(|s| {
        matches!(
            s.kind,
            SegmentKind::Sequence { .. } | SegmentKind::MixedArray { .. }
        )
    }) {
        for item in &input.children {
            if str_child(item, "type") == Some("additional_tools") {
                if let Some(tools_arr) = child(item, "tools").filter(|s| {
                    matches!(
                        s.kind,
                        SegmentKind::Sequence { .. } | SegmentKind::MixedArray { .. }
                    )
                }) {
                    for tool in &tools_arr.children {
                        push_carved_tool(tool, None, &mut out);
                    }
                }
            }
        }
    }
    out
}

fn message_blocks(content: &Segment) -> Vec<BlockShape> {
    match &content.kind {
        SegmentKind::ShortText { .. }
        | SegmentKind::TextBlob { .. }
        | SegmentKind::IdLike { .. } => {
            vec![BlockShape {
                block_type: "text".to_string(),
                digest: content
                    .content_digest()
                    .unwrap_or_else(|| content_digest_of_str("")),
            }]
        }
        SegmentKind::Sequence { .. } | SegmentKind::MixedArray { .. } => content
            .children
            .iter()
            .map(|item| BlockShape {
                block_type: str_child(item, "type").unwrap_or("unknown").to_string(),
                digest: child(item, "text")
                    .and_then(Segment::content_digest)
                    .or_else(|| item.content_digest())
                    .unwrap_or_else(|| content_digest_of_str("")),
            })
            .collect(),
        _ => vec![BlockShape {
            block_type: "unknown".to_string(),
            digest: content
                .content_digest()
                .unwrap_or_else(|| content_digest_of_str("")),
        }],
    }
}

fn derive_system_prompt_len(carving: &Carving) -> usize {
    // 1. Dedicated `/system` value: string, or array of text blocks.
    if let Some(seg) = carving.segment_at("/system") {
        let len = match &seg.kind {
            SegmentKind::Sequence { .. } | SegmentKind::MixedArray { .. } => seg
                .children
                .iter()
                .filter_map(|item| child(item, "text").and_then(text_len))
                .sum(),
            _ => text_len(seg).unwrap_or(0),
        };
        if len > 0 {
            return len;
        }
    }

    // 2. system/developer-role messages inside the message array.
    for path in ["/messages", "/input"] {
        let Some(seq) = carving.segment_at(path) else {
            continue;
        };
        let total: usize = seq
            .children
            .iter()
            .filter(|item| matches!(str_child(item, "role"), Some("system") | Some("developer")))
            .filter_map(|item| {
                let content = child(item, "content")?;
                match &content.kind {
                    SegmentKind::Sequence { .. } | SegmentKind::MixedArray { .. } => Some(
                        content
                            .children
                            .iter()
                            .filter_map(|i| child(i, "text").and_then(text_len))
                            .sum(),
                    ),
                    _ => text_len(content),
                }
            })
            .sum();
        if total > 0 {
            return total;
        }
    }

    // 3. systemInstruction objects (string or `parts` array).
    for path in SYSTEM_OBJECT_PATHS {
        let Some(seg) = carving.segment_at(path) else {
            continue;
        };
        let len = match &seg.kind {
            SegmentKind::Envelope { .. } => child(seg, "parts")
                .map(|parts| {
                    parts
                        .children
                        .iter()
                        .filter_map(|i| child(i, "text").and_then(text_len))
                        .sum()
                })
                .unwrap_or(0),
            _ => text_len(seg).unwrap_or(0),
        };
        if len > 0 {
            return len;
        }
    }

    0
}

fn child<'s>(seg: &'s Segment, key: &str) -> Option<&'s Segment> {
    let suffix = format!("/{}", key.replace('~', "~0").replace('/', "~1"));
    seg.children
        .iter()
        .find(|c| c.path.len() == seg.path.len() + suffix.len() && c.path.ends_with(&suffix))
}

fn str_child<'s>(seg: &'s Segment, key: &str) -> Option<&'s str> {
    child(seg, key).and_then(str_of)
}

fn str_of(seg: &Segment) -> Option<&str> {
    match &seg.kind {
        SegmentKind::ShortText { value } => Some(value),
        SegmentKind::IdLike { value, .. } => Some(value),
        _ => None,
    }
}

/// String content length: inline value length or blob digest length.
fn text_len(seg: &Segment) -> Option<usize> {
    match &seg.kind {
        SegmentKind::ShortText { value } => Some(value.len()),
        SegmentKind::IdLike { value, .. } => Some(value.len()),
        SegmentKind::TextBlob { digest } => Some(digest.len),
        _ => None,
    }
}

fn first_str<'c>(carving: &'c Carving, paths: &[&str]) -> Option<&'c str> {
    paths
        .iter()
        .find_map(|p| carving.segment_at(p).and_then(str_of))
}

fn first_array<'c>(carving: &'c Carving, paths: &[&str]) -> Option<&'c Segment> {
    paths.iter().find_map(|p| {
        carving.segment_at(p).filter(|s| {
            matches!(
                s.kind,
                SegmentKind::Sequence { .. } | SegmentKind::MixedArray { .. }
            )
        })
    })
}

fn u64_at(carving: &Carving, path: &str) -> Option<u64> {
    match &carving.segment_at(path)?.kind {
        SegmentKind::NumberVal { value } => value.as_u64(),
        _ => None,
    }
}

fn f64_at(carving: &Carving, path: &str) -> Option<f64> {
    match &carving.segment_at(path)?.kind {
        SegmentKind::NumberVal { value } => value.as_f64(),
        _ => None,
    }
}

fn bool_at(carving: &Carving, path: &str) -> Option<bool> {
    match &carving.segment_at(path)?.kind {
        SegmentKind::BoolVal { value } => Some(*value),
        _ => None,
    }
}

/// Top-level roots claimed by the static derivation lists above. The residue
/// (everything else) is what legacy records call `unknown_params`. This is a
/// fixed union across dialects — not a per-provider registry.
const RECOGNIZED_ROOTS: &[&str] = &[
    "model",
    "messages",
    "system",
    "instructions",
    "max_tokens",
    "max_completion_tokens",
    "max_output_tokens",
    "temperature",
    "top_p",
    "top_k",
    "tools",
    "tool_choice",
    "thinking",
    "reasoning_effort",
    "reasoning",
    "stream",
    "stop_sequences",
    "metadata",
    "response_format",
    "prompt",
    "input",
    "user",
    "generationConfig",
    "request",
    "options",
    "contents",
    "systemInstruction",
];

/// Legacy `unknown_params` residue: top-level entries not claimed by the
/// static derivation lists. Values come from the body (residue retains
/// content; the carving retains structure).
pub fn derive_unknown_params(
    body: &serde_json::Value,
) -> std::collections::BTreeMap<String, serde_json::Value> {
    body.as_object()
        .map(|obj| {
            obj.iter()
                .filter(|(k, _)| !RECOGNIZED_ROOTS.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default()
}
