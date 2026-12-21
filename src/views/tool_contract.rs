//! Tool-contract view: what tools a harness offers a model, how the model calls
//! them, and what the harness sends back.
//!
//! Per capture channel it reports the routes used, and per generation exchange
//! the declared tools, the tool config, every response part in order, the
//! function calls, and the function responses found in the request history.
//! Calls are then paired to the responses that answer them in later requests.
//! Rows W1-W4, S1-S3, T1, and A5 of the agy tool-contract capture manifest.
//!
//! Bodies are read only from `http-raw` sidecars, checked against their digest.
//! The redacted request body is never used for tool fields, because redaction
//! rewrites values under any key containing `auth` or `token` (an `author`
//! argument, for example). The wire layout comes from the provider's
//! `tool_contract` section in `providers/*.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::models::{BodyRef, CaptureRecord};
use crate::provider_matcher::{ProviderRegistry, ToolContractConfig};

pub const VIEW_VERSION: &str = "tool-contract.v1";

#[derive(Debug, Serialize)]
pub struct ToolContractReport {
    pub view_version: &'static str,
    pub channels: Vec<ChannelView>,
}

#[derive(Debug, Serialize)]
pub struct ChannelView {
    pub channel: String,
    /// The pinned run manifest's harness facts, when the channel has one: argv,
    /// version, capture spec, and `harness_config` (A4, X4 inputs).
    pub run: Option<Value>,
    /// Every host and path the channel used, in first-seen order (W1).
    pub routes: Vec<Route>,
    /// Request streams in the channel (main agent, each subagent, helper
    /// calls), keyed by the provider's lane keys (W9).
    pub lanes: Vec<Lane>,
    /// Exchanges whose request or response has the provider's generation shape.
    pub exchanges: Vec<ExchangeView>,
    pub pairs: Vec<CallPair>,
    pub unpaired_calls: Vec<UnpairedCall>,
    /// Function responses in request history that no captured call explains.
    pub unmatched_responses: Vec<ResponseRef>,
}

#[derive(Debug, Serialize)]
pub struct Lane {
    pub lane: String,
    /// Envelope of the lane's first exchange.
    pub envelope: BTreeMap<String, Value>,
    /// Channel positions of the lane's exchanges.
    pub exchanges: Vec<usize>,
    /// Distinct toolset hashes in first-seen order.
    pub toolsets: Vec<String>,
    /// Distinct system instruction hashes in first-seen order.
    pub system_instructions: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Route {
    pub host: String,
    pub path: String,
    pub count: usize,
    pub first_exchange_index: usize,
}

#[derive(Debug, Serialize)]
pub struct ExchangeView {
    pub exchange_id: String,
    /// Position of the exchange in its channel.
    pub index: usize,
    pub path: String,
    pub status: u16,
    pub provider: String,
    /// Request fields named in the provider's `envelope_pointers`.
    pub envelope: BTreeMap<String, Value>,
    pub lane: String,
    pub system_instruction_sha256: Option<String>,
    pub request_source: Option<SidecarCite>,
    /// Whether the request entity was read and parsed; pairing relies on it.
    pub request_readable: bool,
    pub response_source: Option<SidecarCite>,
    pub declarations: Vec<Declaration>,
    /// Tool entries, or parts of entries, that are not function declarations.
    pub other_tools: Vec<OtherTool>,
    pub toolset_sha256: Option<String>,
    /// Difference from the previous toolset in the channel, when there is one.
    pub toolset_change: Option<ToolsetChange>,
    pub tool_config: Option<Value>,
    pub parts: Vec<ResponsePart>,
    pub calls: Vec<FunctionCall>,
    pub history_responses: Vec<HistoryResponse>,
    pub finish_reasons: Vec<FinishReason>,
    /// The last usage block in the response, verbatim.
    pub usage_metadata: Option<Value>,
    pub gaps: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct SidecarCite {
    pub facet: &'static str,
    pub sha256: String,
    pub len: usize,
    pub content_encoding: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Declaration {
    pub tool_index: usize,
    pub declaration_index: usize,
    pub name: Option<String>,
    /// Keys other than `name` and `description`, whatever the schema field is called.
    pub schema_fields: Vec<String>,
    pub declaration_sha256: String,
    pub declaration: Value,
}

#[derive(Debug, Serialize)]
pub struct OtherTool {
    pub tool_index: usize,
    pub keys: Vec<String>,
    pub sha256: String,
    pub value: Value,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeclarationRef {
    pub name: Option<String>,
    pub declaration_sha256: String,
}

#[derive(Debug, Serialize)]
pub struct ToolsetChange {
    pub previous_exchange_id: String,
    pub added: Vec<DeclarationRef>,
    pub removed: Vec<DeclarationRef>,
    pub other_tools_changed: bool,
    pub tool_config_changed: bool,
}

#[derive(Debug, Serialize)]
pub struct ResponsePart {
    pub event_index: usize,
    pub candidate_index: usize,
    pub part_index: usize,
    /// `text`, `thought`, `function_call`, `function_response`, or `other`.
    pub kind: &'static str,
    pub thought_signature: bool,
    pub part: Value,
}

#[derive(Debug, Serialize)]
pub struct FunctionCall {
    /// The call's `id` when present, else `<exchange_id>/e<event>/c<candidate>/p<part>`.
    pub call_key: String,
    pub event_index: usize,
    pub candidate_index: usize,
    pub part_index: usize,
    pub name: Option<String>,
    pub id: Option<String>,
    pub args: Option<Value>,
    pub thought_signature: bool,
    /// Keys of the call object beyond id, name, and args, such as streamed-argument markers.
    pub extra_keys: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct HistoryResponse {
    pub content_index: usize,
    pub part_index: usize,
    pub role: Option<String>,
    pub name: Option<String>,
    pub id: Option<String>,
    /// Size of the canonical JSON of the function response object.
    pub canonical_bytes: usize,
    pub sha256: String,
    /// Inline payloads attached to the response, decoded and digested (T5).
    pub media: Vec<Media>,
    pub function_response: Value,
}

#[derive(Debug, Serialize)]
pub struct Media {
    pub part_index: usize,
    pub mime_type: Option<String>,
    /// Decoded size and digest; null when the payload is not valid base64.
    pub bytes: Option<usize>,
    pub sha256: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct FinishReason {
    pub event_index: usize,
    pub candidate_index: usize,
    pub reason: Value,
}

#[derive(Debug, Serialize, Clone)]
pub struct ResponseRef {
    /// First request in the channel whose history carries this response.
    pub exchange_id: String,
    pub content_index: usize,
    pub part_index: usize,
    pub name: Option<String>,
    pub id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CallPair {
    pub call_key: String,
    pub call_exchange_id: String,
    pub response: ResponseRef,
    /// `id`, or `name-order` when either side has no id.
    pub matched_by: &'static str,
}

#[derive(Debug, Serialize)]
pub struct UnpairedCall {
    pub call_key: String,
    pub exchange_id: String,
    pub name: Option<String>,
    pub reason: &'static str,
}

/// Derive the view from capture records. `capture` is the capture file the
/// records came from; relative sidecar paths resolve against its directory.
pub fn derive(
    records: &[CaptureRecord],
    capture: &Path,
    registry: &ProviderRegistry,
) -> ToolContractReport {
    let mut channels: Vec<(String, Vec<&CaptureRecord>)> = Vec::new();
    for record in records {
        let name = if record.channel.is_empty() {
            "default"
        } else {
            record.channel.as_str()
        };
        match channels.iter_mut().find(|(channel, _)| channel == name) {
            Some((_, members)) => members.push(record),
            None => channels.push((name.to_string(), vec![record])),
        }
    }
    ToolContractReport {
        view_version: VIEW_VERSION,
        channels: channels
            .into_iter()
            .map(|(name, members)| derive_channel(name, &members, capture, registry))
            .collect(),
    }
}

fn derive_channel(
    channel: String,
    records: &[&CaptureRecord],
    capture: &Path,
    registry: &ProviderRegistry,
) -> ChannelView {
    let ws_journals = collect_ws_journals(records, capture);
    let mut routes: Vec<Route> = Vec::new();
    let mut exchanges = Vec::new();
    for (index, record) in records.iter().enumerate() {
        let raw_or_path = if !record.request.raw_path.is_empty() {
            record.request.raw_path.as_str()
        } else {
            crate::provider_matcher::normalize_match_path(&record.request.path)
        };
        let path = raw_or_path.split('?').next().unwrap_or_default();
        let host = record.request.target_host.as_str();
        match routes.iter_mut().find(|r| r.host == host && r.path == path) {
            Some(route) => route.count += 1,
            None => routes.push(Route {
                host: host.to_string(),
                path: path.to_string(),
                count: 1,
                first_exchange_index: index,
            }),
        }
        let provider = registry.detect_provider(
            &record.request.headers,
            Some(host),
            Some(raw_or_path),
            record.request.raw_body_json.as_ref(),
        );
        if let Some((provider, config)) =
            provider.and_then(|p| p.tool_contract.as_ref().map(|c| (p, c)))
        {
            if let Some(view) = derive_exchange(record, index, &provider.id, config, capture) {
                exchanges.push(view);
            }
        } else if let Some(view) = derive_fallback_exchange(
            record,
            index,
            provider.map(|p| p.id.as_str()),
            path,
            capture,
            &ws_journals,
        ) {
            exchanges.push(view);
        }
    }
    mark_toolset_changes(&mut exchanges);
    let lanes = summarize_lanes(&exchanges);
    let (pairs, unpaired_calls, unmatched_responses) = pair_calls(&exchanges);
    let run = records.iter().find_map(|r| r.provenance.as_ref()).map(|m| {
        serde_json::json!({
            "run_id": m.run_id,
            "harness_name": m.harness_name,
            "harness_version": m.harness_version,
            "executable_path": m.executable_path,
            "args": m.args,
            "cwd": m.cwd,
            "capture_spec": m.capture_spec,
            "harness_config": m.harness_config,
        })
    });
    ChannelView {
        channel,
        run,
        routes,
        lanes,
        exchanges,
        pairs,
        unpaired_calls,
        unmatched_responses,
    }
}

fn derive_exchange(
    record: &CaptureRecord,
    index: usize,
    provider: &str,
    config: &ToolContractConfig,
    capture: &Path,
) -> Option<ExchangeView> {
    let mut gaps = Vec::new();
    let request_encoding = header(record, "content-encoding");
    let (request, request_source) = load_entity(
        record.request.http_raw_body_ref.as_ref(),
        request_encoding.as_deref(),
        capture,
        "request",
        &mut gaps,
    );
    let request_json = request.and_then(|bytes| match serde_json::from_slice::<Value>(&bytes) {
        Ok(value) => Some(value),
        Err(_) => {
            gaps.push("request entity is not JSON".to_string());
            None
        }
    });
    let (response, response_source) = load_entity(
        record.response.http_raw_body_ref.as_ref(),
        record.response.content_encoding.as_deref(),
        capture,
        "response",
        &mut gaps,
    );
    let events = response
        .map(|bytes| response_events(&bytes, &mut gaps))
        .unwrap_or_default();
    let request_readable = request_json.is_some();
    let envelope: BTreeMap<String, Value> = request_json
        .as_ref()
        .map(|body| {
            config
                .envelope_pointers
                .iter()
                .filter_map(|(name, pointer)| {
                    body.pointer(pointer).map(|v| (name.clone(), v.clone()))
                })
                .collect()
        })
        .unwrap_or_default();
    let lane = if config.lane_keys.is_empty() {
        "default".to_string()
    } else {
        config
            .lane_keys
            .iter()
            .map(|key| match envelope.get(key) {
                Some(Value::String(text)) => text.clone(),
                Some(other) => other.to_string(),
                None => "-".to_string(),
            })
            .collect::<Vec<_>>()
            .join("/")
    };
    let system_instruction_sha256 = request_json
        .as_ref()
        .and_then(|body| body.pointer(&config.system_instruction_pointer))
        .map(canonical_sha256);

    // Relevance is structural, so the redacted body may decide it when the raw
    // entity is missing: redaction rewrites values, not keys.
    let shape_source = request_json
        .as_ref()
        .or(record.request.raw_body_json.as_ref());
    let generation_request = shape_source.is_some_and(|body| {
        body.pointer(&config.contents_pointer).is_some()
            || body.pointer(&config.tools_pointer).is_some()
    });
    let generation_response = events.iter().any(|e| candidates(e, config).is_some());
    if !generation_request && !generation_response {
        return None;
    }

    let mut view = ExchangeView {
        exchange_id: record.exchange_id.clone(),
        index,
        path: record.request.path.clone(),
        status: record.response.status,
        provider: provider.to_string(),
        envelope,
        lane,
        system_instruction_sha256,
        request_source,
        request_readable,
        response_source,
        declarations: Vec::new(),
        other_tools: Vec::new(),
        toolset_sha256: None,
        toolset_change: None,
        tool_config: None,
        parts: Vec::new(),
        calls: Vec::new(),
        history_responses: Vec::new(),
        finish_reasons: Vec::new(),
        usage_metadata: None,
        gaps,
    };
    if let Some(body) = &request_json {
        read_request(body, config, &mut view);
    }
    for (event_index, event) in events.iter().enumerate() {
        read_event(event, event_index, config, &mut view);
    }
    Some(view)
}

fn header(record: &CaptureRecord, name: &str) -> Option<String> {
    record
        .request
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

/// Read and decode one `http-raw` entity. Missing, mismatched, and undecodable
/// entities become gaps; nothing falls back to a redacted view.
fn load_entity(
    reference: Option<&BodyRef>,
    content_encoding: Option<&str>,
    capture: &Path,
    side: &str,
    gaps: &mut Vec<String>,
) -> (Option<Vec<u8>>, Option<SidecarCite>) {
    let Some(reference) = reference else {
        gaps.push(format!(
            "no http-raw {side} sidecar; tool fields are not read from redacted views"
        ));
        return (None, None);
    };
    let bytes = match crate::contract_export::read_body(Some(reference), capture) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            gaps.push(format!(
                "http-raw {side} sidecar {} is missing",
                reference.path
            ));
            return (None, None);
        }
        Err(err) => {
            gaps.push(format!("http-raw {side} sidecar rejected: {err}"));
            return (None, None);
        }
    };
    let cite = SidecarCite {
        facet: "http-raw",
        sha256: reference.digest.sha256.clone(),
        len: bytes.len(),
        content_encoding: content_encoding.map(str::to_string),
    };
    let (decoded, decoded_as, _) =
        crate::pipeline::decode_content_encoded_entity(content_encoding, &bytes);
    if decoded_as.is_none() {
        gaps.push(format!(
            "http-raw {side} entity could not be decoded from {}",
            content_encoding.unwrap_or("identity")
        ));
        return (None, Some(cite));
    }
    (Some(decoded), Some(cite))
}

/// Response events: SSE `data:` payloads that parse as JSON, else the whole
/// body as one JSON object or as a JSON array of event objects. Data that is
/// not JSON (a terminator, a truncated event) becomes a gap, never a silent drop.
fn response_events(bytes: &[u8], gaps: &mut Vec<String>) -> Vec<Value> {
    let blocks = crate::carver::parse_sse_events(bytes);
    if blocks.iter().any(|b| b.has_data) {
        let mut events = Vec::new();
        for (index, block) in blocks.iter().filter(|b| b.has_data).enumerate() {
            if block.data.trim() == "[DONE]" {
                continue;
            }
            match serde_json::from_str(&block.data) {
                Ok(event) => events.push(event),
                Err(_) => gaps.push(format!(
                    "SSE data event {index} is not JSON (framing complete: {}): {:?}",
                    block.framing_complete,
                    block.data.chars().take(80).collect::<String>()
                )),
            }
        }
        return events;
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Array(items)) => items,
        Ok(value) => vec![value],
        Err(_) if bytes.is_empty() => Vec::new(),
        Err(_) => {
            gaps.push(format!(
                "response entity ({} bytes) has no SSE data and is not JSON",
                bytes.len()
            ));
            Vec::new()
        }
    }
}

fn candidates<'a>(event: &'a Value, config: &ToolContractConfig) -> Option<&'a Vec<Value>> {
    config
        .candidates_pointers
        .iter()
        .find_map(|p| event.pointer(p).and_then(Value::as_array))
}

fn read_request(body: &Value, config: &ToolContractConfig, view: &mut ExchangeView) {
    if let Some(tools) = body
        .pointer(&config.tools_pointer)
        .and_then(Value::as_array)
    {
        for (tool_index, entry) in tools.iter().enumerate() {
            let Some(object) = entry.as_object() else {
                view.other_tools.push(other_tool(tool_index, entry.clone()));
                continue;
            };
            if let Some(declarations) = object
                .get(&config.function_declarations_key)
                .and_then(Value::as_array)
            {
                for (declaration_index, declaration) in declarations.iter().enumerate() {
                    view.declarations.push(Declaration {
                        tool_index,
                        declaration_index,
                        name: str_at(declaration, &config.call_name_key),
                        schema_fields: declaration
                            .as_object()
                            .map(|o| {
                                o.keys()
                                    .filter(|k| k.as_str() != "name" && k.as_str() != "description")
                                    .cloned()
                                    .collect()
                            })
                            .unwrap_or_default(),
                        declaration_sha256: canonical_sha256(declaration),
                        declaration: declaration.clone(),
                    });
                }
            }
            let rest: serde_json::Map<String, Value> = object
                .iter()
                .filter(|(k, _)| **k != config.function_declarations_key)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if !rest.is_empty() {
                view.other_tools
                    .push(other_tool(tool_index, Value::Object(rest)));
            }
        }
    }
    view.tool_config = body.pointer(&config.tool_config_pointer).cloned();
    // A tool config alone (for example function calling turned off) is a toolset.
    // Requests with neither, such as agy's checkpoint call, have none, so they
    // do not register as toolset changes between agent turns.
    if body.pointer(&config.tools_pointer).is_some() || view.tool_config.is_some() {
        view.toolset_sha256 = Some(toolset_sha256(view, body, config));
    }

    let Some(contents) = body
        .pointer(&config.contents_pointer)
        .and_then(Value::as_array)
    else {
        return;
    };
    for (content_index, item) in contents.iter().enumerate() {
        let role = str_at(item, &config.content_role_key);
        let Some(parts) = item
            .get(&config.content_parts_key)
            .and_then(Value::as_array)
        else {
            continue;
        };
        for (part_index, part) in parts.iter().enumerate() {
            let Some(response) = part.get(&config.function_response_key) else {
                continue;
            };
            let canonical = canonical_bytes(response);
            let media = response
                .get(&config.response_parts_key)
                .and_then(Value::as_array)
                .map(|parts| inline_media(parts, config))
                .unwrap_or_default();
            view.history_responses.push(HistoryResponse {
                content_index,
                part_index,
                role: role.clone(),
                name: str_at(response, &config.call_name_key),
                id: str_at(response, &config.call_id_key),
                canonical_bytes: canonical.len(),
                sha256: hex_sha256(&canonical),
                media,
                function_response: response.clone(),
            });
        }
    }
}

fn inline_media(parts: &[Value], config: &ToolContractConfig) -> Vec<Media> {
    use base64::Engine;
    parts
        .iter()
        .enumerate()
        .filter_map(|(part_index, part)| {
            let inline = part.get(&config.inline_data_key)?;
            let decoded = inline
                .get(&config.data_key)
                .and_then(Value::as_str)
                .and_then(|data| base64::engine::general_purpose::STANDARD.decode(data).ok());
            Some(Media {
                part_index,
                mime_type: str_at(inline, &config.mime_type_key),
                bytes: decoded.as_ref().map(Vec::len),
                sha256: decoded.as_deref().map(hex_sha256),
            })
        })
        .collect()
}

fn other_tool(tool_index: usize, value: Value) -> OtherTool {
    OtherTool {
        tool_index,
        keys: value
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default(),
        sha256: canonical_sha256(&value),
        value,
    }
}

/// Hash of the sorted declaration hashes, the sorted non-function tool hashes,
/// and the tool config.
fn toolset_sha256(view: &ExchangeView, body: &Value, config: &ToolContractConfig) -> String {
    let declarations: BTreeSet<&str> = view
        .declarations
        .iter()
        .map(|d| d.declaration_sha256.as_str())
        .collect();
    let others: BTreeSet<&str> = view.other_tools.iter().map(|o| o.sha256.as_str()).collect();
    canonical_sha256(&serde_json::json!({
        "declarations": declarations,
        "other_tools": others,
        "tool_config": body.pointer(&config.tool_config_pointer),
    }))
}

fn read_event(
    event: &Value,
    event_index: usize,
    config: &ToolContractConfig,
    view: &mut ExchangeView,
) {
    if let Some(usage) = config.usage_pointers.iter().find_map(|p| event.pointer(p)) {
        view.usage_metadata = Some(usage.clone());
    }
    let Some(candidates) = candidates(event, config) else {
        return;
    };
    for (candidate_index, candidate) in candidates.iter().enumerate() {
        if let Some(reason) = candidate.get(&config.finish_reason_key) {
            view.finish_reasons.push(FinishReason {
                event_index,
                candidate_index,
                reason: reason.clone(),
            });
        }
        let Some(parts) = candidate
            .pointer(&config.candidate_parts_pointer)
            .and_then(Value::as_array)
        else {
            continue;
        };
        for (part_index, part) in parts.iter().enumerate() {
            let thought_signature = part.get(&config.thought_signature_key).is_some();
            let kind = if let Some(call) = part.get(&config.function_call_key) {
                let id = str_at(call, &config.call_id_key);
                view.calls.push(FunctionCall {
                    call_key: id.clone().unwrap_or_else(|| {
                        format!(
                            "{}/e{event_index}/c{candidate_index}/p{part_index}",
                            view.exchange_id
                        )
                    }),
                    event_index,
                    candidate_index,
                    part_index,
                    name: str_at(call, &config.call_name_key),
                    id,
                    args: call.get(&config.call_args_key).cloned(),
                    thought_signature,
                    extra_keys: call
                        .as_object()
                        .map(|o| {
                            o.keys()
                                .filter(|k| {
                                    **k != config.call_id_key
                                        && **k != config.call_name_key
                                        && **k != config.call_args_key
                                })
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default(),
                });
                "function_call"
            } else if part.get(&config.function_response_key).is_some() {
                "function_response"
            } else if part.get(&config.text_key).is_some() {
                if part.get(&config.thought_flag_key) == Some(&Value::Bool(true)) {
                    "thought"
                } else {
                    "text"
                }
            } else {
                "other"
            };
            view.parts.push(ResponsePart {
                event_index,
                candidate_index,
                part_index,
                kind,
                thought_signature,
                part: part.clone(),
            });
        }
    }
}

/// Compare each exchange's toolset with the previous one in the same lane, so
/// a subagent's smaller toolset is a lane of its own, not a change of the
/// main agent's.
fn mark_toolset_changes(exchanges: &mut [ExchangeView]) {
    let mut previous: BTreeMap<String, usize> = BTreeMap::new();
    for i in 0..exchanges.len() {
        let Some(current_hash) = exchanges[i].toolset_sha256.clone() else {
            continue;
        };
        if let Some(&p) = previous.get(&exchanges[i].lane) {
            if exchanges[p].toolset_sha256.as_deref() != Some(current_hash.as_str()) {
                let refs = |view: &ExchangeView| -> BTreeSet<DeclarationRef> {
                    view.declarations
                        .iter()
                        .map(|d| DeclarationRef {
                            name: d.name.clone(),
                            declaration_sha256: d.declaration_sha256.clone(),
                        })
                        .collect()
                };
                let others = |view: &ExchangeView| -> BTreeSet<String> {
                    view.other_tools.iter().map(|o| o.sha256.clone()).collect()
                };
                let (before, after) = (refs(&exchanges[p]), refs(&exchanges[i]));
                let change = ToolsetChange {
                    previous_exchange_id: exchanges[p].exchange_id.clone(),
                    added: after.difference(&before).cloned().collect(),
                    removed: before.difference(&after).cloned().collect(),
                    other_tools_changed: others(&exchanges[p]) != others(&exchanges[i]),
                    tool_config_changed: exchanges[p].tool_config != exchanges[i].tool_config,
                };
                exchanges[i].toolset_change = Some(change);
            }
        }
        previous.insert(exchanges[i].lane.clone(), i);
    }
}

fn summarize_lanes(exchanges: &[ExchangeView]) -> Vec<Lane> {
    let mut lanes: Vec<Lane> = Vec::new();
    for exchange in exchanges {
        let lane = match lanes.iter_mut().position(|l| l.lane == exchange.lane) {
            Some(position) => &mut lanes[position],
            None => {
                lanes.push(Lane {
                    lane: exchange.lane.clone(),
                    envelope: exchange.envelope.clone(),
                    exchanges: Vec::new(),
                    toolsets: Vec::new(),
                    system_instructions: Vec::new(),
                });
                lanes.last_mut().expect("just pushed")
            }
        };
        lane.exchanges.push(exchange.index);
        for (hash, list) in [
            (&exchange.toolset_sha256, &mut lane.toolsets),
            (
                &exchange.system_instruction_sha256,
                &mut lane.system_instructions,
            ),
        ] {
            if let Some(hash) = hash {
                if !list.contains(hash) {
                    list.push(hash.clone());
                }
            }
        }
    }
    lanes
}

/// Pair each call with the function response that answers it in a later
/// request: by id first, then by name in order when either side has no id.
/// History repeats in every request, so a response counts once, at its first
/// appearance in the channel.
fn pair_calls(exchanges: &[ExchangeView]) -> (Vec<CallPair>, Vec<UnpairedCall>, Vec<ResponseRef>) {
    let mut responses: Vec<(usize, ResponseRef, String)> = Vec::new();
    for (position, exchange) in exchanges.iter().enumerate() {
        for r in &exchange.history_responses {
            let seen = responses.iter().any(|(_, known, sha)| {
                known.content_index == r.content_index
                    && known.part_index == r.part_index
                    && *sha == r.sha256
            });
            if !seen {
                responses.push((
                    position,
                    ResponseRef {
                        exchange_id: exchange.exchange_id.clone(),
                        content_index: r.content_index,
                        part_index: r.part_index,
                        name: r.name.clone(),
                        id: r.id.clone(),
                    },
                    r.sha256.clone(),
                ));
            }
        }
    }
    let calls: Vec<(usize, &ExchangeView, &FunctionCall)> = exchanges
        .iter()
        .enumerate()
        .flat_map(|(position, exchange)| {
            exchange.calls.iter().map(move |c| (position, exchange, c))
        })
        .collect();

    let mut used = vec![false; responses.len()];
    let mut matched: Vec<Option<(usize, &'static str)>> = vec![None; calls.len()];
    for (ci, (position, _, call)) in calls.iter().enumerate() {
        let Some(id) = &call.id else { continue };
        if let Some(ri) = (0..responses.len()).find(|&ri| {
            !used[ri] && responses[ri].0 > *position && responses[ri].1.id.as_ref() == Some(id)
        }) {
            used[ri] = true;
            matched[ci] = Some((ri, "id"));
        }
    }
    for (ci, (position, _, call)) in calls.iter().enumerate() {
        if matched[ci].is_some() {
            continue;
        }
        if let Some(ri) = (0..responses.len()).find(|&ri| {
            let r = &responses[ri].1;
            !used[ri]
                && responses[ri].0 > *position
                && r.name.is_some()
                && r.name == call.name
                && (r.id.is_none() || call.id.is_none())
        }) {
            used[ri] = true;
            matched[ci] = Some((ri, "name-order"));
        }
    }

    let mut pairs = Vec::new();
    let mut unpaired = Vec::new();
    for (ci, (position, exchange, call)) in calls.iter().enumerate() {
        match matched[ci] {
            Some((ri, matched_by)) => pairs.push(CallPair {
                call_key: call.call_key.clone(),
                call_exchange_id: exchange.exchange_id.clone(),
                response: responses[ri].1.clone(),
                matched_by,
            }),
            None => unpaired.push(UnpairedCall {
                call_key: call.call_key.clone(),
                exchange_id: exchange.exchange_id.clone(),
                name: call.name.clone(),
                reason: {
                    let later = &exchanges[position + 1..];
                    if later.iter().any(|e| e.request_readable) {
                        "no matching function response in later requests"
                    } else if !later.is_empty() {
                        "later requests exist but could not be read (see their gaps)"
                    } else {
                        "no later generation request in the channel (turn ended or capture stopped)"
                    }
                },
            }),
        }
    }
    let unmatched = responses
        .into_iter()
        .zip(used)
        .filter(|(_, used)| !used)
        .map(|((_, r, _), _)| r)
        .collect();
    (pairs, unpaired, unmatched)
}

fn str_at(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_string)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FallbackDialect {
    AnthropicMessages,
    OpenAiChat,
    OpenAiResponses,
}

fn collect_ws_journals(records: &[&CaptureRecord], capture: &Path) -> BTreeMap<String, PathBuf> {
    let mut map = BTreeMap::new();
    let base = capture.parent().unwrap_or_else(|| Path::new("."));
    for rec in records {
        if let Some(jp) = rec.ws.as_ref().and_then(|w| w.journal_path.as_deref()) {
            let p = Path::new(jp);
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                base.join(p)
            };
            map.insert(rec.exchange_id.clone(), resolved);
        }
    }
    map
}

fn resolve_ws_journal_path(
    session_id: &str,
    capture: &Path,
    known: &BTreeMap<String, PathBuf>,
) -> Option<PathBuf> {
    if let Some(p) = known.get(session_id) {
        if p.is_file() {
            return Some(p.clone());
        }
    }
    let fname = format!("{session_id}.ws.jsonl");
    let mut dir = capture.parent();
    for _ in 0..4 {
        let Some(d) = dir else { break };
        let candidate = d.join("sidecars").join(&fname);
        if candidate.is_file() {
            return Some(candidate);
        }
        let direct = d.join(&fname);
        if direct.is_file() {
            return Some(direct);
        }
        dir = d.parent();
    }
    None
}

fn load_ws_turn_entities(
    record: &CaptureRecord,
    capture: &Path,
    ws_journals: &BTreeMap<String, PathBuf>,
    gaps: &mut Vec<String>,
) -> (
    Option<Value>,
    Option<SidecarCite>,
    Vec<Value>,
    Option<SidecarCite>,
) {
    let Some(ws) = record.ws.as_ref() else {
        gaps.push("no ws linkage on WebSocket turn".to_string());
        return (None, None, Vec::new(), None);
    };
    let Some(session_id) = ws.session_id.as_deref() else {
        gaps.push("no ws session_id on WebSocket turn".to_string());
        return (None, None, Vec::new(), None);
    };
    let Some(journal_path) = resolve_ws_journal_path(session_id, capture, ws_journals) else {
        gaps.push(format!(
            "no ws-raw journal for session {session_id}; tool fields are not read from redacted views"
        ));
        return (None, None, Vec::new(), None);
    };
    let Ok(journal_text) = std::fs::read_to_string(&journal_path) else {
        gaps.push(format!(
            "ws-raw journal {} could not be read",
            journal_path.display()
        ));
        return (None, None, Vec::new(), None);
    };

    let client_seq = ws
        .message_range
        .and_then(|[start, _]| (!ws.server_sequences.contains(&start)).then_some(start));
    let mut req_json = None;
    let mut req_cite = None;
    let mut events = Vec::new();
    let mut resp_cite = None;

    for line in journal_text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if entry.get("schema_version").and_then(Value::as_str) != Some("snoop.ws-message.v1") {
            continue;
        }
        let Some(seq) = entry.get("sequence").and_then(Value::as_u64) else {
            continue;
        };
        let direction = entry.get("direction").and_then(Value::as_str).unwrap_or("");
        let is_client = direction == "client" && client_seq == Some(seq);
        let is_server = direction == "server" && ws.server_sequences.contains(&seq);
        if !is_client && !is_server {
            continue;
        }
        let Some(payload_val) = entry.get("payload") else {
            continue;
        };
        let Ok(body_ref) = serde_json::from_value::<BodyRef>(payload_val.clone()) else {
            continue;
        };
        match crate::contract_export::read_body(Some(&body_ref), &journal_path) {
            Ok(Some(bytes)) => {
                let cite = SidecarCite {
                    facet: "ws-raw",
                    sha256: body_ref.digest.sha256.clone(),
                    len: bytes.len(),
                    content_encoding: None,
                };
                if is_client {
                    match serde_json::from_slice::<Value>(&bytes) {
                        Ok(val) => req_json = Some(val),
                        Err(_) => gaps.push("ws-raw client payload is not JSON".to_string()),
                    }
                    req_cite = Some(cite);
                } else {
                    match serde_json::from_slice::<Value>(&bytes) {
                        Ok(val) => events.push(val),
                        Err(_) => {
                            gaps.push(format!("ws-raw server message {seq} is not JSON"));
                        }
                    }
                    if resp_cite.is_none() {
                        resp_cite = Some(cite);
                    }
                }
            }
            Ok(None) => gaps.push(format!("ws-raw sidecar {} is missing", body_ref.path)),
            Err(err) => gaps.push(format!("ws-raw sidecar rejected: {err}")),
        }
    }

    (req_json, req_cite, events, resp_cite)
}

fn detect_fallback_dialect(
    provider_id: Option<&str>,
    path: &str,
    shape_source: Option<&Value>,
    events: &[Value],
) -> Option<FallbackDialect> {
    let lower_path = path.to_ascii_lowercase();
    if lower_path.contains("/count_tokens")
        || lower_path.contains("/client_configs")
        || lower_path.ends_with("/models")
    {
        return None;
    }

    let has_key = |k: &str| shape_source.is_some_and(|b| b.get(k).is_some());
    let req_type = shape_source
        .and_then(|b| b.get("type"))
        .and_then(Value::as_str);

    if lower_path.contains("/responses")
        || req_type == Some("response.create")
        || has_key("input")
        || events.iter().any(|e| {
            e.get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with("response."))
                || e.get("object").and_then(Value::as_str) == Some("response")
        })
    {
        let relevant = has_key("input")
            || has_key("tools")
            || events
                .iter()
                .any(|e| e.get("response").is_some() || e.get("output").is_some());
        return relevant.then_some(FallbackDialect::OpenAiResponses);
    }

    if provider_id == Some("anthropic")
        || lower_path.starts_with("/v1/messages")
        || events.iter().any(|e| {
            matches!(
                e.get("type").and_then(Value::as_str),
                Some("message_start" | "content_block_start" | "message")
            )
        })
    {
        let relevant = has_key("messages")
            || has_key("tools")
            || events.iter().any(|e| {
                e.get("content").is_some()
                    || matches!(
                        e.get("type").and_then(Value::as_str),
                        Some("message_start" | "content_block_start")
                    )
            });
        return relevant.then_some(FallbackDialect::AnthropicMessages);
    }

    if lower_path.contains("/chat/completions")
        || (has_key("messages")
            && (events.iter().any(|e| e.get("choices").is_some()) || provider_id.is_some()))
    {
        let relevant = has_key("messages")
            || has_key("tools")
            || events.iter().any(|e| e.get("choices").is_some());
        return relevant.then_some(FallbackDialect::OpenAiChat);
    }

    None
}

fn derive_fallback_exchange(
    record: &CaptureRecord,
    index: usize,
    provider_id: Option<&str>,
    normalized_path: &str,
    capture: &Path,
    ws_journals: &BTreeMap<String, PathBuf>,
) -> Option<ExchangeView> {
    let is_ws_turn = record.request.method.eq_ignore_ascii_case("WS")
        || record
            .ws
            .as_ref()
            .is_some_and(|w| w.message_range.is_some() || !w.server_sequences.is_empty());
    // Skip 101 WebSocket handshake upgrade requests (no turn body).
    if !is_ws_turn && record.response.status == 101 {
        return None;
    }

    let mut gaps = Vec::new();
    let (request_json, request_source, events, response_source) = if is_ws_turn {
        load_ws_turn_entities(record, capture, ws_journals, &mut gaps)
    } else {
        let request_encoding = header(record, "content-encoding");
        let (req_bytes, req_cite) = load_entity(
            record.request.http_raw_body_ref.as_ref(),
            request_encoding.as_deref(),
            capture,
            "request",
            &mut gaps,
        );
        let req_val = req_bytes.and_then(|bytes| match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) => Some(v),
            Err(_) => {
                gaps.push("request entity is not JSON".to_string());
                None
            }
        });
        let (resp_bytes, resp_cite) = load_entity(
            record.response.http_raw_body_ref.as_ref(),
            record.response.content_encoding.as_deref(),
            capture,
            "response",
            &mut gaps,
        );
        let evs = resp_bytes
            .map(|bytes| response_events(&bytes, &mut gaps))
            .unwrap_or_default();
        (req_val, req_cite, evs, resp_cite)
    };

    let shape_source = request_json
        .as_ref()
        .or(record.request.raw_body_json.as_ref());
    let dialect = detect_fallback_dialect(provider_id, normalized_path, shape_source, &events)?;

    let request_readable = request_json.is_some();
    let mut envelope = BTreeMap::new();
    if let Some(model) = request_json
        .as_ref()
        .and_then(|b| b.get("model"))
        .or_else(|| {
            record
                .request
                .raw_body_json
                .as_ref()
                .and_then(|b| b.get("model"))
        })
    {
        envelope.insert("model".to_string(), model.clone());
    }
    let lane = envelope
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();

    let system_instruction_sha256 = request_json
        .as_ref()
        .and_then(|body| fallback_system_hash(body, dialect));

    let provider_label = provider_id.unwrap_or(match dialect {
        FallbackDialect::AnthropicMessages => "anthropic",
        FallbackDialect::OpenAiChat => "openai",
        FallbackDialect::OpenAiResponses => "openai-responses",
    });

    let mut view = ExchangeView {
        exchange_id: record.exchange_id.clone(),
        index,
        path: record.request.path.clone(),
        status: record.response.status,
        provider: provider_label.to_string(),
        envelope,
        lane,
        system_instruction_sha256,
        request_source,
        request_readable,
        response_source,
        declarations: Vec::new(),
        other_tools: Vec::new(),
        toolset_sha256: None,
        toolset_change: None,
        tool_config: None,
        parts: Vec::new(),
        calls: Vec::new(),
        history_responses: Vec::new(),
        finish_reasons: Vec::new(),
        usage_metadata: None,
        gaps,
    };

    if let Some(body) = &request_json {
        match dialect {
            FallbackDialect::AnthropicMessages => read_anthropic_request(body, &mut view),
            FallbackDialect::OpenAiChat => read_openai_chat_request(body, &mut view),
            FallbackDialect::OpenAiResponses => read_responses_request(body, &mut view),
        }
    }
    match dialect {
        FallbackDialect::AnthropicMessages => read_anthropic_events(&events, &mut view),
        FallbackDialect::OpenAiChat => read_openai_chat_events(&events, &mut view),
        FallbackDialect::OpenAiResponses => read_responses_events(&events, &mut view),
    }

    Some(view)
}

fn fallback_system_hash(body: &Value, dialect: FallbackDialect) -> Option<String> {
    match dialect {
        FallbackDialect::AnthropicMessages => body.get("system").map(canonical_sha256),
        FallbackDialect::OpenAiChat => {
            let sys_msgs: Vec<&Value> = body
                .get("messages")
                .and_then(Value::as_array)?
                .iter()
                .filter(|m| {
                    matches!(
                        m.get("role").and_then(Value::as_str),
                        Some("system" | "developer")
                    )
                })
                .collect();
            (!sys_msgs.is_empty()).then(|| canonical_sha256(&json!(sys_msgs)))
        }
        FallbackDialect::OpenAiResponses => {
            let inst = body.get("instructions").filter(|v| !v.is_null());
            let dev_msgs: Vec<&Value> = body
                .get("input")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter(|m| {
                            m.get("type").and_then(Value::as_str) != Some("additional_tools")
                                && matches!(
                                    m.get("role").and_then(Value::as_str),
                                    Some("system" | "developer")
                                )
                        })
                        .collect()
                })
                .unwrap_or_default();
            if inst.is_some() || !dev_msgs.is_empty() {
                Some(canonical_sha256(&json!({
                    "instructions": inst,
                    "developer": dev_msgs,
                })))
            } else {
                None
            }
        }
    }
}

fn fallback_toolset_sha256(view: &ExchangeView) -> String {
    let declarations: BTreeSet<&str> = view
        .declarations
        .iter()
        .map(|d| d.declaration_sha256.as_str())
        .collect();
    let others: BTreeSet<&str> = view.other_tools.iter().map(|o| o.sha256.as_str()).collect();
    canonical_sha256(&json!({
        "declarations": declarations,
        "other_tools": others,
        "tool_config": view.tool_config,
    }))
}

fn parse_json_or_string(raw: &str) -> Value {
    serde_json::from_str::<Value>(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
}

fn read_anthropic_request(body: &Value, view: &mut ExchangeView) {
    let mut saw_tools = false;
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        saw_tools = true;
        for (tool_index, entry) in tools.iter().enumerate() {
            let Some(obj) = entry.as_object() else {
                view.other_tools.push(other_tool(tool_index, entry.clone()));
                continue;
            };
            let is_decl = obj.contains_key("input_schema")
                || (obj.contains_key("name")
                    && obj
                        .get("type")
                        .and_then(Value::as_str)
                        .is_none_or(|t| t == "custom"));
            if is_decl {
                view.declarations.push(Declaration {
                    tool_index,
                    declaration_index: 0,
                    name: str_at(entry, "name"),
                    schema_fields: obj
                        .keys()
                        .filter(|k| !matches!(k.as_str(), "name" | "description" | "type"))
                        .cloned()
                        .collect(),
                    declaration_sha256: canonical_sha256(entry),
                    declaration: entry.clone(),
                });
            } else {
                view.other_tools.push(other_tool(tool_index, entry.clone()));
            }
        }
    }
    view.tool_config = body.get("tool_choice").cloned();
    if saw_tools || view.tool_config.is_some() {
        view.toolset_sha256 = Some(fallback_toolset_sha256(view));
    }

    let Some(messages) = body.get("messages").and_then(Value::as_array) else {
        return;
    };
    for (content_index, msg) in messages.iter().enumerate() {
        let role = str_at(msg, "role");
        let Some(parts) = msg.get("content").and_then(Value::as_array) else {
            continue;
        };
        for (part_index, part) in parts.iter().enumerate() {
            if part.get("type").and_then(Value::as_str) != Some("tool_result") {
                continue;
            }
            let canonical = canonical_bytes(part);
            view.history_responses.push(HistoryResponse {
                content_index,
                part_index,
                role: role.clone(),
                name: str_at(part, "name"),
                id: str_at(part, "tool_use_id"),
                canonical_bytes: canonical.len(),
                sha256: hex_sha256(&canonical),
                media: Vec::new(),
                function_response: part.clone(),
            });
        }
    }
}

fn read_anthropic_events(events: &[Value], view: &mut ExchangeView) {
    if events.len() == 1 && events[0].get("content").and_then(Value::as_array).is_some() {
        let doc = &events[0];
        if let Some(usage) = doc.get("usage") {
            view.usage_metadata = Some(usage.clone());
        }
        if let Some(reason) = doc.get("stop_reason").filter(|v| !v.is_null()) {
            view.finish_reasons.push(FinishReason {
                event_index: 0,
                candidate_index: 0,
                reason: reason.clone(),
            });
        }
        if let Some(blocks) = doc.get("content").and_then(Value::as_array) {
            for (part_index, block) in blocks.iter().enumerate() {
                push_anthropic_block(block, 0, part_index, view);
            }
        }
        return;
    }

    struct StreamBlock {
        event_index: usize,
        kind: String,
        id: Option<String>,
        name: Option<String>,
        initial_input: Option<Value>,
        text_buf: String,
        json_buf: String,
        signature: Option<String>,
        raw_start: Value,
    }

    let mut blocks: BTreeMap<usize, StreamBlock> = BTreeMap::new();
    for (event_index, ev) in events.iter().enumerate() {
        match ev.get("type").and_then(Value::as_str) {
            Some("message_start") => {
                if let Some(u) = ev.pointer("/message/usage") {
                    view.usage_metadata = Some(u.clone());
                }
            }
            Some("content_block_start") => {
                let idx = ev
                    .get("index")
                    .and_then(Value::as_u64)
                    .unwrap_or(blocks.len() as u64) as usize;
                let cb = ev.get("content_block").cloned().unwrap_or(Value::Null);
                let btype = cb
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("other")
                    .to_string();
                let init_text = cb
                    .get("text")
                    .or_else(|| cb.get("thinking"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                blocks.insert(
                    idx,
                    StreamBlock {
                        event_index,
                        kind: btype,
                        id: str_at(&cb, "id"),
                        name: str_at(&cb, "name"),
                        initial_input: cb.get("input").cloned(),
                        text_buf: init_text,
                        json_buf: String::new(),
                        signature: str_at(&cb, "signature"),
                        raw_start: cb,
                    },
                );
            }
            Some("content_block_delta") => {
                let idx = ev.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                if let (Some(b), Some(delta)) = (blocks.get_mut(&idx), ev.get("delta")) {
                    match delta.get("type").and_then(Value::as_str) {
                        Some("text_delta") => {
                            if let Some(t) = delta.get("text").and_then(Value::as_str) {
                                b.text_buf.push_str(t);
                            }
                        }
                        Some("thinking_delta") => {
                            if let Some(t) = delta.get("thinking").and_then(Value::as_str) {
                                b.text_buf.push_str(t);
                            }
                        }
                        Some("input_json_delta") => {
                            if let Some(p) = delta.get("partial_json").and_then(Value::as_str) {
                                b.json_buf.push_str(p);
                            }
                        }
                        Some("signature_delta") => {
                            if let Some(s) = delta.get("signature").and_then(Value::as_str) {
                                b.signature.get_or_insert_with(String::new).push_str(s);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some("message_delta") => {
                if let Some(reason) = ev.pointer("/delta/stop_reason").filter(|v| !v.is_null()) {
                    view.finish_reasons.push(FinishReason {
                        event_index,
                        candidate_index: 0,
                        reason: reason.clone(),
                    });
                }
                if let Some(u) = ev.get("usage") {
                    view.usage_metadata = Some(u.clone());
                }
            }
            _ => {}
        }
    }

    for (part_index, b) in blocks.into_values().enumerate() {
        let mut assembled = b.raw_start;
        match b.kind.as_str() {
            "thinking" | "redacted_thinking" => {
                if let Some(obj) = assembled.as_object_mut() {
                    if !b.text_buf.is_empty() {
                        obj.insert("thinking".to_string(), Value::String(b.text_buf));
                    }
                    if let Some(sig) = b.signature {
                        obj.insert("signature".to_string(), Value::String(sig));
                    }
                }
            }
            "text" => {
                if let Some(obj) = assembled.as_object_mut() {
                    obj.insert("text".to_string(), Value::String(b.text_buf));
                }
            }
            "tool_use" => {
                let args = if !b.json_buf.is_empty() {
                    Some(parse_json_or_string(&b.json_buf))
                } else {
                    b.initial_input
                };
                if let (Some(obj), Some(a)) = (assembled.as_object_mut(), args) {
                    obj.insert("input".to_string(), a);
                }
                if b.id.is_some() {
                    if let Some(obj) = assembled.as_object_mut() {
                        if let Some(id) = b.id {
                            obj.insert("id".to_string(), Value::String(id));
                        }
                        if let Some(name) = b.name {
                            obj.insert("name".to_string(), Value::String(name));
                        }
                    }
                }
            }
            _ => {}
        }
        push_anthropic_block(&assembled, b.event_index, part_index, view);
    }
}

fn push_anthropic_block(
    block: &Value,
    event_index: usize,
    part_index: usize,
    view: &mut ExchangeView,
) {
    let btype = block.get("type").and_then(Value::as_str).unwrap_or("other");
    let thought_signature = block.get("signature").is_some();
    let kind = match btype {
        "tool_use" => {
            let id = str_at(block, "id");
            view.calls.push(FunctionCall {
                call_key: id.clone().unwrap_or_else(|| {
                    format!("{}/e{event_index}/c0/p{part_index}", view.exchange_id)
                }),
                event_index,
                candidate_index: 0,
                part_index,
                name: str_at(block, "name"),
                id,
                args: block.get("input").cloned(),
                thought_signature,
                extra_keys: block
                    .as_object()
                    .map(|o| {
                        o.keys()
                            .filter(|k| !matches!(k.as_str(), "type" | "id" | "name" | "input"))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default(),
            });
            "function_call"
        }
        "tool_result" => "function_response",
        "thinking" | "redacted_thinking" => "thought",
        "text" => "text",
        _ => "other",
    };
    view.parts.push(ResponsePart {
        event_index,
        candidate_index: 0,
        part_index,
        kind,
        thought_signature,
        part: block.clone(),
    });
}

fn read_openai_chat_request(body: &Value, view: &mut ExchangeView) {
    let mut saw_tools = false;
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        saw_tools = true;
        for (tool_index, entry) in tools.iter().enumerate() {
            if let Some(func) = entry.get("function").filter(|v| v.is_object()) {
                view.declarations.push(Declaration {
                    tool_index,
                    declaration_index: 0,
                    name: str_at(func, "name"),
                    schema_fields: func
                        .as_object()
                        .map(|o| {
                            o.keys()
                                .filter(|k| !matches!(k.as_str(), "name" | "description"))
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default(),
                    declaration_sha256: canonical_sha256(func),
                    declaration: func.clone(),
                });
            } else {
                view.other_tools.push(other_tool(tool_index, entry.clone()));
            }
        }
    }
    view.tool_config = body.get("tool_choice").cloned();
    if saw_tools || view.tool_config.is_some() {
        view.toolset_sha256 = Some(fallback_toolset_sha256(view));
    }

    let Some(messages) = body.get("messages").and_then(Value::as_array) else {
        return;
    };
    for (content_index, msg) in messages.iter().enumerate() {
        if msg.get("role").and_then(Value::as_str) != Some("tool") {
            continue;
        }
        let canonical = canonical_bytes(msg);
        view.history_responses.push(HistoryResponse {
            content_index,
            part_index: 0,
            role: Some("tool".to_string()),
            name: str_at(msg, "name"),
            id: str_at(msg, "tool_call_id"),
            canonical_bytes: canonical.len(),
            sha256: hex_sha256(&canonical),
            media: Vec::new(),
            function_response: msg.clone(),
        });
    }
}

fn read_openai_chat_events(events: &[Value], view: &mut ExchangeView) {
    if events.len() == 1 && events[0].pointer("/choices/0/message").is_some() {
        let doc = &events[0];
        if let Some(u) = doc.get("usage").filter(|v| !v.is_null()) {
            view.usage_metadata = Some(u.clone());
        }
        if let Some(choices) = doc.get("choices").and_then(Value::as_array) {
            for (c_idx, choice) in choices.iter().enumerate() {
                if let Some(fr) = choice.get("finish_reason").filter(|v| !v.is_null()) {
                    view.finish_reasons.push(FinishReason {
                        event_index: 0,
                        candidate_index: c_idx,
                        reason: fr.clone(),
                    });
                }
                let Some(msg) = choice.get("message") else {
                    continue;
                };
                let mut part_idx = 0usize;
                if let Some(rc) = msg
                    .get("reasoning_content")
                    .or_else(|| msg.get("reasoning"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    view.parts.push(ResponsePart {
                        event_index: 0,
                        candidate_index: c_idx,
                        part_index: part_idx,
                        kind: "thought",
                        thought_signature: false,
                        part: json!({"type": "reasoning", "text": rc}),
                    });
                    part_idx += 1;
                }
                if let Some(txt) = msg
                    .get("content")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    view.parts.push(ResponsePart {
                        event_index: 0,
                        candidate_index: c_idx,
                        part_index: part_idx,
                        kind: "text",
                        thought_signature: false,
                        part: json!({"type": "text", "text": txt}),
                    });
                    part_idx += 1;
                }
                if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
                    for tc in tcs {
                        let id = str_at(tc, "id");
                        let name = tc.get("function").and_then(|f| str_at(f, "name"));
                        let args = tc
                            .pointer("/function/arguments")
                            .and_then(Value::as_str)
                            .map(parse_json_or_string);
                        view.calls.push(FunctionCall {
                            call_key: id.clone().unwrap_or_else(|| {
                                format!("{}/e0/c{c_idx}/p{part_idx}", view.exchange_id)
                            }),
                            event_index: 0,
                            candidate_index: c_idx,
                            part_index: part_idx,
                            name,
                            id,
                            args,
                            thought_signature: false,
                            extra_keys: Vec::new(),
                        });
                        view.parts.push(ResponsePart {
                            event_index: 0,
                            candidate_index: c_idx,
                            part_index: part_idx,
                            kind: "function_call",
                            thought_signature: false,
                            part: tc.clone(),
                        });
                        part_idx += 1;
                    }
                }
            }
        }
        return;
    }

    #[derive(Default)]
    struct ChatToolAcc {
        event_index: usize,
        id: Option<String>,
        name: Option<String>,
        args_buf: String,
    }
    #[derive(Default)]
    struct ChoiceAcc {
        first_thought_ev: Option<usize>,
        thought_buf: String,
        first_text_ev: Option<usize>,
        text_buf: String,
        tool_calls: BTreeMap<usize, ChatToolAcc>,
    }

    let mut choices_acc: BTreeMap<usize, ChoiceAcc> = BTreeMap::new();
    for (event_index, ev) in events.iter().enumerate() {
        if let Some(u) = ev.get("usage").filter(|v| !v.is_null()) {
            view.usage_metadata = Some(u.clone());
        }
        let Some(choices) = ev.get("choices").and_then(Value::as_array) else {
            continue;
        };
        for choice in choices {
            let c_idx = choice.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
            if let Some(fr) = choice.get("finish_reason").filter(|v| !v.is_null()) {
                view.finish_reasons.push(FinishReason {
                    event_index,
                    candidate_index: c_idx,
                    reason: fr.clone(),
                });
            }
            let Some(delta) = choice.get("delta") else {
                continue;
            };
            let acc = choices_acc.entry(c_idx).or_default();
            if let Some(rc) = delta
                .get("reasoning_content")
                .or_else(|| delta.get("reasoning"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                acc.first_thought_ev.get_or_insert(event_index);
                acc.thought_buf.push_str(rc);
            }
            if let Some(txt) = delta
                .get("content")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                acc.first_text_ev.get_or_insert(event_index);
                acc.text_buf.push_str(txt);
            }
            if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                for (pos, tc) in tcs.iter().enumerate() {
                    let tc_idx = tc
                        .get("index")
                        .and_then(Value::as_u64)
                        .unwrap_or(pos as u64) as usize;
                    let tacc = acc.tool_calls.entry(tc_idx).or_insert_with(|| ChatToolAcc {
                        event_index,
                        ..Default::default()
                    });
                    if let Some(id) = str_at(tc, "id").filter(|s| !s.is_empty()) {
                        tacc.id = Some(id);
                    }
                    if let Some(n) = tc
                        .get("function")
                        .and_then(|f| str_at(f, "name"))
                        .filter(|s| !s.is_empty())
                    {
                        tacc.name = Some(n);
                    }
                    if let Some(a) = tc.pointer("/function/arguments").and_then(Value::as_str) {
                        tacc.args_buf.push_str(a);
                    }
                }
            }
        }
    }

    for (c_idx, acc) in choices_acc {
        let mut part_idx = 0usize;
        if !acc.thought_buf.is_empty() {
            view.parts.push(ResponsePart {
                event_index: acc.first_thought_ev.unwrap_or(0),
                candidate_index: c_idx,
                part_index: part_idx,
                kind: "thought",
                thought_signature: false,
                part: json!({"type": "reasoning", "text": acc.thought_buf}),
            });
            part_idx += 1;
        }
        if !acc.text_buf.is_empty() {
            view.parts.push(ResponsePart {
                event_index: acc.first_text_ev.unwrap_or(0),
                candidate_index: c_idx,
                part_index: part_idx,
                kind: "text",
                thought_signature: false,
                part: json!({"type": "text", "text": acc.text_buf}),
            });
            part_idx += 1;
        }
        for (_, tacc) in acc.tool_calls {
            let args = (!tacc.args_buf.is_empty()).then(|| parse_json_or_string(&tacc.args_buf));
            let part_val = json!({
                "id": tacc.id,
                "type": "function",
                "function": {
                    "name": tacc.name,
                    "arguments": tacc.args_buf,
                }
            });
            view.calls.push(FunctionCall {
                call_key: tacc.id.clone().unwrap_or_else(|| {
                    format!(
                        "{}/e{}/c{c_idx}/p{part_idx}",
                        view.exchange_id, tacc.event_index
                    )
                }),
                event_index: tacc.event_index,
                candidate_index: c_idx,
                part_index: part_idx,
                name: tacc.name,
                id: tacc.id,
                args,
                thought_signature: false,
                extra_keys: Vec::new(),
            });
            view.parts.push(ResponsePart {
                event_index: tacc.event_index,
                candidate_index: c_idx,
                part_index: part_idx,
                kind: "function_call",
                thought_signature: false,
                part: part_val,
            });
            part_idx += 1;
        }
    }
}

fn push_responses_tool_entry(
    tool_index: usize,
    entry: &Value,
    namespace: Option<&str>,
    view: &mut ExchangeView,
) {
    if entry.get("type").and_then(Value::as_str) == Some("namespace") {
        if let Some(inner) = entry.get("tools").and_then(Value::as_array) {
            let next_ns = match (namespace, entry.get("name").and_then(Value::as_str)) {
                (Some(outer), Some(inner_name)) if !inner_name.is_empty() => {
                    Some(format!("{outer}.{inner_name}"))
                }
                (None, Some(inner_name)) if !inner_name.is_empty() => Some(inner_name.to_string()),
                (Some(outer), _) => Some(outer.to_string()),
                (None, _) => None,
            };
            for sub in inner {
                push_responses_tool_entry(tool_index, sub, next_ns.as_deref(), view);
            }
            return;
        }
    }

    let ttype = entry.get("type").and_then(Value::as_str);
    let decl_obj = entry.get("function").unwrap_or(entry);
    let is_decl = matches!(ttype, Some("function" | "custom"))
        || entry.get("function").is_some()
        || decl_obj.get("parameters").is_some()
        || decl_obj.get("format").is_some();

    if is_decl {
        let raw_name = str_at(decl_obj, "name").or_else(|| str_at(entry, "name"));
        let qualified = raw_name.map(|n| match namespace {
            Some(ns) if !ns.is_empty() => format!("{ns}.{n}"),
            _ => n,
        });
        let declaration_index = view
            .declarations
            .iter()
            .filter(|d| d.tool_index == tool_index)
            .count();
        view.declarations.push(Declaration {
            tool_index,
            declaration_index,
            name: qualified,
            schema_fields: decl_obj
                .as_object()
                .map(|o| {
                    o.keys()
                        .filter(|k| !matches!(k.as_str(), "name" | "description" | "type"))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default(),
            declaration_sha256: canonical_sha256(decl_obj),
            declaration: decl_obj.clone(),
        });
    } else {
        view.other_tools.push(other_tool(tool_index, entry.clone()));
    }
}

fn read_responses_request(body: &Value, view: &mut ExchangeView) {
    let mut saw_tools = false;
    let mut next_tool_index = 0usize;
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        saw_tools = true;
        for entry in tools {
            push_responses_tool_entry(next_tool_index, entry, None, view);
            next_tool_index += 1;
        }
    }
    if let Some(input) = body.get("input").and_then(Value::as_array) {
        for (content_index, item) in input.iter().enumerate() {
            match item.get("type").and_then(Value::as_str) {
                Some("additional_tools") => {
                    if let Some(tools) = item.get("tools").and_then(Value::as_array) {
                        saw_tools = true;
                        for entry in tools {
                            push_responses_tool_entry(next_tool_index, entry, None, view);
                            next_tool_index += 1;
                        }
                    }
                }
                Some("function_call_output" | "custom_tool_call_output") => {
                    let canonical = canonical_bytes(item);
                    view.history_responses.push(HistoryResponse {
                        content_index,
                        part_index: 0,
                        role: str_at(item, "role"),
                        name: str_at(item, "name"),
                        id: str_at(item, "call_id").or_else(|| str_at(item, "id")),
                        canonical_bytes: canonical.len(),
                        sha256: hex_sha256(&canonical),
                        media: Vec::new(),
                        function_response: item.clone(),
                    });
                }
                _ => {}
            }
        }
    }
    view.tool_config = body.get("tool_choice").cloned();
    if saw_tools || view.tool_config.is_some() {
        view.toolset_sha256 = Some(fallback_toolset_sha256(view));
    }
}

fn read_responses_events(events: &[Value], view: &mut ExchangeView) {
    // Prefer the authoritative final `response.completed` / `response.incomplete`
    // output array when present; otherwise collect `response.output_item.done`.
    let mut completed_output: Option<(usize, &Vec<Value>)> = None;
    for (event_index, ev) in events.iter().enumerate() {
        let resp_obj = ev.get("response").unwrap_or(ev);
        if let Some(u) = resp_obj.get("usage").filter(|v| !v.is_null()) {
            view.usage_metadata = Some(u.clone());
        }
        let ev_type = ev.get("type").and_then(Value::as_str);
        if matches!(
            ev_type,
            Some("response.completed" | "response.incomplete" | "response.failed")
        ) || (events.len() == 1 && resp_obj.get("output").is_some())
        {
            if let Some(status) = resp_obj.get("status").filter(|v| !v.is_null()) {
                view.finish_reasons.push(FinishReason {
                    event_index,
                    candidate_index: 0,
                    reason: status.clone(),
                });
            }
            if let Some(out_arr) = resp_obj.get("output").and_then(Value::as_array) {
                completed_output = Some((event_index, out_arr));
            }
        }
    }

    if let Some((event_index, items)) = completed_output {
        for (part_index, item) in items.iter().enumerate() {
            push_responses_output_item(item, event_index, part_index, view);
        }
    } else {
        let mut part_index = 0usize;
        for (event_index, ev) in events.iter().enumerate() {
            if ev.get("type").and_then(Value::as_str) == Some("response.output_item.done") {
                if let Some(item) = ev.get("item") {
                    push_responses_output_item(item, event_index, part_index, view);
                    part_index += 1;
                }
            }
        }
    }
}

fn push_responses_output_item(
    item: &Value,
    event_index: usize,
    part_index: usize,
    view: &mut ExchangeView,
) {
    let itype = item.get("type").and_then(Value::as_str).unwrap_or("other");
    let thought_signature = item.get("encrypted_content").is_some();
    let kind = match itype {
        "function_call" | "custom_tool_call" => {
            let id = str_at(item, "call_id").or_else(|| str_at(item, "id"));
            let args = item
                .get("arguments")
                .map(|v| match v.as_str() {
                    Some(s) => parse_json_or_string(s),
                    None => v.clone(),
                })
                .or_else(|| item.get("input").cloned());
            view.calls.push(FunctionCall {
                call_key: id.clone().unwrap_or_else(|| {
                    format!("{}/e{event_index}/c0/p{part_index}", view.exchange_id)
                }),
                event_index,
                candidate_index: 0,
                part_index,
                name: str_at(item, "name"),
                id,
                args,
                thought_signature,
                extra_keys: item
                    .as_object()
                    .map(|o| {
                        o.keys()
                            .filter(|k| {
                                !matches!(
                                    k.as_str(),
                                    "type" | "id" | "call_id" | "name" | "arguments" | "input"
                                )
                            })
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default(),
            });
            "function_call"
        }
        "function_call_output" | "custom_tool_call_output" => "function_response",
        "reasoning" => "thought",
        "message" => "text",
        _ => "other",
    };
    view.parts.push(ResponsePart {
        event_index,
        candidate_index: 0,
        part_index,
        kind,
        thought_signature,
        part: item.clone(),
    });
}

/// Canonical JSON: sorted keys, no whitespace. `serde_json` is built without
/// `preserve_order`, so its maps serialize sorted.
fn canonical_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

fn canonical_sha256(value: &Value) -> String {
    hex_sha256(&canonical_bytes(value))
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    //! Fixtures here are `mock-serialization`: hand-built wire bytes that prove
    //! parsing only. They are not evidence of agy behaviour.
    use super::*;
    use serde_json::json;

    const HOST: &str = "cloudcode-pa.googleapis.com";
    const STREAM: &str = "/v1internal:streamGenerateContent?alt=sse";

    fn write_sidecar(dir: &Path, name: &str, bytes: &[u8]) -> Value {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        json!({"path": path.to_string_lossy(), "digest": {"len": bytes.len(), "sha256": hex_sha256(bytes)}})
    }

    fn record(dir: &Path, id: &str, path: &str, request: Option<&Value>, sse: &str) -> Value {
        let mut redacted = request.cloned().unwrap_or(json!({}));
        crate::redact::redact_json_value(&mut redacted);
        let mut rec = json!({
            "exchange_id": id,
            "timestamp": "2026-10-04T00:00:00Z",
            "duration_ms": 1,
            "channel": "probe-1",
            "request": {
                "method": "POST",
                "target_url": format!("https://{HOST}{path}"),
                "target_host": HOST,
                "path": path,
                "headers": {"content-type": "application/json"},
                "harness": "unknown",
                "model": "unknown",
                "known_params": {},
                "unknown_params": {},
                "raw_body_json": redacted,
            },
            "response": {
                "status": 200,
                "headers": {"content-type": "text/event-stream"},
                "body_preview": "",
                "bytes_len": sse.len(),
                "sse_events_count": 0,
                "http_raw_body_ref": write_sidecar(dir, &format!("{id}.res"), sse.as_bytes()),
            },
        });
        if let Some(body) = request {
            rec["request"]["http_raw_body_ref"] = write_sidecar(
                dir,
                &format!("{id}.req"),
                &serde_json::to_vec(body).unwrap(),
            );
        }
        rec
    }

    fn sse(events: &[Value]) -> String {
        events
            .iter()
            .map(|e| format!("data: {e}\r\n\r\n"))
            .collect()
    }

    fn declarations(with_c: bool) -> Value {
        let mut second =
            vec![json!({"name": "write_file", "parametersJsonSchema": {"type": "object"}})];
        if !with_c {
            second.clear();
        }
        json!([
            {"functionDeclarations": [
                {"name": "lookup_book", "description": "Find a book",
                 "parameters": {"type": "OBJECT", "properties": {"author": {"type": "STRING"}}}},
                {"name": "read_file", "parametersJsonSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}
            ]},
            {"functionDeclarations": second},
            {"googleSearch": {}}
        ])
    }

    fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let first_request = json!({
            "model": "gemini-3-pro",
            "request": {
                "contents": [{"role": "user", "parts": [{"text": "Who wrote it?"}]}],
                "tools": declarations(true),
                "toolConfig": {"functionCallingConfig": {"mode": "AUTO"}},
            }
        });
        let first_response = sse(&[
            json!({"response": {"candidates": [{"content": {"role": "model", "parts": [
                {"text": "Planning the lookup.", "thought": true}]}}]}}),
            json!({"response": {"candidates": [{"content": {"role": "model", "parts": [
                {"functionCall": {"id": "c1", "name": "lookup_book", "args": {"author": "Ada Lovelace"}},
                 "thoughtSignature": "c2lnLTE="},
                {"functionCall": {"name": "read_file", "args": {"path": "notes.txt"}}}]}}]}}),
            json!({"response": {"candidates": [{"content": {"role": "model", "parts": [
                {"text": "Checking both."}]}, "finishReason": "STOP"}],
                "usageMetadata": {"promptTokenCount": 10, "thoughtsTokenCount": 3}}}),
        ]);
        let second_request = json!({
            "model": "gemini-3-pro",
            "request": {
                "contents": [
                    {"role": "user", "parts": [{"text": "Who wrote it?"}]},
                    {"role": "model", "parts": [
                        {"functionCall": {"id": "c1", "name": "lookup_book", "args": {"author": "Ada Lovelace"}}},
                        {"functionCall": {"name": "read_file", "args": {"path": "notes.txt"}}}]},
                    {"role": "user", "parts": [
                        {"functionResponse": {"id": "c1", "name": "lookup_book",
                         "response": {"author": "Ada Lovelace", "title": "Notes"}}},
                        {"functionResponse": {"name": "read_file", "response": {"output": "01: amber"},
                         "parts": [{"inlineData": {"mimeType": "image/png", "data": "iVBORw=="}}]}}]}
                ],
                "tools": declarations(false),
                "toolConfig": {"functionCallingConfig": {"mode": "AUTO"}},
            }
        });
        let second_response = sse(&[
            json!({"response": {"candidates": [{"content": {"role": "model", "parts": [
            {"functionCall": {"id": "c2", "name": "lookup_book", "args": {"author": "Grace Hopper"}}}]},
            "finishReason": "STOP"}]}}),
        ]);
        let records = [
            record(
                dir.path(),
                "x0",
                "/v1internal:loadCodeAssist",
                Some(&json!({"metadata": {}})),
                "{}",
            ),
            record(
                dir.path(),
                "x1",
                STREAM,
                Some(&first_request),
                &first_response,
            ),
            record(
                dir.path(),
                "x2",
                STREAM,
                Some(&second_request),
                &second_response,
            ),
        ];
        let capture = dir.path().join("capture.jsonl");
        let lines: Vec<String> = records.iter().map(|r| r.to_string()).collect();
        std::fs::write(&capture, lines.join("\n")).unwrap();
        (dir, capture)
    }

    fn derive_fixture() -> (ToolContractReport, String) {
        let (_dir, capture) = fixture();
        let archive = crate::store::CaptureArchive::open(&capture).unwrap();
        let report = derive(
            &archive.records,
            &capture,
            &ProviderRegistry::embedded_default(),
        );
        let json = serde_json::to_string(&report).unwrap();
        (report, json)
    }

    #[test]
    fn routes_cover_every_exchange_and_only_generation_exchanges_are_viewed() {
        let (report, _) = derive_fixture();
        let channel = &report.channels[0];
        assert_eq!(channel.channel, "probe-1");
        let routes: Vec<(&str, usize)> = channel
            .routes
            .iter()
            .map(|r| (r.path.as_str(), r.count))
            .collect();
        assert_eq!(
            routes,
            [
                ("/v1internal:loadCodeAssist", 1),
                ("/v1internal:streamGenerateContent", 2)
            ]
        );
        let ids: Vec<&str> = channel
            .exchanges
            .iter()
            .map(|e| e.exchange_id.as_str())
            .collect();
        assert_eq!(ids, ["x1", "x2"]);
        assert_eq!(channel.exchanges[0].provider, "google_cloudcode");
    }

    #[test]
    fn every_tool_entry_and_schema_spelling_is_extracted() {
        let (report, _) = derive_fixture();
        let first = &report.channels[0].exchanges[0];
        let names: Vec<(usize, Option<&str>, &[String])> = first
            .declarations
            .iter()
            .map(|d| (d.tool_index, d.name.as_deref(), d.schema_fields.as_slice()))
            .collect();
        assert_eq!(names.len(), 3);
        assert_eq!(names[0].1, Some("lookup_book"));
        assert_eq!(names[0].2, ["parameters".to_string()]);
        assert_eq!(names[1].2, ["parametersJsonSchema".to_string()]);
        assert_eq!((names[2].0, names[2].1), (1, Some("write_file")));
        assert_eq!(first.other_tools.len(), 1);
        assert_eq!(first.other_tools[0].keys, ["googleSearch".to_string()]);
        assert_eq!(
            first.tool_config,
            Some(json!({"functionCallingConfig": {"mode": "AUTO"}}))
        );
    }

    #[test]
    fn toolset_change_mid_run_is_detected() {
        let (report, _) = derive_fixture();
        let exchanges = &report.channels[0].exchanges;
        assert!(exchanges[0].toolset_change.is_none());
        let change = exchanges[1]
            .toolset_change
            .as_ref()
            .expect("toolset changed");
        assert_eq!(change.previous_exchange_id, "x1");
        assert!(change.added.is_empty());
        let removed: Vec<Option<&str>> = change.removed.iter().map(|d| d.name.as_deref()).collect();
        assert_eq!(removed, [Some("write_file")]);
        assert!(!change.tool_config_changed);
        assert_ne!(exchanges[0].toolset_sha256, exchanges[1].toolset_sha256);
    }

    #[test]
    fn all_response_parts_are_extracted_in_order() {
        let (report, _) = derive_fixture();
        let first = &report.channels[0].exchanges[0];
        let kinds: Vec<(usize, usize, &str, bool)> = first
            .parts
            .iter()
            .map(|p| (p.event_index, p.part_index, p.kind, p.thought_signature))
            .collect();
        assert_eq!(
            kinds,
            [
                (0, 0, "thought", false),
                (1, 0, "function_call", true),
                (1, 1, "function_call", false),
                (2, 0, "text", false)
            ]
        );
        let calls: Vec<(&str, Option<&str>)> = first
            .calls
            .iter()
            .map(|c| (c.call_key.as_str(), c.name.as_deref()))
            .collect();
        assert_eq!(
            calls,
            [
                ("c1", Some("lookup_book")),
                ("x1/e1/c0/p1", Some("read_file"))
            ]
        );
        assert_eq!(first.finish_reasons[0].reason, json!("STOP"));
        assert_eq!(
            first.usage_metadata.as_ref().unwrap()["thoughtsTokenCount"],
            3
        );
    }

    #[test]
    fn calls_pair_by_id_then_by_name_and_unanswered_calls_are_flagged() {
        let (report, _) = derive_fixture();
        let channel = &report.channels[0];
        let pairs: Vec<(&str, &str, &str)> = channel
            .pairs
            .iter()
            .map(|p| {
                (
                    p.call_key.as_str(),
                    p.response.exchange_id.as_str(),
                    p.matched_by,
                )
            })
            .collect();
        assert_eq!(
            pairs,
            [("c1", "x2", "id"), ("x1/e1/c0/p1", "x2", "name-order")]
        );
        assert_eq!(channel.unpaired_calls.len(), 1);
        assert_eq!(channel.unpaired_calls[0].call_key, "c2");
        assert!(
            channel.unpaired_calls[0]
                .reason
                .starts_with("no later generation request")
        );
        assert!(channel.unmatched_responses.is_empty());
    }

    #[test]
    fn tool_values_come_from_http_raw_not_the_redacted_body() {
        let (_dir, capture) = fixture();
        let archive = crate::store::CaptureArchive::open(&capture).unwrap();
        let redacted = archive.records[2].request.raw_body_json.as_ref().unwrap();
        let redacted_author = &redacted["request"]["contents"][2]["parts"][0]["functionResponse"]["response"]
            ["author"];
        assert_ne!(
            redacted_author,
            &json!("Ada Lovelace"),
            "redaction alters the value"
        );

        let report = derive(
            &archive.records,
            &capture,
            &ProviderRegistry::embedded_default(),
        );
        let second = &report.channels[0].exchanges[1];
        assert_eq!(
            second.history_responses[0].function_response["response"]["author"],
            json!("Ada Lovelace")
        );
        assert_eq!(second.request_source.as_ref().unwrap().facet, "http-raw");
    }

    #[test]
    fn a_subagent_toolset_is_its_own_lane_not_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let request = |trajectory: &str, tools: Value| {
            json!({"model": "m", "requestType": "agent",
                   "request": {"contents": [], "tools": tools,
                               "labels": {"trajectory_id": trajectory}}})
        };
        let main_tools = declarations(true);
        let sub_tools = json!([{"functionDeclarations": [{"name": "view_file"}]}]);
        let records = [
            record(
                dir.path(),
                "m1",
                STREAM,
                Some(&request("main", main_tools.clone())),
                "",
            ),
            record(
                dir.path(),
                "s1",
                STREAM,
                Some(&request("sub", sub_tools)),
                "",
            ),
            record(
                dir.path(),
                "m2",
                STREAM,
                Some(&request("main", main_tools)),
                "",
            ),
        ];
        let capture = dir.path().join("capture.jsonl");
        let lines: Vec<String> = records.iter().map(|r| r.to_string()).collect();
        std::fs::write(&capture, lines.join("\n")).unwrap();
        let archive = crate::store::CaptureArchive::open(&capture).unwrap();
        let report = derive(
            &archive.records,
            &capture,
            &ProviderRegistry::embedded_default(),
        );
        let channel = &report.channels[0];
        let lanes: Vec<(&str, &[usize])> = channel
            .lanes
            .iter()
            .map(|l| (l.lane.as_str(), l.exchanges.as_slice()))
            .collect();
        assert_eq!(
            lanes,
            [("m/agent/main", &[0, 2][..]), ("m/agent/sub", &[1][..])]
        );
        assert!(channel.exchanges.iter().all(|e| e.toolset_change.is_none()));
    }

    #[test]
    fn inline_media_in_function_responses_is_digested() {
        let (report, _) = derive_fixture();
        let read = &report.channels[0].exchanges[1].history_responses[1];
        assert_eq!(read.media.len(), 1);
        assert_eq!(read.media[0].mime_type.as_deref(), Some("image/png"));
        assert_eq!(read.media[0].bytes, Some(4));
        assert_eq!(
            read.media[0].sha256.as_deref(),
            Some(hex_sha256(b"\x89PNG").as_str())
        );
    }

    #[test]
    fn missing_raw_sidecar_is_a_gap_not_a_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let body = json!({"model": "gemini-3-pro", "request": {"contents": [], "tools": declarations(true)}});
        let mut rec = record(dir.path(), "y1", STREAM, Some(&body), "");
        rec["request"]
            .as_object_mut()
            .unwrap()
            .remove("http_raw_body_ref");
        let capture = dir.path().join("capture.jsonl");
        std::fs::write(&capture, rec.to_string()).unwrap();
        let archive = crate::store::CaptureArchive::open(&capture).unwrap();
        let report = derive(
            &archive.records,
            &capture,
            &ProviderRegistry::embedded_default(),
        );
        let view = &report.channels[0].exchanges[0];
        assert!(view.declarations.is_empty());
        assert!(
            view.gaps
                .iter()
                .any(|g| g.starts_with("no http-raw request sidecar"))
        );
    }

    #[test]
    fn output_is_deterministic() {
        // Each run writes its sidecars to a different temp dir; the report
        // cites digests, not paths, so the bytes must still match.
        let (_, first) = derive_fixture();
        let (_, second) = derive_fixture();
        assert_eq!(first, second);
    }
}
