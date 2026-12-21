//! ShapeExtractor — deep module for request-shape extraction.
//!
//! Turns an HTTP request (body + headers + host + path) into a complete
//! parameter extraction in one call: provider detection, known-parameter
//! extraction, unknown-field classification, body-shape digesting, and
//! model-from-path fallback. All behind one interface.

use crate::models::{
    BlockShape, BodyShape, ContentDigest, KnownParams, MessageShape, ProviderDefinition,
    ProviderRegistry, ToolShape, content_digest_of_str, content_digest_of_value,
};
use std::collections::BTreeMap;

pub fn extract_string_by_pointers<S: AsRef<str>>(
    val: &serde_json::Value,
    pointers: &[S],
) -> Option<String> {
    for ptr in pointers {
        if let Some(v) = val.pointer(ptr.as_ref()) {
            if let Some(s) = v.as_str() {
                return Some(s.to_string());
            }
        }
    }
    None
}

pub fn extract_u64_by_pointers<S: AsRef<str>>(
    val: &serde_json::Value,
    pointers: &[S],
) -> Option<u64> {
    for ptr in pointers {
        if let Some(v) = val.pointer(ptr.as_ref()) {
            if let Some(n) = v.as_u64() {
                return Some(n);
            }
        }
    }
    None
}

pub fn extract_f64_by_pointers<S: AsRef<str>>(
    val: &serde_json::Value,
    pointers: &[S],
) -> Option<f64> {
    for ptr in pointers {
        if let Some(v) = val.pointer(ptr.as_ref()) {
            if let Some(n) = v.as_f64() {
                return Some(n);
            }
        }
    }
    None
}

pub fn extract_bool_by_pointers<S: AsRef<str>>(
    val: &serde_json::Value,
    pointers: &[S],
) -> Option<bool> {
    for ptr in pointers {
        if let Some(v) = val.pointer(ptr.as_ref()) {
            if let Some(b) = v.as_bool() {
                return Some(b);
            }
        }
    }
    None
}

pub fn extract_value_by_pointers<S: AsRef<str>>(
    val: &serde_json::Value,
    pointers: &[S],
) -> Option<serde_json::Value> {
    for ptr in pointers {
        if let Some(v) = val.pointer(ptr.as_ref()) {
            return Some(v.clone());
        }
    }
    None
}

/// Backward-compatible extraction shim for legacy tests.
pub fn analyze_request_json_with_registry(
    body_json: Option<&serde_json::Value>,
    headers: &BTreeMap<String, String>,
    host: &str,
    path: &str,
    registry: &ProviderRegistry,
) -> (String, KnownParams, BTreeMap<String, serde_json::Value>) {
    let extractor = ShapeExtractor::with_registry(registry);
    let result = extractor.extract(body_json, headers, host, path);
    (result.harness, result.known_params, result.unknown_params)
}

fn message_blocks(content: &serde_json::Value) -> Vec<BlockShape> {
    match content {
        serde_json::Value::String(s) => vec![BlockShape {
            block_type: "text".to_string(),
            digest: content_digest_of_str(s),
        }],
        serde_json::Value::Array(items) => items
            .iter()
            .map(|item| {
                let block_type = item
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let digest = item
                    .get("text")
                    .and_then(|t| t.as_str())
                    .map(content_digest_of_str)
                    .unwrap_or_else(|| content_digest_of_value(item));
                BlockShape { block_type, digest }
            })
            .collect(),
        other => vec![BlockShape {
            block_type: "unknown".to_string(),
            digest: content_digest_of_value(other),
        }],
    }
}

pub fn build_body_shape(body: &serde_json::Value) -> BodyShape {
    let top_level_keys: Vec<String> = body
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();

    let system = body
        .get("system")
        .or_else(|| body.get("instructions"))
        .map(content_digest_of_value);

    let messages: Vec<MessageShape> = body
        .get("messages")
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .map(|m| MessageShape {
                    role: m
                        .get("role")
                        .and_then(|r| r.as_str())
                        .unwrap_or("unknown")
                        .to_string(),
                    blocks: m.get("content").map(message_blocks).unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();

    let tools = extract_json_tool_shapes(body);

    BodyShape {
        top_level_keys,
        system,
        messages,
        tools,
        body_digest: content_digest_of_value(body),
    }
}

/// The complete extraction result for one request.
pub struct ExtractionResult<'r> {
    pub provider: Option<&'r ProviderDefinition>,
    pub harness: String,
    pub known_params: KnownParams,
    pub unknown_params: BTreeMap<String, serde_json::Value>,
    pub body_shape: Option<BodyShape>,
}

/// Deep module: one interface, internal stages (detect → extract → classify → shape).
pub struct ShapeExtractor<'r> {
    registry: &'r ProviderRegistry,
}

impl<'r> ShapeExtractor<'r> {
    /// Create an extractor backed by the global registry.
    pub fn new() -> Self {
        Self {
            registry: ProviderRegistry::global(),
        }
    }

    /// Create an extractor with a caller-owned registry (tests, inspector).
    pub(crate) fn with_registry(registry: &'r ProviderRegistry) -> Self {
        Self { registry }
    }

    /// Extract all parameters from a request in one call.
    pub fn extract(
        &self,
        body: Option<&serde_json::Value>,
        headers: &BTreeMap<String, String>,
        host: &str,
        path: &str,
    ) -> ExtractionResult<'r> {
        let provider = self
            .registry
            .detect_provider(headers, Some(host), Some(path), body);

        let (harness, known_params, unknown_params) =
            self.extract_known_and_unknown(body, headers, path, provider);

        let body_shape = body.map(build_body_shape);

        ExtractionResult {
            provider,
            harness,
            known_params,
            unknown_params,
            body_shape,
        }
    }

    /// Build a structural digest of a request body. Public for capture_spec.
    pub fn build_body_shape(body: &serde_json::Value) -> BodyShape {
        build_body_shape(body)
    }

    // -- internal stages --

    fn extract_known_and_unknown(
        &self,
        body: Option<&serde_json::Value>,
        headers: &BTreeMap<String, String>,
        path: &str,
        provider: Option<&ProviderDefinition>,
    ) -> (String, KnownParams, BTreeMap<String, serde_json::Value>) {
        let mut known = KnownParams::default();
        let mut unknown = BTreeMap::new();

        if let Some(val) = body {
            self.extract_known_fields(val, path, provider, &mut known);
            self.classify_unknown_fields(val, provider, &mut unknown);
        }

        let harness = self.detect_harness(headers);

        (harness, known, unknown)
    }

    fn extract_known_fields(
        &self,
        val: &serde_json::Value,
        path: &str,
        provider: Option<&ProviderDefinition>,
        known: &mut KnownParams,
    ) {
        // model
        let model_ptrs = provider
            .map(|p| p.payload_aliases.model.as_slice())
            .unwrap_or(&[]);
        known.model = extract_string_by_pointers(val, model_ptrs)
            .or_else(|| extract_string_by_pointers(val, &["/model"]))
            .or_else(|| model_from_path(path));

        // max_tokens
        let max_tokens_ptrs = provider
            .map(|p| p.payload_aliases.max_tokens.as_slice())
            .unwrap_or(&[]);
        const FALLBACK_MAX_TOKENS: &[&str] = &[
            "/max_tokens",
            "/max_completion_tokens",
            "/generationConfig/maxOutputTokens",
            "/options/num_predict",
        ];
        known.max_tokens = extract_u64_by_pointers(val, max_tokens_ptrs)
            .or_else(|| extract_u64_by_pointers(val, FALLBACK_MAX_TOKENS));

        // temperature
        let temp_ptrs = provider
            .map(|p| p.payload_aliases.temperature.as_slice())
            .unwrap_or(&[]);
        const FALLBACK_TEMP: &[&str] = &[
            "/temperature",
            "/generationConfig/temperature",
            "/options/temperature",
        ];
        known.temperature = extract_f64_by_pointers(val, temp_ptrs)
            .or_else(|| extract_f64_by_pointers(val, FALLBACK_TEMP));

        // stream
        let stream_ptrs = provider
            .map(|p| p.payload_aliases.stream.as_slice())
            .unwrap_or(&[]);
        const FALLBACK_STREAM: &[&str] = &["/stream", "/generationConfig/stream"];
        known.stream = extract_bool_by_pointers(val, stream_ptrs)
            .or_else(|| extract_bool_by_pointers(val, FALLBACK_STREAM));

        // thinking
        let thinking_ptrs = provider
            .map(|p| p.payload_aliases.reasoning_effort.as_slice())
            .unwrap_or(&[]);
        const FALLBACK_THINKING: &[&str] = &[
            "/thinking",
            "/reasoning_effort",
            "/generationConfig/thinkingConfig",
            "/options/think",
        ];
        known.thinking = extract_value_by_pointers(val, thinking_ptrs)
            .or_else(|| extract_value_by_pointers(val, FALLBACK_THINKING));

        // system prompt length
        known.system_prompt_len = extract_system_prompt_len(val, provider);

        // messages count
        known.messages_count = extract_messages_count(val, provider);

        // tools
        let (t_count, t_list) = extract_tools_info(val, provider);
        known.tools_count = t_count;
        known.tools_list = t_list;
    }

    fn classify_unknown_fields(
        &self,
        val: &serde_json::Value,
        provider: Option<&ProviderDefinition>,
        unknown: &mut BTreeMap<String, serde_json::Value>,
    ) {
        if let Some(obj) = val.as_object() {
            let recognized = get_recognized_top_keys(provider);
            for (k, v) in obj {
                if !recognized.contains(k.as_str()) {
                    unknown.insert(k.clone(), v.clone());
                }
            }
        }
    }

    fn detect_harness(&self, headers: &BTreeMap<String, String>) -> String {
        detect_harness_from_headers(headers)
    }
}

/// What the wire *presents as*, from request headers only. This is the
/// harness's self-declaration, not ground truth: a third-party harness
/// spoofing `claude-cli/...` reports `claude-code` here by design — parity
/// work compares that against the out-of-band identity (capture channel or
/// run provenance). Canonical labels for the harnesses under study; SDK or
/// runtime user-agents are returned verbatim rather than guessed at.
pub fn detect_harness_from_headers(headers: &BTreeMap<String, String>) -> String {
    let ua = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let lower = ua.to_ascii_lowercase();
    let header_val = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let has_header = |name: &str| header_val(name).is_some();

    if lower.contains("claude-cli") || lower.contains("claude-code") {
        return "claude-code".to_string();
    }
    if lower.contains("codex") {
        return "codex".to_string();
    }
    if lower.contains("opencode") {
        return "opencode".to_string();
    }
    if lower.contains("antigravity") {
        return "antigravity".to_string();
    }
    if lower.starts_with("kimi-code-cli/")
        || lower.contains("kimi-cli")
        || lower.starts_with("kimi/")
    {
        return "kimi".to_string();
    }
    if lower.contains("grok-shell")
        || header_val("x-cursor-host-app-name")
            .is_some_and(|v| v.to_ascii_lowercase().contains("grok"))
    {
        return "grok".to_string();
    }
    if lower.starts_with("muse-build/") || lower.starts_with("muse-code/") {
        return "muse".to_string();
    }
    if lower.starts_with("pi/") || lower.starts_with("pi (") || has_header("x-pi-agent") {
        return "pi".to_string();
    }
    if ua.is_empty() {
        "unknown".to_string()
    } else {
        ua.to_string()
    }
}

impl Default for ShapeExtractor<'static> {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Internal helpers (moved from models.rs)
// ---------------------------------------------------------------------------

/// Extract a model id from a URL path when the provider encodes it there
/// rather than in the body. Public: the legacy view derivation reuses it.
pub fn model_from_path(path: &str) -> Option<String> {
    let idx = path.rfind("/models/")?;
    let rest = &path[idx + "/models/".len()..];
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    if name.is_empty() { None } else { Some(name) }
}

fn extract_system_prompt_len(
    val: &serde_json::Value,
    provider: Option<&ProviderDefinition>,
) -> usize {
    if let Some(def) = provider {
        let mut candidate_ptrs: Vec<String> = Vec::new();
        if let Some(p) = def.system_prompt.json_pointer.as_deref() {
            candidate_ptrs.push(p.to_string());
        }
        candidate_ptrs.extend(def.system_prompt.json_pointers.iter().cloned());
        if candidate_ptrs.is_empty() {
            candidate_ptrs.push("/system".to_string());
        }
        let text_field = def.system_prompt.text_field.as_deref().unwrap_or("text");

        for ptr in candidate_ptrs.iter().map(String::as_str) {
            let len = match def.system_prompt.shape.as_str() {
                "array_of_blocks" => {
                    if let Some(sys_val) = val.pointer(ptr) {
                        if let Some(sys_str) = sys_val.as_str() {
                            sys_str.len()
                        } else if let Some(arr) = sys_val.as_array() {
                            arr.iter().fold(0, |acc, item| {
                                acc + item
                                    .get(text_field)
                                    .and_then(|t| t.as_str())
                                    .map_or(0, |t| t.len())
                            })
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                }
                "system_role_message" => {
                    let mut total_len = 0;
                    if ptr == "/instructions" {
                        if let Some(instructions) = val.pointer(ptr).and_then(|v| v.as_str()) {
                            total_len = instructions.len();
                        }
                    }
                    if let Some(msgs) = val.pointer(ptr).and_then(|v| v.as_array()) {
                        for msg in msgs {
                            let role = msg.get("role").and_then(|r| r.as_str());
                            if role == Some("system") || role == Some("developer") {
                                if let Some(content) = msg.get(text_field) {
                                    if let Some(c_str) = content.as_str() {
                                        total_len += c_str.len();
                                    } else if let Some(c_arr) = content.as_array() {
                                        total_len += c_arr.iter().fold(0, |acc, item| {
                                            acc + item
                                                .get("text")
                                                .and_then(|t| t.as_str())
                                                .map_or(0, |t| t.len())
                                        });
                                    }
                                }
                            }
                        }
                    }
                    total_len
                }
                "system_instruction_object" => {
                    if let Some(sys_val) = val.pointer(ptr) {
                        if let Some(sys_str) = sys_val.as_str() {
                            sys_str.len()
                        } else if let Some(parts) = sys_val.get("parts").and_then(|p| p.as_array())
                        {
                            parts.iter().fold(0, |acc, item| {
                                acc + item
                                    .get(text_field)
                                    .and_then(|t| t.as_str())
                                    .map_or(0, |t| t.len())
                            })
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                }
                "string" => val
                    .pointer(ptr)
                    .and_then(|sys_val| sys_val.as_str())
                    .map(str::len)
                    .unwrap_or(0),
                _ => 0,
            };
            if len > 0 {
                return len;
            }
        }
    }

    if let Some(sys) = val.get("system") {
        if let Some(sys_str) = sys.as_str() {
            return sys_str.len();
        } else if let Some(sys_arr) = sys.as_array() {
            return sys_arr.iter().fold(0, |acc, item| {
                acc + item
                    .get("text")
                    .and_then(|t| t.as_str())
                    .map_or(0, |t| t.len())
            });
        }
    }

    if let Some(inst) = val.get("instructions").and_then(|v| v.as_str()) {
        if !inst.is_empty() {
            return inst.len();
        }
    }

    0
}

fn extract_messages_count(val: &serde_json::Value, provider: Option<&ProviderDefinition>) -> usize {
    let fallback = ["/messages".to_string(), "/contents".to_string()];
    let msg_ptrs = provider
        .map(|d| d.payload_aliases.messages.as_slice())
        .unwrap_or(&fallback);

    for ptr in msg_ptrs {
        if let Some(arr) = val.pointer(ptr).and_then(|v| v.as_array()) {
            return arr.len();
        }
    }
    if let Some(inst) = val.get("instructions").and_then(|v| v.as_str()) {
        if !inst.is_empty() {
            return inst.len();
        }
    }

    0
}

fn push_flattened_json_tool(
    tool: &serde_json::Value,
    namespace: Option<&str>,
    name_ptrs: &[String],
    out: &mut Vec<(Option<String>, Option<ContentDigest>)>,
) {
    if tool.get("type").and_then(|t| t.as_str()) == Some("namespace") {
        if let Some(inner) = tool.get("tools").and_then(|v| v.as_array()) {
            let ns = tool
                .get("name")
                .and_then(|n| n.as_str())
                .filter(|s| !s.is_empty());
            for sub in inner {
                push_flattened_json_tool(sub, ns, name_ptrs, out);
            }
            return;
        }
    }
    let function = tool.get("function").unwrap_or(tool);
    let raw_name = name_ptrs
        .iter()
        .find_map(|ptr| tool.pointer(ptr).and_then(|n| n.as_str()))
        .or_else(|| function.get("name").and_then(|n| n.as_str()));
    let qualified = raw_name.map(|n| match namespace {
        Some(ns) if !ns.is_empty() => format!("{ns}.{n}"),
        _ => n.to_string(),
    });
    let schema_digest = function
        .get("input_schema")
        .or_else(|| function.get("parameters"))
        .or_else(|| function.get("parametersJsonSchema"))
        .or_else(|| function.get("format"))
        .map(content_digest_of_value);
    out.push((qualified, schema_digest));
}

fn collect_flattened_json_tools(
    val: &serde_json::Value,
    array_ptr: &str,
    name_ptrs: &[String],
) -> Vec<(Option<String>, Option<ContentDigest>)> {
    let mut out = Vec::new();
    if let Some(tools_arr) = val.pointer(array_ptr).and_then(|v| v.as_array()) {
        for tool in tools_arr {
            push_flattened_json_tool(tool, None, name_ptrs, &mut out);
        }
    }
    if let Some(input_arr) = val.get("input").and_then(|v| v.as_array()) {
        for item in input_arr {
            if item.get("type").and_then(|t| t.as_str()) == Some("additional_tools") {
                if let Some(tools_arr) = item.get("tools").and_then(|v| v.as_array()) {
                    for tool in tools_arr {
                        push_flattened_json_tool(tool, None, name_ptrs, &mut out);
                    }
                }
            }
        }
    }
    out
}

fn extract_json_tool_shapes(body: &serde_json::Value) -> Vec<ToolShape> {
    let default_ptrs = vec!["/name".to_string(), "/function/name".to_string()];
    collect_flattened_json_tools(body, "/tools", &default_ptrs)
        .into_iter()
        .map(|(name, schema_digest)| ToolShape {
            name: name.unwrap_or_else(|| "unknown".to_string()),
            schema_digest,
        })
        .collect()
}

fn extract_tools_info(
    val: &serde_json::Value,
    provider: Option<&ProviderDefinition>,
) -> (usize, Vec<String>) {
    let (array_ptr, name_ptrs) = if let Some(def) = provider {
        (
            def.tools.array_pointer.as_str(),
            def.tools.name_pointers.clone(),
        )
    } else {
        (
            "/tools",
            vec!["/name".to_string(), "/function/name".to_string()],
        )
    };

    let flattened = collect_flattened_json_tools(val, array_ptr, &name_ptrs);
    let count = flattened.len();
    let names = flattened.into_iter().filter_map(|(n, _)| n).collect();
    (count, names)
}

fn get_recognized_top_keys(
    provider: Option<&ProviderDefinition>,
) -> std::collections::HashSet<String> {
    let mut recognized = std::collections::HashSet::from([
        "model".to_string(),
        "messages".to_string(),
        "system".to_string(),
        "instructions".to_string(),
        "max_tokens".to_string(),
        "temperature".to_string(),
        "top_p".to_string(),
        "top_k".to_string(),
        "tools".to_string(),
        "tool_choice".to_string(),
        "thinking".to_string(),
        "stream".to_string(),
        "stop_sequences".to_string(),
        "metadata".to_string(),
        "response_format".to_string(),
        "prompt".to_string(),
        "input".to_string(),
        "user".to_string(),
    ]);

    if let Some(def) = provider {
        let add_pointer_root = |ptr: &str, set: &mut std::collections::HashSet<String>| {
            let root = ptr.trim_start_matches('/').split('/').next().unwrap_or("");
            if !root.is_empty() {
                set.insert(root.to_string());
            }
        };

        for ptrs in [
            &def.payload_aliases.model,
            &def.payload_aliases.max_tokens,
            &def.payload_aliases.temperature,
            &def.payload_aliases.top_p,
            &def.payload_aliases.top_k,
            &def.payload_aliases.system,
            &def.payload_aliases.messages,
            &def.payload_aliases.tools,
            &def.payload_aliases.tool_choice,
            &def.payload_aliases.stream,
            &def.payload_aliases.reasoning_effort,
            &def.payload_aliases.response_format,
        ] {
            for ptr in ptrs {
                add_pointer_root(ptr, &mut recognized);
            }
        }

        if let Some(ref sys_ptr) = def.system_prompt.json_pointer {
            add_pointer_root(sys_ptr, &mut recognized);
        }
        add_pointer_root(&def.tools.array_pointer, &mut recognized);
    }

    recognized
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ua(s: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("User-Agent".to_string(), s.to_string())])
    }

    #[test]
    fn test_wire_identity_is_what_the_wire_presents_as() {
        assert_eq!(
            detect_harness_from_headers(&ua("claude-cli/2.1.220 (external, cli)")),
            "claude-code"
        );
        // A spoofing third-party harness reports as the first party it mimics.
        assert_eq!(
            detect_harness_from_headers(&ua("claude-cli/2.1.75")),
            "claude-code"
        );
        assert_eq!(
            detect_harness_from_headers(&ua("codex_cli_rs/0.40.0")),
            "codex"
        );
        assert_eq!(
            detect_harness_from_headers(&ua("opencode/1.18.0")),
            "opencode"
        );
        assert_eq!(
            detect_harness_from_headers(&ua("antigravity/1.15.8 linux/amd64")),
            "antigravity"
        );
        assert_eq!(
            detect_harness_from_headers(&ua("grok-shell/1.0.89 (linux; x86_64)")),
            "grok"
        );
        assert_eq!(
            detect_harness_from_headers(&ua(
                "muse-build/1.4.0 (non-interactive; linux-x86_64; build aebe0c1)"
            )),
            "muse"
        );
        // `anthropic-beta` alone proves nothing about the harness.
        let beta = BTreeMap::from([("anthropic-beta".to_string(), "x".to_string())]);
        assert_eq!(detect_harness_from_headers(&beta), "unknown");
        // SDK/runtime UAs are reported verbatim, not guessed (pi stock = TS SDK).
        assert_eq!(
            detect_harness_from_headers(&ua("Anthropic/TypeScript 0.32.0")),
            "Anthropic/TypeScript 0.32.0"
        );
        assert_eq!(detect_harness_from_headers(&ua("Bun/1.4.0")), "Bun/1.4.0");
        // Substring "pi" must not match ("api", "pip", ...).
        assert_eq!(detect_harness_from_headers(&ua("pip/24.0")), "pip/24.0");
        assert_eq!(detect_harness_from_headers(&ua("pi/0.9.0")), "pi");
        assert_eq!(
            detect_harness_from_headers(&ua("pi (linux 7.3.0-rc1-1-cachyos-rc; x64)")),
            "pi"
        );
    }

    #[test]
    fn test_model_from_path_vertex() {
        assert_eq!(
            model_from_path(
                "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-flash:streamGenerateContent"
            ),
            Some("gemini-2.5-flash".to_string())
        );
    }

    #[test]
    fn test_model_from_path_ai_studio() {
        assert_eq!(
            model_from_path("/v1beta/models/gemini-2.5-flash:generateContent"),
            Some("gemini-2.5-flash".to_string())
        );
    }

    #[test]
    fn test_model_from_path_no_match() {
        assert_eq!(model_from_path("/v1beta/models"), None);
        assert_eq!(model_from_path("/v1/messages"), None);
        assert_eq!(model_from_path(""), None);
    }
}
