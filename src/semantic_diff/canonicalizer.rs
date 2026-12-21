//! Cross-provider canonicalizers for system prompts and tool schemas.

use super::engine::DiffEngine;
use super::primitives::{DeltaKind, DiffPolicy, FieldDelta};
use crate::models::ProviderDefinition;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use similar::TextDiff;
use std::collections::{BTreeMap, HashSet};

/// Canonical system prompt comparison result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SystemPromptDiff {
    pub left_raw: Option<String>,
    pub right_raw: Option<String>,
    pub left_canonical: String,
    pub right_canonical: String,
    pub left_digest: String,
    pub right_digest: String,
    pub is_identical: bool,
    pub text_diff_unified: Option<String>,
    pub changed_lines_count: usize,
}

pub struct SystemPromptCanonicalizer;

impl SystemPromptCanonicalizer {
    pub fn extract_system_prompt(
        body: Option<&serde_json::Value>,
        provider: Option<&ProviderDefinition>,
    ) -> Option<String> {
        let val = body?;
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

            for ptr in &candidate_ptrs {
                match def.system_prompt.shape.as_str() {
                    "array_of_blocks" => {
                        if let Some(sys_val) = val.pointer(ptr) {
                            if let Some(sys_str) = sys_val.as_str() {
                                return Some(sys_str.to_string());
                            } else if let Some(arr) = sys_val.as_array() {
                                let parts: Vec<String> = arr
                                    .iter()
                                    .filter_map(|item| {
                                        item.get(text_field)
                                            .and_then(|t| t.as_str())
                                            .map(ToString::to_string)
                                    })
                                    .collect();
                                if !parts.is_empty() {
                                    return Some(parts.join("\n"));
                                }
                            }
                        }
                    }
                    "system_role_message" => {
                        if ptr == "/instructions" {
                            if let Some(instructions) = val.pointer(ptr).and_then(|v| v.as_str()) {
                                return Some(instructions.to_string());
                            }
                        }
                        if let Some(msgs) = val.pointer(ptr).and_then(|v| v.as_array()) {
                            let mut parts = Vec::new();
                            for msg in msgs {
                                let role = msg.get("role").and_then(|r| r.as_str());
                                if role == Some("system") || role == Some("developer") {
                                    if let Some(content) = msg.get(text_field) {
                                        if let Some(c_str) = content.as_str() {
                                            parts.push(c_str.to_string());
                                        } else if let Some(c_arr) = content.as_array() {
                                            for item in c_arr {
                                                if let Some(t) =
                                                    item.get("text").and_then(|t| t.as_str())
                                                {
                                                    parts.push(t.to_string());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if !parts.is_empty() {
                                return Some(parts.join("\n"));
                            }
                        }
                    }
                    "system_instruction_object" => {
                        if let Some(sys_val) = val.pointer(ptr) {
                            if let Some(sys_str) = sys_val.as_str() {
                                return Some(sys_str.to_string());
                            } else if let Some(parts) =
                                sys_val.get("parts").and_then(|p| p.as_array())
                            {
                                let text_parts: Vec<String> = parts
                                    .iter()
                                    .filter_map(|item| {
                                        item.get(text_field)
                                            .and_then(|t| t.as_str())
                                            .map(ToString::to_string)
                                    })
                                    .collect();
                                if !text_parts.is_empty() {
                                    return Some(text_parts.join("\n"));
                                }
                            }
                        }
                    }
                    "string" => {
                        if let Some(s) = val.pointer(ptr).and_then(|v| v.as_str()) {
                            return Some(s.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }

        // Generic fallbacks
        if let Some(sys) = val.get("system") {
            if let Some(s) = sys.as_str() {
                return Some(s.to_string());
            } else if let Some(arr) = sys.as_array() {
                let parts: Vec<String> = arr
                    .iter()
                    .filter_map(|item| {
                        item.get("text")
                            .and_then(|t| t.as_str())
                            .map(ToString::to_string)
                    })
                    .collect();
                if !parts.is_empty() {
                    return Some(parts.join("\n"));
                }
            }
        }

        if let Some(msgs) = val.get("messages").and_then(|m| m.as_array()) {
            let mut parts = Vec::new();
            for msg in msgs {
                let role = msg.get("role").and_then(|r| r.as_str());
                if role == Some("system") || role == Some("developer") {
                    if let Some(content) = msg.get("content").and_then(|c| c.as_str()) {
                        parts.push(content.to_string());
                    }
                }
            }
            if !parts.is_empty() {
                return Some(parts.join("\n"));
            }
        }

        None
    }

    pub fn canonicalize(prompt: &str) -> String {
        let normalized = prompt.replace("\r\n", "\n").replace('\r', "\n");
        let lines: Vec<&str> = normalized.lines().collect();
        let mut trimmed_lines = Vec::new();
        for line in lines {
            trimmed_lines.push(line.trim_end());
        }
        let joined = trimmed_lines.join("\n");
        joined.trim().to_string()
    }

    pub fn compute_digest(prompt: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(prompt.as_bytes());
        let hex = format!("{:x}", hasher.finalize());
        hex[..16].to_string()
    }

    pub fn diff(left_prompt: Option<&str>, right_prompt: Option<&str>) -> SystemPromptDiff {
        let left_raw = left_prompt.map(ToString::to_string);
        let right_raw = right_prompt.map(ToString::to_string);

        let left_canonical = left_prompt.map(Self::canonicalize).unwrap_or_default();
        let right_canonical = right_prompt.map(Self::canonicalize).unwrap_or_default();

        let left_digest = Self::compute_digest(&left_canonical);
        let right_digest = Self::compute_digest(&right_canonical);

        let is_identical = left_canonical == right_canonical;

        if is_identical {
            SystemPromptDiff {
                left_raw,
                right_raw,
                left_canonical,
                right_canonical,
                left_digest,
                right_digest,
                is_identical: true,
                text_diff_unified: None,
                changed_lines_count: 0,
            }
        } else {
            let text_diff = TextDiff::from_lines(&left_canonical, &right_canonical);
            let unified = text_diff
                .unified_diff()
                .header("left_system_prompt", "right_system_prompt")
                .to_string();

            let changed_lines_count = text_diff
                .iter_all_changes()
                .filter(|c| c.tag() != similar::ChangeTag::Equal)
                .count();

            SystemPromptDiff {
                left_raw,
                right_raw,
                left_canonical,
                right_canonical,
                left_digest,
                right_digest,
                is_identical: false,
                text_diff_unified: Some(unified),
                changed_lines_count,
            }
        }
    }
}

/// Normalized representation of a tool definition across Anthropic, OpenAI, and Gemini schemas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedToolDef {
    pub name: String,
    pub description: Option<String>,
    pub parameters: serde_json::Value,
    pub strict: Option<bool>,
    pub schema_digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolDiffStatus {
    Added,
    Removed,
    Modified,
    Unchanged,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolDiff {
    pub name: String,
    pub status: ToolDiffStatus,
    pub description_diff: Option<(Option<String>, Option<String>)>,
    pub strict_diff: Option<(Option<bool>, Option<bool>)>,
    pub parameter_deltas: Vec<FieldDelta>,
}

pub struct ToolSchemaNormalizer;

impl ToolSchemaNormalizer {
    pub fn normalize_tool(raw_tool: &serde_json::Value) -> Option<NormalizedToolDef> {
        let (name, description, params_raw, strict) = if let Some(func) = raw_tool.get("function") {
            // OpenAI function format: { type: "function", function: { name, description, parameters, strict } }
            let name = func.get("name").and_then(|n| n.as_str())?.to_string();
            let desc = func
                .get("description")
                .and_then(|d| d.as_str())
                .map(ToString::to_string);
            let params = func
                .get("parameters")
                .cloned()
                .unwrap_or(serde_json::json!({
                    "type": "object",
                    "properties": {}
                }));
            let strict = func.get("strict").and_then(|s| s.as_bool());
            (name, desc, params, strict)
        } else {
            // Anthropic or flat format: { name, description, input_schema } or { name, parameters }
            let name = raw_tool.get("name").and_then(|n| n.as_str())?;
            let desc = raw_tool
                .get("description")
                .and_then(|d| d.as_str())
                .map(ToString::to_string);
            let params = raw_tool
                .get("input_schema")
                .or_else(|| raw_tool.get("parameters"))
                .cloned()
                .unwrap_or(serde_json::json!({
                    "type": "object",
                    "properties": {}
                }));
            let strict = raw_tool.get("strict").and_then(|s| s.as_bool());
            (name.to_string(), desc, params, strict)
        };

        let canonical_params = Self::canonicalize_json_schema(&params_raw);
        let mut hasher = Sha256::new();
        hasher.update(
            serde_json::to_string(&canonical_params)
                .unwrap_or_default()
                .as_bytes(),
        );
        let schema_digest = format!("{:x}", hasher.finalize())[..16].to_string();

        Some(NormalizedToolDef {
            name,
            description,
            parameters: canonical_params,
            strict,
            schema_digest,
        })
    }

    pub fn canonicalize_json_schema(val: &serde_json::Value) -> serde_json::Value {
        match val {
            serde_json::Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, v) in map {
                    if k == "type" {
                        if let Some(s) = v.as_str() {
                            out.insert(k.clone(), serde_json::Value::String(s.to_lowercase()));
                        } else {
                            out.insert(k.clone(), Self::canonicalize_json_schema(v));
                        }
                    } else {
                        out.insert(k.clone(), Self::canonicalize_json_schema(v));
                    }
                }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(Self::canonicalize_json_schema).collect())
            }
            other => other.clone(),
        }
    }

    pub fn extract_and_normalize_tools(
        body: Option<&serde_json::Value>,
        provider: Option<&ProviderDefinition>,
    ) -> Vec<NormalizedToolDef> {
        let val = match body {
            Some(v) => v,
            None => return Vec::new(),
        };

        let array_ptr = provider
            .map(|p| p.tools.array_pointer.as_str())
            .unwrap_or("/tools");

        let candidate_ptrs = [
            array_ptr,
            "/tools",
            "/request/tools",
            "/tools/0/functionDeclarations",
            "/request/tools/0/functionDeclarations",
        ];

        let mut raw_tools = Vec::new();
        for ptr in &candidate_ptrs {
            if let Some(arr) = val.pointer(ptr).and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(decls) = item.get("functionDeclarations").and_then(|f| f.as_array())
                    {
                        raw_tools.extend(decls.iter().cloned());
                    } else {
                        raw_tools.push(item.clone());
                    }
                }
                break;
            }
        }

        raw_tools.iter().filter_map(Self::normalize_tool).collect()
    }

    pub fn diff_tools(
        left_tools: &[NormalizedToolDef],
        right_tools: &[NormalizedToolDef],
    ) -> Vec<ToolDiff> {
        let left_map: BTreeMap<String, &NormalizedToolDef> =
            left_tools.iter().map(|t| (t.name.clone(), t)).collect();
        let right_map: BTreeMap<String, &NormalizedToolDef> =
            right_tools.iter().map(|t| (t.name.clone(), t)).collect();

        let mut all_names: HashSet<String> =
            left_map.keys().chain(right_map.keys()).cloned().collect();
        let mut sorted_names: Vec<String> = all_names.drain().collect();
        sorted_names.sort();

        let mut diffs = Vec::new();
        let policy = DiffPolicy::default();

        for name in sorted_names {
            match (left_map.get(&name), right_map.get(&name)) {
                (Some(l), Some(r)) => {
                    let desc_diff = if l.description != r.description {
                        Some((l.description.clone(), r.description.clone()))
                    } else {
                        None
                    };
                    let strict_diff = if l.strict != r.strict {
                        Some((l.strict, r.strict))
                    } else {
                        None
                    };
                    let mut deltas = Vec::new();
                    DiffEngine::compare_values(
                        &l.parameters,
                        &r.parameters,
                        &format!("/tool/{}/parameters", name),
                        &policy,
                        &mut deltas,
                    );

                    let status =
                        if desc_diff.is_none() && strict_diff.is_none() && deltas.is_empty() {
                            ToolDiffStatus::Unchanged
                        } else {
                            ToolDiffStatus::Modified
                        };

                    diffs.push(ToolDiff {
                        name,
                        status,
                        description_diff: desc_diff,
                        strict_diff,
                        parameter_deltas: deltas,
                    });
                }
                (Some(l), None) => {
                    diffs.push(ToolDiff {
                        name: name.clone(),
                        status: ToolDiffStatus::Removed,
                        description_diff: Some((l.description.clone(), None)),
                        strict_diff: Some((l.strict, None)),
                        parameter_deltas: vec![FieldDelta {
                            pointer: format!("/tool/{}", name),
                            delta_kind: DeltaKind::Removed,
                            left_value: Some(l.parameters.clone()),
                            right_value: None,
                            limitation: None,
                        }],
                    });
                }
                (None, Some(r)) => {
                    diffs.push(ToolDiff {
                        name: name.clone(),
                        status: ToolDiffStatus::Added,
                        description_diff: Some((None, r.description.clone())),
                        strict_diff: Some((None, r.strict)),
                        parameter_deltas: vec![FieldDelta {
                            pointer: format!("/tool/{}", name),
                            delta_kind: DeltaKind::Added,
                            left_value: None,
                            right_value: Some(r.parameters.clone()),
                            limitation: None,
                        }],
                    });
                }
                (None, None) => {}
            }
        }

        diffs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn responses_instructions_are_the_system_prompt() {
        let provider: ProviderDefinition = serde_json::from_value(json!({
            "id": "test-responses",
            "name": "Test Responses",
            "version": "1.0",
            "matching": {},
            "payload_aliases": {},
            "system_prompt": {
                "shape": "system_role_message",
                "json_pointer": "/messages",
                "text_field": "content",
                "json_pointers": ["/input", "/instructions"]
            },
            "tools": {}
        }))
        .expect("test provider definition");
        let body = json!({
            "instructions": "Follow exactly.",
            "input": [{"role": "user", "content": "Ping"}]
        });
        assert_eq!(
            SystemPromptCanonicalizer::extract_system_prompt(Some(&body), Some(&provider)),
            Some("Follow exactly.".to_string())
        );

        let input_only = json!({"input": "Ping"});
        assert_eq!(
            SystemPromptCanonicalizer::extract_system_prompt(Some(&input_only), Some(&provider)),
            None
        );
    }
}
