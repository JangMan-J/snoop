//! Prompt corpus: an ordered list of user prompts that replay drives through
//! each target harness. A corpus is a corpus downstream — the three
//! constructors (`from_file`, `from_archive`, `synthetic`) all produce the
//! same `PromptCorpus` shape; only the origin differs.

use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::archive::CaptureArchive;

/// A single user prompt in the corpus.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromptEntry {
    /// Zero-based position in the corpus.
    pub index: usize,
    /// The user prompt text.
    pub text: String,
    /// Where this prompt came from.
    pub origin: PromptOrigin,
    /// Bundle provenance for prompts extracted from a `snoop.contract.v3`
    /// bundle: names the exact input (exchange + artifact) so the result
    /// is reproducible. `None` for file/synthetic prompts and for the
    /// historical capture-JSONL path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<PromptProvenance>,
}

/// Exact bundle input behind one corpus prompt (Work 4): the authorized
/// JSON view the text was extracted from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromptProvenance {
    /// Bundle exchange row id.
    pub exchange_id: String,
    /// Artifact id of the selected authorized view (`Raw` bytes or the
    /// decoded artifact; never a recorder view).
    pub artifact_id: String,
    /// `raw` (original entity bytes) or `decoded` (content-decoded view).
    pub view: String,
    /// Versioned derivation of the decoded view. `None` for `raw`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derivation: Option<String>,
}

/// A machine-readable evidence gap hit while building a corpus from a
/// bundle: an exchange that contributed no prompt, and why. Exchanges
/// without an authorized JSON view are reported here, never silently
/// skipped and never treated as field-absent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CorpusLimitation {
    /// Bundle exchange row id.
    pub exchange_id: String,
    /// `body-unavailable`, `non-json-view`, or `no-user-text`.
    pub kind: String,
    /// Human- and machine-readable detail (states, interpretation).
    pub detail: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PromptOrigin {
    /// Read from a standalone corpus file (`.txt` / `.jsonl`).
    File,
    /// Extracted from a capture archive's user turns.
    Archive,
    /// Generated to stress request shape.
    Synthetic,
}

/// An ordered list of user prompts for replay across harnesses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptCorpus {
    pub prompts: Vec<PromptEntry>,
    /// Bundle path only: per-exchange evidence gaps hit while building
    /// the corpus (exchanges without an authorized JSON view). Empty for
    /// file, synthetic, and capture-JSONL corpora. Surfaced in JSON output
    /// so a missing input is never a silent skip.
    #[serde(default)]
    pub limitations: Vec<CorpusLimitation>,
}

impl PromptCorpus {
    /// Build a corpus from a standalone file.
    ///
    /// - `.txt`: one prompt per non-empty line (blank lines and lines
    ///   starting with `#` are skipped as comments).
    /// - `.jsonl`: each non-empty line is a JSON object with a `prompt`
    ///   (or `text`) string field.
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("reading corpus file {}", path.display()))?;
        let trimmed = content.trim();
        if trimmed.is_empty() {
            bail!("corpus file {} is empty", path.display());
        }

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();

        let mut prompts = Vec::new();
        let mut idx = 0;

        if ext == "jsonl" {
            for line in trimmed.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let val: serde_json::Value = serde_json::from_str(line)
                    .with_context(|| format!("parsing jsonl line in {}", path.display()))?;
                let text = val
                    .get("prompt")
                    .or_else(|| val.get("text"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .with_context(|| {
                        format!("line missing `prompt`/`text` string in {}", path.display())
                    })?;
                if !text.trim().is_empty() {
                    prompts.push(PromptEntry {
                        index: idx,
                        text,
                        origin: PromptOrigin::File,
                        provenance: None,
                    });
                    idx += 1;
                }
            }
        } else {
            // Treat as plain text: one prompt per line.
            for line in trimmed.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                prompts.push(PromptEntry {
                    index: idx,
                    text: line.to_string(),
                    origin: PromptOrigin::File,
                    provenance: None,
                });
                idx += 1;
            }
        }

        if prompts.is_empty() {
            bail!("corpus file {} yielded no prompts", path.display());
        }

        Ok(Self {
            prompts,
            limitations: Vec::new(),
        })
    }

    /// Build a corpus by extracting user prompts from a capture archive.
    /// Walks each exchange's request body, pulls the last user-message text
    /// from the `messages` array (or the `prompt` field for completions APIs).
    /// System prompts, assistant turns, tool calls, and history are dropped —
    /// prompt-replay carries only the user prompt, not conversational state.
    ///
    /// A `snoop.contract.v3` bundle directory is detected via
    /// `looks_like_bundle` and delegated to [`PromptCorpus::from_bundle`],
    /// which reads only the bundle's authorized sources. No CLI change is
    /// needed: `snoop replay prompts --source <bundle-dir>` just works.
    /// The capture-JSONL behavior below is otherwise unchanged.
    pub fn from_archive<P: AsRef<Path>>(path: P) -> Result<Self> {
        if crate::bundle::looks_like_bundle(path.as_ref()) {
            return Self::from_bundle(path);
        }
        let archive = CaptureArchive::open(&path)?;
        let mut prompts = Vec::new();
        let mut idx = 0;

        for record in &archive.records {
            if let Some(ref body) = record.request.raw_body_json {
                if let Some(text) = extract_last_user_text(body) {
                    if !text.trim().is_empty() {
                        prompts.push(PromptEntry {
                            index: idx,
                            text,
                            origin: PromptOrigin::Archive,
                            provenance: None,
                        });
                        idx += 1;
                    }
                }
            }
        }

        if prompts.is_empty() {
            bail!(
                "archive {} yielded no user prompts (was it captured in full mode?)",
                path.as_ref().display()
            );
        }

        Ok(Self {
            prompts,
            limitations: Vec::new(),
        })
    }

    /// Build a corpus from a `snoop.contract.v3` bundle directory alone,
    /// with the original capture directory unavailable. Extracts the last
    /// user text only from the selected authorized JSON view (`Raw` or
    /// `Decoded` bytes with `request_interpretation == "json"`); the
    /// decoded view is never mistaken for wire, and recorder views
    /// (`body_ref` re-serializations, inline `raw_body_json`,
    /// `body_preview`) are never substituted. Every exchange without such
    /// a view becomes a [`CorpusLimitation`], never a silent skip. Each
    /// entry carries its exchange id, artifact id, and derivation so the
    /// result is reproducible from the bundle.
    pub fn from_bundle<P: AsRef<Path>>(dir: P) -> Result<Self> {
        use crate::bundle::{BodySource, BundleArchive, Side};

        let bundle = BundleArchive::open(&dir)?;
        let mut prompts = Vec::new();
        let mut limitations = Vec::new();
        let mut idx = 0;

        for exchange_id in bundle.exchange_ids().to_vec() {
            let ex = bundle
                .exchange(&exchange_id)
                .with_context(|| format!("unknown exchange {exchange_id}"))?
                .clone();
            let body = bundle.body_source(&exchange_id, Side::Request)?;
            let (view_bytes, artifact_id, view, derivation) = match body {
                BodySource::Raw { artifact_id, bytes } => {
                    (Some(bytes), artifact_id, "raw".to_string(), None)
                }
                BodySource::Decoded {
                    artifact_id,
                    derivation_version,
                    bytes,
                    ..
                } => (
                    Some(bytes),
                    artifact_id,
                    "decoded".to_string(),
                    Some(derivation_version),
                ),
                BodySource::Unavailable {
                    evidence_state,
                    interpretation,
                } => {
                    limitations.push(CorpusLimitation {
                        exchange_id: exchange_id.clone(),
                        kind: "body-unavailable".to_string(),
                        detail: format!("state={evidence_state} interpretation={interpretation}"),
                    });
                    continue;
                }
                BodySource::DerivedWsSse { .. } => {
                    limitations.push(CorpusLimitation {
                        exchange_id: exchange_id.clone(),
                        kind: "body-unavailable".to_string(),
                        detail: "derived WS SSE view is not request wire evidence".to_string(),
                    });
                    continue;
                }
            };
            if ex.request_interpretation != "json" {
                limitations.push(CorpusLimitation {
                    exchange_id: exchange_id.clone(),
                    kind: "non-json-view".to_string(),
                    detail: format!(
                        "request_interpretation={} (need json)",
                        ex.request_interpretation
                    ),
                });
                continue;
            }
            let bytes = view_bytes.unwrap_or_default();
            let parsed: Option<serde_json::Value> = serde_json::from_slice(&bytes).ok();
            match parsed.as_ref().and_then(extract_last_user_text) {
                Some(text) if !text.trim().is_empty() => {
                    prompts.push(PromptEntry {
                        index: idx,
                        text,
                        origin: PromptOrigin::Archive,
                        provenance: Some(PromptProvenance {
                            exchange_id: exchange_id.clone(),
                            artifact_id,
                            view,
                            derivation,
                        }),
                    });
                    idx += 1;
                }
                _ => limitations.push(CorpusLimitation {
                    exchange_id: exchange_id.clone(),
                    kind: "no-user-text".to_string(),
                    detail: format!("authorized {view} view yields no last user text"),
                }),
            }
        }

        if prompts.is_empty() {
            bail!(
                "bundle {} yielded no user prompts ({} exchanges without an authorized JSON view; see corpus limitations)",
                dir.as_ref().display(),
                limitations.len()
            );
        }

        Ok(Self {
            prompts,
            limitations,
        })
    }

    /// Build a synthetic corpus of prompts designed to lean the model into
    /// different request shapes — tool use, multi-step reasoning, code
    /// generation, long-context, and plain chat. These stress the parts of
    /// the request shape that differ across harnesses (tool definitions,
    /// thinking config, system prompt injection, message structure).
    pub fn synthetic() -> Self {
        let seeds = [
            // Plain chat — minimal shape, isolates system prompt + headers.
            "Hello, what can you help me with today?",
            // Tool-leaning — should trigger tool definitions in the request.
            "Read the file /etc/hostname and tell me what it contains.",
            // Multi-step reasoning — stresses thinking/reasoning config.
            "Diagnose why this Rust function returns the wrong value: \
             fn add(a: i32, b: i32) -> i32 { a - b }. Walk through your reasoning step by step.",
            // Code generation — stresses code in system/tool preamble.
            "Write a Python function that returns the nth Fibonacci number iteratively.",
            // Long-context lean — a request that invites a long response,
            // stressing max_tokens and streaming config.
            "Explain how HTTP/2 multiplexing works, in detail, with a concrete example of a browser fetching multiple resources.",
            // Shell/tool chain — should trigger multiple tool definitions.
            "List the files in the current directory, then show me the first 20 lines of the largest one.",
        ];
        let prompts = seeds
            .iter()
            .enumerate()
            .map(|(i, s)| PromptEntry {
                index: i,
                text: s.to_string(),
                origin: PromptOrigin::Synthetic,
                provenance: None,
            })
            .collect();
        Self {
            prompts,
            limitations: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.prompts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.prompts.is_empty()
    }
}

/// Extract the text of the last `user` message in a request body's
/// `messages` array, or the `prompt` field for completions-style bodies.
fn extract_last_user_text(body: &serde_json::Value) -> Option<String> {
    if let Some(messages) = body.get("messages").and_then(|v| v.as_array()) {
        for msg in messages.iter().rev() {
            let role = msg.get("role").and_then(|v| v.as_str()).unwrap_or("");
            if role == "user" {
                if let Some(text) = extract_message_text(msg.get("content")) {
                    return Some(text);
                }
            }
        }
        return None;
    }
    body.get("prompt")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// Flatten a message `content` field (string or array of text blocks) to text.
fn extract_message_text(content_val: Option<&serde_json::Value>) -> Option<String> {
    let val = content_val?;
    if let Some(s) = val.as_str() {
        return Some(s.to_string());
    }
    if let Some(arr) = val.as_array() {
        let mut parts = Vec::new();
        for item in arr {
            if let Some(t) = item.get("text").and_then(|v| v.as_str()) {
                parts.push(t);
            }
        }
        if !parts.is_empty() {
            return Some(parts.join("\n"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_from_file_txt() {
        let mut tmp = NamedTempFile::new().unwrap();
        writeln!(tmp, "# a comment\n\nhello\nworld\n  \n# another\nthird").unwrap();
        tmp.flush().unwrap();

        let corpus = PromptCorpus::from_file(tmp.path()).unwrap();
        assert_eq!(corpus.len(), 3);
        assert_eq!(corpus.prompts[0].text, "hello");
        assert_eq!(corpus.prompts[1].text, "world");
        assert_eq!(corpus.prompts[2].text, "third");
        assert!(
            corpus
                .prompts
                .iter()
                .all(|p| p.origin == PromptOrigin::File)
        );
    }

    #[test]
    fn test_from_file_jsonl() {
        let mut tmp = NamedTempFile::with_suffix(".jsonl").unwrap();
        writeln!(
            tmp,
            "{{\"prompt\": \"first\"}}\n{{\"text\": \"second\"}}\n{{\"prompt\": \"\"}}\n"
        )
        .unwrap();
        tmp.flush().unwrap();

        let corpus = PromptCorpus::from_file(tmp.path()).unwrap();
        assert_eq!(corpus.len(), 2);
        assert_eq!(corpus.prompts[0].text, "first");
        assert_eq!(corpus.prompts[1].text, "second");
    }

    #[test]
    fn test_from_file_empty_errors() {
        let mut tmp = NamedTempFile::new().unwrap();
        writeln!(tmp, "\n\n# only comments\n").unwrap();
        tmp.flush().unwrap();
        assert!(PromptCorpus::from_file(tmp.path()).is_err());
    }

    #[test]
    fn test_synthetic_nonempty() {
        let corpus = PromptCorpus::synthetic();
        assert!(corpus.len() >= 5);
        assert!(
            corpus
                .prompts
                .iter()
                .all(|p| p.origin == PromptOrigin::Synthetic)
        );
        // Every prompt has non-empty text.
        assert!(corpus.prompts.iter().all(|p| !p.text.trim().is_empty()));
    }

    #[test]
    fn test_from_archive_extracts_user_prompts() {
        let json_record = serde_json::json!({
            "timestamp": "2026-07-26T08:00:00Z",
            "duration_ms": 100,
            "request": {
                "method": "POST",
                "target_url": "https://api.anthropic.com/v1/messages",
                "target_host": "api.anthropic.com",
                "path": "/v1/messages",
                "headers": {},
                "harness": "pi",
                "model": "claude-opus-5",
                "known_params": {},
                "unknown_params": {},
                "raw_body_json": {
                    "system": [{"type": "text", "text": "System prompt text"}],
                    "messages": [
                        {"role": "user", "content": [{"type": "text", "text": "Extracted prompt text"}]}
                    ]
                }
            },
            "response": {
                "status": 200,
                "headers": {},
                "body_preview": "ok",
                "bytes_len": 2,
                "sse_events_count": 0
            }
        });

        let mut tmp = NamedTempFile::with_suffix(".jsonl").unwrap();
        writeln!(tmp, "{}", json_record).unwrap();
        tmp.flush().unwrap();

        let corpus = PromptCorpus::from_archive(tmp.path()).unwrap();
        assert_eq!(corpus.len(), 1);
        assert_eq!(corpus.prompts[0].text, "Extracted prompt text");
        assert_eq!(corpus.prompts[0].origin, PromptOrigin::Archive);
    }

    #[test]
    fn test_from_archive_picks_last_user_message() {
        let body = serde_json::json!({
            "messages": [
                {"role": "user", "content": "first"},
                {"role": "assistant", "content": [{"type": "text", "text": "reply"}]},
                {"role": "user", "content": "second"}
            ]
        });
        let text = extract_last_user_text(&body).unwrap();
        assert_eq!(text, "second");
    }
}
