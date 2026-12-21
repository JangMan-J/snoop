use crate::shape_extractor::extract_string_by_pointers;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct HeaderMatchConfig {
    pub header: String,
    pub match_type: String, // "exists", "exact", "prefix", "regex"
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub pattern: Option<String>,
}

pub type HeaderMatchRule = HeaderMatchConfig;

impl HeaderMatchConfig {
    pub fn matches_header(&self, headers: &BTreeMap<String, String>) -> bool {
        let key_lower = self.header.to_lowercase();
        let found_val = headers
            .iter()
            .find(|(k, _)| k.to_lowercase() == key_lower)
            .map(|(_, v)| v.as_str());

        match self.match_type.as_str() {
            "exists" => found_val.is_some(),
            "exact" => {
                if let (Some(val), Some(target)) = (found_val, &self.value) {
                    val.eq_ignore_ascii_case(target)
                } else {
                    false
                }
            }
            "prefix" => {
                if let (Some(val), Some(target)) = (found_val, &self.value) {
                    val.to_lowercase().starts_with(&target.to_lowercase())
                } else {
                    false
                }
            }
            "regex" | "contains" => {
                if let (Some(val), Some(pat)) = (found_val, &self.pattern) {
                    let val_lower = val.to_lowercase();
                    let clean_pat = pat.trim_start_matches("(?i)");
                    for part in clean_pat.split('|') {
                        let clean_part = part.trim_matches(|c| c == '(' || c == ')');
                        if !clean_part.is_empty() && val_lower.contains(&clean_part.to_lowercase())
                        {
                            return true;
                        }
                    }
                    false
                } else {
                    false
                }
            }
            _ => false,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ProviderMatching {
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub url_patterns: Vec<String>,
    #[serde(default)]
    pub header_signatures: Vec<HeaderMatchConfig>,
    #[serde(default)]
    pub model_patterns: Vec<String>,
}

/// Strip a proxy/hook URL prefix (`/https://host/path`, `https://host/path`,
/// `/https:/host/path`) down to `/path` for `url_patterns` matching without
/// altering stored wire fields.
pub(crate) fn normalize_match_path(raw: &str) -> &str {
    let trimmed = raw.strip_prefix('/').unwrap_or(raw);
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        if let Some(rest) = trimmed.strip_prefix(scheme) {
            return match rest.find('/') {
                Some(idx) => &rest[idx..],
                None => "/",
            };
        }
    }
    for collapsed in ["https:/", "http:/", "wss:/", "ws:/"] {
        if let Some(rest) = trimmed
            .strip_prefix(collapsed)
            .filter(|r| !r.starts_with('/'))
        {
            return match rest.find('/') {
                Some(idx) => &rest[idx..],
                None => "/",
            };
        }
    }
    raw
}

/// True when `host` is `target`, a subdomain of it, or (for targets of three
/// or more labels) a hyphen-prefixed sibling of it; case-insensitive.
///
/// The hyphen form exists because pi's store writes regional endpoints as
/// templates (`https://{location}-aiplatform.googleapis.com`), which the host
/// rule normalizes to `aiplatform.googleapis.com`, while requests go to
/// `us-central1-aiplatform.googleapis.com`. Requiring three labels keeps the
/// match inside the target's parent domain: `aiplatform.googleapis.com`
/// covers `x-aiplatform.googleapis.com`, but `openai.com` never covers
/// `evil-openai.com`.
///
/// The one host-coverage rule: matching, capture-host selection, catalog
/// lookup, store reconciliation and `snoop watch` all use it, and
/// `hostCovers` in `snoop-hook.cjs` mirrors it.
pub fn host_covers(target: &str, host: &str) -> bool {
    let (t, h) = (target.to_ascii_lowercase(), host.to_ascii_lowercase());
    h == t
        || h.ends_with(&format!(".{t}"))
        || (t.matches('.').count() >= 2 && h.ends_with(&format!("-{t}")))
}

impl ProviderDefinition {
    pub fn target_base_url(&self) -> String {
        let first_host = self
            .matching
            .hosts
            .first()
            .map(|s| s.as_str())
            .unwrap_or("api.anthropic.com");

        if first_host == "localhost" || first_host == "127.0.0.1" {
            if let Some(&port) = self.matching.ports.first() {
                format!("http://127.0.0.1:{}", port)
            } else {
                format!("http://{}", first_host)
            }
        } else {
            match self.matching.ports.first() {
                // Manifests list [443, 80]; a derived provider on a custom
                // port lists just that port.
                Some(&port) if port != 443 && port != 80 => {
                    format!("https://{first_host}:{port}")
                }
                _ => format!("https://{}", first_host),
            }
        }
    }

    pub fn model_patterns(&self) -> Vec<String> {
        self.matching.model_patterns.clone()
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct PayloadAliases {
    #[serde(default)]
    pub model: Vec<String>,
    #[serde(default)]
    pub max_tokens: Vec<String>,
    #[serde(default)]
    pub temperature: Vec<String>,
    #[serde(default)]
    pub top_p: Vec<String>,
    #[serde(default)]
    pub top_k: Vec<String>,
    #[serde(default)]
    pub system: Vec<String>,
    #[serde(default)]
    pub messages: Vec<String>,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub tool_choice: Vec<String>,
    #[serde(default)]
    pub stream: Vec<String>,
    #[serde(default)]
    pub reasoning_effort: Vec<String>,
    #[serde(default)]
    pub response_format: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SystemPromptConfig {
    pub shape: String,
    #[serde(default)]
    pub json_pointer: Option<String>,
    #[serde(default)]
    pub text_field: Option<String>,
    /// Additional candidate pointers tried after `json_pointer` (e.g.
    /// OpenAI Responses keeps system/developer messages under `/input`
    /// rather than `/messages`).
    #[serde(default)]
    pub json_pointers: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ToolsConfig {
    #[serde(default = "default_tools_pointer")]
    pub array_pointer: String,
    #[serde(default)]
    pub name_pointers: Vec<String>,
}

fn default_tools_pointer() -> String {
    "/tools".to_string()
}

/// Declarative model-catalog listing endpoint (manifest R5.5). Absent for
/// providers with no listing endpoint; never hardcoded in `src/`.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CatalogConfig {
    /// Listing path on the provider's API host.
    pub path: String,
    /// `direct` for a first-party provider, `gateway` for an aggregator whose
    /// listing describes other providers' models.
    pub origin: String,
    /// JSON pointer to the listing array in the response body.
    pub listing_pointer: String,
    /// Key inside each listing item that names the model.
    pub model_field: String,
    /// Header carrying the credential, when the listing needs one.
    #[serde(default)]
    pub auth_header: Option<String>,
    /// Value prefix for that header, such as `Bearer `.
    #[serde(default)]
    pub auth_prefix: Option<String>,
    /// Environment variable holding the credential.
    #[serde(default)]
    pub auth_env: Option<String>,
    /// Additional required headers, such as an API version.
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
}

/// Where a provider's wire format keeps tool declarations, tool calls, and tool
/// results, for the read-time tool-contract view (`views::tool_contract`).
/// Request pointers are against the request body; candidate, usage, and part
/// pointers are against each response event (or the whole JSON response).
/// Absent for providers the view does not cover.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ToolContractConfig {
    /// Array of tool entries in the request.
    pub tools_pointer: String,
    /// Key inside a tool entry that holds its function declarations.
    pub function_declarations_key: String,
    pub tool_config_pointer: String,
    pub system_instruction_pointer: String,
    /// Conversation history array in the request.
    pub contents_pointer: String,
    /// Key inside a history item that holds its parts.
    pub content_parts_key: String,
    pub content_role_key: String,
    /// Candidate arrays in a response event, tried in order; the first that
    /// resolves wins.
    pub candidates_pointers: Vec<String>,
    /// Parts array relative to one candidate.
    pub candidate_parts_pointer: String,
    pub finish_reason_key: String,
    pub usage_pointers: Vec<String>,
    pub function_call_key: String,
    pub function_response_key: String,
    pub text_key: String,
    /// Boolean key that marks a text part as model reasoning.
    pub thought_flag_key: String,
    pub thought_signature_key: String,
    pub call_id_key: String,
    pub call_name_key: String,
    pub call_args_key: String,
    pub response_body_key: String,
    /// Non-text payloads attached to a function response, such as an image
    /// a file-read tool returns.
    pub response_parts_key: String,
    pub inline_data_key: String,
    pub mime_type_key: String,
    /// Base64 payload inside an inline-data object.
    pub data_key: String,
    /// Request fields recorded per exchange by name, such as model, request
    /// type, and trajectory labels. Missing pointers are omitted.
    #[serde(default)]
    pub envelope_pointers: BTreeMap<String, String>,
    /// Envelope names whose values identify a lane: one request stream, such
    /// as the main agent or one subagent. Toolset changes are tracked per lane.
    #[serde(default)]
    pub lane_keys: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ProviderDefinition {
    pub id: String,
    pub name: String,
    pub version: String,
    pub matching: ProviderMatching,
    pub payload_aliases: PayloadAliases,
    pub system_prompt: SystemPromptConfig,
    pub tools: ToolsConfig,
    #[serde(default)]
    pub catalog: Option<CatalogConfig>,
    #[serde(default)]
    pub tool_contract: Option<ToolContractConfig>,
    /// pi `api` dialect names (`anthropic-messages`, `openai-completions`, …)
    /// whose wire format this manifest's payload, system-prompt, tool and SSE
    /// sections describe. `providers sync` clones those sections into a
    /// provider the store names but no manifest covers. Empty for manifests
    /// that describe a single vendor's quirks rather than a reusable dialect.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub store_apis: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ProviderRegistry {
    pub providers: Vec<ProviderDefinition>,
}

static GLOBAL_REGISTRY: OnceLock<ProviderRegistry> = OnceLock::new();

impl ProviderRegistry {
    pub fn global() -> &'static ProviderRegistry {
        GLOBAL_REGISTRY.get_or_init(Self::load_default)
    }

    /// Embedded manifests, then `~/.snoop/providers` and `./providers`, then
    /// the providers pi's store names (see `provider_sync`). The store is
    /// advisory: when it is missing or corrupt the result is the manifests
    /// alone.
    pub fn load_default() -> Self {
        let mut registry = Self::load_manifests_default();
        let store = crate::pi_store::PiStore::load_default();
        let reconciliation = crate::provider_sync::reconcile(&registry, &store);
        registry.apply(&reconciliation);
        registry
    }

    /// Manifests only: embedded plus `~/.snoop/providers` and `./providers`.
    pub fn load_manifests_default() -> Self {
        let mut dir = dirs::home_dir().unwrap_or_default();
        dir.push(".snoop");
        dir.push("providers");
        Self::load_from_dir_or_default(Some(&dir))
    }

    pub const EMBEDDED_PROVIDER_FILES: &[(&str, &str)] = &[
        (
            "anthropic.json",
            include_str!("../providers/anthropic.json"),
        ),
        ("openai.json", include_str!("../providers/openai.json")),
        (
            "openai_codex.json",
            include_str!("../providers/openai_codex.json"),
        ),
        (
            "google_gemini.json",
            include_str!("../providers/google_gemini.json"),
        ),
        (
            "google_cloudcode.json",
            include_str!("../providers/google_cloudcode.json"),
        ),
        ("ollama.json", include_str!("../providers/ollama.json")),
        ("deepseek.json", include_str!("../providers/deepseek.json")),
        ("mistral.json", include_str!("../providers/mistral.json")),
        (
            "openrouter.json",
            include_str!("../providers/openrouter.json"),
        ),
        ("meta.json", include_str!("../providers/meta.json")),
        ("kimi.json", include_str!("../providers/kimi.json")),
        (
            "fireworks.json",
            include_str!("../providers/fireworks.json"),
        ),
        ("xai.json", include_str!("../providers/xai.json")),
        (
            "grok_build.json",
            include_str!("../providers/grok_build.json"),
        ),
    ];

    pub fn embedded_default() -> Self {
        let mut providers = Vec::new();
        for (_, json_str) in Self::EMBEDDED_PROVIDER_FILES {
            if let Ok(def) = serde_json::from_str::<ProviderDefinition>(json_str) {
                providers.push(def);
            }
        }

        ProviderRegistry { providers }
    }

    pub fn load_from_dir_or_default(dir: Option<&std::path::Path>) -> Self {
        let mut registry = Self::embedded_default();
        registry.overlay_dir(std::path::Path::new("providers"), false);
        if let Some(dir) = dir {
            registry.overlay_dir(dir, false);
        }
        registry
    }

    /// Overlay every `*.json` manifest in `dir` onto the registry, by file
    /// name: a manifest replaces the entry with its id, else is appended.
    /// Unreadable or malformed files are skipped. `skip_generated` ignores
    /// files `providers sync` wrote (see `provider_sync`).
    pub(crate) fn overlay_dir(&mut self, dir: &std::path::Path, skip_generated: bool) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        // read_dir order is filesystem-defined; registry order breaks
        // matching ties, so load by file name.
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            if skip_generated
                && serde_json::from_str::<serde_json::Value>(&content)
                    .is_ok_and(|v| v.get(crate::provider_sync::GENERATED_KEY).is_some())
            {
                continue;
            }
            if let Ok(def) = serde_json::from_str::<ProviderDefinition>(&content) {
                match self.providers.iter().position(|p| p.id == def.id) {
                    Some(pos) => self.providers[pos] = def,
                    None => self.providers.push(def),
                }
            }
        }
    }

    pub fn resolve_provider_id(&self, identifier: &str) -> Option<&ProviderDefinition> {
        let norm = identifier.to_lowercase();
        let target_id = match norm.as_str() {
            "agy" | "antigravity" | "gemini" => "google_gemini",
            "cloudcode" => "google_cloudcode",
            "claude" => "anthropic",
            "codex" => "openai-codex",
            "muse" => "meta",
            "kimi" | "moonshot" => "kimi",
            "grok" => "grok_build",
            other => other,
        };

        self.providers.iter().find(|p| {
            p.id.eq_ignore_ascii_case(target_id) || p.name.eq_ignore_ascii_case(target_id)
        })
    }

    pub fn detect_provider(
        &self,
        headers: &BTreeMap<String, String>,
        host: Option<&str>,
        path: Option<&str>,
        body: Option<&serde_json::Value>,
    ) -> Option<&ProviderDefinition> {
        let mut best_match: Option<(&ProviderDefinition, i32)> = None;

        // A host some provider declares is identity: only the providers that
        // declare it compete (path, header and model evidence then choose
        // among them, e.g. chatgpt.com's openai vs openai-codex). Without
        // this, a generic `/v1/chat/completions` path pattern would beat a
        // custom OpenAI-compatible endpoint the store taught us about. An
        // undeclared host falls back to scoring every provider.
        let host = host.map(str::trim).filter(|h| !h.is_empty());
        let host_claimed = host.is_some_and(|h| {
            self.providers
                .iter()
                .any(|p| p.matching.hosts.iter().any(|t| host_covers(t, h)))
        });

        for provider in &self.providers {
            if host_claimed
                && !host.is_some_and(|h| provider.matching.hosts.iter().any(|t| host_covers(t, h)))
            {
                continue;
            }
            let mut score = 0;

            for rule in &provider.matching.header_signatures {
                if rule.matches_header(headers) {
                    score += 10;
                }
            }

            if let Some(h) = host {
                if !h.is_empty()
                    && provider
                        .matching
                        .hosts
                        .iter()
                        .any(|target| host_covers(target, h))
                {
                    score += 15;
                }
            }

            if let Some(p) = path {
                let norm_path = normalize_match_path(p);
                if !norm_path.is_empty()
                    && provider.matching.url_patterns.iter().any(|pat| {
                        let clean = pat.trim_start_matches('^').to_lowercase();
                        norm_path.to_lowercase().starts_with(&clean)
                    })
                {
                    score += 15;
                }
            }

            if let Some(val) = body {
                if let Some(model_str) =
                    extract_string_by_pointers(val, &provider.payload_aliases.model)
                {
                    let model_lower = model_str.to_lowercase();
                    for pat in provider.model_patterns() {
                        let pat_lower = pat.to_lowercase();
                        if pat_lower == "/" {
                            if model_lower.contains('/') {
                                score += 5;
                                break;
                            }
                        } else if !pat_lower.is_empty() && model_lower.contains(&pat_lower) {
                            score += 20;
                            break;
                        }
                    }
                }
            }

            if score > 0 {
                if let Some((_, best_score)) = best_match {
                    if score > best_score {
                        best_match = Some((provider, score));
                    }
                } else {
                    best_match = Some((provider, score));
                }
            }
        }

        best_match.map(|(p, _)| p)
    }

    /// Provider whose declared catalog endpoint this request is.
    pub fn catalog_for_host_path(&self, host: &str, path: &str) -> Option<&ProviderDefinition> {
        let host = host.to_lowercase();
        let path = path.split('?').next().unwrap_or(path);
        self.providers.iter().find(|provider| {
            let Some(catalog) = &provider.catalog else {
                return false;
            };
            catalog.path == path
                && provider
                    .matching
                    .hosts
                    .iter()
                    .any(|target| host_covers(target, &host))
        })
    }

    /// Provider by its declared id.
    pub fn by_id(&self, id: &str) -> Option<&ProviderDefinition> {
        self.providers.iter().find(|provider| provider.id == id)
    }

    /// True when `host` matches any provider's declared capture hosts
    /// (exact, case-insensitive, or subdomain suffix match). Hosts that do
    /// not match (OAuth endpoints, model-catalog CDNs, telemetry) should be
    /// tunneled untouched rather than TLS-intercepted, so their real
    /// certificates reach the client and auth flows survive.
    pub fn is_capture_host(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        self.providers.iter().any(|p| {
            p.matching
                .hosts
                .iter()
                .any(|target| host_covers(target, host))
        })
    }

    pub fn is_category_b_header(&self, header_name: &str) -> bool {
        let name_lower = header_name.to_lowercase();
        if name_lower == "authorization" || name_lower == "x-api-key" || name_lower == "api-key" {
            return false;
        }

        if name_lower == "anthropic-version"
            || name_lower == "anthropic-beta"
            || name_lower == "openai-beta"
            || name_lower == "openai-organization"
            || name_lower == "user-agent"
            || name_lower == "x-app"
            || name_lower == "x-client-investigation-id"
            || name_lower == "x-goog-api-client"
            || name_lower == "x-goog-user-project"
            || name_lower == "x-anthropic-billing-header"
            || name_lower.starts_with("x-stainless-")
            || name_lower == "http-referer"
            || name_lower == "x-title"
        {
            return true;
        }

        for provider in &self.providers {
            for rule in &provider.matching.header_signatures {
                if rule.header.to_lowercase() == name_lower {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod capture_host_tests {
    use super::*;

    #[test]
    fn host_covers_regional_siblings_but_never_leaves_the_parent_domain() {
        let vertex = "aiplatform.googleapis.com";
        assert!(host_covers(vertex, "aiplatform.googleapis.com"));
        assert!(host_covers(vertex, "us-central1-aiplatform.googleapis.com"));
        assert!(host_covers(vertex, "x.aiplatform.googleapis.com"));
        assert!(!host_covers(vertex, "notaiplatform.googleapis.com"));
        assert!(!host_covers(vertex, "googleapis.com"));
        assert!(!host_covers("openai.com", "evil-openai.com"));
        assert!(host_covers("openai.com", "api.openai.com"));
        assert!(host_covers("api.openai.com", "x-api.openai.com"));
        let reg = ProviderRegistry::embedded_default();
        assert!(reg.is_capture_host("europe-west4-aiplatform.googleapis.com"));
    }

    #[test]
    fn every_declared_catalog_is_usable() {
        let reg = ProviderRegistry::embedded_default();
        let with_catalog: Vec<&ProviderDefinition> = reg
            .providers
            .iter()
            .filter(|p| p.catalog.is_some())
            .collect();
        assert!(
            with_catalog.len() >= 7,
            "expected catalog endpoints on the listing providers, got {}",
            with_catalog.len()
        );
        for provider in with_catalog {
            let catalog = provider.catalog.as_ref().unwrap();
            assert!(
                catalog.path.starts_with('/'),
                "{}: catalog path must be a path",
                provider.id
            );
            assert!(
                catalog.listing_pointer.starts_with('/'),
                "{}: listing pointer must be a JSON pointer",
                provider.id
            );
            assert!(
                matches!(catalog.origin.as_str(), "direct" | "gateway"),
                "{}: origin must be direct or gateway, got {}",
                provider.id,
                catalog.origin
            );
            assert!(!catalog.model_field.is_empty());
        }
    }

    #[test]
    fn a_gateway_listing_is_declared_as_a_gateway() {
        let reg = ProviderRegistry::embedded_default();
        assert_eq!(
            reg.by_id("openrouter")
                .and_then(|p| p.catalog.as_ref())
                .map(|c| c.origin.as_str()),
            Some("gateway")
        );
        assert_eq!(
            reg.by_id("anthropic")
                .and_then(|p| p.catalog.as_ref())
                .map(|c| c.origin.as_str()),
            Some("direct")
        );
    }

    #[test]
    fn catalog_endpoints_resolve_by_host_and_path() {
        let reg = ProviderRegistry::embedded_default();
        assert_eq!(
            reg.catalog_for_host_path("api.anthropic.com", "/v1/models")
                .map(|p| p.id.as_str()),
            Some("anthropic")
        );
        let codex = reg
            .catalog_for_host_path(
                "chatgpt.com",
                "/backend-api/codex/models?client_version=0.155.1",
            )
            .expect("subscription catalog is declared separately from the public API");
        assert_eq!(codex.id, "openai-codex");
        let catalog = codex.catalog.as_ref().unwrap();
        assert_eq!(catalog.listing_pointer, "/models");
        assert_eq!(catalog.model_field, "slug");
        assert_eq!(catalog.origin, "direct");
        assert!(
            reg.catalog_for_host_path("api.openai.com", "/backend-api/codex/models")
                .is_none()
        );
        // Query strings do not change which endpoint this is.
        assert_eq!(
            reg.catalog_for_host_path("api.openai.com", "/v1/models?limit=2")
                .map(|p| p.id.as_str()),
            Some("openai")
        );
        assert!(
            reg.catalog_for_host_path("api.anthropic.com", "/v1/messages")
                .is_none(),
            "an inference endpoint is not a catalog listing"
        );
    }

    #[test]
    fn every_checked_in_manifest_is_embedded() {
        // A manifest that is not embedded is invisible to an installed daemon
        // (kimi, fireworks and xai were, until this guard existed).
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("providers");
        let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(".json"))
            .collect();
        on_disk.sort();
        let mut embedded: Vec<String> = ProviderRegistry::EMBEDDED_PROVIDER_FILES
            .iter()
            .map(|(n, _)| n.to_string())
            .collect();
        embedded.sort();
        assert_eq!(on_disk, embedded);
        for (name, content) in ProviderRegistry::EMBEDDED_PROVIDER_FILES {
            assert_eq!(
                std::fs::read_to_string(dir.join(name)).unwrap(),
                *content,
                "{name}"
            );
            serde_json::from_str::<ProviderDefinition>(content)
                .unwrap_or_else(|e| panic!("{name} does not parse: {e}"));
        }
    }

    #[test]
    fn a_declared_host_narrows_detection_to_the_providers_that_declare_it() {
        let reg = ProviderRegistry::embedded_default();
        let none = BTreeMap::new();
        // api.x.ai's own path wins; a generic OpenAI path on a declared host
        // is not stolen by an earlier provider that merely has that path.
        let xai = reg.detect_provider(&none, Some("api.x.ai"), Some("/v1/chat/completions"), None);
        assert_eq!(xai.map(|p| p.id.as_str()), Some("xai"));
        let grok = reg.detect_provider(
            &none,
            Some("cli-chat-proxy.grok.com"),
            Some("/v1/responses"),
            None,
        );
        assert_eq!(grok.map(|p| p.id.as_str()), Some("grok_build"));
        // An undeclared host still falls back to scoring every provider.
        let unknown = reg.detect_provider(
            &none,
            Some("gateway.unknown.example"),
            Some("/v1/messages"),
            None,
        );
        assert_eq!(unknown.map(|p| p.id.as_str()), Some("anthropic"));
    }

    #[test]
    fn manifest_files_load_in_name_order() {
        let dir = tempfile::tempdir().unwrap();
        let def = |id: &str| {
            let mut v: serde_json::Value =
                serde_json::from_str(ProviderRegistry::EMBEDDED_PROVIDER_FILES[0].1).unwrap();
            v["id"] = id.into();
            v.to_string()
        };
        for name in ["c.json", "a.json", "b.json"] {
            std::fs::write(dir.path().join(name), def(&name.replace(".json", ""))).unwrap();
        }
        let mut reg = ProviderRegistry { providers: vec![] };
        reg.overlay_dir(dir.path(), false);
        let ids: Vec<_> = reg.providers.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c"]);
    }

    #[test]
    fn test_is_capture_host_classification() {
        let reg = ProviderRegistry::embedded_default();
        // Provider API hosts: intercepted.
        assert!(reg.is_capture_host("api.anthropic.com"));
        assert!(reg.is_capture_host("API.ANTHROPIC.COM"));
        assert!(reg.is_capture_host("api.openai.com"));
        assert!(reg.is_capture_host("cloudcode-pa.googleapis.com"));
        // Grok Build's native chat sampler; without this its inference
        // CONNECTs are blind-tunneled and only tokenize calls are seen.
        assert!(reg.is_capture_host("cli-chat-proxy.grok.com"));
        // Subdomain suffix match.
        assert!(reg.is_capture_host("eu.api.anthropic.com"));
        // Auth / catalog / telemetry hosts: tunneled, never MITM'd.
        assert!(!reg.is_capture_host("console.anthropic.com"));
        assert!(!reg.is_capture_host("auth.openai.com"));
        assert!(!reg.is_capture_host("models.dev"));
        assert!(!reg.is_capture_host("registry.npmjs.org"));
        assert!(!reg.is_capture_host(""));
    }
}
