//! Provider identity read from pi's model store.
//!
//! pi keeps one entry per provider in `<agent-dir>/models-store.json` and lets
//! users add or redirect providers in `<agent-dir>/models.json`. Snoop reads
//! both to learn *which providers exist and where they are served*: provider
//! id, endpoint host, base path, and the API dialect the store names. It reads
//! nothing at model level (ids, cost, context, thinking maps) and never reads
//! credentials (`apiKey`, `headers`).
//!
//! The store is advisory. A missing, unreadable, or corrupt file yields an
//! empty [`PiStore`] that records why; capture falls back to the checked-in
//! manifests and is never blocked.
//!
//! # The host rule
//!
//! One rule turns a `baseUrl` into a capture host. `snoop-hook.cjs`
//! (`hostFromBaseUrl`) implements the identical rule in JavaScript; the
//! `provider_store_conformance_test` runs both against the same fixtures.
//!
//! 0. Trim ASCII whitespace.
//! 1. Remove every `{...}` template token (`https://{location}-aiplatform…`).
//! 2. The scheme must be `http`, `https`, `ws`, or `wss`; otherwise no host.
//! 3. The authority ends at the first `/`, `?`, or `#`; drop `user@`.
//! 4. Split a trailing `:port` (bracketed IPv6 keeps its brackets).
//! 5. Lowercase, strip leading characters outside `[a-z0-9]` (a template
//!    token leaves `-aiplatform…` or `.example.com`), strip trailing dots.
//! 6. The remainder must be a DNS-style name or a bracketed IPv6 literal.
//!
//! The result is a bare hostname. A host matches a request host when equal or
//! when the request host ends with `.<host>` (suffix match), so
//! `aiplatform.googleapis.com` covers every `<region>-aiplatform…` host.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub const STORE_FILE: &str = "models-store.json";
pub const OVERRIDES_FILE: &str = "models.json";

/// Refuse to parse a pathological file; the live store is under 1 MB.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// A `baseUrl` split by the host rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    /// Path without trailing slashes; empty for the root.
    pub path: String,
}

impl BaseUrl {
    /// Explicit port, else the scheme's default.
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(match self.scheme.as_str() {
            "http" | "ws" => 80,
            _ => 443,
        })
    }
}

fn strip_templates(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find('{') {
        match rest[open..].find('}') {
            Some(close) => {
                out.push_str(&rest[..open]);
                rest = &rest[open + close + 1..];
            }
            None => break,
        }
    }
    out.push_str(rest);
    out
}

fn valid_host(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return !inner.is_empty()
            && inner
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.');
    }
    let mut chars = host.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// Split a base URL by the host rule (module docs). `None` when no usable
/// host remains.
pub fn split_base_url(raw: &str) -> Option<BaseUrl> {
    let cleaned = strip_templates(raw.trim_ascii());
    let (scheme, rest) = cleaned.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "ws" | "wss") {
        return None;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let path = tail.split(['?', '#']).next().unwrap_or("");
    let path = path.trim_end_matches('/').to_string();

    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let (host_raw, port_raw) = if hostport.starts_with('[') {
        match hostport.find(']') {
            Some(end) => (&hostport[..=end], hostport[end + 1..].strip_prefix(':')),
            None => (hostport, None),
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p)),
            _ => (hostport, None),
        }
    };

    let mut host = host_raw.to_ascii_lowercase();
    if !host.starts_with('[') {
        host = host
            .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
            .trim_end_matches('.')
            .to_string();
    }
    if host.is_empty() || !valid_host(&host) {
        return None;
    }
    let port = port_raw.and_then(|p| p.parse::<u16>().ok());
    Some(BaseUrl {
        scheme,
        host,
        port,
        path,
    })
}

/// The capture host for a base URL: [`split_base_url`]'s hostname.
pub fn host_from_base_url(raw: &str) -> Option<String> {
    split_base_url(raw).map(|b| b.host)
}

/// One place a provider is served: a host, path prefix, and the store's `api`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Endpoint {
    pub host: String,
    pub scheme: String,
    pub port: Option<u16>,
    pub base_path: String,
    /// The store's API dialect for this endpoint (`anthropic-messages`, …).
    pub api: Option<String>,
}

impl Endpoint {
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(match self.scheme.as_str() {
            "http" | "ws" => 80,
            _ => 443,
        })
    }
}

/// One provider as pi describes it. Endpoints are sorted and deduplicated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreProvider {
    pub id: String,
    pub name: Option<String>,
    pub endpoints: Vec<Endpoint>,
}

impl StoreProvider {
    pub fn hosts(&self) -> BTreeSet<String> {
        self.endpoints.iter().map(|e| e.host.clone()).collect()
    }

    pub fn apis(&self) -> BTreeSet<String> {
        self.endpoints
            .iter()
            .filter_map(|e| e.api.clone())
            .collect()
    }
}

/// How one input file fared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceState {
    Loaded,
    Missing,
    Unreadable(String),
    Corrupt(String),
}

impl SourceState {
    pub fn is_loaded(&self) -> bool {
        matches!(self, SourceState::Loaded)
    }

    pub fn describe(&self) -> String {
        match self {
            SourceState::Loaded => "loaded".to_string(),
            SourceState::Missing => "missing".to_string(),
            SourceState::Unreadable(e) => format!("unreadable: {e}"),
            SourceState::Corrupt(e) => format!("corrupt: {e}"),
        }
    }
}

/// Providers read from pi's store and overrides, sorted by id.
#[derive(Debug, Clone)]
pub struct PiStore {
    pub providers: Vec<StoreProvider>,
    pub store_state: SourceState,
    pub overrides_state: SourceState,
    pub store_path: Option<PathBuf>,
    pub overrides_path: Option<PathBuf>,
}

/// pi's agent directory: `PI_CODING_AGENT_DIR` (a leading `~/` expands to
/// home), else `~/.pi/agent`. `env` is injected so tests never touch the
/// process environment.
pub fn agent_dir_from(env: &dyn Fn(&str) -> Option<OsString>) -> PathBuf {
    let home = env("HOME")
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
        .unwrap_or_default();
    match env("PI_CODING_AGENT_DIR").filter(|v| !v.is_empty()) {
        Some(dir) => {
            let dir = PathBuf::from(dir);
            match dir.strip_prefix("~") {
                Ok(rest) => home.join(rest),
                Err(_) => dir,
            }
        }
        None => home.join(".pi").join("agent"),
    }
}

pub fn default_agent_dir() -> PathBuf {
    agent_dir_from(&|k| std::env::var_os(k))
}

fn read_json(path: &Path) -> (Option<Value>, SourceState) {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (None, SourceState::Missing),
        Err(e) => return (None, SourceState::Unreadable(e.to_string())),
        Ok(m) if m.len() > MAX_FILE_BYTES => {
            return (
                None,
                SourceState::Unreadable(format!("{} bytes exceeds {MAX_FILE_BYTES}", m.len())),
            );
        }
        Ok(_) => {}
    }
    match std::fs::read_to_string(path) {
        Err(e) => (None, SourceState::Unreadable(e.to_string())),
        Ok(text) => parse_json(&text),
    }
}

fn parse_json(text: &str) -> (Option<Value>, SourceState) {
    match serde_json::from_str::<Value>(text) {
        Ok(v) if v.is_object() => (Some(v), SourceState::Loaded),
        Ok(_) => (
            None,
            SourceState::Corrupt("top level is not an object".into()),
        ),
        Err(e) => (None, SourceState::Corrupt(e.to_string())),
    }
}

#[derive(Default)]
struct Acc {
    name: Option<String>,
    endpoints: BTreeSet<Endpoint>,
}

fn nonempty_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim_ascii)
        .filter(|s| !s.is_empty())
}

fn add_endpoint(acc: &mut Acc, base_url: Option<&str>, api: Option<&str>) {
    let Some(url) = base_url.and_then(split_base_url) else {
        return;
    };
    acc.endpoints.insert(Endpoint {
        host: url.host,
        scheme: url.scheme,
        port: url.port,
        base_path: url.path,
        api: api.map(str::to_string),
    });
}

/// `models` is a list in the live store and an id-keyed map in `models.json`
/// examples; accept both and skip anything that is not an object.
fn model_entries(provider: &Value) -> Vec<&Value> {
    match provider.get("models") {
        Some(Value::Array(items)) => items.iter().filter(|m| m.is_object()).collect(),
        Some(Value::Object(map)) => map.values().filter(|m| m.is_object()).collect(),
        _ => Vec::new(),
    }
}

/// Only `baseUrl`/`api` are read at provider and model level. A provider-level
/// `api` is the default for endpoints that do not name their own.
fn collect_provider(acc: &mut Acc, provider: &Value) {
    let provider_api = nonempty_str(provider, "api");
    if let Some(url) = nonempty_str(provider, "baseUrl") {
        add_endpoint(acc, Some(url), provider_api);
    }
    for model in model_entries(provider) {
        let url = nonempty_str(model, "baseUrl").or_else(|| nonempty_str(provider, "baseUrl"));
        add_endpoint(acc, url, nonempty_str(model, "api").or(provider_api));
    }
}

impl PiStore {
    pub fn empty() -> Self {
        PiStore {
            providers: Vec::new(),
            store_state: SourceState::Missing,
            overrides_state: SourceState::Missing,
            store_path: None,
            overrides_path: None,
        }
    }

    /// Build from file contents; `None` means the file does not exist. Pure,
    /// for tests and fixtures.
    pub fn from_sources(store_json: Option<&str>, overrides_json: Option<&str>) -> Self {
        let store = store_json
            .map(parse_json)
            .unwrap_or((None, SourceState::Missing));
        let overrides = overrides_json
            .map(parse_json)
            .unwrap_or((None, SourceState::Missing));
        Self::assemble(store, overrides, None, None)
    }

    /// Read `<dir>/models-store.json` and `<dir>/models.json`. Never panics
    /// and never fails: problems are recorded in the `*_state` fields.
    pub fn load(dir: &Path) -> Self {
        let store_path = dir.join(STORE_FILE);
        let overrides_path = dir.join(OVERRIDES_FILE);
        let store = read_json(&store_path);
        let overrides = read_json(&overrides_path);
        Self::assemble(store, overrides, Some(store_path), Some(overrides_path))
    }

    pub fn load_default() -> Self {
        Self::load(&default_agent_dir())
    }

    fn assemble(
        store: (Option<Value>, SourceState),
        overrides: (Option<Value>, SourceState),
        store_path: Option<PathBuf>,
        overrides_path: Option<PathBuf>,
    ) -> Self {
        let mut accs: BTreeMap<String, Acc> = BTreeMap::new();

        // The store is a map of provider id -> provider object.
        if let Some(Value::Object(map)) = &store.0 {
            for (id, provider) in map {
                if id.trim_ascii().is_empty() || !provider.is_object() {
                    continue;
                }
                collect_provider(accs.entry(id.clone()).or_default(), provider);
            }
        }
        // models.json nests them under "providers"; it adds and redirects.
        if let Some(Value::Object(top)) = &overrides.0 {
            if let Some(Value::Object(map)) = top.get("providers") {
                for (id, provider) in map {
                    if id.trim_ascii().is_empty() || !provider.is_object() {
                        continue;
                    }
                    let acc = accs.entry(id.clone()).or_default();
                    if let Some(name) = nonempty_str(provider, "name") {
                        acc.name = Some(name.to_string());
                    }
                    collect_provider(acc, provider);
                }
            }
        }

        let providers = accs
            .into_iter()
            .map(|(id, acc)| StoreProvider {
                id,
                name: acc.name,
                endpoints: acc.endpoints.into_iter().collect(),
            })
            .collect();
        PiStore {
            providers,
            store_state: store.1,
            overrides_state: overrides.1,
            store_path,
            overrides_path,
        }
    }

    /// Every capture host the store names, sorted. This is the set the
    /// interceptor's `deriveStoreHosts` must reproduce.
    pub fn hosts(&self) -> BTreeSet<String> {
        self.providers.iter().flat_map(|p| p.hosts()).collect()
    }

    pub fn provider(&self, id: &str) -> Option<&StoreProvider> {
        self.providers.iter().find(|p| p.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(store: &str) -> Vec<String> {
        PiStore::from_sources(Some(store), None)
            .hosts()
            .into_iter()
            .collect()
    }

    #[test]
    fn host_rule_handles_templates_ports_and_userinfo() {
        let cases = [
            ("https://api.anthropic.com", Some("api.anthropic.com")),
            ("HTTPS://API.Anthropic.COM/v1/", Some("api.anthropic.com")),
            (
                "https://{location}-aiplatform.googleapis.com",
                Some("aiplatform.googleapis.com"),
            ),
            ("https://{region}.example.com/v1", Some("example.com")),
            (
                "https://user:pw@gw.example.com:8443/v1",
                Some("gw.example.com"),
            ),
            ("http://localhost:11434/v1", Some("localhost")),
            ("http://[::1]:8080/v1", Some("[::1]")),
            ("https://example.com./v1", Some("example.com")),
            ("https://{host}", None),
            ("api.anthropic.com", None),
            ("ftp://example.com", None),
            ("https://exa mple.com", None),
            ("https://", None),
            ("", None),
        ];
        for (raw, want) in cases {
            assert_eq!(host_from_base_url(raw).as_deref(), want, "{raw}");
        }
    }

    #[test]
    fn split_keeps_port_and_path() {
        let u = split_base_url("https://gw.example.com:8443/proxy/v1/").unwrap();
        assert_eq!(u.host, "gw.example.com");
        assert_eq!(u.port, Some(8443));
        assert_eq!(u.path, "/proxy/v1");
        assert_eq!(u.effective_port(), 8443);
        let u = split_base_url("http://127.0.0.1/x").unwrap();
        assert_eq!(u.effective_port(), 80);
        assert_eq!(split_base_url("https://api.x.ai").unwrap().path, "");
    }

    #[test]
    fn reads_providers_endpoints_and_apis_from_the_store() {
        let store = PiStore::from_sources(
            Some(
                r#"{
              "anthropic": {"models": [
                {"id": "m1", "baseUrl": "https://api.anthropic.com", "api": "anthropic-messages", "cost": {"input": 1}},
                {"id": "m2", "baseUrl": "https://api.anthropic.com", "api": "anthropic-messages"}
              ]},
              "fireworks": {"models": [
                {"id": "a", "baseUrl": "https://api.fireworks.ai/inference", "api": "anthropic-messages"},
                {"id": "b", "baseUrl": "https://api.fireworks.ai/inference/v1", "api": "openai-completions"}
              ]}
            }"#,
            ),
            None,
        );
        assert!(store.store_state.is_loaded());
        assert_eq!(store.overrides_state, SourceState::Missing);
        let ids: Vec<_> = store.providers.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["anthropic", "fireworks"]);
        assert_eq!(
            store.provider("anthropic").unwrap().endpoints.len(),
            1,
            "deduplicated"
        );
        let fw = store.provider("fireworks").unwrap();
        assert_eq!(
            fw.hosts().into_iter().collect::<Vec<_>>(),
            ["api.fireworks.ai"]
        );
        assert_eq!(
            fw.apis().into_iter().collect::<Vec<_>>(),
            ["anthropic-messages", "openai-completions"]
        );
    }

    #[test]
    fn provider_level_base_url_and_map_shaped_models_are_accepted() {
        assert_eq!(
            hosts(
                r#"{"custom_provider": {"baseUrl": "https://custom-ai-host.internal/v1",
                "models": {"m": {"baseUrl": "https://model-host.internal/v1"}}}}"#
            ),
            ["custom-ai-host.internal", "model-host.internal"]
        );
    }

    #[test]
    fn malformed_entries_are_skipped_not_fatal() {
        let store = PiStore::from_sources(
            Some(
                r#"{"ok": {"models": [{"baseUrl": "https://ok.example.com"}, 7, null, {"baseUrl": 3}]},
                    "nullp": null, "listp": [], "": {"baseUrl": "https://empty-id.example.com"},
                    "nourl": {"models": [{"id": "x"}]}}"#,
            ),
            None,
        );
        assert_eq!(
            store.hosts().into_iter().collect::<Vec<_>>(),
            ["ok.example.com"]
        );
        // A provider with no usable baseUrl is still listed (as a gap).
        assert!(store.provider("nourl").unwrap().endpoints.is_empty());
    }

    #[test]
    fn corrupt_store_is_reported_and_yields_no_providers() {
        for bad in ["{ invalid_json_syntax: [ ", "", "[1,2]", "null", "\"s\""] {
            let store = PiStore::from_sources(Some(bad), None);
            assert!(store.providers.is_empty(), "{bad:?}");
            assert!(
                matches!(store.store_state, SourceState::Corrupt(_)),
                "{bad:?} -> {:?}",
                store.store_state
            );
        }
    }

    #[test]
    fn missing_store_is_not_an_error() {
        let store = PiStore::from_sources(None, None);
        assert!(store.providers.is_empty());
        assert_eq!(store.store_state, SourceState::Missing);
        let dir = tempfile::tempdir().unwrap();
        let store = PiStore::load(&dir.path().join("does-not-exist"));
        assert_eq!(store.store_state, SourceState::Missing);
        assert!(store.hosts().is_empty());
    }

    #[test]
    fn unreadable_store_does_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file should be.
        std::fs::create_dir(dir.path().join(STORE_FILE)).unwrap();
        std::fs::write(dir.path().join(OVERRIDES_FILE), [0xff, 0xfe, 0x00]).unwrap();
        let store = PiStore::load(dir.path());
        assert!(matches!(store.store_state, SourceState::Unreadable(_)));
        assert!(matches!(store.overrides_state, SourceState::Unreadable(_)));
        assert!(store.providers.is_empty());
    }

    #[test]
    fn models_json_adds_custom_endpoints_and_names() {
        let store = PiStore::from_sources(
            Some(
                r#"{"anthropic": {"models": [{"baseUrl": "https://api.anthropic.com", "api": "anthropic-messages"}]}}"#,
            ),
            Some(
                r#"{"providers": {
                  "abliteration-ai": {"name": "Abliteration AI", "baseUrl": "https://api.abliteration.ai/v1", "api": "openai-responses", "apiKey": "!secret-command"},
                  "anthropic": {"baseUrl": "https://gateway.corp.example/anthropic"},
                  "ollama": {"baseUrl": "http://localhost:11434/v1", "api": "openai-completions",
                             "models": [{"id": "llama3"}]}
                }}"#,
            ),
        );
        assert_eq!(
            store.hosts().into_iter().collect::<Vec<_>>(),
            [
                "api.abliteration.ai",
                "api.anthropic.com",
                "gateway.corp.example",
                "localhost"
            ]
        );
        let abl = store.provider("abliteration-ai").unwrap();
        assert_eq!(abl.name.as_deref(), Some("Abliteration AI"));
        assert_eq!(abl.endpoints[0].api.as_deref(), Some("openai-responses"));
        // The override adds an endpoint; the store's own survives.
        assert_eq!(store.provider("anthropic").unwrap().endpoints.len(), 2);
        // Credentials are never read into the model.
        assert!(!format!("{store:?}").contains("secret-command"));
    }

    #[test]
    fn corrupt_overrides_do_not_discard_the_store() {
        let store = PiStore::from_sources(
            Some(r#"{"p": {"baseUrl": "https://p.example.com"}}"#),
            Some("{ nope"),
        );
        assert!(store.store_state.is_loaded());
        assert!(matches!(store.overrides_state, SourceState::Corrupt(_)));
        assert_eq!(
            store.hosts().into_iter().collect::<Vec<_>>(),
            ["p.example.com"]
        );
    }

    #[test]
    fn agent_dir_resolution() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| OsString::from(v))
            }
        };
        assert_eq!(
            agent_dir_from(&env(&[("HOME", "/h")])),
            PathBuf::from("/h/.pi/agent")
        );
        assert_eq!(
            agent_dir_from(&env(&[("HOME", "/h"), ("PI_CODING_AGENT_DIR", "/x/agent")])),
            PathBuf::from("/x/agent")
        );
        assert_eq!(
            agent_dir_from(&env(&[("HOME", "/h"), ("PI_CODING_AGENT_DIR", "~/alt")])),
            PathBuf::from("/h/alt")
        );
        assert_eq!(
            agent_dir_from(&env(&[("HOME", "/h"), ("PI_CODING_AGENT_DIR", "")])),
            PathBuf::from("/h/.pi/agent")
        );
    }
}
