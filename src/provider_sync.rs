//! Reconcile pi's provider store with snoop's provider manifests.
//!
//! Provider identity (which providers exist, where they are served, which API
//! dialect they speak) comes from [`PiStore`]. What the store cannot supply
//! stays in `providers/*.json`: payload and SSE pointers, redaction rules,
//! endpoint path shapes, auth header names. This module joins the two.
//!
//! For every store provider `P`, for every endpoint `(host, base_path, api)`:
//!
//! 1. **Covered.** A manifest host covers the endpoint host (equal or suffix,
//!    [`host_covers`]). `P` is attributed to that manifest. A local host
//!    (loopback, private, single-label) is not identity, so it is covered only
//!    by a manifest that also lists the endpoint's port (Ollama on 11434).
//!    With several covering manifests the best is the one whose `store_apis`
//!    names `P`'s api, then one whose id equals `P`'s id, then the lowest id.
//! 2. **Extension.** Uncovered, but a manifest has `P`'s id (the same provider
//!    redirected to another host). The host is added to that manifest at
//!    runtime.
//! 3. **Derived.** Uncovered and no manifest has `P`'s id. `P` gets a derived
//!    definition (id = store id) whose dialect sections are cloned from the
//!    manifest whose `store_apis` names the endpoint's api. An api no manifest
//!    names yields an empty dialect: the host is captured and attributed, the
//!    body is not parsed, and the status report lists the gap.
//! 4. **Shared.** Two store providers with the same uncovered
//!    `(host, base_path)`: the lexicographically first store id owns it, the
//!    others are attributed to it. Registry order is deterministic (embedded
//!    manifests, then files by name, then derived definitions by id), and
//!    ties in `detect_provider` go to the earliest entry.
//!
//! `plan` reports which generated manifests drifted from the store; `apply`
//! writes derived definitions as `<id>.json` files marked `"generated"`.
//! Hand-written manifests are never rewritten.

use crate::pi_store::{Endpoint, PiStore, SourceState, StoreProvider};
use crate::provider_matcher::{
    PayloadAliases, ProviderDefinition, ProviderMatching, ProviderRegistry, SystemPromptConfig,
    ToolsConfig, host_covers,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Key marking a generated manifest file (see `plan` and `apply`).
pub const GENERATED_KEY: &str = "generated";
pub const DERIVED_VERSION: &str = "store-derived";

/// True for hosts that name a machine, not a service: loopback, private and
/// link-local addresses, `*.local`, `*.localhost`, single-label names.
pub fn is_local_host(host: &str) -> bool {
    if host.starts_with('[') {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified();
    }
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || !host.contains('.')
}

/// How one store provider resolves.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ProviderResolution {
    pub store_id: String,
    pub hosts: Vec<String>,
    pub apis: Vec<String>,
    /// Manifests covering at least one endpoint host, best match first.
    pub covered_by: Vec<String>,
    /// Derived definition carrying this provider's uncovered endpoints.
    pub derived_id: Option<String>,
    /// Owner of the uncovered endpoints when another store provider holds them.
    pub shared_with: Option<String>,
    /// Manifest the derived dialect was cloned from.
    pub dialect_from: Option<String>,
    /// Store apis no manifest names (dialect unknown).
    pub unmapped_apis: Vec<String>,
    /// Why snoop cannot attribute this provider at all.
    pub gap: Option<String>,
    pub notes: Vec<String>,
}

impl ProviderResolution {
    pub fn attributed_to(&self) -> Option<&str> {
        self.covered_by
            .first()
            .map(String::as_str)
            .or(self.derived_id.as_deref())
            .or(self.shared_with.as_deref())
    }
}

/// A manifest with no store counterpart, or hosts the store does not supply.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ManifestGap {
    pub id: String,
    /// True when no store provider maps to this manifest at all.
    pub manual_only: bool,
    /// Manifest hosts the store does not name (kept as the offline fallback).
    pub hosts_not_in_store: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Reconciliation {
    pub store_state: String,
    pub overrides_state: String,
    /// False when the store or models.json is corrupt/unreadable, or neither
    /// exists: `sync` then changes nothing.
    pub usable: bool,
    pub resolutions: Vec<ProviderResolution>,
    #[serde(skip)]
    pub derived: Vec<ProviderDefinition>,
    /// `(manifest id, host)` pairs added to manifests at runtime.
    pub extensions: Vec<(String, String)>,
    pub manifests: Vec<ManifestGap>,
}

fn state_usable(s: &SourceState) -> bool {
    matches!(s, SourceState::Loaded | SourceState::Missing)
}

fn covering<'a>(registry: &'a ProviderRegistry, e: &Endpoint) -> Vec<&'a ProviderDefinition> {
    let local = is_local_host(&e.host);
    registry
        .providers
        .iter()
        .filter(|m| {
            m.matching.hosts.iter().any(|h| host_covers(h, &e.host))
                && (!local || m.matching.ports.contains(&e.effective_port()))
        })
        .collect()
}

fn template_for<'a>(
    registry: &'a ProviderRegistry,
    embedded: &'a ProviderRegistry,
    api: &str,
) -> Option<&'a ProviderDefinition> {
    registry
        .providers
        .iter()
        .chain(embedded.providers.iter())
        .filter(|p| p.store_apis.iter().any(|a| a == api))
        .min_by(|a, b| a.id.cmp(&b.id))
}

fn derive_definition(
    provider: &StoreProvider,
    owned: &[&Endpoint],
    template: Option<&ProviderDefinition>,
) -> ProviderDefinition {
    let hosts: BTreeSet<String> = owned.iter().map(|e| e.host.clone()).collect();
    let ports: BTreeSet<u16> = owned.iter().map(|e| e.effective_port()).collect();
    // A local host cannot be told from another local server by host alone, so
    // its base path is the only extra evidence. Public hosts match by host.
    let url_patterns: BTreeSet<String> = owned
        .iter()
        .filter(|e| is_local_host(&e.host) && !e.base_path.is_empty())
        .map(|e| format!("^{}", e.base_path))
        .collect();
    let (payload_aliases, system_prompt, tools) = match template {
        Some(t) => (
            t.payload_aliases.clone(),
            t.system_prompt.clone(),
            t.tools.clone(),
        ),
        None => (
            PayloadAliases::default(),
            SystemPromptConfig {
                shape: "none".to_string(),
                json_pointer: None,
                text_field: None,
                json_pointers: Vec::new(),
            },
            ToolsConfig {
                array_pointer: "/tools".to_string(),
                name_pointers: Vec::new(),
            },
        ),
    };
    ProviderDefinition {
        id: provider.id.clone(),
        name: provider.name.clone().unwrap_or_else(|| provider.id.clone()),
        version: DERIVED_VERSION.to_string(),
        matching: ProviderMatching {
            hosts: hosts.into_iter().collect(),
            ports: ports.into_iter().collect(),
            url_patterns: url_patterns.into_iter().collect(),
            header_signatures: Vec::new(),
            model_patterns: Vec::new(),
        },
        payload_aliases,
        system_prompt,
        tools,
        catalog: None,
        tool_contract: None,
        // A derived definition is not a dialect source: its dialect is cloned
        // from a hand-written manifest, never from another derived one.
        store_apis: Vec::new(),
    }
}

/// Join `store` onto `registry`. Pure: nothing is written and the registry is
/// not modified; apply the result with [`ProviderRegistry::apply`].
pub fn reconcile(registry: &ProviderRegistry, store: &PiStore) -> Reconciliation {
    let embedded = ProviderRegistry::embedded_default();
    let mut owners: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut resolutions = Vec::new();
    let mut derived = Vec::new();
    let mut extensions: BTreeSet<(String, String)> = BTreeSet::new();
    let mut bound: BTreeSet<String> = BTreeSet::new();

    // `store.providers` is sorted by id, so ownership of shared hosts is
    // deterministic: the lexicographically first store id wins.
    for provider in &store.providers {
        let apis: Vec<String> = provider.apis().into_iter().collect();
        let mut res = ProviderResolution {
            store_id: provider.id.clone(),
            hosts: provider.hosts().into_iter().collect(),
            apis: apis.clone(),
            covered_by: Vec::new(),
            derived_id: None,
            shared_with: None,
            dialect_from: None,
            unmapped_apis: Vec::new(),
            gap: None,
            notes: Vec::new(),
        };
        if provider.endpoints.is_empty() {
            res.gap = Some("no usable baseUrl in the store".to_string());
            resolutions.push(res);
            continue;
        }

        let mut covered: BTreeMap<String, i32> = BTreeMap::new();
        let mut owned: Vec<&Endpoint> = Vec::new();
        let mut shadowed_by: Option<String> = None;
        for e in &provider.endpoints {
            let cov = covering(registry, e);
            if !cov.is_empty() {
                for m in cov {
                    let mut rank = 0;
                    if e.api.as_ref().is_some_and(|a| m.store_apis.contains(a)) {
                        rank += 2;
                    }
                    if m.id == provider.id {
                        rank += 1;
                    }
                    let slot = covered.entry(m.id.clone()).or_insert(0);
                    *slot = (*slot).max(rank);
                }
                if is_local_host(&e.host) {
                    res.notes.push(format!(
                        "local host {} matched by port {}",
                        e.host,
                        e.effective_port()
                    ));
                }
            } else if registry.providers.iter().any(|m| m.id == provider.id) {
                extensions.insert((provider.id.clone(), e.host.clone()));
                covered.entry(provider.id.clone()).or_insert(1);
                res.notes.push(format!(
                    "{} added to manifest {} at runtime",
                    e.host, provider.id
                ));
            } else {
                let key = (e.host.clone(), e.base_path.clone());
                match owners.get(&key) {
                    Some(owner) if *owner != provider.id => {
                        shadowed_by.get_or_insert_with(|| owner.clone());
                    }
                    _ => {
                        owners.insert(key, provider.id.clone());
                        owned.push(e);
                    }
                }
            }
        }

        let mut ranked: Vec<(String, i32)> = covered.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        res.covered_by = ranked.into_iter().map(|(id, _)| id).collect();
        // Only the best match counts as bound: a manifest that merely shares
        // a host (openai on chatgpt.com) is still manual-only.
        bound.extend(res.covered_by.first().cloned());

        if !owned.is_empty() {
            let mut owned_apis: BTreeSet<&str> =
                owned.iter().filter_map(|e| e.api.as_deref()).collect();
            let template = owned_apis
                .iter()
                .find_map(|api| template_for(registry, &embedded, api));
            res.dialect_from = template.map(|t| t.id.clone());
            if let Some(t) = template {
                owned_apis.retain(|api| !t.store_apis.iter().any(|a| a == api));
            }
            res.unmapped_apis = owned_apis.into_iter().map(str::to_string).collect();
            let def = derive_definition(provider, &owned, template);
            res.derived_id = Some(def.id.clone());
            derived.push(def);
        } else if let Some(owner) = shadowed_by {
            if res.covered_by.is_empty() {
                res.notes
                    .push(format!("shares its host with store provider {owner}"));
                res.shared_with = Some(owner);
            }
        }
        resolutions.push(res);
    }
    derived.sort_by(|a: &ProviderDefinition, b| a.id.cmp(&b.id));

    let store_hosts = store.hosts();
    let ext_ids: BTreeSet<&str> = extensions.iter().map(|(id, _)| id.as_str()).collect();
    let manifests = registry
        .providers
        .iter()
        .map(|m| ManifestGap {
            id: m.id.clone(),
            manual_only: !bound.contains(&m.id) && !ext_ids.contains(m.id.as_str()),
            hosts_not_in_store: m
                .matching
                .hosts
                .iter()
                .filter(|h| {
                    !store_hosts
                        .iter()
                        .any(|s| host_covers(h, s) || host_covers(s, h))
                })
                .cloned()
                .collect(),
        })
        .collect();

    let any_loaded = store.store_state.is_loaded() || store.overrides_state.is_loaded();
    Reconciliation {
        store_state: store.store_state.describe(),
        overrides_state: store.overrides_state.describe(),
        usable: state_usable(&store.store_state)
            && state_usable(&store.overrides_state)
            && any_loaded,
        resolutions,
        derived,
        extensions: extensions.into_iter().collect(),
        manifests,
    }
}

impl ProviderRegistry {
    /// Add what [`reconcile`] found: derived definitions (after existing
    /// entries, in id order) and extension hosts on existing manifests.
    pub fn apply(&mut self, r: &Reconciliation) {
        for (id, host) in &r.extensions {
            if let Some(p) = self.providers.iter_mut().find(|p| p.id == *id) {
                if !p
                    .matching
                    .hosts
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(host))
                {
                    p.matching.hosts.push(host.clone());
                }
            }
        }
        // The store says which manifest speaks for each provider it names
        // (openai-codex, not openai, on chatgpt.com). Ties in detect_provider
        // go to the earliest entry, so put those manifests first. The sort is
        // stable: relative order inside each group is unchanged.
        let bound: BTreeSet<&str> = r
            .resolutions
            .iter()
            .filter_map(|p| p.covered_by.first().map(String::as_str))
            .collect();
        self.providers
            .sort_by_key(|p| !bound.contains(p.id.as_str()));
        for d in &r.derived {
            if !self.providers.iter().any(|p| p.id == d.id) {
                self.providers.push(d.clone());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// sync / check
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SyncAction {
    /// File is missing or differs from what the store implies.
    Write { file: String },
    /// Generated file whose store provider no longer needs it.
    Remove { file: String },
    /// File already matches.
    Keep { file: String },
    /// A hand-written manifest owns this name; never overwritten.
    Skip { file: String, reason: String },
}

impl SyncAction {
    pub fn is_drift(&self) -> bool {
        matches!(self, SyncAction::Write { .. } | SyncAction::Remove { .. })
    }
}

pub struct SyncPlan {
    pub dir: PathBuf,
    pub reconciliation: Reconciliation,
    pub actions: Vec<SyncAction>,
    writes: Vec<(String, String)>,
}

fn file_name_for(id: &str) -> String {
    let safe: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{safe}.json")
}

fn is_generated(content: &str) -> bool {
    serde_json::from_str::<Value>(content)
        .ok()
        .and_then(|v| v.get(GENERATED_KEY).cloned())
        .is_some()
}

/// Render one derived definition as a generated manifest file.
pub fn render_generated(def: &ProviderDefinition, res: &ProviderResolution) -> String {
    let mut value = serde_json::to_value(def).unwrap_or(Value::Null);
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            GENERATED_KEY.to_string(),
            json!({
                "by": "snoop providers sync",
                "source": "pi models-store.json + models.json",
                "store_provider": res.store_id,
                "apis": res.apis,
                "dialect_from": res.dialect_from,
            }),
        );
    }
    let mut text = serde_json::to_string_pretty(&value).unwrap_or_default();
    text.push('\n');
    text
}

/// Manifests the sync compares against: embedded plus hand-written files in
/// `dir`. Generated files are excluded so the plan is a pure function of the
/// store and the hand-written manifests.
fn hand_written_registry(dir: &Path) -> ProviderRegistry {
    let mut registry = ProviderRegistry::embedded_default();
    registry.overlay_dir(dir, true);
    registry
}

/// Plan which generated manifests `apply` would write or remove in `dir`. Touches nothing.
pub fn plan(dir: &Path, store: &PiStore) -> SyncPlan {
    let registry = hand_written_registry(dir);
    let reconciliation = reconcile(&registry, store);
    let mut actions = Vec::new();
    let mut writes = Vec::new();
    let mut wanted: BTreeSet<String> = BTreeSet::new();

    if reconciliation.usable {
        for def in &reconciliation.derived {
            let Some(res) = reconciliation
                .resolutions
                .iter()
                .find(|r| r.derived_id.as_deref() == Some(def.id.as_str()))
            else {
                continue;
            };
            let file = file_name_for(&def.id);
            let content = render_generated(def, res);
            wanted.insert(file.clone());
            match std::fs::read_to_string(dir.join(&file)) {
                Ok(existing) if existing == content => {
                    actions.push(SyncAction::Keep { file });
                }
                Ok(existing) if !is_generated(&existing) => {
                    actions.push(SyncAction::Skip {
                        file,
                        reason: "hand-written manifest with this name".to_string(),
                    });
                }
                _ => {
                    writes.push((file.clone(), content));
                    actions.push(SyncAction::Write { file });
                }
            }
        }
        // Stale generated files: the store no longer implies them.
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut names: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.ends_with(".json") && !wanted.contains(n))
                .collect();
            names.sort();
            for name in names {
                let generated = std::fs::read_to_string(dir.join(&name))
                    .map(|c| is_generated(&c))
                    .unwrap_or(false);
                if generated {
                    actions.push(SyncAction::Remove { file: name });
                }
            }
        }
    }
    SyncPlan {
        dir: dir.to_path_buf(),
        reconciliation,
        actions,
        writes,
    }
}

impl SyncPlan {
    pub fn drift(&self) -> Vec<&SyncAction> {
        self.actions.iter().filter(|a| a.is_drift()).collect()
    }

    /// Apply the plan: atomic writes, then removals of generated files.
    pub fn apply(&self) -> std::io::Result<()> {
        if self.writes.is_empty() && self.drift().is_empty() {
            return Ok(());
        }
        std::fs::create_dir_all(&self.dir)?;
        for (file, content) in &self.writes {
            let tmp = self.dir.join(format!("{file}.tmp"));
            std::fs::write(&tmp, content)?;
            std::fs::rename(&tmp, self.dir.join(file))?;
        }
        for action in &self.actions {
            if let SyncAction::Remove { file } = action {
                std::fs::remove_file(self.dir.join(file))?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// reports
// ---------------------------------------------------------------------------

/// Human-readable status of a reconciliation.
pub fn render_status(store: &PiStore, r: &Reconciliation) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let path = |p: &Option<PathBuf>| {
        p.as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(inline)".into())
    };
    let _ = writeln!(
        out,
        "store      {}  [{}]",
        path(&store.store_path),
        r.store_state
    );
    let _ = writeln!(
        out,
        "overrides  {}  [{}]",
        path(&store.overrides_path),
        r.overrides_state
    );
    if !r.usable {
        let _ = writeln!(
            out,
            "\nstore unusable: capture uses the checked-in manifests only"
        );
    }

    let section = |out: &mut String, title: &str, rows: Vec<String>| {
        let _ = writeln!(out, "\n{title} ({})", rows.len());
        for row in rows {
            let _ = writeln!(out, "  {row}");
        }
    };

    let by_manifest: Vec<String> = r
        .resolutions
        .iter()
        .filter(|p| !p.covered_by.is_empty())
        .map(|p| {
            format!(
                "{:<18} -> {:<16} {}",
                p.store_id,
                p.covered_by.join(","),
                p.hosts.join(",")
            )
        })
        .collect();
    section(&mut out, "RECOGNIZED by a manifest", by_manifest);

    let derived: Vec<String> = r
        .resolutions
        .iter()
        .filter(|p| p.covered_by.is_empty() && p.derived_id.is_some() && p.unmapped_apis.is_empty())
        .map(|p| {
            format!(
                "{:<18} -> {:<16} dialect={} {}",
                p.store_id,
                p.derived_id.as_deref().unwrap_or(""),
                p.dialect_from.as_deref().unwrap_or("-"),
                p.hosts.join(",")
            )
        })
        .collect();
    section(
        &mut out,
        "RECOGNIZED store-derived (no manifest covers the host)",
        derived,
    );

    let unknown: Vec<String> = r
        .resolutions
        .iter()
        .filter(|p| p.derived_id.is_some() && !p.unmapped_apis.is_empty())
        .map(|p| {
            format!(
                "{:<18} -> {:<16} unmapped api: {}  {}",
                p.store_id,
                p.derived_id.as_deref().unwrap_or(""),
                p.unmapped_apis.join(","),
                p.hosts.join(",")
            )
        })
        .collect();
    section(
        &mut out,
        "RECOGNIZED, DIALECT UNKNOWN (host captured and attributed; body not parsed)",
        unknown,
    );

    let shared: Vec<String> = r
        .resolutions
        .iter()
        .filter(|p| p.shared_with.is_some())
        .map(|p| {
            format!(
                "{:<18} -> {:<16} shares host with it",
                p.store_id,
                p.shared_with.as_deref().unwrap_or("")
            )
        })
        .collect();
    section(
        &mut out,
        "SHARED host (attributed to the first store id)",
        shared,
    );

    let gaps: Vec<String> = r
        .resolutions
        .iter()
        .filter(|p| p.gap.is_some())
        .map(|p| format!("{:<18} {}", p.store_id, p.gap.as_deref().unwrap_or("")))
        .collect();
    section(&mut out, "NOT ATTRIBUTABLE", gaps);

    let manual: Vec<String> = r
        .manifests
        .iter()
        .filter(|m| m.manual_only)
        .map(|m| format!("{:<18} no store provider maps to it", m.id))
        .collect();
    section(&mut out, "MANUAL-ONLY manifests", manual);

    let extra_hosts: Vec<String> = r
        .manifests
        .iter()
        .filter(|m| !m.manual_only && !m.hosts_not_in_store.is_empty())
        .map(|m| format!("{:<18} {}", m.id, m.hosts_not_in_store.join(",")))
        .collect();
    section(
        &mut out,
        "MANIFEST HOSTS the store does not name (offline fallback)",
        extra_hosts,
    );

    if !r.extensions.is_empty() {
        let rows = r
            .extensions
            .iter()
            .map(|(id, host)| format!("{id:<18} + {host}"))
            .collect();
        section(&mut out, "EXTENDED manifests (runtime only)", rows);
    }
    out
}

/// Which provider attributes a request to `host`/`path`, and why.
pub fn explain(registry: &ProviderRegistry, r: &Reconciliation, host: &str, path: &str) -> String {
    let headers = BTreeMap::new();
    let capture = if registry.is_capture_host(host) {
        "intercepted"
    } else {
        "tunneled, not captured"
    };
    match registry.detect_provider(&headers, Some(host), Some(path), None) {
        None => format!("{host}{path}: no provider [{capture}]"),
        Some(p) => {
            let origin = if r.derived.iter().any(|d| d.id == p.id) {
                "store-derived"
            } else if r
                .extensions
                .iter()
                .any(|(id, h)| *id == p.id && host_covers(h, host))
            {
                "manifest, host added from the store"
            } else {
                "manifest"
            };
            format!("{host}{path}: {} ({origin}) [{capture}]", p.id)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(json: &str) -> PiStore {
        PiStore::from_sources(Some(json), None)
    }

    fn provider_json(id: &str, base_url: &str, api: &str) -> String {
        format!(r#""{id}": {{"models": [{{"id": "m", "baseUrl": "{base_url}", "api": "{api}"}}]}}"#)
    }

    fn registry_with(store: &PiStore) -> (ProviderRegistry, Reconciliation) {
        let mut registry = ProviderRegistry::embedded_default();
        let r = reconcile(&registry, store);
        registry.apply(&r);
        (registry, r)
    }

    fn detect(registry: &ProviderRegistry, host: &str, path: &str) -> Option<String> {
        registry
            .detect_provider(&BTreeMap::new(), Some(host), Some(path), None)
            .map(|p| p.id.clone())
    }

    fn res<'a>(r: &'a Reconciliation, id: &str) -> &'a ProviderResolution {
        r.resolutions.iter().find(|p| p.store_id == id).unwrap()
    }

    #[test]
    fn a_store_provider_on_a_manifest_host_is_attributed_to_the_manifest() {
        let s = store(&format!(
            "{{{}}}",
            provider_json(
                "anthropic",
                "https://api.anthropic.com",
                "anthropic-messages"
            )
        ));
        let (registry, r) = registry_with(&s);
        assert_eq!(res(&r, "anthropic").covered_by, ["anthropic"]);
        assert!(r.derived.is_empty());
        assert_eq!(
            registry.providers.len(),
            ProviderRegistry::embedded_default().providers.len()
        );
    }

    #[test]
    fn suffix_coverage_uses_the_same_rule_as_matching() {
        let s = store(&format!(
            "{{{},{}}}",
            provider_json(
                "openrouter-us",
                "https://us.openrouter.ai/api/v1",
                "openai-completions"
            ),
            provider_json(
                "google-vertex",
                "https://{location}-aiplatform.googleapis.com",
                "google-vertex"
            ),
        ));
        let (_, r) = registry_with(&s);
        assert_eq!(res(&r, "openrouter-us").covered_by, ["openrouter"]);
        assert_eq!(res(&r, "google-vertex").covered_by, ["google_gemini"]);
        assert!(r.derived.is_empty());
    }

    #[test]
    fn a_custom_endpoint_is_derived_with_the_dialect_the_store_names() {
        let s = store(&format!(
            "{{{}}}",
            provider_json(
                "cerebras",
                "https://api.cerebras.ai/v1",
                "openai-completions"
            )
        ));
        let (registry, r) = registry_with(&s);
        let c = res(&r, "cerebras");
        assert_eq!(c.derived_id.as_deref(), Some("cerebras"));
        assert_eq!(c.dialect_from.as_deref(), Some("openai"));
        assert!(c.unmapped_apis.is_empty() && c.gap.is_none());
        assert_eq!(
            detect(&registry, "api.cerebras.ai", "/v1/chat/completions").as_deref(),
            Some("cerebras")
        );
        assert!(registry.is_capture_host("api.cerebras.ai"));
        // The cloned dialect extracts the model like OpenAI's does.
        let def = registry.by_id("cerebras").unwrap();
        let body = serde_json::json!({"model": "x", "messages": []});
        assert_eq!(
            crate::shape_extractor::extract_string_by_pointers(&body, &def.payload_aliases.model)
                .as_deref(),
            Some("x")
        );
    }

    #[test]
    fn an_api_no_manifest_names_is_captured_but_flagged() {
        let s = store(&format!(
            "{{{}}}",
            provider_json("radius", "https://radius.pi.dev/v1", "pi-messages")
        ));
        let (registry, r) = registry_with(&s);
        let p = res(&r, "radius");
        assert_eq!(p.unmapped_apis, ["pi-messages"]);
        assert!(p.dialect_from.is_none());
        assert_eq!(
            detect(&registry, "radius.pi.dev", "/v1/x").as_deref(),
            Some("radius")
        );
    }

    #[test]
    fn a_provider_without_a_usable_base_url_is_a_gap() {
        let s =
            store(r#"{"nourl": {"models": [{"id": "x"}]}, "tmpl": {"baseUrl": "https://{host}"}}"#);
        let (_, r) = registry_with(&s);
        assert!(res(&r, "nourl").gap.is_some());
        assert!(res(&r, "tmpl").gap.is_some());
        assert!(r.derived.is_empty());
    }

    #[test]
    fn shared_uncovered_host_goes_to_the_first_store_id_regardless_of_file_order() {
        let a = provider_json("aa-gw", "https://gw.example.net/v1", "openai-completions");
        let z = provider_json("zz-gw", "https://gw.example.net/v1", "openai-completions");
        for json in [format!("{{{a},{z}}}"), format!("{{{z},{a}}}")] {
            let (registry, r) = registry_with(&store(&json));
            assert_eq!(res(&r, "aa-gw").derived_id.as_deref(), Some("aa-gw"));
            assert_eq!(res(&r, "zz-gw").shared_with.as_deref(), Some("aa-gw"));
            assert!(res(&r, "zz-gw").derived_id.is_none());
            assert_eq!(r.derived.len(), 1);
            assert_eq!(res(&r, "zz-gw").attributed_to(), Some("aa-gw"));
            assert_eq!(
                detect(&registry, "gw.example.net", "/v1/chat/completions").as_deref(),
                Some("aa-gw")
            );
        }
    }

    #[test]
    fn one_host_with_different_base_paths_stays_two_providers() {
        let s = store(&format!(
            "{{{},{}}}",
            provider_json("one", "https://gw.example.net/one/v1", "openai-completions"),
            provider_json("two", "https://gw.example.net/two/v1", "openai-completions"),
        ));
        let (_, r) = registry_with(&s);
        assert_eq!(r.derived.len(), 2);
        assert!(res(&r, "two").shared_with.is_none());
    }

    #[test]
    fn manifests_sharing_a_host_resolve_by_dialect_then_id() {
        // chatgpt.com is listed by both openai and openai-codex.
        let s = store(&format!(
            "{{{}}}",
            provider_json(
                "openai-codex",
                "https://chatgpt.com/backend-api",
                "openai-codex-responses"
            )
        ));
        let (_, r) = registry_with(&s);
        assert_eq!(
            res(&r, "openai-codex").covered_by,
            ["openai-codex", "openai"]
        );
        // The same host under an api only openai names picks openai.
        let s = store(&format!(
            "{{{}}}",
            provider_json(
                "gateway",
                "https://chatgpt.com/backend-api",
                "openai-completions"
            )
        ));
        let (_, r) = registry_with(&s);
        assert_eq!(res(&r, "gateway").covered_by[0], "openai");
    }

    #[test]
    fn the_manifest_the_store_binds_wins_a_shared_host_tie() {
        let none = BTreeMap::new();
        let body = serde_json::json!({"model": "gpt-5"});
        let on_codex_path = |registry: &ProviderRegistry| {
            registry
                .detect_provider(
                    &none,
                    Some("chatgpt.com"),
                    Some("/backend-api/codex/responses"),
                    Some(&body),
                )
                .map(|p| p.id.clone())
        };
        // Without the store the two manifests tie and registry order decides.
        assert_eq!(
            on_codex_path(&ProviderRegistry::embedded_default()).as_deref(),
            Some("openai")
        );
        // The store names openai-codex at chatgpt.com, so its manifest speaks for it.
        let s = store(&format!(
            "{{{}}}",
            provider_json(
                "openai-codex",
                "https://chatgpt.com/backend-api",
                "openai-codex-responses"
            )
        ));
        let (registry, _) = registry_with(&s);
        assert_eq!(on_codex_path(&registry).as_deref(), Some("openai-codex"));
    }

    #[test]
    fn the_same_provider_on_a_new_host_extends_its_manifest() {
        let s = store(&format!(
            "{{{}}}",
            provider_json(
                "anthropic",
                "https://gateway.corp.example/anthropic",
                "anthropic-messages"
            )
        ));
        let (registry, r) = registry_with(&s);
        assert_eq!(
            r.extensions,
            [("anthropic".to_string(), "gateway.corp.example".to_string())]
        );
        assert!(r.derived.is_empty());
        assert_eq!(
            detect(&registry, "gateway.corp.example", "/v1/messages").as_deref(),
            Some("anthropic")
        );
        assert!(registry.is_capture_host("gateway.corp.example"));
    }

    #[test]
    fn local_hosts_match_a_manifest_only_by_port() {
        let s = store(&format!(
            "{{{},{}}}",
            provider_json(
                "ollama-local",
                "http://localhost:11434/v1",
                "openai-completions"
            ),
            provider_json("vllm", "http://localhost:8000/v1", "openai-completions"),
        ));
        let (registry, r) = registry_with(&s);
        assert_eq!(res(&r, "ollama-local").covered_by, ["ollama"]);
        assert!(res(&r, "vllm").covered_by.is_empty());
        let vllm = registry.by_id("vllm").unwrap();
        assert_eq!(vllm.matching.ports, [8000]);
        assert_eq!(vllm.matching.url_patterns, ["^/v1"]);
        // Host alone is ambiguous between local servers; the base path and
        // ollama's native paths break the tie.
        assert_eq!(
            detect(&registry, "localhost", "/v1/chat/completions").as_deref(),
            Some("vllm")
        );
        assert_eq!(
            detect(&registry, "localhost", "/api/chat").as_deref(),
            Some("ollama")
        );
    }

    #[test]
    fn missing_or_corrupt_store_changes_nothing() {
        let base = ProviderRegistry::embedded_default();
        for s in [
            PiStore::from_sources(None, None),
            PiStore::from_sources(Some("{ not json"), None),
            PiStore::from_sources(
                Some(r#"{"p":{"baseUrl":"https://p.example.com"}}"#),
                Some("{ nope"),
            ),
        ] {
            let mut registry = base.clone();
            let r = reconcile(&registry, &s);
            registry.apply(&r);
            assert!(!r.usable, "{:?}", r.store_state);
            if matches!(s.store_state, SourceState::Loaded) {
                // Store fine, models.json corrupt: still not trusted for sync.
                assert!(!r.usable);
            }
            let before: Vec<_> = base
                .providers
                .iter()
                .map(|p| (&p.id, &p.matching.hosts))
                .collect();
            let after: Vec<_> = registry
                .providers
                .iter()
                .map(|p| (&p.id, &p.matching.hosts))
                .collect();
            if !matches!(s.store_state, SourceState::Loaded) {
                assert_eq!(before, after);
            }
        }
    }

    #[test]
    fn every_embedded_dialect_api_has_one_template() {
        let embedded = ProviderRegistry::embedded_default();
        let templates = |api: &str| template_for(&embedded, &embedded, api).map(|t| t.id.clone());
        assert_eq!(
            templates("anthropic-messages").as_deref(),
            Some("anthropic")
        );
        assert_eq!(templates("openai-completions").as_deref(), Some("openai"));
        assert_eq!(templates("openai-responses").as_deref(), Some("meta"));
        assert_eq!(
            templates("openai-codex-responses").as_deref(),
            Some("openai-codex")
        );
        assert_eq!(templates("google-vertex").as_deref(), Some("google_gemini"));
        assert_eq!(
            templates("antigravity-api").as_deref(),
            Some("google_cloudcode")
        );
        assert_eq!(templates("pi-messages"), None);
    }

    fn sync_dir_with(json: &str) -> (tempfile::TempDir, PiStore) {
        (tempfile::tempdir().unwrap(), store(json))
    }

    #[test]
    fn sync_writes_derived_manifests_and_is_idempotent() {
        let (dir, s) = sync_dir_with(&format!(
            "{{{},{}}}",
            provider_json(
                "cerebras",
                "https://api.cerebras.ai/v1",
                "openai-completions"
            ),
            provider_json(
                "anthropic",
                "https://api.anthropic.com",
                "anthropic-messages"
            ),
        ));
        let first = plan(dir.path(), &s);
        assert_eq!(
            first.actions,
            [SyncAction::Write {
                file: "cerebras.json".into()
            }]
        );
        first.apply().unwrap();

        let written = std::fs::read_to_string(dir.path().join("cerebras.json")).unwrap();
        let value: Value = serde_json::from_str(&written).unwrap();
        assert_eq!(value["generated"]["store_provider"], "cerebras");
        assert_eq!(value["generated"]["dialect_from"], "openai");
        assert!(
            value.get("store_apis").is_none(),
            "derived files are not dialect sources"
        );
        assert!(!written.contains("api_key") && !written.contains("\"models\""));
        // It parses back as a manifest.
        serde_json::from_str::<ProviderDefinition>(&written).unwrap();

        let second = plan(dir.path(), &s);
        assert_eq!(
            second.actions,
            [SyncAction::Keep {
                file: "cerebras.json".into()
            }]
        );
        assert!(second.drift().is_empty());
    }

    #[test]
    fn check_reports_drift_when_the_file_is_missing_edited_or_stale() {
        let (dir, s) = sync_dir_with(&format!(
            "{{{}}}",
            provider_json(
                "cerebras",
                "https://api.cerebras.ai/v1",
                "openai-completions"
            )
        ));
        assert_eq!(plan(dir.path(), &s).drift().len(), 1, "missing file");
        plan(dir.path(), &s).apply().unwrap();
        assert!(plan(dir.path(), &s).drift().is_empty());

        // Edited by hand: rewritten (it is generated, so it is ours).
        let path = dir.path().join("cerebras.json");
        let edited = std::fs::read_to_string(&path)
            .unwrap()
            .replace("api.cerebras.ai", "x.example.com");
        std::fs::write(&path, edited).unwrap();
        assert_eq!(plan(dir.path(), &s).drift().len(), 1);
        plan(dir.path(), &s).apply().unwrap();
        assert!(plan(dir.path(), &s).drift().is_empty());

        // The store dropped the provider: the generated file is stale.
        let empty =
            store(r#"{"anthropic": {"models": [{"baseUrl": "https://api.anthropic.com"}]}}"#);
        let stale = plan(dir.path(), &empty);
        assert_eq!(
            stale.actions,
            [SyncAction::Remove {
                file: "cerebras.json".into()
            }]
        );
        stale.apply().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn sync_never_overwrites_or_prunes_hand_written_manifests() {
        let (dir, s) = sync_dir_with(&format!(
            "{{{}}}",
            provider_json(
                "cerebras",
                "https://api.cerebras.ai/v1",
                "openai-completions"
            )
        ));
        let handwritten = r#"{"id": "mine", "note": "hand written"}"#;
        std::fs::write(dir.path().join("cerebras.json"), handwritten).unwrap();
        std::fs::write(dir.path().join("other.json"), handwritten).unwrap();
        let p = plan(dir.path(), &s);
        assert!(matches!(p.actions[0], SyncAction::Skip { .. }));
        assert!(p.drift().is_empty());
        p.apply().unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("cerebras.json")).unwrap(),
            handwritten
        );
        assert!(dir.path().join("other.json").exists());
    }

    #[test]
    fn a_handwritten_manifest_covering_the_host_suppresses_derivation() {
        let (dir, s) = sync_dir_with(&format!(
            "{{{}}}",
            provider_json(
                "cerebras",
                "https://api.cerebras.ai/v1",
                "openai-completions"
            )
        ));
        let mut def = serde_json::to_value(
            ProviderRegistry::embedded_default()
                .by_id("deepseek")
                .unwrap(),
        )
        .unwrap();
        def["id"] = "cerebras-manual".into();
        def["matching"]["hosts"] = serde_json::json!(["api.cerebras.ai"]);
        std::fs::write(dir.path().join("cerebras-manual.json"), def.to_string()).unwrap();
        assert!(plan(dir.path(), &s).actions.is_empty());
    }

    #[test]
    fn an_unusable_store_never_prunes_generated_files() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(&format!(
            "{{{}}}",
            provider_json(
                "cerebras",
                "https://api.cerebras.ai/v1",
                "openai-completions"
            )
        ));
        plan(dir.path(), &s).apply().unwrap();
        for bad in [
            PiStore::from_sources(None, None),
            PiStore::from_sources(Some("{ corrupt"), None),
        ] {
            let p = plan(dir.path(), &bad);
            assert!(p.actions.is_empty() && !p.reconciliation.usable);
            p.apply().unwrap();
            assert!(dir.path().join("cerebras.json").exists());
        }
    }

    #[test]
    fn generated_files_load_as_manifests_and_do_not_change_matching() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(&format!(
            "{{{}}}",
            provider_json(
                "cerebras",
                "https://api.cerebras.ai/v1",
                "openai-completions"
            )
        ));
        plan(dir.path(), &s).apply().unwrap();
        let mut from_files = ProviderRegistry::embedded_default();
        from_files.overlay_dir(dir.path(), false);
        let (from_store, _) = registry_with(&s);
        for registry in [&from_files, &from_store] {
            assert_eq!(
                detect(registry, "api.cerebras.ai", "/v1/chat/completions").as_deref(),
                Some("cerebras")
            );
        }
        // Reconciling against the file-loaded registry finds the host covered.
        let again = reconcile(&from_files, &s);
        assert!(again.derived.is_empty());
        assert_eq!(res(&again, "cerebras").covered_by, ["cerebras"]);
        // The sync's own view excludes generated files.
        let mut hand = ProviderRegistry::embedded_default();
        hand.overlay_dir(dir.path(), true);
        assert!(hand.by_id("cerebras").is_none());
    }

    #[test]
    fn manual_only_manifests_and_uncovered_manifest_hosts_are_listed() {
        let s = store(&format!(
            "{{{}}}",
            provider_json("deepseek", "https://api.deepseek.com", "openai-completions")
        ));
        let (_, r) = registry_with(&s);
        let manual: Vec<_> = r
            .manifests
            .iter()
            .filter(|m| m.manual_only)
            .map(|m| m.id.as_str())
            .collect();
        assert!(manual.contains(&"mistral") && manual.contains(&"anthropic"));
        assert!(!manual.contains(&"deepseek"));
    }

    #[test]
    fn local_host_classification() {
        for h in [
            "localhost",
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.9",
            "172.16.0.1",
            "[::1]",
            "box.local",
            "ollama",
        ] {
            assert!(is_local_host(h), "{h}");
        }
        for h in ["api.openai.com", "8.8.8.8", "172.32.0.1", "openrouter.ai"] {
            assert!(!is_local_host(h), "{h}");
        }
    }
}
