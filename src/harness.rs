//! Harness registry: how to invoke each target harness with a prompt.
//!
//! `HarnessSpec` carries an invoke template with a `{prompt}` placeholder.
//! Built-in defaults cover the harnesses this account runs; a config file
//! (`~/.snoop/harnesses.json`) overlays or adds entries so arbitrary
//! harnesses plug in without code changes.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub use crate::harness_runner::{InterceptionConfig, TrustMode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedInvocation {
    pub argv: Vec<String>,
    pub stdin_prompt: Option<String>,
}

/// How to invoke one harness with a single prompt (batch mode).
///
/// `invoke` is the argv with a literal `{prompt}` token that gets replaced
/// by the prompt text. If no `{prompt}` token is present the prompt is
/// piped to the harness's stdin instead.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HarnessSpec {
    /// Short harness name, used as the archive key and in diff commands.
    pub name: String,
    /// Argv template; `{prompt}` is replaced by the prompt text.
    /// If absent, the prompt is written to stdin.
    pub invoke: Vec<String>,
    /// Working directory for the harness invocation. Defaults to the
    /// caller's cwd if empty.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Per-harness interception config. Defaults to the universal strategy
    /// (proxy env + both trust env vars) when absent.
    #[serde(default)]
    pub interception: InterceptionConfig,
    /// npm package names of the provider libraries this harness embeds, for
    /// provenance discovery (manifest R3.1). Empty means there is nothing
    /// declared to look for, so discovery does not run for this harness.
    #[serde(default)]
    pub libraries: Vec<String>,
    /// Local configuration that can change what the harness offers a model,
    /// recorded on the run manifest as `harness_config`. Empty means nothing
    /// is collected and the manifest carries no `harness_config`.
    #[serde(default, skip_serializing_if = "HarnessConfigSpec::is_empty")]
    pub config: HarnessConfigSpec,
}

/// What to record about a harness's local configuration before a run.
/// Paths may start with `~/`. Commands run in the run's cwd with a timeout and
/// must be local: they are executed on every capture of this harness.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct HarnessConfigSpec {
    /// Commands whose exit code and stdout are recorded, such as plugin lists.
    #[serde(default)]
    pub commands: Vec<Vec<String>>,
    /// Files recorded by digest; JSON files also verbatim, with secret values
    /// hashed under the manifest's redaction policy.
    #[serde(default)]
    pub files: Vec<String>,
    /// Directories whose entry names are recorded.
    #[serde(default)]
    pub dirs: Vec<String>,
    /// Record a content hash of the run's working directory tree.
    #[serde(default)]
    pub hash_cwd: bool,
}

impl HarnessConfigSpec {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

impl HarnessSpec {
    /// Resolve a prompt into the final argv, replacing `{prompt}`.
    /// Returns the argv and whether the prompt should go to stdin.
    pub fn resolve_argv(&self, prompt: &str) -> (Vec<String>, bool) {
        let has_token = self.invoke.iter().any(|a| a.contains("{prompt}"));
        let argv: Vec<String> = self
            .invoke
            .iter()
            .map(|a| a.replace("{prompt}", prompt))
            .collect();
        (argv, !has_token)
    }

    /// Structured resolution of an invocation into argv and optional stdin payload.
    pub fn resolve_invocation(&self, prompt: &str) -> ResolvedInvocation {
        let (argv, use_stdin) = self.resolve_argv(prompt);
        ResolvedInvocation {
            argv,
            stdin_prompt: if use_stdin {
                Some(prompt.to_string())
            } else {
                None
            },
        }
    }

    /// The built-in harness defaults known to snoop. Each is a non-interactive
    /// single-prompt invocation suitable for batch replay.
    pub fn builtin_defaults() -> Vec<HarnessSpec> {
        vec![
            HarnessSpec {
                name: "pi".to_string(),
                invoke: vec!["pi".to_string(), "-p".to_string(), "{prompt}".to_string()],
                cwd: None,
                interception: InterceptionConfig {
                    honors_proxy_env: true,
                    trust_mode: TrustMode::Node,
                    extra_env: BTreeMap::new(),
                },
                libraries: vec!["@earendil-works/pi-ai".to_string()],
                config: HarnessConfigSpec::default(),
            },
            HarnessSpec {
                name: "claude".to_string(),
                invoke: vec![
                    "claude".to_string(),
                    "-p".to_string(),
                    "{prompt}".to_string(),
                ],
                cwd: None,
                interception: InterceptionConfig {
                    honors_proxy_env: true,
                    trust_mode: TrustMode::Both,
                    extra_env: BTreeMap::new(),
                },
                libraries: Vec::new(),
                config: HarnessConfigSpec::default(),
            },
            HarnessSpec {
                name: "codex".to_string(),
                invoke: vec![
                    "codex".to_string(),
                    "exec".to_string(),
                    "{prompt}".to_string(),
                ],
                cwd: None,
                interception: InterceptionConfig {
                    honors_proxy_env: true,
                    trust_mode: TrustMode::Ssl,
                    extra_env: BTreeMap::new(),
                },
                libraries: Vec::new(),
                config: HarnessConfigSpec::default(),
            },
            HarnessSpec {
                name: "agy".to_string(),
                // agy has no `run` subcommand; print mode is `-p <prompt>`. Go's flag
                // parser keeps reading flags after `-p` takes its value, so probe
                // flags can be appended. An unknown `--output-format` value is not
                // rejected: agy silently prints text instead.
                invoke: vec![
                    "agy".to_string(),
                    "-p".to_string(),
                    "{prompt}".to_string(),
                    "--output-format".to_string(),
                    "stream-json".to_string(),
                ],
                cwd: None,
                interception: InterceptionConfig {
                    honors_proxy_env: true,
                    trust_mode: TrustMode::Ssl,
                    extra_env: BTreeMap::new(),
                },
                libraries: Vec::new(),
                config: HarnessConfigSpec {
                    commands: vec![
                        vec!["agy".to_string(), "mcp".to_string(), "list".to_string()],
                        vec!["agy".to_string(), "plugin".to_string(), "list".to_string()],
                    ],
                    files: vec!["~/.gemini/antigravity-cli/settings.json".to_string()],
                    dirs: vec!["~/.gemini/skills".to_string()],
                    hash_cwd: true,
                },
            },
            HarnessSpec {
                name: "opencode".to_string(),
                invoke: vec![
                    "opencode".to_string(),
                    "run".to_string(),
                    "--model".to_string(),
                    "anthropic/claude-haiku-4-5".to_string(),
                    "{prompt}".to_string(),
                ],
                cwd: None,
                interception: InterceptionConfig {
                    honors_proxy_env: false,
                    trust_mode: TrustMode::None,
                    extra_env: BTreeMap::from([
                        (
                            "OPENCODE_CONFIG_CONTENT".to_string(),
                            // opencode treats provider baseURL as including
                            // the API version prefix: it calls {baseURL}/messages,
                            // so the anthropic redirect must carry /v1.
                            "{\"provider\":{\"anthropic\":{\"options\":{\"baseURL\":\"http://127.0.0.1:{port}/v1\"}},\"openai\":{\"options\":{\"baseURL\":\"http://127.0.0.1:{port}/v1\"}}}}".to_string(),
                        ),
                    ]),
                },
                libraries: Vec::new(),
                config: HarnessConfigSpec::default(),
            },
            HarnessSpec {
                name: "muse".to_string(),
                invoke: vec![
                    "muse".to_string(),
                    "exec".to_string(),
                    "{prompt}".to_string(),
                ],
                cwd: None,
                interception: InterceptionConfig {
                    honors_proxy_env: true,
                    // Muse 1.5+ honors SSL_CERT_FILE directly (older 1.4.0 builds
                    // needed endpoint_transport.ca_bundle; see docs/muse-harness.md).
                    trust_mode: TrustMode::Both,
                    extra_env: BTreeMap::new(),
                },
                libraries: Vec::new(),
                config: HarnessConfigSpec::default(),
            },
            HarnessSpec {
                name: "kimi".to_string(),
                invoke: vec![
                    "kimi".to_string(),
                    "-p".to_string(),
                    "{prompt}".to_string(),
                ],
                cwd: None,
                interception: InterceptionConfig {
                    honors_proxy_env: true,
                    trust_mode: TrustMode::Both,
                    extra_env: BTreeMap::new(),
                },
                libraries: Vec::new(),
                config: HarnessConfigSpec::default(),
            },
            HarnessSpec {
                name: "grok".to_string(),
                // Grok 2.x Unified delegates `-p` to a background leader process
                // unless `--no-leader` keeps the turn inside the captured process.
                invoke: vec![
                    "grok".to_string(),
                    "--no-leader".to_string(),
                    "-p".to_string(),
                    "{prompt}".to_string(),
                ],
                cwd: None,
                interception: InterceptionConfig {
                    honors_proxy_env: true,
                    trust_mode: TrustMode::Both,
                    extra_env: BTreeMap::new(),
                },
                libraries: Vec::new(),
                config: HarnessConfigSpec::default(),
            },
        ]
    }

    /// Look up a built-in by name.
    pub fn builtin(name: &str) -> Option<HarnessSpec> {
        Self::builtin_defaults()
            .into_iter()
            .find(|h| h.name == name)
    }
}

/// A registry of harness specs: built-ins overlaid with a config file.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HarnessRegistry {
    /// name -> spec. Built-ins are loaded first; file entries override or add.
    pub harnesses: BTreeMap<String, HarnessSpec>,
}

impl HarnessRegistry {
    /// Load built-in defaults, then overlay `~/.snoop/harnesses.json` if it
    /// exists. File entries override built-ins of the same name and add new
    /// ones. Missing file is not an error.
    pub fn load() -> Result<Self> {
        let mut harnesses = BTreeMap::new();
        for spec in HarnessSpec::builtin_defaults() {
            harnesses.insert(spec.name.clone(), spec);
        }

        let config_path = config_path();
        if config_path.exists() {
            let content = std::fs::read_to_string(&config_path)
                .with_context(|| format!("reading harness config {}", config_path.display()))?;
            let file_specs: Vec<HarnessSpec> =
                serde_json::from_str(&content).with_context(|| {
                    format!(
                        "parsing harness config {} (expected a JSON array of HarnessSpec)",
                        config_path.display()
                    )
                })?;
            for spec in file_specs {
                harnesses.insert(spec.name.clone(), spec);
            }
        }

        Ok(Self { harnesses })
    }

    /// Look up a harness by name, falling back to a synthesized spec whose
    /// invoke is `[name, "-p", "{prompt}"]` for unknown names so arbitrary
    /// binaries can be replayed without registration.
    pub fn get(&self, name: &str) -> HarnessSpec {
        self.harnesses
            .get(name)
            .cloned()
            .unwrap_or_else(|| HarnessSpec {
                name: name.to_string(),
                invoke: vec![name.to_string(), "-p".to_string(), "{prompt}".to_string()],
                cwd: None,
                interception: InterceptionConfig::default(),
                libraries: Vec::new(),
                config: HarnessConfigSpec::default(),
            })
    }

    /// Resolve a comma-separated list of harness names to specs.
    pub fn resolve_many(&self, names: &str) -> Vec<HarnessSpec> {
        names
            .split(',')
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(|n| self.get(n))
            .collect()
    }

    /// Identify the canonical harness name for an executable path or command name.
    pub fn identify(&self, executable: &str) -> String {
        let basename = std::path::Path::new(executable)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(executable);

        if self.harnesses.contains_key(basename) {
            return basename.to_string();
        }

        match basename {
            "claude-cli" => "claude".to_string(),
            "codex-cli" => "codex".to_string(),
            "antigravity" => "agy".to_string(),
            "kimi-code" | "kimi-cli" => "kimi".to_string(),
            b if b.starts_with("grok-") => "grok".to_string(),
            b if b.starts_with("muse-bin") => "muse".to_string(),
            _ => {
                if let Ok(canonical) = std::fs::canonicalize(executable) {
                    if let Some(canon_name) = canonical.file_name().and_then(|s| s.to_str()) {
                        if self.harnesses.contains_key(canon_name) {
                            return canon_name.to_string();
                        }
                    }
                }
                basename.to_string()
            }
        }
    }
}

fn config_path() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".snoop")
        .join("harnesses.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builtin_defaults_cover_known_harnesses() {
        let defaults = HarnessSpec::builtin_defaults();
        let names: Vec<&str> = defaults.iter().map(|h| h.name.as_str()).collect();
        for expected in ["pi", "claude", "codex", "agy", "opencode", "muse"] {
            assert!(names.contains(&expected), "missing built-in: {expected}");
        }
    }

    #[test]
    fn test_resolve_argv_with_token() {
        let spec = HarnessSpec::builtin("pi").unwrap();
        let (argv, stdin) = spec.resolve_argv("hello world");
        assert_eq!(argv, vec!["pi", "-p", "hello world"]);
        assert!(!stdin);
    }

    #[test]
    fn test_agy_uses_print_mode_with_stream_json() {
        let spec = HarnessSpec::builtin("agy").unwrap();
        let (argv, stdin) = spec.resolve_argv("read notes.txt");
        assert_eq!(
            argv,
            vec![
                "agy",
                "-p",
                "read notes.txt",
                "--output-format",
                "stream-json"
            ]
        );
        assert!(!stdin);
    }

    #[test]
    fn test_resolve_argv_without_token_uses_stdin() {
        let spec = HarnessSpec {
            name: "custom".to_string(),
            invoke: vec!["custom".to_string()],
            cwd: None,
            interception: InterceptionConfig::default(),
            libraries: Vec::new(),
            config: HarnessConfigSpec::default(),
        };
        let (argv, stdin) = spec.resolve_argv("via stdin");
        assert_eq!(argv, vec!["custom"]);
        assert!(stdin);
    }

    #[test]
    fn test_registry_load_has_builtins() {
        let reg = HarnessRegistry::load().unwrap();
        assert!(reg.harnesses.contains_key("pi"));
        assert!(reg.harnesses.contains_key("claude"));
    }

    #[test]
    fn test_registry_get_falls_back_to_synthesized() {
        let reg = HarnessRegistry::load().unwrap();
        let spec = reg.get("some-unknown-harness");
        assert_eq!(spec.name, "some-unknown-harness");
        assert_eq!(spec.invoke[0], "some-unknown-harness");
        assert!(spec.invoke.iter().any(|a| a.contains("{prompt}")));
    }

    #[test]
    fn test_resolve_many() {
        let reg = HarnessRegistry::load().unwrap();
        let specs = reg.resolve_many("pi, claude , bogus-harness ");
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].name, "pi");
        assert_eq!(specs[1].name, "claude");
        assert_eq!(specs[2].name, "bogus-harness");
    }
}
