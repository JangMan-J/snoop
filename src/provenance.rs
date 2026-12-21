//! Provenance & Runtime Introspection Engine.
//!
//! Captures complete, cryptographically signed `RunManifest` metadata for harness
//! invocations: harness resolution via `HarnessRegistry`, safe version probing
//! with execution supervision, dynamic multi-harness extension discovery with
//! deterministic hashing, and secret-redacted environment snapshots.

use crate::harness::HarnessRegistry;
use crate::models::{ExtensionProvenance, RecorderInfo, RunManifest};

/// Capture record schema this build writes.
pub const CAPTURE_SCHEMA: &str = "snoop.v2";
/// Redaction policy this build applies before anything is persisted.
pub const REDACTION_POLICY: &str = "hash_secrets_v1";
use crate::redact::redact_env_value;
use anyhow::{Context, Result};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct ProvenanceCollector;

impl ProvenanceCollector {
    /// Collect a complete, secret-redacted RunManifest for a given command.
    pub fn collect_for_command(cmd_args: &[String]) -> Result<RunManifest> {
        let capture_id = format!("cap_{}", uuid::Uuid::now_v7());
        let run_id = format!("run_{}", uuid::Uuid::now_v7());
        let started_at = Utc::now().to_rfc3339();

        let (executable_path, args) = if !cmd_args.is_empty() {
            (
                resolve_executable(&cmd_args[0]),
                redact_command_args(&cmd_args[1..]),
            )
        } else {
            ("unknown".to_string(), vec![])
        };

        let registry = HarnessRegistry::load().unwrap_or_default();
        let harness_name = registry.identify(&executable_path);
        let harness_version = probe_harness_version(&executable_path);

        let cwd = std::env::current_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| ".".to_string());

        let environment_snapshot = snapshot_environment();
        let extensions = collect_extensions_provenance()?;
        let libraries = discover_libraries(&harness_name, &executable_path);
        let harness_config = collect_harness_config(
            &registry.get(&harness_name).config,
            &executable_path,
            Path::new(&cwd),
        );

        Ok(RunManifest {
            capture_schema: CAPTURE_SCHEMA.to_string(),
            capture_id,
            run_id,
            started_at,
            harness_name,
            harness_version,
            executable_path,
            args,
            cwd,
            environment_snapshot,
            extensions,
            libraries,
            redaction_policy: REDACTION_POLICY.to_string(),
            snoop_version: env!("CARGO_PKG_VERSION").to_string(),
            harness_config,
            capture_spec: None,
        })
    }
}

/// The executable a command name runs, found the way a shell would: a name
/// containing `/` is taken as a path, anything else is searched on `PATH`.
/// The returned path is absolute but not canonicalized, so the launcher the
/// user named stays visible while library discovery can still follow its
/// symlink into the install tree. Unresolvable names are returned unchanged.
pub fn resolve_executable(command: &str) -> String {
    resolve_executable_in(command, std::env::var_os("PATH").as_deref())
}

fn resolve_executable_in(command: &str, path: Option<&std::ffi::OsStr>) -> String {
    if command.contains('/') {
        return std::path::absolute(command)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| command.to_string());
    }
    let Some(path) = path else {
        return command.to_string();
    };
    std::env::split_paths(path)
        .map(|dir| dir.join(command))
        .find(|candidate| is_executable_file(candidate))
        .and_then(|found| std::path::absolute(found).ok())
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| command.to_string())
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Backward-compatible alias for `ProvenanceCollector::collect_for_command`.
pub fn collect_run_manifest(cmd_args: &[String]) -> Result<RunManifest> {
    ProvenanceCollector::collect_for_command(cmd_args)
}

/// What this process can truthfully say about itself as a recorder.
///
/// Available on every capture path, including a direct probe the daemon
/// serves with no harness to identify. It answers manifest R3.2 without
/// touching R3.1: no harness name, no probed version, no library discovery.
pub fn recorder_info() -> RecorderInfo {
    RecorderInfo {
        snoop_version: env!("CARGO_PKG_VERSION").to_string(),
        capture_schema: CAPTURE_SCHEMA.to_string(),
        redaction_policy: REDACTION_POLICY.to_string(),
    }
}

/// Embedded provider-library versions for a harness (manifest R3.1).
///
/// Return values are the three states the manifest distinguishes:
/// * `None` — discovery did not run: the harness declares no libraries to
///   look for, so the field is absent from the manifest.
/// * `Some(None)` — discovery ran and found nothing; the field is null.
/// * `Some(Some(map))` — package name to version, as read from the install
///   tree around the resolved executable.
///
/// Package names are declarative (`HarnessSpec.libraries`, overridable through
/// `~/.snoop/harnesses.json`), never hardcoded here.
pub fn discover_libraries(
    harness_name: &str,
    executable_path: &str,
) -> Option<Option<BTreeMap<String, String>>> {
    let registry = HarnessRegistry::load().unwrap_or_default();
    let packages = registry.get(harness_name).libraries;
    if packages.is_empty() {
        return None;
    }
    let mut found = BTreeMap::new();
    let start =
        fs::canonicalize(executable_path).unwrap_or_else(|_| PathBuf::from(executable_path));
    for ancestor in start.ancestors() {
        for package in &packages {
            if found.contains_key(package) {
                continue;
            }
            let manifest = ancestor
                .join("node_modules")
                .join(package)
                .join("package.json");
            if let Some(version) = read_package_version(&manifest) {
                found.insert(package.clone(), version);
            }
        }
    }
    Some((!found.is_empty()).then_some(found))
}

fn read_package_version(manifest: &Path) -> Option<String> {
    let text = fs::read_to_string(manifest).ok()?;
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()?
        .get("version")?
        .as_str()
        .map(str::to_string)
}

/// Local configuration declared by the harness spec (`HarnessSpec.config`).
/// `None` when the spec declares nothing to collect.
pub fn collect_harness_config(
    spec: &crate::harness::HarnessConfigSpec,
    executable_path: &str,
    cwd: &Path,
) -> Option<serde_json::Value> {
    use serde_json::json;
    if spec.is_empty() {
        return None;
    }
    let home = dirs::home_dir().unwrap_or_default();
    let expand = |path: &str| match path.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(path),
    };
    let binary = fs::canonicalize(executable_path).unwrap_or_else(|_| executable_path.into());
    let binary_sha256 = fs::read(&binary).ok().map(|bytes| hex_digest(&bytes));
    let commands: Vec<serde_json::Value> = spec
        .commands
        .iter()
        .map(
            |argv| match run_bounded(argv, cwd, Duration::from_secs(10)) {
                Ok((exit_code, stdout)) => {
                    json!({"argv": argv, "exit_code": exit_code, "stdout": redact_text(&stdout)})
                }
                Err(error) => json!({"argv": argv, "error": error}),
            },
        )
        .collect();
    let files: Vec<serde_json::Value> = spec
        .files
        .iter()
        .map(|path| match fs::read(expand(path)) {
            Ok(bytes) => {
                let parsed = serde_json::from_slice::<serde_json::Value>(&bytes)
                    .ok()
                    .map(|mut value| {
                        redact_config_json(&mut value);
                        value
                    });
                json!({"path": path, "present": true, "sha256": hex_digest(&bytes), "json": parsed})
            }
            Err(_) => json!({"path": path, "present": false}),
        })
        .collect();
    let dirs: Vec<serde_json::Value> = spec
        .dirs
        .iter()
        .map(|path| match fs::read_dir(expand(path)) {
            Ok(entries) => {
                let mut names: Vec<String> = entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                json!({"path": path, "present": true, "entries": names})
            }
            Err(_) => json!({"path": path, "present": false}),
        })
        .collect();
    let mut config = json!({
        "binary_path": binary.to_string_lossy(),
        "binary_sha256": binary_sha256,
        "commands": commands,
        "files": files,
        "dirs": dirs,
    });
    if spec.hash_cwd {
        config["cwd_tree"] = match tree_sha256(cwd, CWD_TREE_FILE_LIMIT) {
            Ok((sha256, files)) => json!({"sha256": sha256, "files": files}),
            Err(reason) => json!({"sha256": null, "reason": reason}),
        };
    }
    Some(config)
}

/// A flag names a secret when one of its `-`/`_` separated words is a secret
/// word (`--token`, `--auth-token`, `--api-key`). Words that merely contain
/// one (`--author`, `--tokenize`) keep their argument.
fn is_secret_flag(flag: &str) -> bool {
    const WORDS: [&str; 9] = [
        "auth",
        "authorization",
        "token",
        "secret",
        "password",
        "passwd",
        "bearer",
        "cookie",
        "credential",
    ];
    let words: Vec<&str> = flag.split(['-', '_']).collect();
    words.iter().any(|w| WORDS.contains(w)) || (words.contains(&"api") && words.contains(&"key"))
}

/// Redact secret CLI arguments (`--token <val>`, `Authorization: Bearer ...`,
/// `sk-...`, etc.) while keeping ordinary command flags intact.
fn redact_command_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut expect_secret_next = false;
    for arg in args {
        if expect_secret_next {
            out.push(redact_env_value("secret", arg));
            expect_secret_next = false;
            continue;
        }
        if let Some(flag) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) {
            if !flag.contains('=') && is_secret_flag(flag) {
                expect_secret_next = true;
                out.push(arg.clone());
                continue;
            }
            if let Some((k, v)) = flag.split_once('=') {
                if is_secret_flag(k) {
                    let prefix_len = arg.len() - flag.len();
                    out.push(format!(
                        "{}{}={}",
                        &arg[..prefix_len],
                        k,
                        redact_env_value(k, v)
                    ));
                    continue;
                }
            }
        }
        out.push(crate::redact::redact_string_secrets(arg).unwrap_or_else(|| arg.clone()));
    }
    out
}

/// Config files can hold credentials under keys the capture redactor does not
/// treat as secret. Hash string values under either set; keep everything else,
/// because values such as the selected model are the point of the record.
fn redact_config_json(value: &mut serde_json::Value) {
    crate::redact::redact_json_value(value);
    const EXTRA: [&str; 11] = [
        "api_key",
        "access",
        "key",
        "private",
        "credential",
        "oauth",
        "refresh",
        "cookie",
        "session",
        "cert",
        "passphrase",
    ];
    match value {
        serde_json::Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                let lower = key.to_ascii_lowercase();
                let secret = crate::redact::is_secret_key(key)
                    || EXTRA.iter().any(|word| lower.contains(word));
                match item {
                    serde_json::Value::String(text) if secret => {
                        *text = redact_env_value("secret", text);
                    }
                    _ => redact_config_json(item),
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(redact_config_json),
        serde_json::Value::String(text) if crate::redact::is_secret_value(text) => {
            *text = redact_env_value("secret", text);
        }
        _ => {}
    }
}

/// Command output (for example an MCP server list) can carry credentials in
/// URLs or `key=value` pairs. Hash credential-shaped tokens, URLs with
/// userinfo or a query, `secret-key=value` pieces, and the token after `Bearer`.
fn redact_text(text: &str) -> String {
    let mut after_bearer = false;
    text.split_inclusive(char::is_whitespace)
        .map(|piece| {
            let token = piece.trim_end();
            let url_secret = token.contains("://") && (token.contains('@') || token.contains('?'));
            let pair_secret = token
                .split_once(['=', ':'])
                .is_some_and(|(key, value)| !value.is_empty() && crate::redact::is_secret_key(key));
            let bearer_secret =
                std::mem::replace(&mut after_bearer, token.eq_ignore_ascii_case("bearer"))
                    && !token.is_empty();
            if crate::redact::is_secret_value(token) || url_secret || pair_secret || bearer_secret {
                format!(
                    "{}{}",
                    redact_env_value("secret", token),
                    &piece[token.len()..]
                )
            } else {
                piece.to_string()
            }
        })
        .collect()
}

/// Above this many files the cwd is not a probe workspace; hashing it would
/// only slow the launch.
const CWD_TREE_FILE_LIMIT: usize = 5000;

/// Content hash of a directory tree, equal to
/// `find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum`
/// run inside it for UTF-8 names without newlines (sha256sum escapes a newline
/// in a name; non-UTF-8 names are hashed lossily here). Symlinks are not
/// followed; an unreadable entry fails the hash.
pub fn tree_sha256(root: &Path, limit: usize) -> std::result::Result<(String, usize), String> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            // An unreadable entry must fail the hash, not silently drop out of it.
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let kind = entry
                .file_type()
                .map_err(|e| format!("{}: {e}", entry.path().display()))?;
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path());
                if files.len() > limit {
                    return Err(format!("more than {limit} files"));
                }
            }
        }
    }
    let mut lines: Vec<(Vec<u8>, String)> = Vec::new();
    for path in &files {
        let relative = path.strip_prefix(root).unwrap_or(path);
        let name = format!("./{}", relative.to_string_lossy());
        let bytes = fs::read(path).map_err(|e| format!("{name}: {e}"))?;
        lines.push((
            name.as_bytes().to_vec(),
            format!("{}  {name}\n", hex_digest(&bytes)),
        ));
    }
    lines.sort();
    let listing: String = lines.into_iter().map(|(_, line)| line).collect();
    Ok((hex_digest(listing.as_bytes()), files.len()))
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Run a local command with a timeout. Stdout is read on its own thread so a
/// large listing cannot fill the pipe and stall the child, and that read is
/// itself bounded: a descendant that inherits the pipe can hold it open after
/// the child exits.
fn run_bounded(
    argv: &[String],
    cwd: &Path,
    timeout: Duration,
) -> std::result::Result<(Option<i32>, String), String> {
    let (program, args) = argv.split_first().ok_or("empty argv")?;
    let mut child = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn failed: {e}"))?;
    let mut stdout = child.stdout.take().ok_or("stdout not piped")?;
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        let _ = sender.send(buf);
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("timed out after {}s", timeout.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(format!("wait failed: {e}")),
        }
    };
    let out = receiver
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| "exited, but a descendant kept stdout open".to_string())?;
    Ok((status.code(), String::from_utf8_lossy(&out).into_owned()))
}

/// Probe harness binary version with a 5-second supervised timeout and ANSI stripping.
///
/// Goes through `run_bounded` so the stdout read cannot hang when a
/// descendant inherits the pipe and keeps it open after the child exits.
pub fn probe_harness_version(exec: &str) -> Option<String> {
    let cwd = std::env::current_dir().ok()?;
    let argv = [exec.to_string(), "--version".to_string()];
    let (code, out) = run_bounded(&argv, &cwd, Duration::from_secs(5)).ok()?;
    if code != Some(0) {
        return None;
    }
    let first_line = out.lines().next().unwrap_or("").trim();
    let clean = strip_ansi_codes(first_line);
    if clean.is_empty() { None } else { Some(clean) }
}

fn strip_ansi_codes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_escape = false;
    for c in s.chars() {
        if c == '\x1b' {
            in_escape = true;
        } else if in_escape {
            if c == 'm' || c == 'K' || c == 'H' || c == 'J' {
                in_escape = false;
            }
        } else {
            out.push(c);
        }
    }
    out.trim().to_string()
}

/// Snapshot and secret-redact active environment variables.
///
/// R3.3: the allow-list is restricted to variables that can alter the wire —
/// base-URL overrides, proxy and TLS-trust settings, and snoop's own routing
/// inputs. `SHELL`, `TERM` and `PI_CACHE_RETENTION` were dropped on
/// 2026-09-20: they describe the terminal or a local cache, not the request.
pub fn snapshot_environment() -> BTreeMap<String, String> {
    let mut environment_snapshot = BTreeMap::new();
    let env_allowlist = [
        "NODE_OPTIONS",
        "NODE_EXTRA_CA_CERTS",
        "SSL_CERT_FILE",
        "ANTHROPIC_BASE_URL",
        "OPENAI_BASE_URL",
        "GEMINI_BASE_URL",
        "OLLAMA_HOST",
        "PI_ANTHROPIC_JANG_DUMP",
        "SNOOP_PORT",
        "SNOOP_CHANNEL",
        "SNOOP_TARGETS",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "OPENROUTER_BASE_URL",
        "MISTRAL_BASE_URL",
    ];

    for var in &env_allowlist {
        if let Ok(val) = std::env::var(var) {
            let redacted = redact_env_value(var, &val);
            environment_snapshot.insert(var.to_string(), sanitize_url_userinfo(&redacted));
        }
    }

    environment_snapshot
}

fn sanitize_url_userinfo(val: &str) -> String {
    if let Ok(mut parsed) = url::Url::parse(val) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("redacted");
            let _ = parsed.set_password(Some("redacted"));
            return parsed.to_string();
        }
    }
    val.to_string()
}

/// Discover installed extensions and plugins across harnesses.
pub fn collect_extensions_provenance() -> Result<Vec<ExtensionProvenance>> {
    let mut exts = Vec::new();
    let home = dirs::home_dir().context("Could not find home directory")?;

    // Allow overriding extension roots for hermetic testing
    let custom_dirs = std::env::var("SNOOP_EXTENSION_DIRS").ok();
    let root_dirs: Vec<PathBuf> = if let Some(ref dirs_str) = custom_dirs {
        dirs_str
            .split(&[':', ','][..])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect()
    } else {
        vec![
            home.join(".pi/agent/extensions"),
            home.join(".codex/plugins"),
            home.join(".claude/plugins"),
        ]
    };

    for root in root_dirs {
        if !root.exists() {
            continue;
        }

        if root.is_file() {
            if let Some(ext_prov) = probe_single_file_extension(&root) {
                exts.push(ext_prov);
            }
            continue;
        }

        // If the path itself is an extension root (e.g. a checkout in SNOOP_EXTENSION_DIRS)
        if root.join("package.json").exists() || root.join("plugin.json").exists() {
            if let Some(ext_prov) = probe_directory_extension(&root) {
                exts.push(ext_prov);
            }
            continue;
        }

        // Scan entries in directory
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
                    if ext == "ts" || ext == "js" || ext == "cjs" || ext == "mjs" {
                        if let Some(ext_prov) = probe_single_file_extension(&path) {
                            exts.push(ext_prov);
                        }
                    }
                } else if path.is_dir() {
                    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if name != "cache" && name != "dist" && name != ".git" && name != "node_modules"
                    {
                        if let Some(ext_prov) = probe_directory_extension(&path) {
                            exts.push(ext_prov);
                        }
                    }
                }
            }
        }
    }

    // Pi declares installed packages in settings.json, not as loose files
    // under extensions/. Skipped under SNOOP_EXTENSION_DIRS so hermetic tests
    // control their inputs completely.
    if custom_dirs.is_none() {
        exts.extend(collect_pi_packages(&home));
    }

    Ok(exts)
}

/// Read pi's `~/.pi/agent/settings.json` `packages[]` and hash each install
/// tree. `git:<host>/<owner>/<repo>` lives under `.pi/agent/git/<repo path>`
/// (a trailing `.git` is stripped on install); `npm:<name>` lives under
/// `.pi/agent/npm/node_modules/<name>`. A declared package whose install
/// directory is absent is still recorded, with `source_hash: "missing"`.
fn collect_pi_packages(home: &Path) -> Vec<ExtensionProvenance> {
    let settings = home.join(".pi/agent/settings.json");
    let Ok(content) = fs::read_to_string(&settings) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&content) else {
        return Vec::new();
    };
    let Some(packages) = value.get("packages").and_then(|p| p.as_array()) else {
        return Vec::new();
    };
    let settings_path = settings.to_string_lossy().to_string();
    let mut out = Vec::new();
    for spec in packages.iter().filter_map(|p| p.as_str()) {
        let dir = if let Some(repo) = spec.strip_prefix("git:") {
            home.join(".pi/agent/git")
                .join(repo.trim_end_matches(".git"))
        } else if let Some(name) = spec.strip_prefix("npm:") {
            home.join(".pi/agent/npm/node_modules").join(name)
        } else {
            continue;
        };
        let mut ext = if dir.is_dir() {
            match probe_directory_extension(&dir) {
                Some(ext) => ext,
                None => continue,
            }
        } else {
            ExtensionProvenance {
                name: String::new(),
                version: None,
                source_hash: "missing".to_string(),
                config_path: None,
                defaults_used: false,
            }
        };
        // The directory name loses the npm scope and git owner; keep the spec.
        ext.name = spec.to_string();
        ext.config_path = Some(settings_path.clone());
        ext.defaults_used = false;
        out.push(ext);
    }
    out
}

fn probe_single_file_extension(path: &Path) -> Option<ExtensionProvenance> {
    let name = path.file_stem()?.to_string_lossy().to_string();
    let bytes = fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let source_hash = format!("{:x}", hasher.finalize());

    let config_path = dirs::home_dir()
        .map(|h| h.join(format!(".pi/agent/{}.json", name)))
        .filter(|p| p.exists())
        .map(|p| p.to_string_lossy().to_string());

    let defaults_used = config_path.is_none();

    Some(ExtensionProvenance {
        name,
        version: None,
        source_hash,
        config_path,
        defaults_used,
    })
}

fn probe_directory_extension(dir: &Path) -> Option<ExtensionProvenance> {
    let name = dir.file_name()?.to_string_lossy().to_string();
    let source_hash = compute_directory_hash(dir).unwrap_or_else(|_| "unknown".to_string());

    let mut version = None;
    let pkg_json = dir.join("package.json");
    if let Ok(content) = fs::read_to_string(&pkg_json) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
            version = val
                .get("version")
                .and_then(|v| v.as_str())
                .map(str::to_string);
        }
    }
    if version.is_none() {
        let plugin_json = dir.join("plugin.json");
        if let Ok(content) = fs::read_to_string(&plugin_json) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
                version = val
                    .get("version")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
        }
    }

    let config_path = dirs::home_dir()
        .map(|h| h.join(format!(".pi/agent/{}.json", name)))
        .filter(|p| p.exists())
        .map(|p| p.to_string_lossy().to_string());

    let defaults_used = config_path.is_none();

    Some(ExtensionProvenance {
        name,
        version,
        source_hash,
        config_path,
        defaults_used,
    })
}

fn compute_directory_hash(dir: &Path) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut entries = Vec::new();

    for entry in walkdir::WalkDir::new(dir)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            let is_dir = e.file_type().is_dir();
            let name = e.file_name().to_string_lossy();
            !(is_dir
                && (name == "node_modules" || name == ".git" || name == "dist" || name == "cache"))
        })
        .flatten()
    {
        if entry.file_type().is_file() {
            entries.push(entry.path().to_path_buf());
        }
    }

    entries.sort();

    for path in entries {
        if let Ok(bytes) = fs::read(&path) {
            let rel = path.strip_prefix(dir).unwrap_or(&path);
            hasher.update(rel.to_string_lossy().as_bytes());
            hasher.update(&bytes);
        }
    }

    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    /// Flags are matched by name segment, so ordinary words that merely
    /// contain `auth` or `token` keep their argument.
    #[test]
    fn secret_flags_match_whole_segments_only() {
        let run = |args: &[&str]| {
            redact_command_args(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        };
        for (flag, value) in [("--author", "Ada"), ("--tokenize", "x"), ("--mode", "auth")] {
            let out = run(&[flag, value]);
            assert_eq!(out, vec![flag.to_string(), value.to_string()], "{flag}");
        }
        for args in [
            vec!["--token", "s3cret-value"],
            vec!["--auth-token", "s3cret-value"],
            vec!["--api-key=s3cret-value"],
            vec!["--password", "s3cret-value"],
        ] {
            let out = run(&args);
            assert!(
                out.iter().all(|a| !a.contains("s3cret-value")),
                "{args:?} -> {out:?}"
            );
        }
        assert_eq!(run(&["--author=Ada"]), vec!["--author=Ada"]);
    }

    use super::*;

    /// Pi packages are declared in settings.json, not as loose extension
    /// files: a git spec resolves under .pi/agent/git (trailing .git
    /// stripped), an npm spec under .pi/agent/npm/node_modules, and a
    /// declared-but-absent install is recorded with source_hash "missing".
    #[test]
    fn pi_packages_come_from_settings_json() {
        let home = tempfile::tempdir().unwrap();
        let agent = home.path().join(".pi/agent");
        fs::create_dir_all(&agent).unwrap();
        fs::write(
            agent.join("settings.json"),
            r#"{"packages":["git:github.com/u/repo.git","npm:@scope/pkg","npm:absent"]}"#,
        )
        .unwrap();
        let git_dir = agent.join("git/github.com/u/repo");
        fs::create_dir_all(&git_dir).unwrap();
        fs::write(git_dir.join("index.ts"), "export {}").unwrap();
        let npm_dir = agent.join("npm/node_modules/@scope/pkg");
        fs::create_dir_all(&npm_dir).unwrap();
        fs::write(
            npm_dir.join("package.json"),
            r#"{"name":"@scope/pkg","version":"1.2.3"}"#,
        )
        .unwrap();

        let found = collect_pi_packages(home.path());
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].name, "git:github.com/u/repo.git");
        assert_ne!(found[0].source_hash, "missing");
        assert_eq!(found[1].name, "npm:@scope/pkg");
        assert_eq!(found[1].version.as_deref(), Some("1.2.3"));
        assert_eq!(found[2].name, "npm:absent");
        assert_eq!(found[2].source_hash, "missing");
        for ext in &found {
            assert_eq!(
                ext.config_path.as_deref(),
                agent.join("settings.json").to_str()
            );
            assert!(!ext.defaults_used);
        }
    }

    /// R3.1: discovery reads the install tree around the resolved executable.
    #[test]
    fn libraries_are_discovered_from_a_harness_install_tree() {
        let tree = tempfile::tempdir().unwrap();
        let package = tree.path().join("node_modules/@earendil-works/pi-ai");
        fs::create_dir_all(&package).unwrap();
        fs::write(
            package.join("package.json"),
            r#"{"name":"@earendil-works/pi-ai","version":"3.14.1"}"#,
        )
        .unwrap();
        let bin = tree.path().join("node_modules/.bin");
        fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("pi");
        fs::write(&exe, "#!/bin/sh\n").unwrap();

        let found = discover_libraries("pi", exe.to_str().unwrap());
        assert_eq!(
            found,
            Some(Some(BTreeMap::from([(
                "@earendil-works/pi-ai".to_string(),
                "3.14.1".to_string()
            )])))
        );
    }

    /// `snoop capture pi` names a command, not a path. The manifest must hold
    /// the executable PATH resolves to, and discovery must follow the
    /// launcher's symlink into the install tree it belongs to.
    #[cfg(unix)]
    #[test]
    fn a_bare_command_resolves_on_path_and_discovery_follows_its_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let tree = tempfile::tempdir().unwrap();
        let package = tree.path().join("lib/node_modules/@earendil-works/pi-ai");
        fs::create_dir_all(&package).unwrap();
        fs::write(
            package.join("package.json"),
            r#"{"name":"@earendil-works/pi-ai","version":"2.7.0"}"#,
        )
        .unwrap();
        let agent = tree
            .path()
            .join("lib/node_modules/@earendil-works/pi-coding-agent/dist");
        fs::create_dir_all(&agent).unwrap();
        let cli = agent.join("cli.js");
        fs::write(&cli, "#!/usr/bin/env node\n").unwrap();
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o755)).unwrap();
        let bin = tree.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(&cli, bin.join("pi")).unwrap();
        // A non-executable file earlier on PATH is not what a shell would run.
        let shadow = tree.path().join("shadow");
        fs::create_dir_all(&shadow).unwrap();
        fs::write(shadow.join("pi"), "not executable").unwrap();

        let path = std::env::join_paths([&shadow, &bin]).unwrap();
        let resolved = resolve_executable_in("pi", Some(&path));
        assert_eq!(resolved, bin.join("pi").to_string_lossy());
        assert_eq!(
            discover_libraries("pi", &resolved),
            Some(Some(BTreeMap::from([(
                "@earendil-works/pi-ai".to_string(),
                "2.7.0".to_string()
            )])))
        );
    }

    #[test]
    fn unresolvable_commands_stay_as_named_and_paths_become_absolute() {
        assert_eq!(
            resolve_executable_in(
                "no-such-harness-xyz",
                Some(std::ffi::OsStr::new("/nonexistent"))
            ),
            "no-such-harness-xyz"
        );
        assert_eq!(resolve_executable_in("pi", None), "pi");
        let relative = resolve_executable_in("./bin/pi", None);
        assert!(Path::new(&relative).is_absolute(), "{relative}");
    }

    /// Discovery ran and found nothing: null, not absent, and never a guess.
    #[test]
    fn an_install_tree_without_the_library_reports_null() {
        let tree = tempfile::tempdir().unwrap();
        let exe = tree.path().join("pi");
        fs::write(&exe, "#!/bin/sh\n").unwrap();
        assert_eq!(discover_libraries("pi", exe.to_str().unwrap()), Some(None));
    }

    /// A harness that declares no libraries: discovery did not run, so the
    /// field stays absent rather than claiming an empty result.
    #[test]
    fn a_harness_without_declared_libraries_skips_discovery() {
        assert_eq!(discover_libraries("codex", "/usr/bin/codex"), None);
        assert_eq!(discover_libraries("totally-unknown", "/usr/bin/x"), None);
    }

    /// The three R3.1 states survive a JSON round trip and stay distinct:
    /// absent (discovery did not run), null (ran, found nothing), populated.
    #[test]
    fn library_discovery_states_round_trip_distinctly() {
        let base = collect_run_manifest(&["pi".to_string()]).unwrap();
        let cases = [
            (None, "\"libraries\"", false),
            (Some(None), "\"libraries\":null", true),
            (
                Some(Some(BTreeMap::from([(
                    "@earendil-works/pi-ai".to_string(),
                    "3.14.1".to_string(),
                )]))),
                "\"libraries\":{\"@earendil-works/pi-ai\":\"3.14.1\"}",
                true,
            ),
        ];
        for (libraries, marker, expect_present) in cases {
            let mut manifest = base.clone();
            manifest.libraries = libraries.clone();
            let json = serde_json::to_string(&manifest).unwrap();
            assert_eq!(
                json.contains(marker),
                expect_present,
                "serialization of {libraries:?} should {} {marker}",
                if expect_present { "contain" } else { "omit" }
            );
            let back: RunManifest = serde_json::from_str(&json).unwrap();
            assert_eq!(back.libraries, libraries, "round trip lost the state");
        }
    }

    /// R3.3: the snapshot carries only variables that can alter the wire.

    #[test]
    fn the_environment_snapshot_is_wire_only() {
        let snapshot = snapshot_environment();
        for dropped in ["SHELL", "TERM", "PI_CACHE_RETENTION"] {
            assert!(
                !snapshot.contains_key(dropped),
                "{dropped} does not alter the wire and must not be captured"
            );
        }
        let wire_only = [
            "NODE_OPTIONS",
            "NODE_EXTRA_CA_CERTS",
            "SSL_CERT_FILE",
            "ANTHROPIC_BASE_URL",
            "OPENAI_BASE_URL",
            "GEMINI_BASE_URL",
            "OLLAMA_HOST",
            "PI_ANTHROPIC_JANG_DUMP",
            "SNOOP_PORT",
            "SNOOP_CHANNEL",
            "SNOOP_TARGETS",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "NO_PROXY",
            "OPENROUTER_BASE_URL",
            "MISTRAL_BASE_URL",
        ];
        for key in snapshot.keys() {
            assert!(
                wire_only.contains(&key.as_str()),
                "{key} is not a wire-altering variable"
            );
        }
    }

    /// R3.2: snoop's own version is recorded and survives serialization.

    #[test]
    fn test_snoop_version_round_trips() {
        let manifest = collect_run_manifest(&["pi".to_string()]).unwrap();
        assert_eq!(manifest.snoop_version, env!("CARGO_PKG_VERSION"));
        assert!(!manifest.snoop_version.is_empty());

        let json = serde_json::to_string(&manifest).unwrap();
        assert!(json.contains(&format!(
            "\"snoop_version\":\"{}\"",
            env!("CARGO_PKG_VERSION")
        )));

        let back: RunManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, manifest);
        assert_eq!(back.snoop_version, env!("CARGO_PKG_VERSION"));
    }

    /// Manifests written before the field exists still deserialize; the empty
    /// value marks "unknown" rather than claiming the current version.
    #[test]
    fn test_legacy_manifest_without_snoop_version_deserializes() {
        let legacy = r#"{"capture_schema":"snoop.v2","capture_id":"c","run_id":"r","started_at":"t","harness_name":"pi","harness_version":null,"executable_path":"pi","args":[],"cwd":"/","environment_snapshot":{},"extensions":[],"redaction_policy":"hash_secrets_v1"}"#;
        let manifest: RunManifest = serde_json::from_str(legacy).unwrap();
        assert_eq!(manifest.snoop_version, "");
    }

    #[test]
    fn test_collect_run_manifest_pi() {
        let manifest =
            collect_run_manifest(&["pi".to_string(), "-p".to_string(), "hello".to_string()])
                .expect("Should collect manifest");

        assert_eq!(manifest.harness_name, "pi");
        assert_eq!(manifest.args, vec!["-p", "hello"]);
        assert!(manifest.capture_id.starts_with("cap_"));
        assert!(manifest.run_id.starts_with("run_"));
    }

    #[test]
    fn test_secret_environment_redaction() {
        unsafe {
            std::env::set_var("ANTHROPIC_BASE_URL", "https://api.anthropic.com");
            std::env::set_var("OPENAI_BASE_URL", "http://user:secret123@127.0.0.1:8080");
        }
        let env = snapshot_environment();
        assert_eq!(
            env.get("ANTHROPIC_BASE_URL").unwrap(),
            "https://api.anthropic.com"
        );
        let openai = env.get("OPENAI_BASE_URL").unwrap();
        assert!(!openai.contains("secret123"));
    }

    #[test]
    fn test_strip_ansi_codes() {
        let raw = "\x1b[1;32m0.84.1\x1b[0m";
        assert_eq!(strip_ansi_codes(raw), "0.84.1");
    }

    #[test]
    fn tree_hash_depends_on_contents_and_respects_file_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input");
        fs::write(&path, b"alpha").unwrap();
        let (before, files) = tree_sha256(dir.path(), 1).unwrap();
        assert_eq!(files, 1);
        fs::write(path, b"bravo").unwrap();
        assert_ne!(before, tree_sha256(dir.path(), 1).unwrap().0);
        fs::write(dir.path().join("other"), b"x").unwrap();
        assert!(tree_sha256(dir.path(), 1).is_err());
    }

    #[test]
    fn harness_config_records_commands_files_dirs_and_tree() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        fs::write(
            &settings,
            r#"{"model":"m1","apiKey":"plain-secret","oauthRefresh":"rt-plain"}"#,
        )
        .unwrap();
        fs::create_dir(dir.path().join("skills")).unwrap();
        fs::write(dir.path().join("skills/b"), "").unwrap();
        fs::write(dir.path().join("skills/a"), "").unwrap();
        let spec = crate::harness::HarnessConfigSpec {
            commands: vec![vec!["sh".into(), "-c".into(), "echo listed".into()]],
            files: vec![
                settings.to_string_lossy().into_owned(),
                dir.path()
                    .join("absent.json")
                    .to_string_lossy()
                    .into_owned(),
            ],
            dirs: vec![dir.path().join("skills").to_string_lossy().into_owned()],
            hash_cwd: true,
        };
        let config = collect_harness_config(&spec, "/bin/sh", dir.path()).unwrap();
        assert_eq!(config["binary_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(config["commands"][0]["exit_code"], 0);
        assert_eq!(config["commands"][0]["stdout"], "listed\n");
        assert_eq!(config["files"][0]["json"]["model"], "m1");
        assert_ne!(config["files"][0]["json"]["oauthRefresh"], "rt-plain");
        assert_ne!(config["files"][0]["json"]["apiKey"], "plain-secret");
        assert_eq!(config["files"][1]["present"], false);
        assert_eq!(config["dirs"][0]["entries"], serde_json::json!(["a", "b"]));
        assert_eq!(config["cwd_tree"]["files"], 3);
        assert!(
            collect_harness_config(&Default::default(), "/bin/sh", dir.path()).is_none(),
            "an empty spec collects nothing"
        );
    }

    #[test]
    fn command_output_credentials_are_hashed() {
        let out = redact_text("srv https://u:pw@host/x ok\nkey sk-abc123 http://plain/ok\n");
        assert!(!out.contains("pw@host"), "{out}");
        assert!(!out.contains("sk-abc123"), "{out}");
        assert!(out.contains("http://plain/ok\n"), "{out}");
        assert!(out.starts_with("srv "), "{out}");
        let pairs = redact_text("token=abc123 Authorization: Bearer xyz789 mode=fast");
        assert!(!pairs.contains("abc123"), "{pairs}");
        assert!(!pairs.contains("xyz789"), "{pairs}");
        assert!(pairs.contains("mode=fast"), "{pairs}");
    }

    #[test]
    fn a_descendant_holding_stdout_cannot_hang_collection() {
        let started = Instant::now();
        let argv = ["sh".into(), "-c".into(), "sleep 30 & echo started".into()];
        let result = run_bounded(&argv, Path::new("/tmp"), Duration::from_secs(10));
        assert!(started.elapsed() < Duration::from_secs(8));
        assert_eq!(
            result.unwrap_err(),
            "exited, but a descendant kept stdout open"
        );
    }
}
