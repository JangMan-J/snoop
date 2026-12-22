//! `snoop setup`: interactive setup wizard.
//!
//! Walks a user through:
//! 1. Installing Envoy (direct executable from `envoyproxy/envoy` releases) and
//!    configuring always-on machine-wide capture (`~/.snoop/envoy.json`),
//! 2. Optionally picking which providers to log right now (`snoop watch`),
//! 3. Installing the embedded `snoop` agent skill (`SKILL.md`).

use anyhow::{Context, Result, bail};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::envoy_sni_host::{self, EnableOptions, EnvoyHostConfig};

pub const SKILL_MD: &str = include_str!("../skills/snoop/SKILL.md");
const ENVOY_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/envoyproxy/envoy/releases/latest";

pub fn envoy_release_arch_suffix(arch: &str) -> Result<&'static str> {
    match arch {
        "x86_64" => Ok("linux-x86_64"),
        "aarch64" => Ok("linux-aarch_64"),
        other => bail!("unsupported CPU architecture '{other}' for prebuilt Envoy releases"),
    }
}

/// Parse GitHub's releases/latest payload and pick the standalone `envoy` binary URL.
pub fn parse_envoy_release_asset(release_json: &str, arch: &str) -> Result<(String, String, u64)> {
    let suffix = envoy_release_arch_suffix(arch)?;
    let doc: serde_json::Value =
        serde_json::from_str(release_json).context("parsing GitHub release metadata")?;
    let tag = doc
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let assets = doc
        .get("assets")
        .and_then(|v| v.as_array())
        .context("GitHub release metadata missing assets")?;
    for asset in assets {
        let Some(name) = asset.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if name.starts_with("envoy-")
            && !name.starts_with("envoy-contrib-")
            && name.ends_with(suffix)
        {
            let url = asset
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .context("Envoy release asset missing browser_download_url")?;
            let size = asset.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            return Ok((tag, url.to_string(), size));
        }
    }
    bail!("no standalone Envoy asset ending in '{suffix}' found in release {tag}")
}

/// Download the latest standalone Envoy binary into `dest` (`0755`).
/// Runs the blocking HTTP client on a dedicated OS thread so it is safe to call
/// from inside `#[tokio::main]`.
pub fn download_envoy_binary(dest: &Path) -> Result<String> {
    let dest = dest.to_path_buf();
    std::thread::spawn(move || download_envoy_binary_sync(&dest))
        .join()
        .map_err(|_| anyhow::anyhow!("Envoy download thread panicked"))?
}

fn download_envoy_binary_sync(dest: &Path) -> Result<String> {
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .user_agent(concat!("snoop/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(300))
        .build()?;
    let meta = client
        .get(ENVOY_LATEST_RELEASE_API)
        .send()
        .context("fetching Envoy latest release metadata")?
        .error_for_status()?
        .text()?;
    let (tag, url, size) = parse_envoy_release_asset(&meta, std::env::consts::ARCH)?;
    let mb = (size as f64) / (1024.0 * 1024.0);
    println!("Downloading Envoy {tag} ({mb:.1} MiB) from {url} ...");

    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension(format!("tmp.{}", std::process::id()));
    let mut resp = client
        .get(&url)
        .send()
        .with_context(|| format!("downloading {url}"))?
        .error_for_status()?;
    {
        let mut file = std::fs::File::create(&tmp)?;
        std::io::copy(&mut resp, &mut file)?;
        file.flush()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp, dest)?;

    let ver = Command::new(dest)
        .arg("--version")
        .output()
        .context("verifying downloaded Envoy binary")?;
    if !ver.status.success() {
        bail!("downloaded Envoy at {} failed --version", dest.display());
    }
    Ok(tag)
}

pub fn default_envoy_install_path(home: &Path) -> PathBuf {
    home.join(".local/bin/envoy")
}

pub fn default_skill_root(home: &Path) -> PathBuf {
    home.join(".agents/skills")
}

pub fn install_agent_skill(skill_root: &Path) -> Result<PathBuf> {
    let dest = skill_root.join("snoop/SKILL.md");
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&dest, SKILL_MD)?;
    Ok(dest)
}

pub fn parse_yes_no(raw: &str, default_yes: bool) -> bool {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() {
        return default_yes;
    }
    matches!(t.as_str(), "y" | "yes" | "true" | "1")
}

fn prompt_line<R: BufRead, W: Write>(reader: &mut R, out: &mut W, prompt: &str) -> Result<String> {
    write!(out, "{prompt}")?;
    out.flush()?;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn prompt_yes_no<R: BufRead, W: Write>(
    reader: &mut R,
    out: &mut W,
    question: &str,
    default_yes: bool,
) -> Result<bool> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    let ans = prompt_line(reader, out, &format!("{question} {hint} "))?;
    Ok(parse_yes_no(&ans, default_yes))
}

fn prompt_with_default<R: BufRead, W: Write>(
    reader: &mut R,
    out: &mut W,
    label: &str,
    default_val: &str,
) -> Result<String> {
    let ans = prompt_line(reader, out, &format!("  {label} [{default_val}]: "))?;
    if ans.is_empty() {
        Ok(default_val.to_string())
    } else {
        Ok(ans)
    }
}

pub trait SetupHost {
    fn existing_envoy(&self, home: &Path, cfg: &EnvoyHostConfig) -> Option<PathBuf>;
    fn install_envoy(&mut self, dest: &Path) -> Result<String>;
    fn save_config(&mut self, cfg: &EnvoyHostConfig) -> Result<()>;
    fn enable_envoy(&mut self, cfg: &EnvoyHostConfig) -> Result<String>;
    fn open_watch_picker(&mut self) -> Result<()>;
}

pub struct LiveSetupHost;

impl SetupHost for LiveSetupHost {
    fn existing_envoy(&self, home: &Path, cfg: &EnvoyHostConfig) -> Option<PathBuf> {
        if let Some(p) = &cfg.envoy_bin {
            if p.is_file() {
                return Some(p.clone());
            }
        }
        envoy_sni_host::resolve_bin("envoy").or_else(|| {
            let local = default_envoy_install_path(home);
            local.is_file().then_some(local)
        })
    }

    fn install_envoy(&mut self, dest: &Path) -> Result<String> {
        download_envoy_binary(dest)
    }

    fn save_config(&mut self, cfg: &EnvoyHostConfig) -> Result<()> {
        let path = EnvoyHostConfig::config_path();
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(&path, serde_json::to_string_pretty(cfg)? + "\n")?;
        Ok(())
    }

    fn enable_envoy(&mut self, cfg: &EnvoyHostConfig) -> Result<String> {
        envoy_sni_host::enable(&EnableOptions {
            sni_port: Some(cfg.sni_port),
            local_ip: Some(cfg.local_ip.clone()),
            front_port: Some(cfg.front_port),
            admin_addr: Some(cfg.admin_addr.clone()),
        })
    }

    fn open_watch_picker(&mut self) -> Result<()> {
        let exe = std::env::current_exe().context("locating snoop binary")?;
        let status = Command::new(exe).arg("watch").status()?;
        if !status.success() {
            bail!("snoop watch exited with {status}");
        }
        Ok(())
    }
}

/// Interactive setup wizard. Driven with explicit `reader`, `out`, `home`, and
/// `host` so both live CLI runs and tests exercise the exact same flow.
pub fn run_wizard<R: BufRead, W: Write, H: SetupHost>(
    reader: &mut R,
    out: &mut W,
    home: &Path,
    host: &mut H,
) -> Result<()> {
    writeln!(out, "snoop setup")?;
    writeln!(out, "-----------")?;

    // 1. Always-on background capture via Envoy.
    let mut cfg = EnvoyHostConfig::load_default();
    let mut envoy_enabled = false;
    writeln!(out, "\nWarning: {}\n", envoy_sni_host::ROUTING_WARNING)?;
    let want_envoy = prompt_yes_no(
        reader,
        out,
        "Install/enable Envoy for anytime machine-wide capture (no HTTPS_PROXY needed; logging stays off until selected in `snoop watch`)?",
        true,
    )?;

    if want_envoy {
        let existing = host.existing_envoy(home, &cfg);
        let envoy_bin = match existing {
            Some(p) => {
                writeln!(out, "Found Envoy binary: {}", p.display())?;
                p
            }
            None => {
                let dest = default_envoy_install_path(home);
                if prompt_yes_no(
                    reader,
                    out,
                    &format!(
                        "Envoy was not found on PATH. Download the latest release binary to {}?",
                        dest.display()
                    ),
                    true,
                )? {
                    let tag = host.install_envoy(&dest)?;
                    writeln!(out, "Installed Envoy {tag} -> {}", dest.display())?;
                    dest
                } else {
                    writeln!(
                        out,
                        "Skipping Envoy setup (install Envoy from https://github.com/envoyproxy/envoy/releases and re-run `snoop setup`)."
                    )?;
                    PathBuf::new()
                }
            }
        };

        if !envoy_bin.as_os_str().is_empty() {
            cfg.envoy_bin = Some(envoy_bin.clone());
            let log_root = crate::capture_help::log_root();
            writeln!(out)?;
            writeln!(
                out,
                "Proposed Envoy configuration ({}):",
                EnvoyHostConfig::config_path().display()
            )?;
            writeln!(out, "  envoy_bin:    {}", envoy_bin.display())?;
            writeln!(out, "  local_ip:     {}", cfg.local_ip)?;
            writeln!(out, "  sni_port:     {}", cfg.sni_port)?;
            writeln!(out, "  front_port:   {}", cfg.front_port)?;
            writeln!(out, "  admin_addr:   {}", cfg.admin_addr)?;
            writeln!(out, "  dns_link:     {}", cfg.dns_link)?;
            writeln!(out, "  upstream_dns: {}", cfg.upstream_dns.join(", "))?;
            writeln!(out, "  log_root:     {log_root}")?;

            if !prompt_yes_no(reader, out, "Use these defaults?", true)? {
                let bin_str =
                    prompt_with_default(reader, out, "envoy_bin", &envoy_bin.to_string_lossy())?;
                cfg.envoy_bin = Some(PathBuf::from(bin_str));
                cfg.local_ip = prompt_with_default(reader, out, "local_ip", &cfg.local_ip)?;
                cfg.sni_port =
                    prompt_with_default(reader, out, "sni_port", &cfg.sni_port.to_string())?
                        .parse()
                        .context("invalid sni_port")?;
                cfg.front_port =
                    prompt_with_default(reader, out, "front_port", &cfg.front_port.to_string())?
                        .parse()
                        .context("invalid front_port")?;
                cfg.admin_addr = prompt_with_default(reader, out, "admin_addr", &cfg.admin_addr)?;
                cfg.dns_link = prompt_with_default(reader, out, "dns_link", &cfg.dns_link)?;
                let dns_str =
                    prompt_with_default(reader, out, "upstream_dns", &cfg.upstream_dns.join(","))?;
                cfg.upstream_dns = dns_str
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let extra = prompt_with_default(
                    reader,
                    out,
                    "extra_hosts (comma-separated)",
                    &cfg.extra_hosts.join(","),
                )?;
                cfg.extra_hosts = extra
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }

            host.save_config(&cfg)?;
            let msg = host.enable_envoy(&cfg)?;
            writeln!(out, "{msg}")?;
            envoy_enabled = true;
        }
    }

    // 2. Enable logging now?
    writeln!(out)?;
    if prompt_yes_no(
        reader,
        out,
        "Enable logging for specific providers now (opens `snoop watch` picker)?",
        envoy_enabled,
    )? {
        host.open_watch_picker()?;
    }

    // 3. Install agent skill?
    writeln!(out)?;
    if prompt_yes_no(
        reader,
        out,
        "Install the `snoop` agent skill (SKILL.md) so coding agents know how to capture and read logs?",
        true,
    )? {
        let default_root = default_skill_root(home);
        let chosen = prompt_with_default(
            reader,
            out,
            "Skill directory",
            &default_root.to_string_lossy(),
        )?;
        let installed = install_agent_skill(Path::new(&chosen))?;
        writeln!(out, "Installed skill -> {}", installed.display())?;
    }

    writeln!(out)?;
    writeln!(
        out,
        "Setup complete. Run `snoop status` to inspect state or `snoop help` for the capture guide."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_official_envoy_release_assets() {
        let sample = r#"{
            "tag_name": "v1.40.2",
            "assets": [
                {"name": "envoy-contrib-1.40.2-linux-x86_64", "size": 120, "browser_download_url": "https://example/contrib"},
                {"name": "envoy-1.40.2-linux-aarch_64", "size": 103, "browser_download_url": "https://example/arm"},
                {"name": "envoy-1.40.2-linux-x86_64", "size": 106, "browser_download_url": "https://example/x86"}
            ]
        }"#;
        let (tag, url, size) = parse_envoy_release_asset(sample, "x86_64").unwrap();
        assert_eq!(tag, "v1.40.2");
        assert_eq!(url, "https://example/x86");
        assert_eq!(size, 106);

        let (_, arm_url, _) = parse_envoy_release_asset(sample, "aarch64").unwrap();
        assert_eq!(arm_url, "https://example/arm");
    }

    #[test]
    fn setup_wizard_downloads_configures_picks_and_installs_skill() {
        struct FakeHost {
            installed_at: Option<PathBuf>,
            saved: Option<EnvoyHostConfig>,
            enabled: bool,
            picked: bool,
        }
        impl SetupHost for FakeHost {
            fn existing_envoy(&self, _home: &Path, _cfg: &EnvoyHostConfig) -> Option<PathBuf> {
                None
            }
            fn install_envoy(&mut self, dest: &Path) -> Result<String> {
                self.installed_at = Some(dest.to_path_buf());
                Ok("v1.40.2".to_string())
            }
            fn save_config(&mut self, cfg: &EnvoyHostConfig) -> Result<()> {
                self.saved = Some(cfg.clone());
                Ok(())
            }
            fn enable_envoy(&mut self, _cfg: &EnvoyHostConfig) -> Result<String> {
                self.enabled = true;
                Ok("envoy on".to_string())
            }
            fn open_watch_picker(&mut self) -> Result<()> {
                self.picked = true;
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        // Answers: install envoy=Y, download=Y, use defaults=n, customize sni_port=30443 & defaults for rest, pick now=Y, install skill=Y, default dir
        let input = "y\ny\nn\n\n\n30443\n\n\n\n\n\ny\ny\n\n";
        let mut reader = Cursor::new(input.as_bytes());
        let mut out = Vec::new();
        let mut host = FakeHost {
            installed_at: None,
            saved: None,
            enabled: false,
            picked: false,
        };

        run_wizard(&mut reader, &mut out, tmp.path(), &mut host).unwrap();

        assert_eq!(
            host.installed_at.as_deref(),
            Some(tmp.path().join(".local/bin/envoy").as_path())
        );
        assert_eq!(host.saved.as_ref().unwrap().sni_port, 30443);
        assert!(host.enabled);
        assert!(host.picked);
        let skill_path = tmp.path().join(".agents/skills/snoop/SKILL.md");
        assert!(skill_path.is_file(), "skill must be written");
        let skill_text = std::fs::read_to_string(skill_path).unwrap();
        assert!(skill_text.contains("snoop capture"));
        assert!(skill_text.contains("~/.cache/snoop"));
        assert!(skill_text.contains("$XDG_CACHE_HOME/snoop"));
        assert!(!skill_text.contains("/home/"));
    }
}
