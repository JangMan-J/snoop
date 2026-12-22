//! `snoop envoy on|off|status`: machine-local Split-DNS (`127.0.0.55`) in front
//! of Envoy's `:443` SNI listener.
//!
//! Portable across Linux distros without assuming `pi`, `envoy-hub`, or Arch
//! trust paths: resolves system tools on `$PATH`, detects the distro CA trust
//! store, runs a dedicated `snoop-dnsmasq.service` without overwriting
//! `/etc/dnsmasq.conf`, creates `snoop-envoy.service` if no existing Envoy user
//! unit is present, and accepts overrides in `~/.snoop/envoy.json`.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::envoy_sni::{self, DEFAULT_LOCAL_SPLIT_DNS_IP, EnvoySniConfigOptions, SniHostSpec};

pub const DNS_LINK: &str = "snoop-dns0";
/// systemd-resolved gives a link a DNS scope only once it carries an IPv4 address.
pub const DNS_LINK_IP: &str = "198.18.0.56";
pub const UNIT: &str = "snoop-local-sni.service";
pub const ROUTING_WARNING: &str = "Split DNS routes configured API domains through local Envoy for the whole machine, even when recording is off. DNS, Envoy, or TLS failures can interrupt inference. If requests start failing, run `snoop envoy off` to detach split DNS, then retry.";
const UNIT_PATH: &str = "/etc/systemd/system/snoop-local-sni.service";
const DNSMASQ_UNIT: &str = "snoop-dnsmasq.service";
const DNSMASQ_UNIT_PATH: &str = "/etc/systemd/system/snoop-dnsmasq.service";
const DNSMASQ_CONF_PATH: &str = "/etc/snoop-dnsmasq.conf";
const LEGACY_DNSMASQ_CONF: &str = "/etc/dnsmasq.conf";
const NFT_TABLE: &str = "snoop_local_sni";
const NFT_PATH: &str = "/etc/nftables-snoop-local-sni.conf";
const FISH_CA_CONF_REL: &str = ".config/fish/conf.d/60-snoop-ca.fish";
const POSIX_CA_ENV_REL: &str = ".config/snoop/ca-env.sh";
const FLOATING_EGRESS: &str = "/usr/local/libexec/floating-egress-routes";
const PI_CATALOG_API: &str = "https://pi.dev/api/models?types=chat,image,classifier";
/// Hosts every enable must prove reachable through Envoy before and after DNS attaches.
const CANARY_HOSTS: &[&str] = &[
    "daily-cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com",
    "api.openai.com",
    "api.anthropic.com",
    "openrouter.ai",
];

/// Optional user overrides at `~/.snoop/envoy.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvoyHostConfig {
    pub local_ip: String,
    pub dns_link: String,
    pub dns_link_ip: String,
    pub admin_addr: String,
    pub front_port: u16,
    pub sni_port: u16,
    pub envoy_bin: Option<PathBuf>,
    pub envoy_unit: Option<String>,
    pub envoy_config: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub upstream_dns: Vec<String>,
    pub extra_hosts: Vec<String>,
}

impl Default for EnvoyHostConfig {
    fn default() -> Self {
        Self {
            local_ip: DEFAULT_LOCAL_SPLIT_DNS_IP.to_string(),
            dns_link: DNS_LINK.to_string(),
            dns_link_ip: DNS_LINK_IP.to_string(),
            admin_addr: envoy_sni::DEFAULT_ENVOY_ADMIN.to_string(),
            front_port: 20128,
            sni_port: envoy_sni::DEFAULT_SNI_LISTENER_PORT,
            envoy_bin: None,
            envoy_unit: None,
            envoy_config: None,
            state_dir: None,
            upstream_dns: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            extra_hosts: Vec::new(),
        }
    }
}

impl EnvoyHostConfig {
    pub fn config_path() -> PathBuf {
        crate::watch::snoop_dir().join("envoy.json")
    }

    pub fn load_default() -> Self {
        let path = Self::config_path();
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    pub fn resolved_envoy_bin(&self) -> PathBuf {
        self.envoy_bin.clone().unwrap_or_else(|| {
            resolve_bin("envoy").unwrap_or_else(|| PathBuf::from("/usr/bin/envoy"))
        })
    }

    fn has_legacy_hub(&self, home: &Path) -> bool {
        home.join(".config/systemd/user/envoy-llm-hub.service")
            .is_file()
    }

    pub fn resolved_envoy_unit(&self, home: &Path) -> String {
        if let Some(u) = &self.envoy_unit {
            return u.clone();
        }
        if self.has_legacy_hub(home) {
            "envoy-llm-hub.service".to_string()
        } else {
            "snoop-envoy.service".to_string()
        }
    }

    pub fn resolved_envoy_config(&self, home: &Path) -> PathBuf {
        if let Some(p) = &self.envoy_config {
            return p.clone();
        }
        if self.has_legacy_hub(home) {
            home.join(".config/envoy/front-door.yaml")
        } else {
            home.join(".config/snoop/envoy.yaml")
        }
    }

    pub fn resolved_state_dir(&self, home: &Path) -> PathBuf {
        if let Some(p) = &self.state_dir {
            return p.clone();
        }
        let legacy = dirs::state_dir()
            .unwrap_or_else(|| home.join(".local/state"))
            .join("envoy-llm-hub");
        if legacy.exists() || self.has_legacy_hub(home) {
            legacy
        } else {
            dirs::state_dir()
                .unwrap_or_else(|| home.join(".local/state"))
                .join("snoop/envoy")
        }
    }

    pub fn resolved_ext_proc_socket(&self, home: &Path) -> PathBuf {
        self.resolved_state_dir(home)
            .join(crate::envoy_ext_proc::DEFAULT_EXT_PROC_SOCK_NAME)
    }
}

#[derive(Debug, Clone, Default)]
pub struct EnableOptions {
    pub sni_port: Option<u16>,
    pub local_ip: Option<String>,
    pub front_port: Option<u16>,
    pub admin_addr: Option<String>,
}

struct CaStore {
    anchor_path: &'static str,
    bundle_path: &'static str,
    update_cmd: &'static [&'static str],
}

fn detect_ca_store() -> Option<CaStore> {
    if Path::new("/etc/ca-certificates/trust-source/anchors").is_dir() {
        Some(CaStore {
            anchor_path: "/etc/ca-certificates/trust-source/anchors/snoop-local-ca.crt",
            bundle_path: "/etc/ssl/certs/ca-certificates.crt",
            update_cmd: &["update-ca-trust"],
        })
    } else if Path::new("/usr/local/share/ca-certificates").is_dir() {
        Some(CaStore {
            anchor_path: "/usr/local/share/ca-certificates/snoop-local-ca.crt",
            bundle_path: "/etc/ssl/certs/ca-certificates.crt",
            update_cmd: &["update-ca-certificates"],
        })
    } else if Path::new("/etc/pki/ca-trust/source/anchors").is_dir() {
        Some(CaStore {
            anchor_path: "/etc/pki/ca-trust/source/anchors/snoop-local-ca.crt",
            bundle_path: "/etc/pki/tls/certs/ca-bundle.crt",
            update_cmd: &["update-ca-trust", "extract"],
        })
    } else {
        None
    }
}

/// Locate an executable across `$PATH` plus standard root tool directories.
pub fn resolve_bin(name: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for fallback in ["/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/bin"] {
        let p = PathBuf::from(fallback);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs.into_iter().map(|d| d.join(name)).find(|p| p.is_file())
}

// ---------------------------------------------------------------------------
// Pure unit/config builders (tested)
// ---------------------------------------------------------------------------

pub fn nft_conf(local_ip: &str, sni_port: u16) -> String {
    format!(
        "table ip {NFT_TABLE} {{\n    chain output {{\n        type nat hook output priority dstnat - 5; policy accept;\n        ip daddr {local_ip} tcp dport 443 dnat to 127.0.0.1:{sni_port}\n    }}\n}}\n"
    )
}

/// The persistent unit re-applies loopback address, redirect, and DNS link at
/// boot. `ExecStop` only removes the DNS link so flipping Envoy off leaves
/// loopback listeners and redirects ready in place unless `--clean` is passed.
pub fn unit_text_with_bins(
    local_ip: &str,
    dns_link: &str,
    dns_link_ip: &str,
    domains: &[String],
    ip_bin: &Path,
    nft_bin: &Path,
    resolvectl_bin: &Path,
) -> String {
    let ip = ip_bin.display();
    let nft = nft_bin.display();
    let resolvectl = resolvectl_bin.display();
    format!(
        "[Unit]\n\
Description=snoop machine-local Split-DNS ({local_ip}) for Envoy SNI\n\
After=network-online.target systemd-resolved.service {DNSMASQ_UNIT}\n\
Wants=systemd-resolved.service {DNSMASQ_UNIT}\n\
\n\
[Service]\n\
Type=oneshot\n\
RemainAfterExit=yes\n\
ExecStart={ip} addr replace {local_ip}/8 dev lo\n\
ExecStart=/bin/sh -c '{nft} delete table ip {NFT_TABLE} 2>/dev/null || true; {nft} -f {NFT_PATH}'\n\
ExecStart=/bin/sh -c '{ip} link show {dns_link} >/dev/null 2>&1 || {ip} link add {dns_link} type dummy 2>/dev/null || {ip} link add {dns_link} type bridge'\n\
ExecStart={ip} addr replace {dns_link_ip}/32 dev {dns_link}\n\
ExecStart={ip} link set {dns_link} up\n\
ExecStart={resolvectl} default-route {dns_link} false\n\
ExecStart={resolvectl} dnsovertls {dns_link} no\n\
ExecStart={resolvectl} dns {dns_link} {local_ip}\n\
ExecStart={resolvectl} domain {dns_link} {domains}\n\
ExecStop=/bin/sh -c '{ip} link del {dns_link} 2>/dev/null || true'\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        domains = domains.join(" ")
    )
}

pub fn unit_text(local_ip: &str, domains: &[String]) -> String {
    unit_text_with_bins(
        local_ip,
        DNS_LINK,
        DNS_LINK_IP,
        domains,
        Path::new("/usr/bin/ip"),
        Path::new("/usr/bin/nft"),
        Path::new("/usr/bin/resolvectl"),
    )
}

pub fn dnsmasq_unit_text(dnsmasq_bin: &Path) -> String {
    format!(
        "[Unit]\n\
Description=snoop Split-DNS dnsmasq responder\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={} -k --conf-file={DNSMASQ_CONF_PATH}\n\
Restart=on-failure\n\
RestartSec=1\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        dnsmasq_bin.display()
    )
}

pub fn envoy_user_unit_text(envoy_bin: &Path, config_path: &Path) -> String {
    format!(
        "[Unit]\n\
Description=snoop Envoy SNI listener\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={} -c {} --log-level warn --file-flush-interval-msec 200\n\
Restart=on-failure\n\
RestartSec=1\n\
\n\
[Install]\n\
WantedBy=default.target\n",
        envoy_bin.display(),
        config_path.display()
    )
}

pub fn envoy_flush_dropin(envoy_bin: &Path, config_path: &Path) -> String {
    format!(
        "[Service]\nExecStart=\nExecStart={} -c {} --log-level warn --file-flush-interval-msec 200\n",
        envoy_bin.display(),
        config_path.display()
    )
}

/// Minimal A-record query packet for `name`.
pub fn build_a_query(id: u16, name: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32 + name.len());
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.extend_from_slice(&[0, 0, 1, 0, 1]);
    pkt
}

fn skip_name(buf: &[u8], mut off: usize) -> Option<usize> {
    loop {
        let len = *buf.get(off)? as usize;
        if len == 0 {
            return Some(off + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(off + 2);
        }
        off += 1 + len;
    }
}

/// A records in a DNS response whose id matches.
pub fn parse_a_answers(id: u16, buf: &[u8]) -> Option<Vec<Ipv4Addr>> {
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != id {
        return None;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]);
    let an = u16::from_be_bytes([buf[6], buf[7]]);
    let mut off = 12;
    for _ in 0..qd {
        off = skip_name(buf, off)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        off = skip_name(buf, off)?;
        let rtype = u16::from_be_bytes([*buf.get(off)?, *buf.get(off + 1)?]);
        let rdlen = u16::from_be_bytes([*buf.get(off + 8)?, *buf.get(off + 9)?]) as usize;
        off += 10;
        if rtype == 1 && rdlen == 4 {
            let r = buf.get(off..off + 4)?;
            out.push(Ipv4Addr::new(r[0], r[1], r[2], r[3]));
        }
        off += rdlen;
    }
    Some(out)
}

pub fn query_a(server: &str, name: &str) -> Result<Vec<Ipv4Addr>> {
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))?;
    let id = (std::process::id() as u16) ^ 0x5a5a;
    sock.send_to(&build_a_query(id, name), (server, 53))
        .with_context(|| format!("sending DNS query to {server}"))?;
    let mut buf = [0u8; 1500];
    let (n, _) = sock
        .recv_from(&mut buf)
        .with_context(|| format!("no DNS answer from {server}"))?;
    parse_a_answers(id, &buf[..n]).context("malformed DNS answer")
}

// ---------------------------------------------------------------------------
// Host operations
// ---------------------------------------------------------------------------

fn sudo(args: &[&str]) -> Result<()> {
    let status = Command::new("sudo")
        .args(args)
        .stdout(Stdio::null())
        .status()
        .with_context(|| format!("running sudo {}", args.join(" ")))?;
    if !status.success() {
        bail!("sudo {} failed ({status})", args.join(" "));
    }
    Ok(())
}

fn sudo_quiet(args: &[&str]) {
    let _ = Command::new("sudo")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn user_systemctl(args: &[&str]) -> bool {
    Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Write `content` to a root-owned path via a temp file and `sudo install`.
fn write_root(dest: &str, content: &str, mode: &str) -> Result<()> {
    let tmp = std::env::temp_dir().join(format!(
        "snoop-sni-{}-{}",
        std::process::id(),
        Path::new(dest)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    std::fs::write(&tmp, content)?;
    let res = sudo(&["install", "-m", mode, &tmp.to_string_lossy(), dest]);
    let _ = std::fs::remove_file(&tmp);
    res
}

fn home() -> Result<PathBuf> {
    dirs::home_dir().context("no home directory")
}

/// `curl https://<host>/__snoop/tap-canary`, optionally pinned to `resolve_ip`.
fn canary(host: &str, resolve_ip: Option<&str>) -> Result<()> {
    let mut cmd = Command::new("curl");
    cmd.args(["--noproxy", "*", "-fsS", "--max-time", "5"]);
    if let Some(ip) = resolve_ip {
        cmd.args(["--resolve", &format!("{host}:443:{ip}")]);
    }
    let out = cmd
        .arg(format!("https://{host}/__snoop/tap-canary"))
        .env_remove("HTTPS_PROXY")
        .env_remove("HTTP_PROXY")
        .env_remove("SSL_CERT_FILE")
        .output()
        .context("running curl")?;
    let body = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && body.trim() == "tap-canary" {
        Ok(())
    } else {
        bail!(
            "{host}: {}",
            String::from_utf8_lossy(&out.stderr).trim().to_string() + body.trim()
        )
    }
}

fn system_resolves_to(host: &str) -> Vec<Ipv4Addr> {
    (host, 443)
        .to_socket_addrs()
        .map(|it| {
            it.filter_map(|a| match a.ip() {
                std::net::IpAddr::V4(v4) => Some(v4),
                _ => None,
            })
            .collect()
        })
        .unwrap_or_default()
}

fn trust_local_ca(home: &Path) -> Result<PathBuf> {
    let ca = home.join(".snoop/ca.crt");
    if !ca.is_file() {
        bail!(
            "{} missing; run any snoop capture once to create it",
            ca.display()
        );
    }
    let ca_bytes = std::fs::read(&ca)?;
    let store = detect_ca_store();
    if let Some(store) = &store {
        if std::fs::read(store.anchor_path).ok().as_deref() != Some(ca_bytes.as_slice()) {
            sudo(&[
                "install",
                "-Dm644",
                &ca.to_string_lossy(),
                store.anchor_path,
            ])?;
            sudo(store.update_cmd)?;
        }
    }
    if Command::new("certutil").arg("-H").output().is_ok() {
        let mut dbs = vec![home.join(".pki/nssdb")];
        for root in [home.join(".mozilla"), home.join(".config/mozilla")] {
            for entry in walkdir::WalkDir::new(root)
                .max_depth(4)
                .into_iter()
                .flatten()
            {
                if entry.file_name() == "cert9.db" {
                    if let Some(dir) = entry.path().parent() {
                        dbs.push(dir.to_path_buf());
                    }
                }
            }
        }
        for db in dbs.iter().filter(|d| d.join("cert9.db").is_file()) {
            let db = format!("sql:{}", db.display());
            let _ = Command::new("certutil")
                .args(["-d", &db, "-D", "-n", "snoop Local CA"])
                .stderr(Stdio::null())
                .status();
            let _ = Command::new("certutil")
                .args(["-d", &db, "-A", "-t", "C,,", "-n", "snoop Local CA", "-i"])
                .arg(&ca)
                .status();
        }
    }
    let bundle = store
        .map(|s| PathBuf::from(s.bundle_path))
        .filter(|p| p.is_file())
        .unwrap_or_else(crate::interceptor::ensure_ca_bundle);
    Ok(bundle)
}

pub fn fish_ca_snippet(bundle: &Path) -> String {
    let b = bundle.display();
    format!(
        "# Managed by `snoop envoy on` / `snoop envoy off --clean`. Do not edit by hand.\n\
if test -f $HOME/.snoop/ca.crt\n\
    set -gx NODE_USE_SYSTEM_CA 1\n\
    set -gx NODE_EXTRA_CA_CERTS $HOME/.snoop/ca.crt\n\
    set -gx SSL_CERT_FILE {b}\n\
    set -gx REQUESTS_CA_BUNDLE {b}\n\
end\n"
    )
}

pub fn posix_ca_snippet(bundle: &Path) -> String {
    let b = bundle.display();
    format!(
        "# Managed by `snoop envoy on` / `snoop envoy off --clean`. Source in sh/bash/zsh if needed.\n\
if [ -f \"$HOME/.snoop/ca.crt\" ]; then\n\
  export NODE_USE_SYSTEM_CA=1\n\
  export NODE_EXTRA_CA_CERTS=\"$HOME/.snoop/ca.crt\"\n\
  export SSL_CERT_FILE=\"{b}\"\n\
  export REQUESTS_CA_BUNDLE=\"{b}\"\n\
fi\n"
    )
}

fn install_ca_env(home: &Path, bundle: &Path) -> Result<()> {
    let fish_dir = home.join(".config/fish");
    if fish_dir.is_dir() {
        let conf_d = fish_dir.join("conf.d");
        std::fs::create_dir_all(&conf_d)?;
        std::fs::write(home.join(FISH_CA_CONF_REL), fish_ca_snippet(bundle))?;
    }
    let posix_path = home.join(POSIX_CA_ENV_REL);
    if let Some(p) = posix_path.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(&posix_path, posix_ca_snippet(bundle))?;
    let ca = home.join(".snoop/ca.crt");
    crate::watch::export_ca_env(&ca, bundle);
    Ok(())
}

fn remove_ca_env(home: &Path) {
    for rel in [FISH_CA_CONF_REL, POSIX_CA_ENV_REL] {
        let p = home.join(rel);
        if p.exists() {
            let _ = std::fs::remove_file(&p);
        }
    }
    crate::watch::clear_ca_env();
}

pub fn ca_env_installed() -> bool {
    home().is_ok_and(|h| h.join(FISH_CA_CONF_REL).is_file() || h.join(POSIX_CA_ENV_REL).is_file())
}

fn detach_dns(dns_link: &str) {
    sudo_quiet(&["systemctl", "disable", "--now", UNIT]);
    sudo_quiet(&["ip", "link", "del", dns_link]);
    sudo_quiet(&["resolvectl", "flush-caches"]);
}

fn retry<F: FnMut() -> Result<()>>(deadline: Duration, mut f: F) -> Result<()> {
    let end = Instant::now() + deadline;
    loop {
        match f() {
            Ok(()) => return Ok(()),
            Err(e) if Instant::now() >= end => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(250)),
        }
    }
}

/// Fetch the current public model endpoint catalog (`pi.dev/api/models`) and
/// save it to `~/.snoop/endpoints.json` without requiring `pi`.
/// Runs on a dedicated OS thread so it is safe to call from `#[tokio::main]`.
pub fn refresh_endpoints() -> Result<(usize, PathBuf)> {
    std::thread::spawn(refresh_endpoints_sync)
        .join()
        .map_err(|_| anyhow::anyhow!("endpoint refresh thread panicked"))?
}

fn refresh_endpoints_sync() -> Result<(usize, PathBuf)> {
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()?;
    let raw: serde_json::Value = client
        .get(PI_CATALOG_API)
        .send()
        .context("fetching provider endpoints catalog")?
        .error_for_status()?
        .json()?;
    let obj = raw
        .as_object()
        .context("unexpected catalog JSON shape (expected object)")?;
    let mut rows = Vec::new();
    for (provider, models) in obj {
        let mut seen = std::collections::BTreeSet::new();
        let mut endpoints = Vec::new();
        if let Some(arr) = models.as_array() {
            for m in arr {
                let api = m.get("api").and_then(|v| v.as_str()).unwrap_or("");
                let base_url = m.get("baseUrl").and_then(|v| v.as_str()).unwrap_or("");
                if seen.insert((api.to_string(), base_url.to_string())) {
                    endpoints.push(serde_json::json!({ "api": api, "baseUrl": base_url }));
                }
            }
        }
        rows.push(serde_json::json!({
            "provider": provider,
            "endpoints": endpoints,
        }));
    }
    let dest = crate::watch::user_endpoints_path();
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let count = rows.len();
    std::fs::write(&dest, serde_json::to_string_pretty(&rows)? + "\n")?;
    Ok((count, dest))
}

pub fn enable(opts: &EnableOptions) -> Result<String> {
    let cfg = EnvoyHostConfig::load_default();
    let local_ip = opts
        .local_ip
        .clone()
        .unwrap_or_else(|| cfg.local_ip.clone());
    let sni_port = opts.sni_port.unwrap_or(cfg.sni_port);
    let front_port = opts.front_port.unwrap_or(cfg.front_port);
    let admin_addr = opts
        .admin_addr
        .clone()
        .unwrap_or_else(|| cfg.admin_addr.clone());

    let home = home()?;
    let envoy_bin = cfg.resolved_envoy_bin();
    if !envoy_bin.is_file() {
        bail!(
            "envoy binary not found at {}; install Envoy or set envoy_bin in {}",
            envoy_bin.display(),
            EnvoyHostConfig::config_path().display()
        );
    }
    let ip_bin = resolve_bin("ip").context("`ip` (iproute2) not found")?;
    let nft_bin = resolve_bin("nft").context("`nft` (nftables) not found")?;
    let resolvectl_bin =
        resolve_bin("resolvectl").context("`resolvectl` (systemd-resolved) not found")?;
    let dnsmasq_bin = resolve_bin("dnsmasq").context("`dnsmasq` not found")?;

    let _ = crate::interceptor::deploy_interceptor();
    let store = crate::pi_store::PiStore::load_default();
    let registry = crate::provider_matcher::ProviderRegistry::load_manifests_default();
    let specs: Vec<SniHostSpec> =
        envoy_sni::derive_sni_hosts_with_extra(&registry, &store, &cfg.extra_hosts);

    if let Ok(script) = std::fs::read_to_string(FLOATING_EGRESS) {
        let conflicts = envoy_sni::floating_egress_conflicts(&script, &specs);
        if !conflicts.is_empty() {
            bail!(
                "{FLOATING_EGRESS} resolves [{}] through the system resolver; point it at public DNS before enabling",
                conflicts.join(", ")
            );
        }
    }

    // 1. No stale link from an earlier run may attach before the gates pass.
    detach_dns(&cfg.dns_link);

    // 2. Certificates, configs, CA trust.
    let hub = cfg.resolved_state_dir(&home);
    std::fs::create_dir_all(hub.join("tap/sessions/watch"))?;
    let access_log = hub.join("access.jsonl");
    if !access_log.exists() {
        std::fs::write(&access_log, b"")?;
    }
    let certs = hub.join("certs");
    let ca = crate::tls_authority::TlsAuthority::load_default()?;
    envoy_sni::ensure_host_certs(&ca, &certs, &specs)?;
    let bundle = trust_local_ca(&home)?;
    install_ca_env(&home, &bundle)?;

    let snoop_ca = crate::interceptor::ca_cert_path();
    let envoy_opts = EnvoySniConfigOptions {
        admin_addr: admin_addr.clone(),
        front_port,
        sni_listener_port: sni_port,
        certs_dir: certs,
        ca_cert_path: bundle,
        snoop_ca_cert_path: snoop_ca.is_file().then_some(snoop_ca),
        access_log_path: access_log,
        tap_prefix: hub.join("tap/current/t").to_string_lossy().into_owned(),
        ext_proc_socket_path: cfg.resolved_ext_proc_socket(&home),
        upstream_dns_resolvers: cfg.upstream_dns.clone(),
        ..EnvoySniConfigOptions::default()
    };
    let envoy_yaml = envoy_sni::render_envoy_config(&envoy_opts, &specs);
    let tmp_yaml = std::env::temp_dir().join(format!("snoop-envoy-{}.yaml", std::process::id()));
    std::fs::write(&tmp_yaml, &envoy_yaml)?;
    let valid = Command::new(&envoy_bin)
        .args(["--mode", "validate", "-c"])
        .arg(&tmp_yaml)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .context("running envoy --mode validate")?;
    let _ = std::fs::remove_file(&tmp_yaml);
    if !valid.status.success() {
        bail!(
            "generated Envoy config is invalid: {}",
            String::from_utf8_lossy(&valid.stderr)
                .lines()
                .last()
                .unwrap_or("")
        );
    }

    let cfg_link = cfg.resolved_envoy_config(&home);
    let cfg_real = std::fs::canonicalize(&cfg_link).unwrap_or(cfg_link.clone());
    if cfg_real.is_file() {
        let backups = cfg_real
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("backups");
        std::fs::create_dir_all(&backups)?;
        std::fs::copy(&cfg_real, backups.join("front-door.yaml.pre-sni"))?;
    }
    if let Some(dir) = cfg_real.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let envoy_changed = std::fs::read_to_string(&cfg_real).ok().as_deref() != Some(&envoy_yaml);
    if envoy_changed {
        std::fs::write(&cfg_real, envoy_yaml)?;
    }

    let envoy_unit = cfg.resolved_envoy_unit(&home);
    let unit_changed = if envoy_unit == "snoop-envoy.service" {
        let unit_file = home.join(".config/systemd/user/snoop-envoy.service");
        if let Some(p) = unit_file.parent() {
            std::fs::create_dir_all(p)?;
        }
        let body = envoy_user_unit_text(&envoy_bin, &cfg_real);
        let ch = std::fs::read_to_string(&unit_file).ok().as_deref() != Some(&body);
        if ch {
            std::fs::write(&unit_file, body)?;
        }
        ch
    } else {
        let dropin = home.join(format!(".config/systemd/user/{envoy_unit}.d"));
        std::fs::create_dir_all(&dropin)?;
        let flush_path = dropin.join("flush.conf");
        let body = envoy_flush_dropin(&envoy_bin, &cfg_real);
        let ch = std::fs::read_to_string(&flush_path).ok().as_deref() != Some(&body);
        if ch {
            std::fs::write(&flush_path, body)?;
        }
        ch
    };

    // Migrate cleanly away from overwriting /etc/dnsmasq.conf if an earlier run backed it up.
    if Path::new("/etc/dnsmasq.conf.orig").exists() {
        sudo_quiet(&["systemctl", "disable", "--now", "dnsmasq.service"]);
        sudo_quiet(&["mv", "/etc/dnsmasq.conf.orig", LEGACY_DNSMASQ_CONF]);
    }
    let dnsmasq_text =
        envoy_sni::render_dnsmasq_conf(&specs, &local_ip, std::slice::from_ref(&local_ip));
    let dnsmasq_changed =
        std::fs::read_to_string(DNSMASQ_CONF_PATH).ok().as_deref() != Some(&dnsmasq_text);
    if dnsmasq_changed {
        write_root(DNSMASQ_CONF_PATH, &dnsmasq_text, "644")?;
    }
    let dnsmasq_unit_body = dnsmasq_unit_text(&dnsmasq_bin);
    let dnsmasq_unit_changed =
        std::fs::read_to_string(DNSMASQ_UNIT_PATH).ok().as_deref() != Some(&dnsmasq_unit_body);
    if dnsmasq_unit_changed {
        write_root(DNSMASQ_UNIT_PATH, &dnsmasq_unit_body, "644")?;
        sudo(&["systemctl", "daemon-reload"])?;
    }

    let nft_text = nft_conf(&local_ip, sni_port);
    if std::fs::read_to_string(NFT_PATH).ok().as_deref() != Some(&nft_text) {
        write_root(NFT_PATH, &nft_text, "644")?;
    }

    // 3. Listeners up: loopback address, redirect, Envoy, snoop-dnsmasq.
    sudo(&[
        &ip_bin.to_string_lossy(),
        "addr",
        "replace",
        &format!("{local_ip}/8"),
        "dev",
        "lo",
    ])?;
    sudo_quiet(&[
        &nft_bin.to_string_lossy(),
        "delete",
        "table",
        "ip",
        NFT_TABLE,
    ]);
    sudo(&[&nft_bin.to_string_lossy(), "-f", NFT_PATH])?;
    if unit_changed {
        user_systemctl(&["daemon-reload"]);
    }
    let envoy_up = envoy_sni::envoy_admin_reachable(&admin_addr);
    if envoy_changed || unit_changed || !envoy_up {
        user_systemctl(&["enable", &envoy_unit]);
        if !user_systemctl(&["restart", &envoy_unit]) {
            bail!("systemctl --user restart {envoy_unit} failed");
        }
    }
    let dnsmasq_active = Command::new("systemctl")
        .args(["is-active", "--quiet", DNSMASQ_UNIT])
        .status()
        .is_ok_and(|s| s.success());
    if dnsmasq_changed || dnsmasq_unit_changed || !dnsmasq_active {
        sudo(&["systemctl", "enable", DNSMASQ_UNIT])?;
        sudo(&["systemctl", "restart", DNSMASQ_UNIT])?;
    }

    // 4. Gates before DNS attaches.
    for host in CANARY_HOSTS {
        retry(Duration::from_secs(8), || canary(host, Some(&local_ip))).with_context(|| {
            format!("preflight canary through {local_ip} failed; system DNS untouched")
        })?;
    }
    let answer = retry(Duration::from_secs(4), || {
        let a = query_a(&local_ip, "api.openai.com")?;
        if a.iter().any(|ip| ip.to_string() == local_ip) {
            Ok(())
        } else {
            bail!("dnsmasq answered {a:?}")
        }
    });
    answer
        .with_context(|| format!("dnsmasq on {local_ip} is not answering; system DNS untouched"))?;

    // 5. Attach DNS.
    let domains = envoy_sni::resolved_routing_domains(&specs);
    write_root(
        UNIT_PATH,
        &unit_text_with_bins(
            &local_ip,
            &cfg.dns_link,
            &cfg.dns_link_ip,
            &domains,
            &ip_bin,
            &nft_bin,
            &resolvectl_bin,
        ),
        "644",
    )?;
    sudo(&["systemctl", "daemon-reload"])?;
    sudo(&["systemctl", "enable", "--now", UNIT])?;
    sudo_quiet(&[&resolvectl_bin.to_string_lossy(), "flush-caches"]);

    // 6. Verify through the real resolver; detach on any failure.
    let verify = || -> Result<()> {
        retry(Duration::from_secs(4), || {
            let got = system_resolves_to("api.openai.com");
            if got.iter().any(|ip| ip.to_string() == local_ip) {
                Ok(())
            } else {
                bail!("api.openai.com resolved to {got:?}, expected {local_ip}")
            }
        })?;
        let other = system_resolves_to("github.com");
        if other.is_empty() || other.iter().any(|ip| ip.to_string() == local_ip) {
            bail!("non-intercepted github.com resolved to {other:?}");
        }
        for host in CANARY_HOSTS {
            canary(host, None).context("HTTPS through system DNS failed")?;
        }
        Ok(())
    };
    if let Err(e) = verify() {
        detach_dns(&cfg.dns_link);
        remove_ca_env(&home);
        return Err(e.context("Split-DNS rolled back"));
    }

    Ok(format!(
        "envoy on: {} API host(s) -> {local_ip} -> 127.0.0.1:{sni_port} (unit {envoy_unit})",
        specs.len(),
    ))
}

pub fn disable(clean: bool) -> Result<String> {
    let cfg = EnvoyHostConfig::load_default();
    let home = home()?;
    // Always detach DNS first so nothing routes into Envoy.
    detach_dns(&cfg.dns_link);
    if clean {
        sudo_quiet(&["systemctl", "disable", "--now", DNSMASQ_UNIT]);
        sudo_quiet(&["systemctl", "disable", "--now", "dnsmasq.service"]);
        sudo_quiet(&["nft", "delete", "table", "ip", NFT_TABLE]);
        sudo_quiet(&[
            "ip",
            "addr",
            "del",
            &format!("{}/8", cfg.local_ip),
            "dev",
            "lo",
        ]);
        remove_ca_env(&home);
    }
    let still = system_resolves_to("api.openai.com");
    if still.iter().any(|ip| ip.to_string() == cfg.local_ip) {
        bail!(
            "api.openai.com still resolves to {} after disable",
            cfg.local_ip
        );
    }
    Ok(format!(
        "envoy off{}; api.openai.com -> {}",
        if clean {
            " (full teardown)"
        } else {
            " (DNS detached; loopback plumbing kept)"
        },
        still
            .first()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "(no IPv4)".into())
    ))
}

/// True when the system resolver sends intercepted API hosts to the local
/// Envoy. This, not Envoy merely running, decides `snoop watch`'s path.
pub fn split_dns_attached() -> bool {
    let cfg = EnvoyHostConfig::load_default();
    let link = Command::new("ip")
        .args(["link", "show", &cfg.dns_link])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    link && system_resolves_to("api.openai.com")
        .iter()
        .any(|ip| ip.to_string() == cfg.local_ip)
}

pub fn status() -> String {
    let cfg = EnvoyHostConfig::load_default();
    let local_ip = &cfg.local_ip;
    let link = Command::new("ip")
        .args(["link", "show", &cfg.dns_link])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let active = |unit: &str| {
        Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .is_ok_and(|s| s.success())
    };
    let resolved = system_resolves_to("api.openai.com");
    let attached = resolved.iter().any(|ip| ip.to_string() == *local_ip);
    let envoy = envoy_sni::envoy_admin_reachable(&cfg.admin_addr);
    let canary_ok = attached && canary("api.openai.com", None).is_ok();
    let dnsmasq_active = active(DNSMASQ_UNIT) || active("dnsmasq.service");
    format!(
        "routing   {}\n\
dns link  {} {}\n\
unit      {UNIT} {}\n\
dnsmasq   {}\n\
envoy     admin {} {}\n\
resolve   api.openai.com -> {}\n\
canary    {}\n",
        if attached {
            format!("API hosts -> Envoy ({local_ip})")
        } else {
            "off (API hosts resolve normally)".to_string()
        },
        cfg.dns_link,
        if link { "present" } else { "absent" },
        if active(UNIT) { "active" } else { "inactive" },
        if dnsmasq_active { "active" } else { "inactive" },
        cfg.admin_addr,
        if envoy { "reachable" } else { "down" },
        resolved
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        if !attached {
            "skipped (not attached)"
        } else if canary_ok {
            "ok"
        } else {
            "FAILED"
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_only_detaches_dns_on_stop_leaving_plumbing_intact() {
        let text = unit_text("127.0.0.55", &["~api.openai.com".to_string()]);
        assert!(text.contains("ip link del snoop-dns0"));
        let stop_section = text.split("ExecStop=").nth(1).unwrap();
        assert!(
            !stop_section.contains("nft delete"),
            "ExecStop leaves nftables redirect in place unless --clean is used"
        );
        assert!(text.contains("ip addr replace 198.18.0.56/32 dev snoop-dns0"));
        assert!(text.contains("resolvectl domain snoop-dns0 ~api.openai.com"));
        assert!(
            !text.contains("100."),
            "unit must never reference tailnet addresses"
        );
    }

    #[test]
    fn self_contained_units_never_hardcode_user_home_or_clobber_etc_dnsmasq() {
        let dm = dnsmasq_unit_text(Path::new("/usr/sbin/dnsmasq"));
        assert!(dm.contains("/etc/snoop-dnsmasq.conf"));
        assert!(!dm.contains("/etc/dnsmasq.conf\n"));

        let eu = envoy_user_unit_text(
            Path::new("/opt/example/bin/envoy"),
            Path::new("/run/example/envoy.yaml"),
        );
        assert!(eu.contains("ExecStart=/opt/example/bin/envoy -c /run/example/envoy.yaml "));
        assert!(!eu.contains("/home/"));

        let mut cfg = EnvoyHostConfig::default();
        assert_eq!(cfg.local_ip, "127.0.0.55");
        assert_eq!(cfg.sni_port, 20443);
        cfg =
            serde_json::from_str(r#"{"sni_port": 30443, "extra_hosts": ["custom.llm.internal"]}"#)
                .unwrap();
        assert_eq!(cfg.sni_port, 30443);
        assert_eq!(cfg.local_ip, "127.0.0.55");
        assert_eq!(cfg.extra_hosts, vec!["custom.llm.internal"]);
    }

    #[test]
    fn dns_query_round_trips_through_a_crafted_answer() {
        let q = build_a_query(0x1234, "api.openai.com");
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1;
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 55]);
        assert_eq!(
            parse_a_answers(0x1234, &resp),
            Some(vec![Ipv4Addr::new(127, 0, 0, 55)])
        );
        assert_eq!(
            parse_a_answers(0x9999, &resp),
            None,
            "id mismatch must be rejected"
        );
    }

    #[test]
    fn nft_redirect_only_matches_the_loopback_target() {
        let conf = nft_conf("127.0.0.55", 20443);
        assert!(conf.contains("ip daddr 127.0.0.55 tcp dport 443 dnat to 127.0.0.1:20443"));
        assert_eq!(conf.matches("dnat to ").count(), 1);
    }

    #[test]
    fn fish_ca_env_round_trips_inside_temp_home() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".config/fish")).unwrap();
        unsafe { std::env::set_var("SNOOP_WATCH_NO_ENV", "1") };
        install_ca_env(dir.path(), Path::new("/etc/ssl/certs/ca-certificates.crt")).unwrap();
        let conf = dir.path().join(FISH_CA_CONF_REL);
        assert!(conf.is_file(), "expected snoop to write {}", conf.display());
        let text = std::fs::read_to_string(&conf).unwrap();
        assert!(text.contains("NODE_USE_SYSTEM_CA"));
        assert!(text.contains("REQUESTS_CA_BUNDLE"));
        assert!(dir.path().join(POSIX_CA_ENV_REL).is_file());
        remove_ca_env(dir.path());
        assert!(!conf.exists(), "disable must remove {}", conf.display());
        assert!(!dir.path().join(POSIX_CA_ENV_REL).exists());
    }
}
