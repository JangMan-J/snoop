//! Dynamic Certificate Authority and TLS configuration manager.
//!
//! Owns root CA generation, persistence, parsing, and thread-safe cached dynamic
//! leaf server configuration synthesis for MITM HTTPS interception.

use anyhow::{Context, Result, bail};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::CertificateDer;

/// Thread-safe Dynamic Certificate Authority for TLS MITM proxying.
///
/// Holds the parsed root CA and an in-memory cache of generated `ServerConfig`s
/// keyed by normalized domain name. Clones share the underlying CA material and cache.
#[derive(Clone)]
pub struct TlsAuthority {
    inner: Arc<TlsAuthorityInner>,
}

struct TlsAuthorityInner {
    ca_crt_pem: Arc<str>,
    ca_key_pem: Arc<str>,
    ca_cert_der: CertificateDer<'static>,
    ca_key_pair: KeyPair,
    ca_cert: rcgen::Certificate,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

pub type CaMaterial = TlsAuthority;

/// Normalize a target host/domain string for SNI and cache lookup.
///
/// Strips ports (`api.anthropic.com:443` -> `api.anthropic.com`),
/// strips IPv6 brackets (`[::1]:443` -> `::1`), trims trailing dots,
/// converts to lowercase, and validates against control characters.
pub fn normalize_domain(domain: &str) -> Result<String> {
    let d = domain.trim();
    if d.is_empty() {
        bail!("Domain cannot be empty");
    }
    if d.chars().any(|c| c.is_control() || c == '\0') {
        bail!("Domain contains invalid control characters");
    }

    let unbracketed = if let Some(rest) = d.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            &rest[..end]
        } else {
            d
        }
    } else if let Some((host, _port)) = d.split_once(':') {
        host
    } else {
        d
    };

    let cleaned = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() {
        bail!("Domain is empty after normalization");
    }
    Ok(cleaned)
}

impl TlsAuthority {
    /// Load or generate the default root CA certificate from `~/.snoop`.
    pub fn load_default() -> Result<Self> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
            .ok_or_else(|| anyhow::anyhow!("Could not find home directory"))?;
        Self::load_or_generate_in_dir(&home.join(".snoop"))
    }

    /// Load or generate CA certificate and key in the specified directory.
    pub fn load_or_generate_in_dir(snoop_dir: &Path) -> Result<Self> {
        // Two threads that both miss the files would otherwise generate two CAs
        // and overwrite each other's files mid-write, which surfaces as an
        // unparsable certificate in whichever thread reads first.
        let _guard = CA_INIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::fs::create_dir_all(snoop_dir)
            .with_context(|| format!("Failed to create snoop directory '{:?}'", snoop_dir))?;

        let ca_crt_path = snoop_dir.join("ca.crt");
        let ca_key_path = snoop_dir.join("ca.key");

        let (crt_pem, key_pem) = if ca_crt_path.exists() && ca_key_path.exists() {
            let crt = std::fs::read_to_string(&ca_crt_path)
                .with_context(|| format!("Failed to read CA cert from '{:?}'", ca_crt_path))?;
            let key = std::fs::read_to_string(&ca_key_path)
                .with_context(|| format!("Failed to read CA key from '{:?}'", ca_key_path))?;
            (crt, key)
        } else {
            let (crt, key) = generate_ca_pem_pair()?;
            write_ca_files(&ca_crt_path, &ca_key_path, &crt, &key)?;
            (crt, key)
        };

        Self::from_pem(&crt_pem, &key_pem)
    }

    /// Construct a `TlsAuthority` from in-memory PEM strings.
    pub fn from_pem(crt_pem: &str, key_pem: &str) -> Result<Self> {
        let ca_key_pair = KeyPair::from_pem(key_pem)
            .with_context(|| "Failed to parse CA private key from PEM (PKCS#8 format required)")?;
        let ca_params = CertificateParams::from_ca_cert_pem(crt_pem)
            .with_context(|| "Failed to parse CA certificate parameters from PEM")?;
        let ca_cert = ca_params.self_signed(&ca_key_pair)?;

        let mut ca_reader = std::io::Cursor::new(crt_pem.as_bytes());
        let ca_cert_der = rustls_pemfile::certs(&mut ca_reader)
            .next()
            .ok_or_else(|| anyhow::anyhow!("Failed to parse CA certificate DER from PEM"))??;

        Ok(TlsAuthority {
            inner: Arc::new(TlsAuthorityInner {
                ca_crt_pem: crt_pem.into(),
                ca_key_pem: key_pem.into(),
                ca_cert_der,
                ca_key_pair,
                ca_cert,
                cache: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Construct a purely ephemeral in-memory `TlsAuthority` (useful for unit tests).
    pub fn in_memory() -> Result<Self> {
        let (crt_pem, key_pem) = generate_ca_pem_pair()?;
        Self::from_pem(&crt_pem, &key_pem)
    }

    /// Get the root CA certificate PEM string.
    pub fn cert_pem(&self) -> &str {
        &self.inner.ca_crt_pem
    }

    /// Get the root CA private key PEM string.
    pub fn key_pem(&self) -> &str {
        &self.inner.ca_key_pem
    }

    /// Thread-safe cached leaf `ServerConfig` synthesis for a target domain.
    ///
    /// Checks the in-memory cache first without generating keys. On cache miss,
    /// generates and signs an ECDSA leaf certificate outside the lock, then inserts
    /// the compiled `Arc<ServerConfig>` into the cache.
    pub fn get_or_create_leaf_config(&self, domain: &str) -> Result<Arc<ServerConfig>> {
        let norm_domain = normalize_domain(domain)?;

        // Fast-path: read from cache
        {
            let cache = self.inner.cache.lock().unwrap();
            if let Some(config) = cache.get(&norm_domain) {
                return Ok(config.clone());
            }
        }

        // Generate leaf certificate outside the lock
        let mut leaf_params = CertificateParams::new(vec![norm_domain.clone()])?;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, &norm_domain);

        // Python 3.13+ (VERIFY_X509_STRICT) rejects leaves without an Authority Key Identifier.
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf_key_pair = KeyPair::generate()?;
        let leaf_cert =
            leaf_params.signed_by(&leaf_key_pair, &self.inner.ca_cert, &self.inner.ca_key_pair)?;

        let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let cert_chain = vec![cert_der, self.inner.ca_cert_der.clone()];

        let leaf_key_pem = leaf_key_pair.serialize_pem();
        let mut key_reader = std::io::Cursor::new(leaf_key_pem.as_bytes());
        let key_der = rustls_pemfile::private_key(&mut key_reader)?
            .ok_or_else(|| anyhow::anyhow!("Failed to parse generated leaf private key"))?;

        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)?;

        let config_arc = Arc::new(config);

        // Store into cache
        let mut cache = self.inner.cache.lock().unwrap();
        let entry = cache
            .entry(norm_domain)
            .or_insert_with(|| config_arc.clone());
        Ok(entry.clone())
    }

    /// Backward-compatible alias for `get_or_create_leaf_config`.
    pub fn create_leaf_server_config(&self, domain: &str) -> Result<Arc<ServerConfig>> {
        self.get_or_create_leaf_config(domain)
    }

    /// Generate a single-SAN `[leaf, ca]` PEM certificate bundle and private key
    /// for an external TLS terminator such as Envoy's SNI listener. Keeping one
    /// exact DNS SAN per leaf prevents RFC 9113 HTTP/2 connection coalescing
    /// across distinct provider hostnames sharing a listener IP.
    pub fn generate_leaf_pem_bundle(&self, domain: &str) -> Result<(String, String)> {
        let norm_domain = normalize_domain(domain)?;
        let mut leaf_params = CertificateParams::new(vec![norm_domain.clone()])?;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, &norm_domain);

        // Python 3.13+ (VERIFY_X509_STRICT) rejects leaves without an Authority Key Identifier.
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf_key_pair = KeyPair::generate()?;
        let leaf_cert =
            leaf_params.signed_by(&leaf_key_pair, &self.inner.ca_cert, &self.inner.ca_key_pair)?;

        let mut bundle_pem = leaf_cert.pem();
        if !bundle_pem.ends_with('\n') {
            bundle_pem.push('\n');
        }
        bundle_pem.push_str(&self.inner.ca_crt_pem);
        Ok((bundle_pem, leaf_key_pair.serialize_pem()))
    }
}

/// Generate a new self-signed root CA certificate and private key in PEM format.
pub fn generate_ca_pem_pair() -> Result<(String, String)> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
        .distinguished_name
        .push(DnType::CommonName, "snoop Local CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "snoop MITM Proxy");

    let key_pair = KeyPair::generate()?;
    let ca_cert = params.self_signed(&key_pair)?;

    let crt_pem = ca_cert.pem();
    let key_pem = key_pair.serialize_pem();
    Ok((crt_pem, key_pem))
}

/// Serializes CA load-or-generate within this process; see
/// `load_or_generate_in_dir`.
static CA_INIT_LOCK: Mutex<()> = Mutex::new(());

fn write_ca_files(
    ca_crt_path: &Path,
    ca_key_path: &Path,
    crt_pem: &str,
    key_pem: &str,
) -> Result<()> {
    write_ca_file_atomically(ca_crt_path, crt_pem, 0o644)?;
    write_ca_file_atomically(ca_key_path, key_pem, 0o600)
}

/// Write through a temporary file and rename it into place, so a concurrent
/// reader sees either the previous file or the complete new one — never a
/// half-written certificate.
fn write_ca_file_atomically(path: &Path, pem: &str, mode: u32) -> Result<()> {
    let temp_path = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("ca")
    ));

    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut file = opts
        .open(&temp_path)
        .with_context(|| format!("Failed to open CA temporary path '{:?}'", temp_path))?;
    file.write_all(pem.as_bytes())
        .with_context(|| format!("Failed to write CA material to '{:?}'", temp_path))?;
    file.flush()?;
    // mode() only applies at creation; correct any pre-existing temporary file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(mode));
    }
    drop(file);

    std::fs::rename(&temp_path, path)
        .with_context(|| format!("Failed to move CA material into '{:?}'", path))?;
    Ok(())
}

/// Backward-compatible standalone helper for creating a leaf `ServerConfig` from raw PEM strings.
pub fn create_leaf_server_config(
    domain: &str,
    ca_crt_pem: &str,
    ca_key_pem: &str,
) -> Result<Arc<ServerConfig>> {
    let auth = TlsAuthority::from_pem(ca_crt_pem, ca_key_pem)?;
    auth.get_or_create_leaf_config(domain)
}

/// Backward-compatible standalone helper for ensuring root CA certificate and key on disk.
pub fn ensure_ca_cert_and_key() -> Result<(String, String)> {
    let auth = TlsAuthority::load_default()?;
    Ok((auth.cert_pem().to_string(), auth.key_pem().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_authority_in_memory_creation_and_caching() {
        let auth = TlsAuthority::in_memory().expect("Should create in-memory authority");
        assert!(auth.cert_pem().contains("BEGIN CERTIFICATE"));
        assert!(auth.key_pem().contains("PRIVATE KEY"));

        let cfg1 = auth
            .get_or_create_leaf_config("api.anthropic.com")
            .expect("Should generate leaf config");
        let cfg2 = auth
            .get_or_create_leaf_config("API.ANTHROPIC.COM")
            .expect("Should fetch from cache with case-insensitivity");

        assert!(
            Arc::ptr_eq(&cfg1, &cfg2),
            "Cached ServerConfig instances must share identical Arc pointer"
        );
    }

    #[test]
    fn test_domain_normalization() {
        assert_eq!(normalize_domain("Example.COM:443").unwrap(), "example.com");
        assert_eq!(
            normalize_domain("api.anthropic.com.").unwrap(),
            "api.anthropic.com"
        );
        assert_eq!(normalize_domain("[::1]:443").unwrap(), "::1");
        assert!(normalize_domain("").is_err());
        assert!(normalize_domain("invalid\0domain").is_err());
    }

    #[test]
    fn test_clone_shares_cache() {
        let auth1 = TlsAuthority::in_memory().unwrap();
        let auth2 = auth1.clone();

        let cfg1 = auth1
            .get_or_create_leaf_config("api.openai.com")
            .expect("leaf config auth1");
        let cfg2 = auth2
            .get_or_create_leaf_config("api.openai.com")
            .expect("leaf config auth2");

        assert!(
            Arc::ptr_eq(&cfg1, &cfg2),
            "Cloned TlsAuthority must share identical in-memory cache"
        );
    }
}
