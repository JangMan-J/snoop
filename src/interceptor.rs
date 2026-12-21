use std::fs;
use std::io::Write;
use std::path::PathBuf;

pub const INTERCEPTOR_SRC: &str = include_str!("../snoop-hook.cjs");

pub use crate::models::ProviderRegistry;

pub const PROVIDER_FILES: &[(&str, &str)] = ProviderRegistry::EMBEDDED_PROVIDER_FILES;

/// Returns the canonical path to user's home directory.
fn snoop_home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Returns the canonical path to ~/.snoop/providers (manifests the daemon and
/// the interceptor both read).
pub fn providers_dir() -> PathBuf {
    snoop_home_dir().join(".snoop").join("providers")
}

/// Returns the canonical path to ~/.snoop/snoop-hook.cjs
pub fn interceptor_path() -> PathBuf {
    snoop_home_dir().join(".snoop").join("snoop-hook.cjs")
}

/// Returns the canonical path to ~/.snoop/ca.crt
pub fn ca_cert_path() -> PathBuf {
    snoop_home_dir().join(".snoop").join("ca.crt")
}

/// Returns the canonical path to ~/.snoop/ca-bundle.crt
pub fn ca_bundle_path() -> PathBuf {
    snoop_home_dir().join(".snoop").join("ca-bundle.crt")
}

/// Well-known system trust store locations (Debian/Ubuntu, Fedora/RHEL,
/// Arch, Alpine, macOS-ish fallbacks).
const SYSTEM_CA_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Builds ~/.snoop/ca-bundle.crt = system trust store + snoop CA.
///
/// `SSL_CERT_FILE` *replaces* the OpenSSL trust store, so pointing it at
/// the bare snoop CA silently distrusts every real certificate — breaking
/// any HTTPS request that bypasses the proxy (catalog fetches, OAuth token
/// exchanges, clients that ignore HTTPS_PROXY). The combined bundle keeps
/// the system roots and merely *adds* the snoop CA.
///
/// Returns the bundle path, falling back to the bare ca.crt path when the
/// snoop CA does not exist yet or no system store was found.
pub fn ensure_ca_bundle() -> PathBuf {
    let ca_path = ca_cert_path();
    let bundle_path = ca_bundle_path();

    let Ok(ca_pem) = fs::read_to_string(&ca_path) else {
        return ca_path;
    };

    let Some(system_pem) = SYSTEM_CA_BUNDLES
        .iter()
        .find_map(|p| fs::read_to_string(p).ok())
    else {
        return ca_path;
    };

    let combined = format!("{}\n{}\n", system_pem.trim_end(), ca_pem.trim());

    let up_to_date = fs::read_to_string(&bundle_path)
        .map(|c| c == combined)
        .unwrap_or(false);

    if !up_to_date {
        let snoop_dir = snoop_home_dir().join(".snoop");
        let _ = fs::create_dir_all(&snoop_dir);
        let temp_path = snoop_dir.join("ca-bundle.crt.tmp");
        let write_ok = fs::File::create(&temp_path)
            .and_then(|mut f| {
                f.write_all(combined.as_bytes())?;
                f.flush()
            })
            .and_then(|_| fs::rename(&temp_path, &bundle_path))
            .is_ok();
        if !write_ok {
            return ca_path;
        }
    }

    bundle_path
}

/// Idempotently deploys snoop-hook.cjs to ~/.snoop/snoop-hook.cjs
/// and syncs provider definitions into ~/.snoop/providers/
pub fn deploy_interceptor() -> std::io::Result<PathBuf> {
    let snoop_dir = snoop_home_dir().join(".snoop");
    fs::create_dir_all(&snoop_dir)?;

    let target_path = snoop_dir.join("snoop-hook.cjs");

    let need_write_interceptor = if target_path.exists() {
        fs::read_to_string(&target_path)
            .map(|c| c != INTERCEPTOR_SRC)
            .unwrap_or(true)
    } else {
        true
    };

    if need_write_interceptor {
        let temp_path = snoop_dir.join("snoop-hook.cjs.tmp");
        let mut file = fs::File::create(&temp_path)?;
        file.write_all(INTERCEPTOR_SRC.as_bytes())?;
        file.flush()?;
        fs::rename(temp_path, &target_path)?;
    }

    let providers_dir = snoop_dir.join("providers");
    fs::create_dir_all(&providers_dir)?;

    for (filename, content) in PROVIDER_FILES {
        let provider_path = providers_dir.join(filename);
        let need_write = if provider_path.exists() {
            fs::read_to_string(&provider_path)
                .map(|c| c != *content)
                .unwrap_or(true)
        } else {
            true
        };
        if need_write {
            let temp_path = providers_dir.join(format!("{}.tmp", filename));
            let mut file = fs::File::create(&temp_path)?;
            file.write_all(content.as_bytes())?;
            file.flush()?;
            fs::rename(temp_path, &provider_path)?;
        }
    }

    Ok(target_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_interceptor_deployment() {
        let path = deploy_interceptor().expect("Failed to deploy interceptor");
        assert!(path.exists());
        let content = fs::read_to_string(&path).expect("Failed to read deployed interceptor");
        assert_eq!(content, INTERCEPTOR_SRC);

        let home_dir = dirs::home_dir().expect("Home directory");
        let providers_dir = home_dir.join(".snoop").join("providers");
        assert!(providers_dir.exists());

        for (filename, content) in PROVIDER_FILES {
            let p_path = providers_dir.join(filename);
            assert!(
                p_path.exists(),
                "Provider config {} must exist in ~/.snoop/providers/",
                filename
            );
            let p_content =
                fs::read_to_string(&p_path).expect("Failed to read deployed provider config");
            assert_eq!(p_content, *content);
        }

        // Test idempotency
        let path2 = deploy_interceptor().expect("Failed to deploy interceptor second time");
        assert_eq!(path, path2);
    }

    #[test]
    fn test_interceptor_provider_files_match_registry() {
        assert_eq!(
            PROVIDER_FILES.len(),
            ProviderRegistry::EMBEDDED_PROVIDER_FILES.len(),
            "Provider files slice must match ProviderRegistry embedded files count"
        );
        for (i, (fname, content)) in PROVIDER_FILES.iter().enumerate() {
            let (reg_fname, reg_content) = ProviderRegistry::EMBEDDED_PROVIDER_FILES[i];
            assert_eq!(*fname, reg_fname);
            assert_eq!(*content, reg_content);
        }
    }
}
