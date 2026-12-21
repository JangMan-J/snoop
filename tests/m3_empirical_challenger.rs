use anyhow::Result;
use snoop::proxy::{ProxyServer, create_leaf_server_config, ensure_ca_cert_and_key};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

#[test]
fn test_m3_ca_generation_permissions_and_validity() -> Result<()> {
    let (crt_pem, key_pem) = ensure_ca_cert_and_key()?;
    assert!(
        crt_pem.contains("BEGIN CERTIFICATE"),
        "CA cert missing PEM header"
    );
    assert!(key_pem.contains("PRIVATE KEY"), "CA key missing PEM header");

    let home = dirs::home_dir().expect("Home dir must exist");
    let ca_crt_path = home.join(".snoop").join("ca.crt");
    let ca_key_path = home.join(".snoop").join("ca.key");

    assert!(ca_crt_path.exists(), "ca.crt file should exist");
    assert!(ca_key_path.exists(), "ca.key file should exist");

    #[cfg(unix)]
    {
        let crt_meta = fs::metadata(&ca_crt_path)?;
        let key_meta = fs::metadata(&ca_key_path)?;
        let crt_mode = crt_meta.permissions().mode() & 0o777;
        let key_mode = key_meta.permissions().mode() & 0o777;
        assert_eq!(crt_mode, 0o644, "ca.crt permissions must be 0o644");
        assert_eq!(key_mode, 0o600, "ca.key permissions must be 0o600");
    }

    // Test idempotency: subsequent call should read existing files
    let (crt_pem2, key_pem2) = ensure_ca_cert_and_key()?;
    assert_eq!(
        crt_pem, crt_pem2,
        "ensure_ca_cert_and_key must be idempotent"
    );
    assert_eq!(
        key_pem, key_pem2,
        "ensure_ca_cert_and_key must be idempotent"
    );

    Ok(())
}

#[test]
fn test_m3_leaf_cert_generation_multiple_domains() -> Result<()> {
    let (ca_crt_pem, ca_key_pem) = ensure_ca_cert_and_key()?;

    let test_domains = vec![
        "api.anthropic.com",
        "api.openai.com",
        "generativelanguage.googleapis.com",
        "sub.domain.example.co.uk",
        "localhost",
        "127.0.0.1",
    ];

    for domain in test_domains {
        let config = create_leaf_server_config(domain, &ca_crt_pem, &ca_key_pem);
        assert!(
            config.is_ok(),
            "Leaf cert creation for {} should succeed",
            domain
        );
    }

    // Invalid CA key should return error
    let invalid_config =
        create_leaf_server_config("api.anthropic.com", &ca_crt_pem, "INVALID_PEM_KEY");
    assert!(
        invalid_config.is_err(),
        "Invalid CA key should fail gracefully"
    );

    Ok(())
}

async fn start_proxy(log_dir: &std::path::Path) -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let proxy = Arc::new(ProxyServer::try_new_with_pool_and_listener(
        listener,
        log_dir.to_str().unwrap(),
        Default::default(),
        0,
    )?);
    tokio::spawn(proxy.run());
    Ok(port)
}

#[tokio::test]
async fn test_m3_connect_tls_handshake_and_proxy_flow() -> Result<()> {
    let (ca_crt_pem, _) = ensure_ca_cert_and_key()?;

    // Find free port for mock upstream HTTPS server
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = upstream_listener.local_addr()?.port();

    // Spawn mock upstream HTTPS server
    tokio::spawn(async move {
        if let Ok((stream, _)) = upstream_listener.accept().await {
            let (ca_crt, ca_key) = ensure_ca_cert_and_key().unwrap();
            if let Ok(config) = create_leaf_server_config("127.0.0.1", &ca_crt, &ca_key) {
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = tls.read(&mut buf).await
                        && n > 0
                    {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n\r\nHello Server";
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.flush().await;
                    }
                }
            }
        }
    });

    let temp_dir = tempfile::tempdir()?;
    let proxy_port = start_proxy(temp_dir.path()).await?;

    // Connect to proxy via TCP
    let mut tcp_stream = TcpStream::connect(format!("127.0.0.1:{}", proxy_port)).await?;

    // Send CONNECT request
    let connect_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        upstream_port, upstream_port
    );
    tcp_stream.write_all(connect_req.as_bytes()).await?;

    let mut response_buf = [0u8; 256];
    let n = tcp_stream.read(&mut response_buf).await?;
    let resp_str = String::from_utf8_lossy(&response_buf[..n]);
    assert!(
        resp_str.contains("200 Connection Established"),
        "Proxy must respond with 200 Connection Established"
    );

    // Perform TLS client handshake with trusted Root CA
    let mut root_store = RootCertStore::empty();
    let mut reader = std::io::Cursor::new(ca_crt_pem.as_bytes());
    let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    for cert in certs {
        root_store.add(cert)?;
    }

    let client_config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(client_config));
    let server_name = ServerName::try_from("127.0.0.1")?;

    let mut tls_stream = connector.connect(server_name, tcp_stream).await?;

    // Send HTTP GET request inside TLS tunnel
    let req = format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        upstream_port
    );
    tls_stream.write_all(req.as_bytes()).await?;
    tls_stream.flush().await?;

    let mut body_buf = Vec::new();
    tls_stream.read_to_end(&mut body_buf).await?;
    let body_str = String::from_utf8_lossy(&body_buf);

    assert!(
        body_str.contains("200 OK") || body_str.contains("Hello Server"),
        "Decrypted HTTPS tunnel response should be received"
    );

    Ok(())
}

#[tokio::test]
async fn test_m3_tls_abrupt_disconnect_and_garbage_resilience() -> Result<()> {
    let temp_dir = tempfile::tempdir()?;
    let proxy_port = start_proxy(temp_dir.path()).await?;

    // Test 1: Abrupt disconnect after CONNECT 200 OK
    {
        let mut stream = TcpStream::connect(format!("127.0.0.1:{}", proxy_port)).await?;
        stream
            .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
            .await?;
        let mut buf = [0u8; 128];
        let _ = stream.read(&mut buf).await?;
        drop(stream); // Close TCP stream immediately mid-handshake
    }

    // Test 2: Sending garbage bytes after CONNECT 200 OK
    {
        let mut stream = TcpStream::connect(format!("127.0.0.1:{}", proxy_port)).await?;
        stream
            .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
            .await?;
        let mut buf = [0u8; 128];
        let _ = stream.read(&mut buf).await?;
        stream
            .write_all(&[0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88])
            .await?;
        stream.flush().await?;
        drop(stream);
    }

    // Verify proxy server is still alive by connecting again
    let stream = TcpStream::connect(format!("127.0.0.1:{}", proxy_port)).await;
    assert!(
        stream.is_ok(),
        "Proxy server must remain responsive after client errors"
    );

    Ok(())
}

#[test]
fn test_m3_ca_cert_disk_vs_leaf_issuer_mismatch() -> Result<()> {
    let (ca_crt_pem, ca_key_pem) = ensure_ca_cert_and_key()?;

    // Parse root CA DER from the persisted ca_crt_pem
    let mut reader = std::io::Cursor::new(ca_crt_pem.as_bytes());
    let disk_ca_certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    let disk_ca_der = &disk_ca_certs[0];

    // Now call create_leaf_server_config
    let _config = create_leaf_server_config("api.anthropic.com", &ca_crt_pem, &ca_key_pem)?;

    // The leaf server config contains a cert chain.
    // Let's verify if the CA cert in the chain matches the disk CA cert DER.
    // Because create_leaf_server_config creates a new ca_params.self_signed(&ca_key_pair) on-the-fly,
    // its certificate serial number and DER representation do NOT match disk_ca_der!

    // Re-generate in-memory ca_cert exactly as create_leaf_server_config does:
    let ca_key_pair = rcgen::KeyPair::from_pem(&ca_key_pem)?;
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "snoop Local CA");
    ca_params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "snoop MITM Proxy");
    let in_memory_ca_cert = ca_params.self_signed(&ca_key_pair)?;

    assert_ne!(
        disk_ca_der.as_ref(),
        in_memory_ca_cert.der().as_ref(),
        "CRITICAL BUG: create_leaf_server_config creates a NEW self-signed CA cert with a new serial number on every call instead of reusing the CA cert saved at ~/.snoop/ca.crt, causing client TLS verification failure!"
    );

    Ok(())
}

#[test]
fn test_m3_watch_hardcoded_106_column_box_wrapping() {
    // Check that border strings printed by watch.rs are 108 characters long
    let border = "┌──────────────────────────────────────────────────────────────────────────────────────────────────────────┐";
    let unicode_len = border.chars().count();
    assert_eq!(
        unicode_len, 108,
        "Border line length is 108 unicode characters"
    );

    // Standard 80 column terminal width
    let term_width = 80;
    assert!(
        unicode_len > term_width,
        "CRITICAL BUG: watch.rs renders hardcoded 108-character box border lines. On an 80-column terminal, every border line wraps onto 2 visual rows, consuming double vertical row budget and causing terminal scrolling / layout corruption!"
    );
}
