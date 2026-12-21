use snoop::proxy::ProxyServer;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn test_fail_fast_daemon_startup_invalid_log_dir() {
    let result = ProxyServer::try_new(9999, "/proc/nonexistent_log_dir_snoop_test");
    assert!(
        result.is_err(),
        "ProxyServer::try_new must fail fast on non-writable log dir"
    );
}

#[test]
fn test_cli_subcommands_release_binary() {
    let bin_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("release")
        .join("snoop");

    if bin_path.exists() {
        let help_output = Command::new(&bin_path)
            .arg("--help")
            .output()
            .expect("Failed to execute snoop --help");
        assert!(help_output.status.success());
        let stdout = String::from_utf8_lossy(&help_output.stdout);
        assert!(stdout.contains("start"));
        assert!(stdout.contains("diff"));
        assert!(stdout.contains("watch"));
        assert!(stdout.contains("db"));

        let fail_fast_output = Command::new(&bin_path)
            .arg("daemon")
            .arg("--port")
            .arg("19997")
            .env("LOG_DIR", "/proc/invalid_snoop_path")
            .output()
            .expect("Failed to execute snoop daemon");
        assert!(
            !fail_fast_output.status.success(),
            "Daemon must exit non-zero on startup error"
        );

        let fail_fast_log_dir_output = Command::new(&bin_path)
            .arg("daemon")
            .arg("--port")
            .arg("19998")
            .arg("--log-dir")
            .arg("/proc/invalid_snoop_log_dir_arg")
            .output()
            .expect("Failed to execute snoop daemon with --log-dir");
        assert!(
            !fail_fast_log_dir_output.status.success(),
            "Daemon must exit non-zero when --log-dir is non-writable"
        );
    }
}

#[test]
fn test_lib_exports_integration() {
    // Verify that binary / external consumer can access library exports
    use snoop::models::ProviderRegistry;
    let registry = ProviderRegistry::load_default();
    assert!(!registry.providers.is_empty());
}
