use snoop::proxy::ProxyServer;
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
fn daemon_cli_rejects_an_unwritable_log_root_from_env_or_flag() {
    let bin = env!("CARGO_BIN_EXE_snoop");
    let fail_fast_output = Command::new(bin)
        .args(["daemon", "--port", "0"])
        .env("LOG_DIR", "/proc/invalid_snoop_path")
        .output()
        .expect("run daemon with an invalid LOG_DIR");
    assert!(
        !fail_fast_output.status.success(),
        "Daemon must exit non-zero on startup error"
    );

    let fail_fast_log_dir_output = Command::new(bin)
        .args([
            "daemon",
            "--port",
            "0",
            "--log-dir",
            "/proc/invalid_snoop_log_dir_arg",
        ])
        .output()
        .expect("run daemon with an invalid --log-dir");
    assert!(
        !fail_fast_log_dir_output.status.success(),
        "Daemon must exit non-zero when --log-dir is non-writable"
    );
}

#[test]
fn test_lib_exports_integration() {
    // Verify that binary / external consumer can access library exports
    use snoop::models::ProviderRegistry;
    let registry = ProviderRegistry::load_default();
    assert!(!registry.providers.is_empty());
}
