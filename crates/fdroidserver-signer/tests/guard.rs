use std::process::Command;

#[test]
fn refuses_database_credentials() {
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver-signer"))
        .env(
            "FDROIDSERVER_DATABASE_URL",
            "postgres://neostore:secret@127.0.0.1/db",
        )
        .env(
            "FDROIDSERVER_SIGNER_SOCKET",
            "/tmp/fdroidserver-signer-guard.sock",
        )
        .env("FDROIDSERVER_REPO_KEYSTORE", "/tmp/does-not-exist.p12")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("FDROIDSERVER_DATABASE_URL"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
