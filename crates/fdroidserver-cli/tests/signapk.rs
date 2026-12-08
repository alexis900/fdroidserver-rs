use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[test]
fn signapk_signs_apk_in_rust() {
    let (Some(apk), Some(key), Some(cert)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_PEM_KEY"),
        env("FDROIDSERVER_TEST_PEM_CERT"),
    ) else {
        eprintln!("skipping: APK, PEM key or certificate env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("signed.apk");
    let result = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "signapk",
            "--input",
            &apk,
            "--output",
            output.to_str().unwrap(),
            "--key",
            &key,
            "--cert",
            &cert,
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let native = apksigner_rs::verify_apk_signature(&output).unwrap();
    assert_eq!(native.schemes, vec!["v2".to_owned(), "v3".to_owned()]);
    assert_eq!(native.signer_sha256.len(), 64);
}
