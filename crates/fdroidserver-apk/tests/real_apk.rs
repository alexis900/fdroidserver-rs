use std::path::PathBuf;
use std::time::Duration;

use fdroidserver_apk::{ApkVerifier, CommandApkVerifier};

fn fixture() -> Option<PathBuf> {
    std::env::var_os("FDROIDSERVER_TEST_APK").map(PathBuf::from)
}

fn verifier() -> Option<CommandApkVerifier> {
    let aapt2 = std::env::var_os("FDROIDSERVER_AAPT2").map(PathBuf::from)?;
    let apksigner = std::env::var_os("FDROIDSERVER_APKSIGNER").map(PathBuf::from)?;
    Some(CommandApkVerifier::new(
        aapt2,
        apksigner,
        Duration::from_secs(60),
    ))
}

#[tokio::test]
async fn verifies_a_real_signed_apk() {
    let (Some(apk), Some(verifier)) = (fixture(), verifier()) else {
        eprintln!(
            "skipping: FDROIDSERVER_TEST_APK, FDROIDSERVER_AAPT2 or FDROIDSERVER_APKSIGNER is not set"
        );
        return;
    };
    let report = verifier.verify(&apk).await.unwrap();
    assert_eq!(report.package_name, "io.alexis900.neolists");
    assert!(report.version_code > 0);
    assert!(!report.version_name.is_empty());
    assert!(report.min_sdk > 0);
    assert_eq!(report.signer_sha256.len(), 64);
    assert!(
        report
            .signer_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit()),
        "signer digest is not hexadecimal"
    );
    assert!(
        report
            .signature_schemes
            .iter()
            .any(|scheme| scheme == "v2" || scheme == "v3")
    );
}

#[tokio::test]
async fn rejects_a_tampered_apk() {
    let (Some(apk), Some(verifier)) = (fixture(), verifier()) else {
        eprintln!(
            "skipping: FDROIDSERVER_TEST_APK, FDROIDSERVER_AAPT2 or FDROIDSERVER_APKSIGNER is not set"
        );
        return;
    };
    let mut bytes = tokio::fs::read(&apk).await.unwrap();
    if bytes.len() < 200 {
        eprintln!("skipping: fixture is too small");
        return;
    }
    let index = bytes.len() / 2;
    bytes[index] ^= 0xff;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tampered.apk");
    tokio::fs::write(&path, &bytes).await.unwrap();
    let result = verifier.verify(&path).await;
    assert!(result.is_err(), "a modified APK must not verify");
}
