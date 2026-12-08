use std::path::PathBuf;
use std::time::Duration;

use fdroidserver_apk::signature::verify_apk_signature;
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

#[tokio::test]
async fn native_signature_matches_apksigner() {
    let (Some(apk), Some(verifier)) = (fixture(), verifier()) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let report = verifier.verify(&apk).await.unwrap();
    let native = verify_apk_signature(&apk).unwrap();
    assert_eq!(native.signer_sha256, report.signer_sha256);
    assert!(native.schemes.iter().any(|scheme| scheme == "v2"));
    assert_eq!(native.has_multiple_signers, false);
}

#[test]
fn native_verifies_a_v3_only_apk() {
    let (Some(apk), Some(apksigner), Some(keystore), Some(storepass), Some(alias)) = (
        fixture(),
        std::env::var_os("FDROIDSERVER_APKSIGNER").map(PathBuf::from),
        std::env::var_os("FDROIDSERVER_TEST_KEYSTORE").map(PathBuf::from),
        std::env::var("FDROIDSERVER_TEST_STOREPASS").ok(),
        std::env::var("FDROIDSERVER_TEST_KEY_ALIAS").ok(),
    ) else {
        eprintln!("skipping: APK, apksigner or keystore env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let signed = dir.path().join("v3.apk");
    let pass = format!("pass:{storepass}");
    let status = std::process::Command::new(apksigner)
        .args([
            "sign",
            "--ks",
            keystore.to_str().unwrap(),
            "--ks-pass",
            &pass,
            "--ks-key-alias",
            &alias,
            "--key-pass",
            &pass,
            "--v1-signing-enabled",
            "false",
            "--v2-signing-enabled",
            "false",
            "--v3-signing-enabled",
            "true",
            "--min-sdk-version",
            "28",
            "--out",
            signed.to_str().unwrap(),
            apk.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let native = verify_apk_signature(&signed).unwrap();
    assert_eq!(native.schemes, vec!["v3".to_owned()]);
    assert_eq!(native.signer_sha256.len(), 64);
}
