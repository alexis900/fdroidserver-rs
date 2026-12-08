use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use fdroidserver_repo::{
    CommandJarSigner, SourceApplication, SourceCategory, SourceChannel, SourceLocalization,
    SourceRelease, SourceRepository, build_repository_spec, keytool_fingerprint, materialize,
    verify_snapshot,
};

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[test]
fn signs_entry_jar_with_apksigner_and_verifies_with_keytool() {
    let (Some(keystore), Some(storepass), Some(alias), Some(apksigner), Some(keytool)) = (
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
        env("FDROIDSERVER_APKSIGNER"),
        env("FDROIDSERVER_KEYTOOL"),
    ) else {
        eprintln!("skipping: keystore, apksigner or keytool env is not set");
        return;
    };
    let apk = b"signed-apk-placeholder";
    let spec = build_repository_spec(&SourceRepository {
        name: "NeoStore".to_owned(),
        description: "Signer test".to_owned(),
        address: "https://store.example/fdroid/repo".to_owned(),
        web_base_url: None,
        mirrors: Vec::new(),
        timestamp: 1_790_000_000_000,
        categories: vec![SourceCategory {
            key: "Productivity".to_owned(),
            name: "Productivity".to_owned(),
            description: String::new(),
        }],
        channels: vec![SourceChannel {
            key: "stable".to_owned(),
            name: "Stable".to_owned(),
        }],
        applications: vec![SourceApplication {
            package_name: "io.example.signed".to_owned(),
            added_millis: 1_780_000_000_000,
            last_updated_millis: 1_790_000_000_000,
            license: Some("MIT".to_owned()),
            source_code: None,
            issue_tracker: None,
            website: None,
            changelog: None,
            author_name: None,
            author_email: None,
            author_website: None,
            donate_urls: vec![],
            preferred_signer_sha256: Some("d".repeat(64)),
            localizations: vec![SourceLocalization {
                locale: "en-US".to_owned(),
                name: "Signed".to_owned(),
                summary: "Signed test".to_owned(),
                description: "Signed test".to_owned(),
            }],
            categories: vec!["Productivity".to_owned()],
            assets: vec![],
            releases: vec![SourceRelease {
                version_code: 3,
                version_name: "1.0.3".to_owned(),
                min_sdk: 26,
                target_sdk: 36,
                max_sdk: None,
                signer_sha256: "d".repeat(64),
                channels: vec!["stable".to_owned()],
                created_millis: 1_790_000_000_000,
                apk_sha256: sha256_hex(apk),
                apk_size_bytes: i64::try_from(apk.len()).unwrap(),
                permissions: vec![],
                permissions_sdk_23: vec![],
                features: vec![],
                native_code: vec![],
            }],
        }],
    })
    .unwrap();
    let mut blobs = BTreeMap::new();
    blobs.insert(sha256_hex(apk), apk.to_vec());
    let signer = Arc::new(CommandJarSigner {
        apksigner: PathBuf::from(apksigner),
        keystore: PathBuf::from(keystore),
        storepass,
        key_alias: alias,
    });
    let dir = tempfile::tempdir().unwrap();
    let destination = dir.path().join("repo");
    let output = materialize(spec, &blobs, &destination, signer.as_ref()).unwrap();
    verify_snapshot(&destination, &output).unwrap();
    let fingerprint =
        keytool_fingerprint(&PathBuf::from(keytool), &destination.join("entry.jar")).unwrap();
    assert_eq!(fingerprint.len(), 64);
    assert!(fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()));
    if let Some(jarsigner) = env("FDROIDSERVER_TEST_JARSIGNER") {
        let output = std::process::Command::new(jarsigner)
            .args(["-verify"])
            .arg(destination.join("entry.jar"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
