use std::collections::BTreeMap;

use fdroidserver_repo::{
    JarSigner, RepoError, SourceApplication, SourceCategory, SourceChannel, SourceLocalization,
    SourcePermission, SourceRelease, SourceRepository, build_repository_spec, materialize,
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

struct FakeSigner;

impl JarSigner for FakeSigner {
    fn sign(&self, jar: &std::path::Path) -> Result<(), RepoError> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().append(true).open(jar)?;
        file.write_all(b"FAKE")?;
        Ok(())
    }
}

#[test]
fn index_v1_matches_fdroidserver() {
    let (Some(oracle_path), Some(apk_path)) = (
        env("FDROIDSERVER_TEST_ORACLE_V1"),
        env("FDROIDSERVER_TEST_APK"),
    ) else {
        eprintln!("skipping: oracle or APK env is not set");
        return;
    };
    let oracle: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&oracle_path).unwrap()).unwrap();
    let apk = std::fs::read(&apk_path).unwrap();
    let address = oracle["repo"]["address"].as_str().unwrap().to_owned();
    let package = oracle["apps"][0]["packageName"]
        .as_str()
        .unwrap()
        .to_owned();
    let package_entry = &oracle["packages"][&package][0];
    let signer = package_entry["signer"].as_str().unwrap();
    let permissions: Vec<SourcePermission> = package_entry["uses-permission"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| SourcePermission {
            name: item[0].as_str().unwrap().to_owned(),
            max_sdk_version: item[1].as_i64().and_then(|value| i32::try_from(value).ok()),
        })
        .collect();
    let native_code: Vec<String> = package_entry["nativecode"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_owned())
        .collect();

    let spec = build_repository_spec(&SourceRepository {
        name: "NeoStore".to_owned(),
        description: "Descripción".to_owned(),
        address,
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
            package_name: package.clone(),
            added_millis: 1_780_000_000_000,
            last_updated_millis: 1_790_000_000_000,
            license: oracle["apps"][0]["license"].as_str().map(str::to_owned),
            source_code: oracle["apps"][0]["sourceCode"].as_str().map(str::to_owned),
            issue_tracker: None,
            website: None,
            changelog: None,
            author_name: None,
            author_email: None,
            author_website: None,
            donate_urls: vec![],
            preferred_signer_sha256: Some(signer.to_owned()),
            localizations: vec![SourceLocalization {
                locale: "en-US".to_owned(),
                name: oracle["apps"][0]["name"].as_str().unwrap().to_owned(),
                summary: oracle["apps"][0]["summary"].as_str().unwrap().to_owned(),
                description: oracle["apps"][0]["description"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            }],
            categories: vec!["Productivity".to_owned()],
            assets: vec![],
            releases: vec![SourceRelease {
                version_code: package_entry["versionCode"].as_i64().unwrap(),
                version_name: package_entry["versionName"].as_str().unwrap().to_owned(),
                min_sdk: i32::try_from(package_entry["minSdkVersion"].as_i64().unwrap()).unwrap(),
                target_sdk: i32::try_from(package_entry["targetSdkVersion"].as_i64().unwrap())
                    .unwrap(),
                max_sdk: None,
                signer_sha256: signer.to_owned(),
                channels: vec!["stable".to_owned()],
                created_millis: 1_790_000_000_000,
                apk_sha256: sha256_hex(&apk),
                apk_size_bytes: i64::try_from(apk.len()).unwrap(),
                permissions: permissions.clone(),
                permissions_sdk_23: vec![],
                features: vec![],
                native_code: native_code.clone(),
                legacy_sig: None,
            }],
        }],
    })
    .unwrap();
    let mut blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    blobs.insert(sha256_hex(&apk), apk);
    let dir = tempfile::tempdir().unwrap();
    let destination = dir.path().join("repo");
    materialize(spec, &blobs, &destination, &FakeSigner).unwrap();
    let ours: serde_json::Value =
        serde_json::from_slice(&std::fs::read(destination.join("index-v1.json")).unwrap()).unwrap();

    let our_package = &ours["packages"][&package][0];
    for field in [
        "apkName",
        "hash",
        "hashType",
        "size",
        "versionCode",
        "versionName",
        "minSdkVersion",
        "targetSdkVersion",
        "signer",
    ] {
        assert_eq!(our_package[field], package_entry[field], "package {field}");
    }
    assert_eq!(
        our_package["nativecode"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>(),
        native_code.iter().map(String::as_str).collect()
    );
    let mut our_permissions: Vec<(String, Option<i64>)> = our_package["uses-permission"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| (item[0].as_str().unwrap().to_owned(), item[1].as_i64()))
        .collect();
    let mut oracle_permissions: Vec<(String, Option<i64>)> = package_entry["uses-permission"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| (item[0].as_str().unwrap().to_owned(), item[1].as_i64()))
        .collect();
    our_permissions.sort();
    oracle_permissions.sort();
    assert_eq!(our_permissions, oracle_permissions, "permissions");
    assert_eq!(ours["apps"][0]["name"], oracle["apps"][0]["name"]);
    assert_eq!(ours["apps"][0]["summary"], oracle["apps"][0]["summary"]);
    assert_eq!(ours["apps"][0]["license"], oracle["apps"][0]["license"]);
    assert_eq!(
        ours["apps"][0]["suggestedVersionCode"],
        oracle["apps"][0]["suggestedVersionCode"]
    );
}
