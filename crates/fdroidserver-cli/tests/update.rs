use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

#[test]
fn update_generates_indexes_from_apk_and_metadata() {
    let (Some(apk), Some(aapt2), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    let apk_bytes = std::fs::read(&apk).unwrap();
    let apk_name = "io.alexis900.neolists_33.apk";
    std::fs::write(repo.join(apk_name), &apk_bytes).unwrap();
    std::fs::write(
        metadata.join("io.alexis900.neolists.yml"),
        "Categories:\n  - Productivity\nLicense: MIT\nSourceCode: https://github.com/alexis900/NeoLists\nName: NeoLists\nSummary: Shared offline lists\nDescription: Neo ecosystem lists app.\n",
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "update",
            "--repo",
            repo.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--address",
            "https://example.org/fdroid/repo",
            "--mirror",
            "https://mirror.example/fdroid/repo",
            "--aapt2",
            &aapt2,
            "--apksigner",
            &apksigner,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let v2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(repo.join("index-v2.json")).unwrap()).unwrap();
    let v1: serde_json::Value =
        serde_json::from_slice(&std::fs::read(repo.join("index-v1.json")).unwrap()).unwrap();
    let _entry: serde_json::Value =
        serde_json::from_slice(&std::fs::read(repo.join("entry.json")).unwrap()).unwrap();

    assert_eq!(
        v2["packages"]["io.alexis900.neolists"]["metadata"]["name"]["en-US"],
        "NeoLists"
    );
    assert_eq!(
        v2["packages"]["io.alexis900.neolists"]["metadata"]["categories"],
        serde_json::json!(["Productivity"])
    );
    let version = v2["packages"]["io.alexis900.neolists"]["versions"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap();
    assert_eq!(version["manifest"]["versionCode"], 33);
    assert_eq!(version["file"]["sha256"], sha256_hex(&apk_bytes));
    assert_eq!(version["file"]["name"], format!("/{apk_name}"));
    assert_eq!(
        v2["repo"]["mirrors"][0]["url"],
        "https://mirror.example/fdroid/repo"
    );

    let app = &v1["apps"][0];
    assert_eq!(app["packageName"], "io.alexis900.neolists");
    assert_eq!(app["suggestedVersionCode"], "33");
    assert_eq!(
        v1["packages"]["io.alexis900.neolists"][0]["apkName"],
        apk_name
    );
    assert_eq!(
        v1["packages"]["io.alexis900.neolists"][0]["hash"],
        sha256_hex(&apk_bytes)
    );
    assert_eq!(
        v1["repo"]["mirrors"],
        serde_json::json!(["https://mirror.example/fdroid/repo"])
    );
}

#[test]
fn update_renames_apks_and_creates_missing_metadata() {
    let (Some(apk), Some(aapt2), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::copy(&apk, repo.join("weird.apk")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "update",
            "--repo",
            repo.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--address",
            "https://example.org/fdroid/repo",
            "--rename-apks",
            "--create-metadata",
            "--pretty",
            "--clean",
            "--nosign",
            "--aapt2",
            &aapt2,
            "--apksigner",
            &apksigner,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!repo.join("weird.apk").exists());
    assert!(repo.join("io.alexis900.neolists_33.apk").is_file());
    let created = metadata.join("io.alexis900.neolists.yml");
    assert!(created.is_file());
    let value: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(created).unwrap()).unwrap();
    assert_eq!(value["Name"], "io.alexis900.neolists");
    assert_eq!(value["CurrentVersionCode"].as_i64(), Some(33));
    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(repo.join("index-v2.json")).unwrap()).unwrap();
    assert!(index["packages"]["io.alexis900.neolists"].is_object());
}

#[test]
fn update_delete_unknown_removes_apks_without_metadata() {
    let (Some(apk), Some(aapt2), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    let path = repo.join("unknown.apk");
    std::fs::copy(&apk, &path).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "update",
            "--repo",
            repo.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--address",
            "https://example.org/fdroid/repo",
            "--delete-unknown",
            "--aapt2",
            &aapt2,
            "--apksigner",
            &apksigner,
        ])
        .output()
        .unwrap();
    // No packages remain, so index validation fails, but the unknown APK is gone.
    assert!(!output.status.success());
    assert!(!path.exists());
}

#[test]
fn update_icons_resizes_oversized_pngs() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let icons = repo.join("icons-160");
    std::fs::create_dir_all(&icons).unwrap();
    let image = image::RgbaImage::from_pixel(100, 100, image::Rgba([1, 2, 3, 255]));
    image.save(icons.join("app.png")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["update", "--icons", "--repo", repo.to_str().unwrap()])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let resized = image::open(icons.join("app.png")).unwrap();
    assert_eq!((resized.width(), resized.height()), (48, 48));
    assert!(!repo.join("index-v2.json").exists());
}

#[test]
fn update_create_key_writes_native_key_pair() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["update", "--create-key", "--repo", repo.to_str().unwrap()])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.path().join("keystore.pem").is_file());
    assert!(dir.path().join("keystore.cert.pem").is_file());
    assert!(String::from_utf8_lossy(&output.stdout).contains("fingerprint="));
}

#[test]
fn update_create_key_config_can_sign_index_natively() {
    let (Some(apk), Some(aapt2), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::copy(&apk, repo.join("io.alexis900.neolists_33.apk")).unwrap();
    std::fs::write(
        metadata.join("io.alexis900.neolists.yml"),
        "Name: NeoLists\nSummary: Lists\nDescription: Lists app\nLicense: MIT\nCategories:\n  - Productivity\n",
    )
    .unwrap();
    let base = [
        "update",
        "--repo",
        repo.to_str().unwrap(),
        "--metadata",
        metadata.to_str().unwrap(),
        "--address",
        "https://example.org/fdroid/repo",
        "--create-key",
        "--aapt2",
        &aapt2,
        "--apksigner",
        &apksigner,
    ];
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(base)
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let config: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(dir.path().join("config.yml")).unwrap())
            .unwrap();
    assert!(
        config["repo_key"]
            .as_str()
            .unwrap()
            .ends_with("keystore.pem")
    );
    assert!(
        config["repo_cert"]
            .as_str()
            .unwrap()
            .ends_with("keystore.cert.pem")
    );

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["signindex", "--repo", repo.to_str().unwrap()])
        .current_dir(dir.path())
        .env_remove("FDROIDSERVER_REPO_KEY")
        .env_remove("FDROIDSERVER_REPO_CERT")
        .env_remove("FDROIDSERVER_REPO_KEYSTORE")
        .env_remove("FDROIDSERVER_REPO_STOREPASS")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(repo.join("entry.jar").is_file());
    assert!(repo.join("fingerprint.txt").is_file());
}
