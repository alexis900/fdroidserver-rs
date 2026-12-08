use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[test]
fn deploy_copies_repository_and_requires_a_valid_snapshot() {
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
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "update",
            "--repo",
            repo.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--address",
            "https://example.org/fdroid/repo",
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
    let status = Command::new("zip")
        .args([
            "-q",
            "-0",
            "-j",
            repo.join("entry.jar").to_str().unwrap(),
            repo.join("entry.json").to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let destination = dir.path().join("www");
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "deploy",
            "--repo",
            repo.to_str().unwrap(),
            "--destination",
            destination.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(destination.join("index-v2.json").is_file());
    assert!(destination.join("index-v1.json").is_file());
    assert!(destination.join("entry.jar").is_file());
    assert!(destination.join("io.alexis900.neolists_33.apk").is_file());

    let dry = dir.path().join("dry");
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "deploy",
            "--repo",
            repo.to_str().unwrap(),
            "--destination",
            dry.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dry.join("index-v2.json").exists());

    std::fs::remove_file(repo.join("entry.jar")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "deploy",
            "--repo",
            repo.to_str().unwrap(),
            "--destination",
            destination.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("entry.jar"));
}
