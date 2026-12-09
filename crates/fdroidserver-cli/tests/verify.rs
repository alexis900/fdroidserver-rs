use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn prepare(dir: &std::path::Path, apk: &str, aapt2: &str, apksigner: &str) -> std::path::PathBuf {
    let repo = dir.join("repo");
    let metadata = dir.join("metadata");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::copy(apk, repo.join("io.alexis900.neolists_33.apk")).unwrap();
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
            aapt2,
            "--apksigner",
            apksigner,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        Command::new("zip")
            .args([
                "-q",
                "-0",
                "-j",
                repo.join("entry.jar").to_str().unwrap(),
                repo.join("entry.json").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    repo
}

#[test]
fn verify_checks_files_hashes_and_entry_jar() {
    let (Some(apk), Some(aapt2), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = prepare(dir.path(), &apk, &aapt2, &apksigner);

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["verify", "--repo", repo.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("verify OK: 1 packages, 1 versions"),
        "{stdout}"
    );

    let apk_path = repo.join("io.alexis900.neolists_33.apk");
    let mut bytes = std::fs::read(&apk_path).unwrap();
    let index = bytes.len() / 2;
    bytes[index] ^= 0xff;
    std::fs::write(&apk_path, bytes).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["verify", "--repo", repo.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("hash mismatch"));

    std::fs::copy(&apk, &apk_path).unwrap();
    std::fs::remove_file(repo.join("entry.jar")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["verify", "--repo", repo.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("entry.jar"));
}

#[test]
fn verify_outputs_json() {
    let (Some(apk), Some(aapt2), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = prepare(dir.path(), &apk, &aapt2, &apksigner);
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["verify", "--repo", repo.to_str().unwrap(), "--output-json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["packages"], 1);
}
