use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[test]
fn signindex_signs_entry_jar_and_writes_fingerprint() {
    let (
        Some(apk),
        Some(aapt2),
        Some(apksigner),
        Some(keystore),
        Some(storepass),
        Some(alias),
        Some(keytool),
    ) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
        env("FDROIDSERVER_KEYTOOL"),
    )
    else {
        eprintln!("skipping: APK, keystore or Android tool env is not set");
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
        "Name: NeoLists\nSummary: Lists\nDescription: Lists app\nLicense: MIT\nSourceCode: https://example.org\nCategories:\n  - Productivity\n",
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

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "signindex",
            "--repo",
            repo.to_str().unwrap(),
            "--keystore",
            &keystore,
            "--storepass",
            &storepass,
            "--key-alias",
            &alias,
            "--apksigner",
            &apksigner,
            "--keytool",
            &keytool,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("fingerprint="), "{stdout}");
    let fingerprint = stdout
        .split("fingerprint=")
        .nth(1)
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(fingerprint.len(), 64);
    assert_eq!(
        std::fs::read_to_string(repo.join("fingerprint.txt"))
            .unwrap()
            .trim(),
        fingerprint
    );
    assert!(repo.join("entry.jar").is_file());

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["verify", "--repo", repo.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "signindex",
            "--repo",
            repo.to_str().unwrap(),
            "--keystore",
            &keystore,
            "--storepass",
            "wrong-password",
            "--key-alias",
            &alias,
            "--apksigner",
            &apksigner,
            "--keytool",
            &keytool,
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
}
