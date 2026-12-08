use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[test]
fn search_finds_packages_by_name_summary_and_package() {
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
        "Name: NeoLists\nSummary: Shared offline lists\nDescription: Lists app\nLicense: MIT\nSourceCode: https://example.org\nCategories:\n  - Productivity\n",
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

    for query in ["NeoLists", "offline", "io.alexis900", "Productivity"] {
        let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
            .args(["search", query, "--repo", repo.to_str().unwrap(), "--json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let results: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(results.as_array().unwrap().len(), 1, "query {query}");
        assert_eq!(results[0]["package"], "io.alexis900.neolists");
        assert_eq!(results[0]["version_code"], 33);
    }

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "search",
            "doesnotexist",
            "--repo",
            repo.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        0
    );
}
