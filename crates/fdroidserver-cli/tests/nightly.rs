use std::path::Path;
use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn nightly(
    dir: &Path,
    apk: &str,
    keystore: &str,
    storepass: &str,
    alias: &str,
    version_code: i64,
    extra: &[&str],
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .arg("nightly")
        .args(["--apk", apk])
        .args(["--metadata", dir.join("metadata").to_str().unwrap()])
        .args(["--repo", dir.join("repo").to_str().unwrap()])
        .args(["--keystore", keystore, "--storepass", storepass])
        .args(["--key-alias", alias])
        .args(["--version-code", &version_code.to_string()])
        .args(["--name", "NeoLists Nightly"])
        .args(extra)
        .output()
        .unwrap()
}

fn metadata_value(dir: &Path) -> serde_yaml::Value {
    serde_yaml::from_str(
        &std::fs::read_to_string(dir.join("metadata/io.alexis900.neolists.yml")).unwrap(),
    )
    .unwrap()
}

#[test]
fn nightly_publishes_signed_apks_and_metadata() {
    let (Some(apk), Some(keystore), Some(storepass), Some(alias), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK, keystore or apksigner env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let first = 2026120901;
    let output = nightly(
        dir.path(),
        &apk,
        &keystore,
        &storepass,
        &alias,
        first,
        &["--version-name", "0.13.0-nightly", "--license", "MIT"],
    );
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("nightly io.alexis900.neolists 0.13.0-nightly (2026120901)"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let value = metadata_value(dir.path());
    assert_eq!(value["Name"], "NeoLists Nightly");
    assert_eq!(value["License"], "MIT");
    assert_eq!(value["CurrentVersion"], "0.13.0-nightly");
    assert_eq!(value["CurrentVersionCode"].as_i64(), Some(first));
    assert_eq!(value["UpdateCheckMode"], "None");
    assert_eq!(value["AutoUpdateMode"], "None");
    assert!(
        value["Categories"]
            .as_sequence()
            .unwrap()
            .iter()
            .any(|category| category == "nightly")
    );

    let published = dir
        .path()
        .join(format!("repo/io.alexis900.neolists_{first}.apk"));
    assert!(published.is_file());
    let verify = Command::new(&apksigner)
        .args(["verify", "--print-certs"])
        .arg(&published)
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}{}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );

    let second = first + 1;
    let output = nightly(dir.path(), &apk, &keystore, &storepass, &alias, second, &[]);
    assert!(output.status.success());
    assert_eq!(
        metadata_value(dir.path())["CurrentVersionCode"].as_i64(),
        Some(second)
    );
    assert!(
        dir.path()
            .join(format!("repo/io.alexis900.neolists_{second}.apk"))
            .is_file()
    );
    assert!(published.is_file(), "previous nightly APK must remain");

    let output = nightly(dir.path(), &apk, &keystore, &storepass, &alias, first, &[]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("must be greater than"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let dry = first + 2;
    let output = nightly(
        dir.path(),
        &apk,
        &keystore,
        &storepass,
        &alias,
        dry,
        &["--dry-run"],
    );
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("nightly dry-run"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        !dir.path()
            .join(format!("repo/io.alexis900.neolists_{dry}.apk"))
            .exists()
    );
    assert_eq!(
        metadata_value(dir.path())["CurrentVersionCode"].as_i64(),
        Some(second)
    );
}

#[test]
fn nightly_ci_derives_source_and_issue_links() {
    let (Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: APK or keystore env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .arg("nightly")
        .args(["--apk", &apk])
        .args(["--metadata", dir.path().join("metadata").to_str().unwrap()])
        .args(["--repo", dir.path().join("repo").to_str().unwrap()])
        .args(["--version-code", "2026120901"])
        .arg("--ci")
        .args(["--keystore", &keystore, "--storepass", &storepass])
        .args(["--key-alias", &alias])
        .env("GITHUB_REPOSITORY", "alexis900/example")
        .env("GITHUB_SERVER_URL", "https://github.com")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_yaml::Value = serde_yaml::from_str(
        &std::fs::read_to_string(dir.path().join("metadata/io.alexis900.neolists.yml")).unwrap(),
    )
    .unwrap();
    assert_eq!(value["SourceCode"], "https://github.com/alexis900/example");
    assert_eq!(
        value["IssueTracker"],
        "https://github.com/alexis900/example/issues"
    );
    assert!(
        value["Summary"]
            .as_str()
            .unwrap()
            .contains("https://github.com/alexis900/example")
    );
}

#[test]
fn nightly_archives_old_apks_and_honours_no_deploy() {
    let (Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: APK or keystore env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let destination = dir.path().join("deployed");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&destination).unwrap();
    for code in 1..=3 {
        std::fs::copy(&apk, repo.join(format!("io.alexis900.neolists_{code}.apk"))).unwrap();
    }
    std::fs::write(
        dir.path().join("config.yml"),
        format!("deploy_destinations:\n  - {}\n", destination.display()),
    )
    .unwrap();

    let run = |version: i64, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
            .arg("nightly")
            .args(["--apk", &apk])
            .args(["--metadata", dir.path().join("metadata").to_str().unwrap()])
            .args(["--repo", repo.to_str().unwrap()])
            .args(["--version-code", &version.to_string()])
            .args(["--keystore", &keystore, "--storepass", &storepass])
            .args(["--key-alias", &alias])
            .args(extra)
            .current_dir(dir.path())
            .output()
            .unwrap()
    };

    let output = run(4, &["--archive-older", "2", "--no-deploy"]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(repo.join("io.alexis900.neolists_3.apk").is_file());
    assert!(repo.join("io.alexis900.neolists_4.apk").is_file());
    assert!(!repo.join("io.alexis900.neolists_1.apk").exists());
    assert!(!repo.join("io.alexis900.neolists_2.apk").exists());
    assert!(
        dir.path()
            .join("archive/io.alexis900.neolists_1.apk")
            .is_file()
    );
    assert!(!destination.join("io.alexis900.neolists_4.apk").exists());

    let output = run(5, &[]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(destination.join("io.alexis900.neolists_5.apk").is_file());
}
