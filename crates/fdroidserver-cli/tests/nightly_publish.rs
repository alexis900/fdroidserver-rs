use std::path::Path;
use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn run(command: &mut Command, what: &str) {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{what}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn nightly_forge_sequence_publishes_and_pushes() {
    let (Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: APK or keystore env is not set");
        return;
    };
    if !Command::new("git")
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
    {
        eprintln!("skipping: git is not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let metadata = dir.path().join("metadata");
    let stage = dir.path().join("stage");
    let remote = dir.path().join("nightly.git");
    std::fs::create_dir_all(&metadata).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--bare", "-q"])
            .arg(&remote)
            .status()
            .unwrap()
            .success()
    );

    let binary = env!("CARGO_BIN_EXE_fdroidserver");
    let mut nightly = Command::new(binary);
    nightly
        .arg("nightly")
        .args(["--apk", &apk])
        .args(["--metadata", metadata.to_str().unwrap()])
        .args(["--repo", repo.to_str().unwrap()])
        .args(["--version-code", "2026120901"])
        .arg("--ci")
        .args(["--keystore", &keystore, "--storepass", &storepass])
        .args(["--key-alias", &alias])
        .env("GITHUB_REPOSITORY", "alexis900/example")
        .env("GITHUB_SERVER_URL", "https://github.com");
    run(&mut nightly, "nightly");

    let mut update = Command::new(binary);
    update
        .arg("update")
        .args(["--repo", repo.to_str().unwrap()])
        .args(["--metadata", metadata.to_str().unwrap()])
        .args(["--address", "https://example.org/fdroid/repo"])
        .arg("--create-metadata");
    run(&mut update, "update");

    let mut signindex = Command::new(binary);
    signindex
        .arg("signindex")
        .args(["--repo", repo.to_str().unwrap()])
        .args(["--keystore", &keystore, "--storepass", &storepass])
        .args(["--key-alias", &alias]);
    run(&mut signindex, "signindex");

    let mut deploy = Command::new(binary);
    deploy
        .arg("deploy")
        .args(["--repo", repo.to_str().unwrap()])
        .args(["--destination", stage.to_str().unwrap()])
        .args(["--git-mirror", remote.to_str().unwrap()])
        .args([
            "--git-mirror-dir",
            dir.path().join("git-mirror").to_str().unwrap(),
        ]);
    run(&mut deploy, "deploy");

    assert!(stage.join("index-v2.json").is_file());
    assert!(stage.join("entry.jar").is_file());
    let tree = Command::new("git")
        .args([
            "--git-dir",
            remote.to_str().unwrap(),
            "ls-tree",
            "-r",
            "--name-only",
            "master",
        ])
        .output()
        .unwrap();
    assert!(tree.status.success());
    let tree = String::from_utf8_lossy(&tree.stdout);
    assert!(tree.contains("fdroid/repo/index-v2.json"), "{tree}");
    assert!(tree.contains("fdroid/repo/entry.jar"), "{tree}");
    assert!(tree.contains(".apk"), "{tree}");
}

#[test]
fn nightly_ci_without_forge_env_succeeds() {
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
        .args(["--version-code", "2026120902"])
        .arg("--ci")
        .args(["--keystore", &keystore, "--storepass", &storepass])
        .args(["--key-alias", &alias])
        .env_remove("GITHUB_REPOSITORY")
        .env_remove("CI_PROJECT_URL")
        .output()
        .unwrap();
    // Without a forge environment the metadata is still generated with the
    // package name; --ci does not fail the build.
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let _ = Path::new(&apk);
}
