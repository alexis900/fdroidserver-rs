use std::path::{Path, PathBuf};
use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn setup(dir: &Path, apk: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let unsigned = dir.join("unsigned");
    let repo = dir.join("repo");
    let metadata = dir.join("metadata");
    std::fs::create_dir_all(&unsigned).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::copy(apk, unsigned.join("io.alexis900.neolists_33.apk")).unwrap();
    std::fs::write(
        metadata.join("io.alexis900.neolists.yml"),
        "Name: NeoLists\nSummary: Lists\nDescription: Lists app\nLicense: MIT\nCategories:\n  - Productivity\nBuilds:\n  - versionName: \"0.13.0\"\n    versionCode: 33\n    build: echo noop\n    output: app-release.apk\n",
    )
    .unwrap();
    (unsigned, repo, metadata, dir.join("test.p12"))
}

fn keystore(keytool: &str, path: &Path) {
    assert!(
        Command::new(keytool)
            .args([
                "-genkeypair",
                "-keystore",
                path.to_str().unwrap(),
                "-storetype",
                "PKCS12",
                "-storepass",
                "testpass",
                "-keypass",
                "testpass",
                "-alias",
                "pubtest",
                "-dname",
                "CN=Publish Test",
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "3650",
            ])
            .status()
            .unwrap()
            .success()
    );
}

fn sha256_from_keytool(keytool: &str, path: &Path) -> String {
    let output = Command::new(keytool)
        .env("LC_ALL", "C")
        .args([
            "-list",
            "-v",
            "-keystore",
            path.to_str().unwrap(),
            "-storepass",
            "testpass",
            "-alias",
            "pubtest",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text
        .lines()
        .find(|line| line.contains("SHA256:"))
        .expect("SHA256 in keytool output");
    line.split("SHA256:")
        .nth(1)
        .unwrap()
        .trim()
        .replace(':', "")
        .to_ascii_lowercase()
}

#[test]
fn publish_signs_unsigned_apks_with_the_repository_key() {
    let (Some(apk), Some(apksigner), Some(keytool)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_APKSIGNER"),
        env("FDROIDSERVER_KEYTOOL"),
    ) else {
        eprintln!("skipping: APK, apksigner or keytool env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (unsigned, repo, metadata, keystore_path) = setup(dir.path(), &apk);
    keystore(&keytool, &keystore_path);
    let expected = sha256_from_keytool(&keytool, &keystore_path);

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "publish",
            "--unsigned",
            unsigned.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--keystore",
            keystore_path.to_str().unwrap(),
            "--storepass",
            "testpass",
            "--key-alias",
            "pubtest",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("published io.alexis900.neolists 0.13.0 (33)"),
        "{stdout}"
    );
    let published = repo.join("io.alexis900.neolists_33.apk");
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
    let certs = String::from_utf8_lossy(&verify.stdout).to_ascii_lowercase();
    assert!(
        certs.contains(&expected),
        "apksigner did not report the publish key {expected}: {certs}"
    );

    // The same unsigned file cannot be published twice.
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "publish",
            "--unsigned",
            unsigned.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--keystore",
            keystore_path.to_str().unwrap(),
            "--storepass",
            "testpass",
            "--error-on-failed",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("already exists"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // A versionCode filter that matches nothing is a successful no-op.
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "publish",
            "io.alexis900.neolists:34",
            "--unsigned",
            unsigned.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--keystore",
            keystore_path.to_str().unwrap(),
            "--storepass",
            "testpass",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[test]
fn publish_rejects_apks_without_metadata() {
    let (Some(apk), Some(keytool)) = (env("FDROIDSERVER_TEST_APK"), env("FDROIDSERVER_KEYTOOL"))
    else {
        eprintln!("skipping: APK or keytool env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let unsigned = dir.path().join("unsigned");
    let repo = dir.path().join("repo");
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&unsigned).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::copy(&apk, unsigned.join("io.example.unknown_1.apk")).unwrap();
    let keystore_path = dir.path().join("test.p12");
    keystore(&keytool, &keystore_path);

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "publish",
            "--unsigned",
            unsigned.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--keystore",
            keystore_path.to_str().unwrap(),
            "--storepass",
            "testpass",
            "--error-on-failed",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("is missing"), "{stderr}");
    assert!(!repo.join("io.example.unknown_1.apk").exists());
}
