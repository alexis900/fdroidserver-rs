use std::path::Path;
use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn cert_fingerprint(cert: &str) -> String {
    let output = Command::new("openssl")
        .args(["x509", "-in", cert, "-noout", "-fingerprint", "-sha256"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .split('=')
        .next_back()
        .unwrap()
        .trim()
        .replace(':', "")
        .to_ascii_lowercase()
}

fn verify(apksigner: &str, apk: &Path, expected: &str) {
    let output = Command::new(apksigner)
        .args(["verify", "--print-certs"])
        .arg(apk)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let certs = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    assert!(certs.contains(expected), "unexpected signer: {certs}");
}

#[test]
fn publish_signs_apk_with_rsa_soft_hsm() {
    let (Some(apk), Some(module), Some(token), Some(pin), Some(key), Some(cert), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_HSM_MODULE"),
        env("FDROIDSERVER_HSM_TOKEN"),
        env("FDROIDSERVER_HSM_PIN"),
        env("FDROIDSERVER_HSM_KEY"),
        env("FDROIDSERVER_HSM_CERT"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: HSM, APK or apksigner environment is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let unsigned = dir.path().join("unsigned");
    let repo = dir.path().join("repo");
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&unsigned).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    let info = fdroidserver_apk::manifest::parse_apk(Path::new(&apk)).unwrap();
    let apk_name = format!("io.alexis900.neolists_{}.apk", info.version_code);
    std::fs::copy(&apk, unsigned.join(&apk_name)).unwrap();
    std::fs::write(
        metadata.join("io.alexis900.neolists.yml"),
        format!(
            "Name: NeoLists\nSummary: Lists\nDescription: Lists app\nLicense: MIT\nCategories:\n  - Productivity\nCurrentVersionCode: {}\nBuilds:\n  - versionName: \"0.13.0\"\n    versionCode: {}\n    build: echo noop\n",
            info.version_code, info.version_code
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .arg("publish")
        .args(["--unsigned", unsigned.to_str().unwrap()])
        .args(["--repo", repo.to_str().unwrap()])
        .args(["--metadata", metadata.to_str().unwrap()])
        .args([
            "--hsm-module",
            &module,
            "--hsm-token",
            &token,
            "--hsm-pin",
            &pin,
        ])
        .args(["--hsm-key", &key, "--hsm-cert", &cert])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let published = repo.join(&apk_name);
    assert!(
        published.is_file(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    verify(&apksigner, &published, &cert_fingerprint(&cert));
}

#[test]
fn nightly_signs_apk_with_ecdsa_soft_hsm() {
    let (Some(apk), Some(module), Some(token), Some(pin), Some(key), Some(cert), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_HSM_MODULE"),
        env("FDROIDSERVER_HSM_TOKEN"),
        env("FDROIDSERVER_HSM_PIN"),
        env("FDROIDSERVER_HSM_EC_KEY"),
        env("FDROIDSERVER_HSM_EC_CERT"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: HSM, APK or apksigner environment is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let version_code = 2026120901i64;
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .arg("nightly")
        .args(["--apk", &apk])
        .args(["--metadata", dir.path().join("metadata").to_str().unwrap()])
        .args(["--repo", dir.path().join("repo").to_str().unwrap()])
        .args(["--version-code", &version_code.to_string()])
        .args([
            "--hsm-module",
            &module,
            "--hsm-token",
            &token,
            "--hsm-pin",
            &pin,
        ])
        .args(["--hsm-key", &key, "--hsm-cert", &cert])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let published = dir
        .path()
        .join(format!("repo/io.alexis900.neolists_{version_code}.apk"));
    assert!(published.is_file());
    verify(&apksigner, &published, &cert_fingerprint(&cert));
    let value: serde_yaml::Value = serde_yaml::from_str(
        &std::fs::read_to_string(dir.path().join("metadata/io.alexis900.neolists.yml")).unwrap(),
    )
    .unwrap();
    assert_eq!(value["CurrentVersionCode"].as_i64(), Some(version_code));
}
