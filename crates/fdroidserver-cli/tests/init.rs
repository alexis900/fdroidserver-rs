use std::path::Path;
use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn init(dir: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .arg("init")
        .args(extra)
        .current_dir(dir)
        .output()
        .unwrap()
}

fn fingerprint(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("signer sha256: "))
        .expect("fingerprint in init output")
        .trim()
        .to_owned()
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn init_creates_repository_layout_and_signing_identity() {
    let dir = tempfile::tempdir().unwrap();
    let output = init(
        dir.path(),
        &["--distinguished-name", "CN=Demo Repo, OU=F-Droid"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("initialized repository"), "{stdout}");
    let expected = fingerprint(&stdout);

    assert!(dir.path().join("config.yml").is_file());
    assert!(dir.path().join("repo").is_dir());
    assert!(dir.path().join("metadata").is_dir());
    assert!(dir.path().join("keystore.pem").is_file());
    assert!(dir.path().join("keystore.cert.pem").is_file());
    assert!(dir.path().join(".gitignore").is_file());
    #[cfg(unix)]
    {
        assert_eq!(mode(&dir.path().join("keystore.pem")), 0o600);
        assert_eq!(mode(&dir.path().join("config.yml")), 0o600);
    }

    let config: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(dir.path().join("config.yml")).unwrap())
            .unwrap();
    assert_eq!(config["repo_url"], "https://localhost/fdroid/repo");
    assert_eq!(config["repo_name"], "F-Droid repository");

    let subject = Command::new("openssl")
        .args([
            "x509",
            "-in",
            "keystore.cert.pem",
            "-noout",
            "-subject",
            "-fingerprint",
            "-sha256",
        ])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(subject.status.success());
    let text = String::from_utf8_lossy(&subject.stdout);
    assert!(text.contains("CN=Demo Repo"), "{text}");
    assert!(text.contains("OU=F-Droid"), "{text}");
    let openssl_fingerprint = text
        .lines()
        .find_map(|line| line.split("Fingerprint=").nth(1))
        .expect("openssl fingerprint")
        .trim()
        .replace(':', "")
        .to_ascii_lowercase();
    assert_eq!(openssl_fingerprint, expected);

    let config_before = std::fs::read(dir.path().join("config.yml")).unwrap();
    let key_before = std::fs::read(dir.path().join("keystore.pem")).unwrap();
    let refused = init(dir.path(), &[]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("already exists"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(
        std::fs::read(dir.path().join("config.yml")).unwrap(),
        config_before
    );
    assert_eq!(
        std::fs::read(dir.path().join("keystore.pem")).unwrap(),
        key_before
    );
}

#[test]
fn init_rejects_unknown_distinguished_name_fields() {
    let dir = tempfile::tempdir().unwrap();
    let output = init(dir.path(), &["--distinguished-name", "XX=bad"]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unsupported distinguished name field"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.path().join("config.yml").exists());
}

#[test]
fn init_signing_identity_is_usable_by_signapk() {
    let (Some(apk), Some(apksigner)) =
        (env("FDROIDSERVER_TEST_APK"), env("FDROIDSERVER_APKSIGNER"))
    else {
        eprintln!("skipping: APK or apksigner env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let output = init(
        dir.path(),
        &["--distinguished-name", "CN=Init Signing, OU=F-Droid"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = fingerprint(&String::from_utf8_lossy(&output.stdout));

    let signed = dir.path().join("signed.apk");
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "signapk",
            "--input",
            &apk,
            "--output",
            signed.to_str().unwrap(),
        ])
        .args(["--key", "keystore.pem", "--cert", "keystore.cert.pem"])
        .args(["--key-alias", "init-test"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let verify = Command::new(&apksigner)
        .args(["verify", "--print-certs"])
        .arg(&signed)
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
        "apksigner did not report the init key {expected}: {certs}"
    );
}
