use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn gpg_available() -> bool {
    Command::new("gpg")
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn generate_key(home: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(home).unwrap();
    std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700)).unwrap();
    let status = Command::new("gpg")
        .args(["--batch", "--homedir"])
        .arg(home)
        .args(["--pinentry-mode", "loopback", "--passphrase", ""])
        .args([
            "--quick-gen-key",
            "F-Droid Test <test@example.org>",
            "rsa2048",
            "sign",
            "0",
        ])
        .status()
        .unwrap();
    assert!(status.success());
}

fn build_repo(dir: &Path, apk: &str, aapt2: &str, apksigner: &str) -> PathBuf {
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
    std::fs::write(repo.join("signer-index.json"), b"{\"io.example\":{}}\n").unwrap();
    repo
}

fn gpgsign(repo: &Path, home: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["gpgsign", "--repo", repo.to_str().unwrap()])
        .arg("--gpghome")
        .arg(home)
        .args(extra)
        .output()
        .unwrap()
}

fn verify(home: &Path, signature: &Path, file: &Path) {
    let output = Command::new("gpg")
        .env("LC_ALL", "C")
        .args(["--batch", "--homedir"])
        .arg(home)
        .arg("--verify")
        .arg(signature)
        .arg(file)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Good signature"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn gpgsign_signs_published_indexes_and_skips_existing() {
    if !gpg_available() {
        eprintln!("skipping: gpg is not installed");
        return;
    }
    let (Some(apk), Some(aapt2), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = build_repo(dir.path(), &apk, &aapt2, &apksigner);
    let home = dir.path().join("gnupg");
    generate_key(&home);

    let output = gpgsign(&repo, &home, &[]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("signed 4"), "{stdout}");
    assert!(stdout.contains("skipped 0"), "{stdout}");

    let signed = [
        "index-v2.json",
        "index-v1.json",
        "entry.json",
        "signer-index.json",
    ];
    for name in signed {
        let signature = repo.join(format!("{name}.asc"));
        assert!(signature.is_file(), "{name}.asc was not created");
        verify(&home, &signature, &repo.join(name));
    }
    assert!(!repo.join("entry.jar.asc").exists());
    assert!(!repo.join("io.alexis900.neolists_33.apk.asc").exists());

    let before: Vec<Vec<u8>> = signed
        .iter()
        .map(|name| std::fs::read(repo.join(format!("{name}.asc"))).unwrap())
        .collect();
    let output = gpgsign(&repo, &home, &[]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("signed 0"), "{stdout}");
    assert!(stdout.contains("skipped 4"), "{stdout}");
    let after: Vec<Vec<u8>> = signed
        .iter()
        .map(|name| std::fs::read(repo.join(format!("{name}.asc"))).unwrap())
        .collect();
    assert_eq!(before, after);

    // Existing signatures are stale after the index changes unless --force.
    std::fs::write(repo.join("index-v2.json"), b"{\"repo\":{}}\n").unwrap();
    let output = gpgsign(&repo, &home, &[]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("skipped 4"));
    let output = gpgsign(&repo, &home, &["--force"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    verify(
        &home,
        &repo.join("index-v2.json.asc"),
        &repo.join("index-v2.json"),
    );
}
