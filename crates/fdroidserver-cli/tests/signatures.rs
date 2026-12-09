use std::path::Path;
use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn der_fingerprint(path: &Path) -> String {
    let output = Command::new("openssl")
        .args([
            "x509",
            "-inform",
            "DER",
            "-noout",
            "-fingerprint",
            "-sha256",
            "-in",
        ])
        .arg(path)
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

fn oracle_sha256(apksigner: &str, apk: &Path) -> Option<String> {
    let output = Command::new(apksigner)
        .args(["verify", "--print-certs"])
        .arg(apk)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    text.lines()
        .find(|line| line.contains("certificate sha-256 digest:"))
        .and_then(|line| line.split(':').next_back())
        .map(|digest| digest.trim().replace(':', ""))
}

#[test]
fn signatures_reports_native_signer_and_schemes() {
    let (Some(apk), Some(apksigner)) =
        (env("FDROIDSERVER_TEST_APK"), env("FDROIDSERVER_APKSIGNER"))
    else {
        eprintln!("skipping: APK or apksigner env is not set");
        return;
    };
    let expected = oracle_sha256(&apksigner, Path::new(&apk)).expect("oracle signature");

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["signatures", &apk])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("io.alexis900.neolists 0.13.0 (33)"),
        "{stdout}"
    );
    assert!(stdout.contains(&expected), "{stdout}");
    assert!(stdout.contains("v2"), "{stdout}");

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["signatures", &apk, "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json[0]["package"], "io.alexis900.neolists");
    assert_eq!(json[0]["versionCode"], 33);
    assert_eq!(json[0]["signerSha256"], expected);
    assert!(
        json[0]["schemes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|scheme| scheme == "v2")
    );

    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["signatures", &apk, "--write", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let written = dir.path().join("io.alexis900.neolists_33.json");
    assert!(written.is_file());
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&written).unwrap()).unwrap();
    assert_eq!(json["signerSha256"], expected);

    let certificates = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["signatures", &apk, "--certificates"])
        .arg(certificates.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let der = certificates
        .path()
        .join("io.alexis900.neolists_33/signer-certificate.der");
    assert!(der.is_file(), "signer-certificate.der was not written");
    assert_eq!(der_fingerprint(&der), expected);
    assert!(
        std::fs::metadata(&der).unwrap().len() > 512,
        "certificate DER is too small"
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("signer-certificate.der"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn signatures_scans_repo_and_rejects_unsigned_apks() {
    let Some(apk) = env("FDROIDSERVER_TEST_APK") else {
        eprintln!("skipping: APK env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let manifest_dir = dir.path().join("manifest");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&manifest_dir).unwrap();
    std::fs::copy(&apk, repo.join("io.alexis900.neolists_33.apk")).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["signatures", "--repo", repo.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("io.alexis900.neolists"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );

    let manifest = manifest_dir.join("AndroidManifest.xml");
    let extracted = Command::new("unzip")
        .args(["-p"])
        .arg(&apk)
        .arg("AndroidManifest.xml")
        .output()
        .unwrap();
    assert!(extracted.status.success());
    std::fs::write(&manifest, &extracted.stdout).unwrap();
    let unsigned = dir.path().join("unsigned.apk");
    let status = Command::new("zip")
        .args(["-q", "-0", "-j"])
        .arg(&unsigned)
        .arg(&manifest)
        .status()
        .unwrap();
    assert!(status.success());

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["signatures", unsigned.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("without a verifiable signature"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
