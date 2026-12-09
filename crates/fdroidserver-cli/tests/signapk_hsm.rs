use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn sign(
    input: &str,
    output: &std::path::Path,
    module: &str,
    token: &str,
    pin: &str,
    key: &str,
    cert: &str,
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .arg("signapk")
        .args(["--input", input, "--output", output.to_str().unwrap()])
        .args([
            "--hsm-module",
            module,
            "--hsm-token",
            token,
            "--hsm-pin",
            pin,
        ])
        .args(["--hsm-key", key, "--hsm-cert", cert])
        .output()
        .unwrap()
}

fn oracle(apksigner: &str, apk: &std::path::Path) -> String {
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
    String::from_utf8_lossy(&output.stdout).to_ascii_lowercase()
}

#[test]
fn signapk_uses_rsa_and_ecdsa_soft_hsm() {
    let (
        Some(apk),
        Some(module),
        Some(token),
        Some(pin),
        Some(rsa_key),
        Some(rsa_cert),
        Some(ec_key),
        Some(ec_cert),
        Some(apksigner),
    ) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_HSM_MODULE"),
        env("FDROIDSERVER_HSM_TOKEN"),
        env("FDROIDSERVER_HSM_PIN"),
        env("FDROIDSERVER_HSM_KEY"),
        env("FDROIDSERVER_HSM_CERT"),
        env("FDROIDSERVER_HSM_EC_KEY"),
        env("FDROIDSERVER_HSM_EC_CERT"),
        env("FDROIDSERVER_APKSIGNER"),
    )
    else {
        eprintln!("skipping: HSM, APK or apksigner environment is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();

    let ecdsa = dir.path().join("ecdsa.apk");
    let output = sign(&apk, &ecdsa, &module, &token, &pin, &ec_key, &ec_cert);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("ECDSA P-256"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let ec_certs = oracle(&apksigner, &ecdsa);
    assert!(ec_certs.contains("sha-256"), "{ec_certs}");

    let rsa = dir.path().join("rsa.apk");
    let output = sign(&apk, &rsa, &module, &token, &pin, &rsa_key, &rsa_cert);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("(RSA)"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let rsa_certs = oracle(&apksigner, &rsa);
    assert_ne!(ec_certs, rsa_certs, "RSA and ECDSA signers must differ");
}
