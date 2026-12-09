use std::process::Command;

fn write_metadata(dir: &std::path::Path, name: &str, body: &str) {
    std::fs::write(dir.join(name), body).unwrap();
}

#[test]
fn readmeta_is_silent_and_supports_json() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&metadata).unwrap();
    write_metadata(
        &metadata,
        "io.example.alpha.yml",
        "Name: Alpha\nSummary: First app\nDescription: The alpha app.\nLicense: MIT\nCategories:\n  - Development\nSourceCode: https://example.org/alpha\nBuilds:\n  - versionName: \"1.0\"\n    versionCode: 10\n    build: echo build\n",
    );
    write_metadata(
        &metadata,
        "io.example.beta.yml",
        "Name: Beta\nSummary: Second app\nDescription: The beta app.\nLicense: GPL-3.0-or-later\nCategories:\n  - Games\nRepo: https://example.org/beta.git\nBuilds:\n  - versionName: \"2.0\"\n    versionCode: 20\n    build: echo build\n  - versionName: \"2.1\"\n    versionCode: 21\n    build: echo build\n",
    );

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["readmeta", "--metadata", metadata.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // fdroidserver's readmeta is silent when metadata is valid.
    assert!(output.stdout.is_empty());

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "readmeta",
            "--metadata",
            metadata.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["io.example.alpha"]["name"], "Alpha");
    assert_eq!(json["io.example.alpha"]["builds"][0], 10);
    assert_eq!(json["io.example.alpha"]["categories"][0], "Development");
    assert_eq!(json["io.example.beta"]["builds"][1], 21);
    assert_eq!(
        json["io.example.beta"]["repo"],
        "https://example.org/beta.git"
    );

    // Upstream readmeta takes no APPID positional argument.
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "readmeta",
            "io.example.beta",
            "--metadata",
            metadata.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn readmeta_rejects_invalid_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&metadata).unwrap();
    write_metadata(&metadata, "io.example.broken.yml", "Name: [unterminated\n");
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["readmeta", "--metadata", metadata.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());

    std::fs::write(
        metadata.join("io.example.broken.yml"),
        "Summary: only summary\nLicense: MIT\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["readmeta", "--metadata", metadata.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("missing Name"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
