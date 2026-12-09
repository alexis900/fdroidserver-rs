use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const UNSORTED: &str = r#"Summary: Test app
Name: Test
License: MIT
Description: |
  First line.
  Second line.
Builds:
  - build: echo hi
    versionCode: 7
    versionName: "1.0"
    output: app.apk
Categories:
  - Games
  - Development
ZzzUnknown: keep-me
SourceCode: https://example.org/src
AutoUpdateMode: None
UpdateCheckMode: None
"#;

fn rewrite(metadata: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["rewritemeta", "--metadata", metadata.to_str().unwrap()])
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn rewritemeta_is_deterministic_and_preserves_data() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&metadata).unwrap();
    let path = metadata.join("io.example.app.yml");
    std::fs::write(&path, UNSORTED).unwrap();
    let value: serde_yaml::Value = serde_yaml::from_str(UNSORTED).unwrap();

    let output = rewrite(&metadata, &["--list"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("io.example.app.yml"), "{stdout}");
    assert!(stdout.contains("1 file(s) would be rewritten"), "{stdout}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), UNSORTED);

    let output = rewrite(&metadata, &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("rewrote 1 file(s)"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let rewritten = std::fs::read_to_string(&path).unwrap();
    assert_ne!(rewritten, UNSORTED);
    assert_eq!(
        serde_yaml::from_str::<serde_yaml::Value>(&rewritten).unwrap(),
        value
    );

    let order = [
        "Categories",
        "License",
        "SourceCode",
        "Name",
        "Summary",
        "Description",
        "Builds",
    ];
    let mut last = 0;
    for field in order {
        let position = rewritten.find(&format!("{field}:")).expect(field);
        assert!(position >= last, "{field} is out of order:\n{rewritten}");
        last = position;
    }
    let build_start = rewritten.find("Builds:").unwrap();
    let build = &rewritten[build_start..];
    assert!(
        build.find("versionName:").unwrap() < build.find("versionCode:").unwrap(),
        "{build}"
    );
    assert!(
        build.find("versionCode:").unwrap() < build.find("build:").unwrap(),
        "{build}"
    );
    assert!(rewritten.contains("ZzzUnknown: keep-me"), "{rewritten}");
    assert!(rewritten.contains("First line."), "{rewritten}");

    let output = rewrite(&metadata, &[]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("rewrote 0 file(s)"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), rewritten);
}

#[test]
fn rewritemeta_supports_filters_and_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::write(
        metadata.join("io.example.alpha.yml"),
        "Summary: A\nName: Alpha\nLicense: MIT\nDescription: A\n",
    )
    .unwrap();
    std::fs::write(
        metadata.join("io.example.beta.yml"),
        "Summary: B\nName: Beta\nLicense: MIT\nDescription: B\n",
    )
    .unwrap();

    let output = rewrite(&metadata, &["io.example.alpha"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("rewrote 1 file(s)"));
    assert!(
        std::fs::read_to_string(metadata.join("io.example.alpha.yml"))
            .unwrap()
            .starts_with("License:")
    );
    assert!(
        std::fs::read_to_string(metadata.join("io.example.beta.yml"))
            .unwrap()
            .starts_with("Summary:")
    );

    let output = rewrite(&metadata, &["io.example.missing"]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("metadata file not found"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["rewritemeta", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(UNSORTED.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let from_stdin = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        from_stdin.find("License:").unwrap() < from_stdin.find("Name:").unwrap(),
        "{from_stdin}"
    );
    assert_eq!(
        serde_yaml::from_str::<serde_yaml::Value>(&from_stdin).unwrap(),
        serde_yaml::from_str::<serde_yaml::Value>(UNSORTED).unwrap()
    );
}

#[test]
fn rewritemeta_refuses_data_loss() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&metadata).unwrap();
    let invalid = metadata.join("io.example.invalid.yml");
    std::fs::write(&invalid, "Name: [unterminated\n").unwrap();
    let output = rewrite(&metadata, &[]);
    assert!(!output.status.success());
    assert_eq!(
        std::fs::read_to_string(&invalid).unwrap(),
        "Name: [unterminated\n"
    );

    std::fs::remove_file(&invalid).unwrap();
    let non_string = metadata.join("io.example.keys.yml");
    let body = "Name: Keys\nLicense: MIT\n1: value\n";
    std::fs::write(&non_string, body).unwrap();
    let output = rewrite(&metadata, &[]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("non-string key"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(std::fs::read_to_string(&non_string).unwrap(), body);
}
