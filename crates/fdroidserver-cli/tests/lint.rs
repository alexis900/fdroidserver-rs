use std::process::Command;

fn run(metadata: &std::path::Path, repo: &std::path::Path, strict: bool) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command.args([
        "lint",
        "--metadata",
        metadata.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
    ]);
    if strict {
        command.arg("--strict");
    }
    command
        .current_dir(metadata.parent().unwrap())
        .output()
        .unwrap()
}

#[test]
fn lint_accepts_valid_metadata_and_rejects_missing_fields() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = dir.path().join("metadata");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(dir.path().join("config")).unwrap();
    std::fs::write(
        dir.path().join("config/categories.yml"),
        "Productivity:\n  name: Productivity\n",
    )
    .unwrap();
    std::fs::write(
        metadata.join("io.example.good.yml"),
        "Name: Good\nSummary: Good app\nDescription: Good description\nLicense: MIT\nSourceCode: https://example.org\nCategories:\n  - Productivity\n",
    )
    .unwrap();
    let output = run(&metadata, &repo, false);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());

    std::fs::write(
        metadata.join("io.example.bad.yml"),
        "Name: Bad\nSummary: Bad app\nDescription: Bad description\nCategories:\n  - Productivity\n",
    )
    .unwrap();
    let output = run(&metadata, &repo, false);
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Unexpected license tag \"Unknown\"!"),
        "{stdout}"
    );

    std::fs::remove_file(metadata.join("io.example.bad.yml")).unwrap();
    std::fs::write(
        metadata.join("io.example.warn.yml"),
        "Name: Warn\nSummary: Warn app\nDescription: Warn description\nLicense: MIT\nCategories:\n  - Productivity\n",
    )
    .unwrap();
    let output = run(&metadata, &repo, false);
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    let output = run(&metadata, &repo, true);
    assert!(output.status.success());
}

#[test]
fn lint_reports_formatting_and_filters_appids() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = dir.path().join("metadata");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(dir.path().join("config")).unwrap();
    std::fs::write(
        dir.path().join("config/categories.yml"),
        "Productivity:\n  name: Productivity\n",
    )
    .unwrap();
    std::fs::write(
        metadata.join("io.example.format.yml"),
        "Summary: Format app\nName: Format\nDescription: Format description\nLicense: MIT\nCategories:\n  - Productivity\nSourceCode: https://example.org\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "lint",
            "--metadata",
            metadata.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--format",
            "io.example.format",
        ])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("formatting differs from rewritemeta"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "lint",
            "--metadata",
            metadata.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "io.example.missing",
        ])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
}
