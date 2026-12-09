use std::process::Command;

fn root(dir: &std::path::Path, source: &str) {
    let src = dir.join("crates/demo/src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("lib.rs"), source).unwrap();
}

fn check(dir: &std::path::Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_purity-check"))
        .args(["--root", dir.to_str().unwrap()])
        .output()
        .unwrap()
}

#[test]
fn accepts_external_runtime_tools_and_allows_java_with_allowlist() {
    let dir = tempfile::tempdir().unwrap();
    root(
        dir.path(),
        r#"
fn run() {
    std::process::Command::new("git");
    std::process::Command::new(&args.rsync);
}
"#,
    );
    let output = check(dir.path());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("purity check OK"));

    std::fs::write(
        dir.path().join("purity-allowlist.txt"),
        "crates/demo/src/lib.rs|Command::new(\"aapt2\")|legacy tool\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("crates/demo/src/lib.rs"),
        "fn run() { std::process::Command::new(\"aapt2\"); }\n",
    )
    .unwrap();
    let output = check(dir.path());
    assert!(output.status.success());
}

#[test]
fn rejects_java_android_sdk_and_python() {
    let dir = tempfile::tempdir().unwrap();
    root(
        dir.path(),
        r#"fn run() { std::process::Command::new("aapt2"); std::process::Command::new("keytool"); }"#,
    );
    let output = check(dir.path());
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("aapt2") && stderr.contains("keytool"),
        "{stderr}"
    );

    std::fs::write(dir.path().join("tool.py"), "print('no')\n").unwrap();
    let output = check(dir.path());
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Python files are not allowed"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
