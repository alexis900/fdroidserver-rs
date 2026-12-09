use std::path::{Path, PathBuf};
use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn bwrap_available() -> bool {
    if std::env::var_os("FDROIDSERVER_BWRAP").is_some() {
        return true;
    }
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|directory| directory.join("bwrap").is_file())
        })
        .unwrap_or(false)
}

fn javac_dir() -> Option<PathBuf> {
    env("FDROIDSERVER_TEST_JAVAC")
        .map(PathBuf::from)?
        .parent()
        .map(Path::to_path_buf)
}

#[test]
fn build_compiles_a_local_recipe_and_update_indexes_it() {
    if !bwrap_available() {
        eprintln!("skipping: bubblewrap is not available");
        return;
    }
    let Some(javac_dir) = javac_dir() else {
        eprintln!("skipping: FDROIDSERVER_TEST_JAVAC is not set");
        return;
    };
    let keytool = javac_dir.join("keytool");
    if !keytool.is_file() {
        eprintln!("skipping: keytool not found next to javac");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    let metadata = dir.path().join("metadata");
    let repo = dir.path().join("repo");
    let build = dir.path().join("build");
    let fake_home = dir.path().join("home");
    std::fs::create_dir_all(fake_home.join(".ssh")).unwrap();
    std::fs::write(fake_home.join(".ssh/id_test"), b"secret").unwrap();
    std::fs::create_dir_all(source.join("src/io/example/built")).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        source.join("AndroidManifest.xml"),
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="io.example.built" android:versionCode="1" android:versionName="1.0">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
    <application android:label="Built" />
</manifest>
"#,
    )
    .unwrap();
    std::fs::write(
        source.join("src/io/example/built/Main.java"),
        "package io.example.built;\npublic final class Main { private Main() {} }\n",
    )
    .unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            drop(stream);
        }
    });
    let python = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
        .unwrap_or("/usr/bin/python3");
    let network_check: String = format!(
        r#"
{python} - <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", {port}))
except OSError:
    sys.exit(0)
sys.exit(15)
PY
"#
    )
    .lines()
    .map(|line| format!("      {line}"))
    .collect::<Vec<_>>()
    .join("\n");
    std::fs::write(
        metadata.join("io.example.built.yml"),
        format!(
            r#"Name: Built Example
Summary: Built from source
Description: Built by the Rust recipe.
License: MIT
Categories:
  - Development
Builds:
  - versionName: "1.0"
    versionCode: 1
    build: |
      test -z "${{BUILD_LEAK_TOKEN:-}}" || {{ echo leaked > env-leak.txt; exit 12; }}
      test ! -e "$HOME/.ssh" || {{ echo leaked > home-leak.txt; exit 13; }}
      {network_check}
      test -d "$$SDK$$"
      test "$$VERSION$$" = "1.0"
      test "$$VERCODE$$" = "1"
      $$SDK$$/build-tools/34.0.0/aapt2 link -o unsigned.apk -I "$ANDROID_HOME/platforms/android-34/android.jar" --manifest AndroidManifest.xml
      mkdir -p classes dex
      javac -source 8 -target 8 -d classes src/io/example/built/Main.java
      $$SDK$$/build-tools/34.0.0/d8 --output dex classes/io/example/built/Main.class
      (cd dex && zip -q ../unsigned.apk classes.dex)
      $$SDK$$/build-tools/34.0.0/zipalign -f 4 unsigned.apk aligned.apk
      $$SDK$$/build-tools/34.0.0/apksigner sign --ks test.p12 --ks-pass pass:testpass --key-pass pass:testpass --ks-key-alias test --out app-release.apk aligned.apk
    output: app-release.apk
"#
        ),
    )
    .unwrap();
    let status = Command::new(&keytool)
        .args([
            "-genkeypair",
            "-keystore",
            source.join("test.p12").to_str().unwrap(),
            "-storetype",
            "PKCS12",
            "-storepass",
            "testpass",
            "-keypass",
            "testpass",
            "-alias",
            "test",
            "-dname",
            "CN=Built",
            "-keyalg",
            "RSA",
            "-keysize",
            "2048",
            "-validity",
            "3650",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let path = format!(
        "{}:{}",
        javac_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "build",
            "io.example.built",
            "--source",
            source.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "--build-dir",
            build.to_str().unwrap(),
            "--no-refresh",
            "--scan-binary",
            "--server",
            "--on-server",
            "--refresh-scanner",
        ])
        .env("PATH", path)
        .env("BUILD_LEAK_TOKEN", "leaked")
        .env("HOME", &fake_home)
        .env(
            "ANDROID_HOME",
            format!("{}/Android/Sdk", std::env::var("HOME").unwrap()),
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("--server (remote buildserver protocol) is not supported"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        !source.join("env-leak.txt").exists(),
        "supervisor environment leaked into the build"
    );
    assert!(
        !source.join("home-leak.txt").exists(),
        "home directory was not masked"
    );
    let apk = repo.join("io.example.built_1.apk");
    let bytes = std::fs::read(&apk).unwrap();
    assert!(
        bytes
            .windows(b"classes.dex".len())
            .any(|window| window == b"classes.dex"),
        "built APK must contain classes.dex"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "update",
            "--repo",
            repo.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--address",
            "https://example.org/fdroid/repo",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(repo.join("index-v2.json")).unwrap()).unwrap();
    assert_eq!(
        index["packages"]["io.example.built"]["metadata"]["name"]["en-US"],
        "Built Example"
    );
    let version = index["packages"]["io.example.built"]["versions"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap();
    assert_eq!(version["manifest"]["versionCode"], 1);
    assert_eq!(version["manifest"]["versionName"], "1.0");
}

#[test]
fn build_scanner_blocks_tracking_libraries_unless_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(source.join("libs")).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::write(
        source.join("libs/libtracking.so"),
        b"\x7fELF....com/crashlytics/Fabric",
    )
    .unwrap();
    std::fs::write(
        metadata.join("io.example.scan.yml"),
        "Name: Scan\nSummary: Scan\nDescription: Scan app\nLicense: MIT\nCategories:\n  - Development\nBuilds:\n  - versionName: '1.0'\n    versionCode: 1\n    build: echo hi\n    output: app.apk\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "build",
            "io.example.scan",
            "--source",
            source.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--repo",
            dir.path().join("repo").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("scanner found"), "{stderr}");
    assert!(stderr.contains("com.crashlytics"), "{stderr}");
}

#[test]
fn build_fails_closed_when_bubblewrap_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let metadata = dir.path().join("metadata");
    let empty_path = dir.path().join("bin");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::create_dir_all(&empty_path).unwrap();
    std::fs::write(
        metadata.join("io.example.nosandbox.yml"),
        "Name: NoSandbox\nSummary: NoSandbox\nDescription: NoSandbox app\nLicense: MIT\nCategories:\n  - Development\nBuilds:\n  - versionName: '1.0'\n    versionCode: 1\n    build: touch recipe-ran\n    output: app.apk\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "build",
            "io.example.nosandbox",
            "--source",
            source.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--repo",
            dir.path().join("repo").to_str().unwrap(),
            "--build-dir",
            dir.path().join("build").to_str().unwrap(),
        ])
        .env("PATH", &empty_path)
        .env_remove("FDROIDSERVER_BWRAP")
        .env_remove("FDROIDSERVER_BUILD_SANDBOX")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "build must fail closed: {stderr}");
    assert!(stderr.contains("sandbox"), "{stderr}");
    assert!(!source.join("recipe-ran").exists(), "recipe was executed");

    // `--no-sandbox` is the explicit escape hatch; the recipe runs unsandboxed.
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "build",
            "io.example.nosandbox",
            "--source",
            source.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
            "--repo",
            dir.path().join("repo").to_str().unwrap(),
            "--build-dir",
            dir.path().join("build").to_str().unwrap(),
            "--no-sandbox",
        ])
        .env_remove("FDROIDSERVER_BUILD_SANDBOX")
        .output()
        .unwrap();
    assert!(
        source.join("recipe-ran").exists(),
        "explicit --no-sandbox did not run the recipe: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let _ = std::fs::remove_file(source.join("recipe-ran"));
}
