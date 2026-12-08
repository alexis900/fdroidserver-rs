use std::path::{Path, PathBuf};
use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn javac_dir() -> Option<PathBuf> {
    env("FDROIDSERVER_TEST_JAVAC")
        .map(PathBuf::from)?
        .parent()
        .map(Path::to_path_buf)
}

#[test]
fn build_compiles_a_local_recipe_and_update_indexes_it() {
    let (Some(aapt2), Some(apksigner), Some(javac_dir)) = (
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
        javac_dir(),
    ) else {
        eprintln!("skipping: AAPT2, apksigner or FDROIDSERVER_TEST_JAVAC is not set");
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
    std::fs::write(
        metadata.join("io.example.built.yml"),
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
      $AAPT2 link -o unsigned.apk -I "$ANDROID_HOME/platforms/android-34/android.jar" --manifest AndroidManifest.xml
      mkdir -p classes dex
      javac -source 8 -target 8 -d classes src/io/example/built/Main.java
      $D8 --output dex classes/io/example/built/Main.class
      (cd dex && zip -q ../unsigned.apk classes.dex)
      $ZIPALIGN -f 4 unsigned.apk aligned.apk
      $APKSIGNER sign --ks test.p12 --ks-pass pass:testpass --key-pass pass:testpass --ks-key-alias test --out app-release.apk aligned.apk
    output: app-release.apk
"#,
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
            "--aapt2",
            &aapt2,
            "--apksigner",
            &apksigner,
        ])
        .env("PATH", path)
        .env(
            "ANDROID_HOME",
            format!("{}/Android/Sdk", std::env::var("HOME").unwrap()),
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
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
            "--aapt2",
            &aapt2,
            "--apksigner",
            &apksigner,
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
