use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[test]
fn install_uses_adb_and_checks_installed_version_code() {
    let (Some(apk), Some(aapt2), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let apk_name = "io.alexis900.neolists_33.apk";
    std::fs::copy(&apk, repo.join(apk_name)).unwrap();
    let log = dir.path().join("adb.log");
    let state = dir.path().join("adb.state");
    let fake_adb = dir.path().join("adb");
    std::fs::write(
        &fake_adb,
        r#"#!/bin/sh
echo "$@" >> "$ADB_LOG"
case "$1" in
  install)
    apk=""
    for arg in "$@"; do
      case "$arg" in
        *.apk) apk="$arg" ;;
      esac
    done
    base=$(basename "$apk")
    code=${base##*_}
    code=${code%.apk}
    printf '%s' "$code" > "$ADB_STATE"
    ;;
  shell)
    echo "Packages:"
    echo "  versionCode=$(cat "$ADB_STATE") minSdk=26 targetSdk=34"
    ;;
esac
"#,
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&fake_adb).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    permissions.set_mode(0o755);
    std::fs::set_permissions(&fake_adb, permissions).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "install",
            "io.alexis900.neolists",
            "--repo",
            repo.to_str().unwrap(),
            "--adb",
            fake_adb.to_str().unwrap(),
            "--aapt2",
            &aapt2,
            "--apksigner",
            &apksigner,
        ])
        .env("ADB_LOG", &log)
        .env("ADB_STATE", &state)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("installed io.alexis900.neolists 0.13.0 (33)"),
        "stdout: {stdout}"
    );
    assert_eq!(std::fs::read_to_string(&state).unwrap(), "33");
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(log.contains(&format!("install -r {}", repo.join(apk_name).display())));
    assert!(log.contains("shell dumpsys package io.alexis900.neolists"));

    // A mismatching installed version must fail.
    let fake_wrong = dir.path().join("adb-wrong");
    std::fs::write(
        &fake_wrong,
        r#"#!/bin/sh
case "$1" in
  shell) echo "  versionCode=1 minSdk=26 targetSdk=34" ;;
esac
exit 0
"#,
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&fake_wrong).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&fake_wrong, permissions).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "install",
            "io.alexis900.neolists",
            "--repo",
            repo.to_str().unwrap(),
            "--adb",
            fake_wrong.to_str().unwrap(),
            "--aapt2",
            &aapt2,
            "--apksigner",
            &apksigner,
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("versionCode"));
}
