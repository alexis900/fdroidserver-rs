use std::path::Path;
use std::process::Command;

fn fixture(root: &Path) {
    let java = root.join("app/src/main/java/io/example");
    std::fs::create_dir_all(&java).unwrap();
    std::fs::write(
        java.join("Analytics.java"),
        "package io.example;\nimport com.google.firebase.analytics.FirebaseAnalytics;\nclass Analytics {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("app/build.gradle"),
        "dependencies {\n  implementation 'com.crashlytics.sdk.android:crashlytics:2.9.9'\n}\n",
    )
    .unwrap();
    let libs = root.join("app/libs");
    std::fs::create_dir_all(&libs).unwrap();
    std::fs::write(libs.join("ads.jar"), b"PK\x03\x04dummy").unwrap();
    let wrapper = root.join("gradle/wrapper");
    std::fs::create_dir_all(&wrapper).unwrap();
    std::fs::write(wrapper.join("gradle-wrapper.jar"), b"PK\x03\x04wrapper").unwrap();
}

fn scanner(source: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["scanner", source.to_str().unwrap()])
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn scanner_reports_code_binaries_and_excludes_wrapper() {
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path());
    let output = scanner(dir.path(), &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(
            "app/src/main/java/io/example/Analytics.java:2: Tracking: com.google.firebase"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("app/build.gradle:2: Tracking: com.crashlytics"),
        "{stdout}"
    );
    assert!(
        stdout.contains("app/libs/ads.jar: NonFreeAssets: prebuilt binary"),
        "{stdout}"
    );
    assert!(!stdout.contains("gradle-wrapper.jar"), "{stdout}");
    assert!(stdout.contains("scanner: 3 finding(s)"), "{stdout}");
    assert!(stdout.contains("2 Tracking"), "{stdout}");

    let json = scanner(dir.path(), &["--json"]);
    assert!(json.status.success());
    let findings: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let findings = findings.as_array().unwrap();
    assert_eq!(findings.len(), 3);
    assert!(findings.iter().any(|finding| {
        finding["antiFeature"] == "Tracking" && finding["signature"] == "com.google.firebase"
    }));
    assert!(findings.iter().any(|finding| {
        finding["antiFeature"] == "NonFreeAssets" && finding["path"] == "app/libs/ads.jar"
    }));

    let without_binaries = scanner(dir.path(), &["--no-binaries"]);
    assert!(without_binaries.status.success());
    let stdout = String::from_utf8_lossy(&without_binaries.stdout);
    assert!(!stdout.contains("NonFreeAssets"), "{stdout}");
    assert!(stdout.contains("scanner: 2 finding(s)"), "{stdout}");

    let excluded = scanner(dir.path(), &["--exclude", "app/libs"]);
    assert!(excluded.status.success());
    let stdout = String::from_utf8_lossy(&excluded.stdout);
    assert!(!stdout.contains("ads.jar"), "{stdout}");
}

#[test]
fn scanner_exit_code_reflects_findings() {
    let dir = tempfile::tempdir().unwrap();
    fixture(dir.path());
    let output = scanner(dir.path(), &["--exit-code"]);
    assert_eq!(output.status.code(), Some(1));

    let clean = dir.path().join("clean");
    std::fs::create_dir_all(clean.join("src")).unwrap();
    std::fs::write(clean.join("src/Main.java"), "class Main {}\n").unwrap();
    let output = scanner(&clean, &["--exit-code"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("scanner: 0 finding(s)"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn scanner_inspects_apk_dex_and_so_entries() {
    let dir = tempfile::tempdir().unwrap();
    let stage = dir.path().join("stage");
    std::fs::create_dir_all(stage.join("lib/arm64-v8a")).unwrap();
    std::fs::write(
        stage.join("classes.dex"),
        b"Lcom/mopub/mobileads/MoPub;Lcom/google/firebase/FirebaseApp;",
    )
    .unwrap();
    std::fs::write(
        stage.join("lib/arm64-v8a/libtracker.so"),
        b"com/appsflyer/AppsFlyerLib",
    )
    .unwrap();
    let apk = dir.path().join("fixture.apk");
    assert!(
        Command::new("zip")
            .args(["-q", "-0", "-r"])
            .arg(&apk)
            .args(["classes.dex", "lib"])
            .current_dir(&stage)
            .status()
            .unwrap()
            .success()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["scanner", "--apk", apk.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Ads: com.mopub"), "{stdout}");
    assert!(stdout.contains("Tracking: com.appsflyer"), "{stdout}");
    assert!(stdout.contains("Tracking: com.google.firebase"), "{stdout}");
}

#[test]
fn scanner_reads_native_libraries_in_a_source_tree() {
    let dir = tempfile::tempdir().unwrap();
    let libs = dir.path().join("libs");
    std::fs::create_dir_all(&libs).unwrap();
    std::fs::write(
        libs.join("libtracking.so"),
        b"\x7fELF....com/crashlytics/Fabric....",
    )
    .unwrap();
    let output = scanner(dir.path(), &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("NonFreeAssets: prebuilt binary"),
        "{stdout}"
    );
    assert!(stdout.contains("Tracking: com.crashlytics"), "{stdout}");
}

#[test]
fn scanner_matches_expanded_signature_database() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/Tracking.java"),
        "import com.mopub.mobileads.MoPubView;\nimport com.appsflyer.AppsFlyerLib;\nimport com.segment.analytics.Analytics;\nimport com.inmobi.ads.InMobiInterstitial;\nimport com.onesignal.OneSignal;\nimport com.microsoft.appcenter.AppCenter;\n",
    )
    .unwrap();
    let output = scanner(dir.path(), &[]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Ads: com.mopub"), "{stdout}");
    assert!(stdout.contains("Tracking: com.appsflyer"), "{stdout}");
    assert!(
        stdout.contains("Tracking: com.segment.analytics"),
        "{stdout}"
    );
}

#[test]
fn scanner_detects_extra_apk_signing_blocks() {
    let Some(apk) = std::env::var_os("FDROIDSERVER_TEST_APK") else {
        eprintln!("skipping: FDROIDSERVER_TEST_APK is not set");
        return;
    };
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["scanner", "--apk", apk.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("NonFreeAssets: Dependency metadata"),
        "{stdout}"
    );
    assert!(stdout.contains("scanner: 1 finding(s)"), "{stdout}");
}
