use std::path::{Path, PathBuf};
use std::process::Command;

fn write_fixture(root: &Path, manifest_dir: &str) -> PathBuf {
    let app = root.join(manifest_dir);
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("AndroidManifest.xml"),
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="io.example.fixture" android:versionCode="7" android:versionName="1.2.3">
    <application android:label="Fixture" />
</manifest>
"#,
    )
    .unwrap();
    std::fs::write(
        app.join("build.gradle"),
        "plugins { id 'com.android.application' }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("settings.gradle"),
        "rootProject.name = 'Fixture App'\n",
    )
    .unwrap();
    app
}

fn import(source: &Path, metadata: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "import",
            source.to_str().unwrap(),
            "--metadata",
            metadata.to_str().unwrap(),
        ])
        .args(extra)
        .output()
        .unwrap()
}

fn metadata_value(metadata: &Path, package: &str) -> serde_yaml::Value {
    serde_yaml::from_str(&std::fs::read_to_string(metadata.join(format!("{package}.yml"))).unwrap())
        .unwrap()
}

#[test]
fn import_writes_metadata_from_a_local_source_tree() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    write_fixture(&source, "");
    let metadata = dir.path().join("metadata");
    let output = import(
        &source,
        &metadata,
        &[
            "--repo",
            "https://example.org/fixture.git",
            "--license",
            "MIT",
            "--categories",
            "Development,Games",
        ],
    );
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("imported io.example.fixture 1.2.3 (7)"),
        "{stdout}"
    );

    let value = metadata_value(&metadata, "io.example.fixture");
    assert_eq!(value["Name"], "Fixture App");
    assert_eq!(value["License"], "MIT");
    assert_eq!(value["Repo"], "https://example.org/fixture.git");
    assert_eq!(value["RepoType"], "git");
    assert_eq!(value["CurrentVersion"], "1.2.3");
    assert_eq!(value["CurrentVersionCode"].as_i64(), Some(7));
    assert_eq!(value["Categories"][0], "Development");
    assert_eq!(value["Categories"][1], "Games");
    let build = &value["Builds"][0];
    assert_eq!(build["versionCode"].as_i64(), Some(7));
    assert_eq!(build["versionName"], "1.2.3");
    assert!(
        build["disable"]
            .as_str()
            .unwrap()
            .contains("fdroidserver import")
    );
    assert!(build["build"].as_str().unwrap().contains("TODO"));
    assert_eq!(build["output"], "app-release.apk");
    assert!(build.get("subdir").is_none());

    let readmeta = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["readmeta", "--metadata", metadata.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        readmeta.status.success(),
        "{}",
        String::from_utf8_lossy(&readmeta.stderr)
    );

    let refused = import(&source, &metadata, &[]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("already exists"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    let forced = import(&source, &metadata, &["--force", "--no-disable"]);
    assert!(
        forced.status.success(),
        "{}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert!(
        metadata_value(&metadata, "io.example.fixture")["Builds"][0]
            .get("disable")
            .is_none()
    );
}

#[test]
fn import_detects_subdir_and_git_remote() {
    if !Command::new("git")
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
    {
        eprintln!("skipping: git is not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    write_fixture(&source, "app");
    let run = |args: &[&str]| {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&source)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.org")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.org")
                .status()
                .unwrap()
                .success()
        );
    };
    run(&["init", "-q"]);
    run(&["add", "."]);
    run(&["commit", "-qm", "fixture"]);
    run(&[
        "remote",
        "add",
        "origin",
        "https://example.org/upstream.git",
    ]);
    let head = String::from_utf8_lossy(
        &Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&source)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_owned();

    let metadata = dir.path().join("metadata");
    let output = import(&source, &metadata, &[]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let value = metadata_value(&metadata, "io.example.fixture");
    assert_eq!(value["Repo"], "https://example.org/upstream.git");
    assert_eq!(value["Builds"][0]["commit"], head);
    assert_eq!(value["Builds"][0]["subdir"], "app");
}

#[test]
fn import_fails_without_an_android_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("empty");
    std::fs::create_dir_all(&source).unwrap();
    let output = import(&source, &dir.path().join("metadata"), &[]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no AndroidManifest.xml"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.path().join("metadata/io.example.fixture.yml").exists());
}

#[test]
fn import_clones_a_git_url() {
    if !Command::new("git")
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
    {
        eprintln!("skipping: git is not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("upstream");
    write_fixture(&source, "");
    let run = |args: &[&str]| {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&source)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.org")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.org")
                .status()
                .unwrap()
                .success()
        );
    };
    run(&["init", "-q"]);
    run(&["add", "."]);
    run(&["commit", "-qm", "fixture"]);

    let metadata = dir.path().join("metadata");
    let build = dir.path().join("build");
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["import", "--url", source.to_str().unwrap()])
        .args(["--build-dir", build.to_str().unwrap()])
        .args(["--metadata", metadata.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(build.join("io.example.fixture").is_dir());
    let value = metadata_value(&metadata, "io.example.fixture");
    assert_eq!(value["Repo"], source.to_str().unwrap());
    assert_eq!(value["Name"], "Fixture App");
}

#[test]
fn import_uses_flutter_template() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("flutter");
    std::fs::create_dir_all(source.join("android")).unwrap();
    std::fs::write(
        source.join("pubspec.yaml"),
        "name: flutter_fixture\ndescription: A Flutter fixture.\nlicense: BSD-3-Clause\nhomepage: https://example.org/flutter\nrepository: https://example.org/flutter.git\nversion: 2.3.4+56\n",
    )
    .unwrap();
    std::fs::write(
        source.join("android/AndroidManifest.xml"),
        "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"io.example.flutter\" android:versionName=\"2.3.4\" />\n",
    )
    .unwrap();
    let metadata = dir.path().join("metadata");
    let output = import(&source, &metadata, &[]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let value = metadata_value(&metadata, "io.example.flutter");
    assert_eq!(value["Name"], "flutter_fixture");
    assert_eq!(value["License"], "BSD-3-Clause");
    assert_eq!(value["Description"], "A Flutter fixture.");
    assert_eq!(value["Website"], "https://example.org/flutter");
    assert_eq!(value["SourceCode"], "https://example.org/flutter.git");
    assert_eq!(value["CurrentVersion"], "2.3.4");
    assert_eq!(value["CurrentVersionCode"].as_i64(), Some(56));
    assert!(
        value["UpdateCheckData"]
            .as_str()
            .unwrap()
            .starts_with("pubspec.yaml|"),
        "{value:?}"
    );
    let build = &value["Builds"][0];
    assert_eq!(build["srclibs"][0], "flutter@stable");
    assert_eq!(
        build["output"],
        "build/app/outputs/flutter-apk/app-release.apk"
    );
    assert!(
        build["prebuild"]
            .as_sequence()
            .unwrap()
            .iter()
            .any(|line| line.as_str().unwrap().contains("flutter packages pub get"))
    );
    assert!(
        build["build"]
            .as_sequence()
            .unwrap()
            .iter()
            .any(|line| line.as_str().unwrap().contains("flutter build apk"))
    );
    assert_eq!(build["scandelete"][0], ".pub-cache");
    assert!(build.get("subdir").is_none());
}

#[test]
fn import_uses_react_native_template() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("react-native");
    write_fixture(&source, "");
    std::fs::write(
        source.join("package.json"),
        "{\"name\":\"rn_fixture\",\"description\":\"A React Native fixture.\",\"license\":\"MIT\",\"homepage\":\"https://example.org/rn\",\"repository\":{\"url\":\"https://example.org/rn.git\"}}\n",
    )
    .unwrap();
    let metadata = dir.path().join("metadata");
    let output = import(&source, &metadata, &[]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let value = metadata_value(&metadata, "io.example.fixture");
    assert_eq!(value["Name"], "rn_fixture");
    assert_eq!(value["License"], "MIT");
    assert_eq!(value["Description"], "A React Native fixture.");
    assert_eq!(value["Website"], "https://example.org/rn");
    assert_eq!(value["SourceCode"], "https://example.org/rn.git");
    let build = &value["Builds"][0];
    assert_eq!(build["init"][0], "npm install --build-from-source");
    assert_eq!(build["scanignore"][0], "android/build.gradle");
    assert_eq!(build["scandelete"][0], "node_modules");
    assert!(
        build["sudo"]
            .as_sequence()
            .unwrap()
            .iter()
            .any(|line| line.as_str().unwrap().contains("apt-get install -y npm"))
    );
}

#[test]
fn import_detects_gradle_jni_and_submodules() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("native");
    write_fixture(&source, "app");
    std::fs::create_dir_all(source.join("app/jni")).unwrap();
    std::fs::write(
        source.join("app/build.gradle"),
        "plugins { id 'com.android.application' }\n",
    )
    .unwrap();
    std::fs::write(
        source.join(".gitmodules"),
        "[submodule \"lib\"]\n\tpath = lib\n",
    )
    .unwrap();
    let metadata = dir.path().join("metadata");
    let output = import(&source, &metadata, &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value = metadata_value(&metadata, "io.example.fixture");
    let build = &value["Builds"][0];
    assert_eq!(build["buildjni"][0], "yes");
    assert_eq!(build["gradle"][0], "yes");
    assert_eq!(build["submodules"], true);
}

#[test]
fn import_writes_fdroid_yml_for_a_git_worktree() {
    if !Command::new("git")
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
    {
        eprintln!("skipping: git is not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    write_fixture(dir.path(), "");
    let run = |args: &[&str]| {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(dir.path())
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.org")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.org")
                .status()
                .unwrap()
                .success()
        );
    };
    run(&["init", "-q"]);
    run(&["add", "."]);
    run(&["commit", "-qm", "fixture"]);
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .arg("import")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.path().join(".fdroid.yml").is_file());
    let value: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(dir.path().join(".fdroid.yml")).unwrap())
            .unwrap();
    assert_eq!(value["Repo"], dir.path().to_str().unwrap());
}
