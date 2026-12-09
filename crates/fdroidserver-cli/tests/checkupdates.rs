use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

fn text_server(body: String) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    port
}

fn metadata(dir: &Path, name: &str, body: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(format!("{name}.yml")), body).unwrap();
}

fn checkupdates(metadata: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["checkupdates", "--metadata", metadata.to_str().unwrap()])
        .args(extra)
        .output()
        .unwrap()
}

fn read_metadata(dir: &Path, name: &str) -> serde_yaml::Value {
    serde_yaml::from_str(&std::fs::read_to_string(dir.join(format!("{name}.yml"))).unwrap())
        .unwrap()
}

#[test]
fn checkupdates_http_updates_current_version() {
    let port = text_server("versionCode=34\nversionName=0.14.0\n".to_owned());
    let dir = tempfile::tempdir().unwrap();
    let app = "io.example.http";
    metadata(
        dir.path(),
        app,
        &format!(
            "Name: HTTP App\nSummary: HTTP\nDescription: HTTP app\nLicense: MIT\nCategories:\n  - Development\nUpdateCheckMode: HTTP\nUpdateCheckData: 'http://127.0.0.1:{port}/version|versionCode=([0-9]+)|.|versionName=([0-9.]+)'\nCurrentVersion: 0.13.0\nCurrentVersionCode: 33\n"
        ),
    );
    let output = checkupdates(dir.path(), &[]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("io.example.http: 0.14.0 (34) updated (was 0.13.0/33)"),
        "{stdout}"
    );
    let value = read_metadata(dir.path(), app);
    assert_eq!(value["CurrentVersion"], "0.14.0");
    assert_eq!(value["CurrentVersionCode"].as_i64(), Some(34));

    let output = checkupdates(dir.path(), &[]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("0.14.0 (34) unchanged"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn checkupdates_honours_ignore_and_dry_run() {
    let port = text_server("versionCode=34\nversionName=0.14.0\n".to_owned());
    let dir = tempfile::tempdir().unwrap();
    let ignored = "io.example.ignored";
    metadata(
        dir.path(),
        ignored,
        &format!(
            "Name: Ignored\nSummary: Ignored\nDescription: Ignored app\nLicense: MIT\nCategories:\n  - Development\nUpdateCheckMode: HTTP\nUpdateCheckData: 'http://127.0.0.1:{port}/version|versionCode=([0-9]+)|.|versionName=([0-9.]+)'\nUpdateCheckIgnore: '^0\\.14'\nCurrentVersion: 0.13.0\nCurrentVersionCode: 33\n"
        ),
    );
    let output = checkupdates(dir.path(), &[]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("0.14.0 (34) ignored"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        read_metadata(dir.path(), ignored)["CurrentVersionCode"].as_i64(),
        Some(33)
    );

    let dry = "io.example.dry";
    metadata(
        dir.path(),
        dry,
        &format!(
            "Name: Dry\nSummary: Dry\nDescription: Dry app\nLicense: MIT\nCategories:\n  - Development\nUpdateCheckMode: HTTP\nUpdateCheckData: 'http://127.0.0.1:{port}/version|versionCode=([0-9]+)|.|versionName=([0-9.]+)'\nCurrentVersion: 0.13.0\nCurrentVersionCode: 33\n"
        ),
    );
    let before = std::fs::read(dir.path().join(format!("{dry}.yml"))).unwrap();
    let output = checkupdates(dir.path(), &["--dry-run", dry]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("0.14.0 (34) would update"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        std::fs::read(dir.path().join(format!("{dry}.yml"))).unwrap(),
        before
    );

    let output = checkupdates(dir.path(), &["io.example.missing"]);
    assert!(!output.status.success());
}

fn git_repo(dir: &Path) -> std::path::PathBuf {
    let repo = dir.join("upstream");
    std::fs::create_dir_all(&repo).unwrap();
    let run = |args: &[&str]| {
        let status = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.org")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.org")
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    };
    run(&["init", "-q"]);
    std::fs::write(repo.join("README"), b"fixture\n").unwrap();
    run(&["add", "README"]);
    run(&["commit", "-qm", "init"]);
    for tag in ["v1.0.0-10", "v1.1.0-11", "v1.2.0-12"] {
        run(&["tag", tag]);
    }
    repo
}

#[test]
fn checkupdates_tags_uses_git_tags() {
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
    let repo = git_repo(dir.path());
    let metadata_dir = dir.path().join("metadata");
    let app = "io.example.tags";
    metadata(
        &metadata_dir,
        app,
        &format!(
            "Name: Tags App\nSummary: Tags\nDescription: Tags app\nLicense: MIT\nCategories:\n  - Development\nRepoType: git\nRepo: {}\nUpdateCheckMode: Tags\nUpdateCheckData: '|-([0-9]+)$|.|^(v[0-9.]+)-[0-9]+$'\nCurrentVersion: v1.0.0\nCurrentVersionCode: 10\n",
            repo.display()
        ),
    );
    let output = checkupdates(&metadata_dir, &[]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("io.example.tags: v1.2.0 (12) updated"),
        "{stdout}"
    );
    let value = read_metadata(&metadata_dir, app);
    assert_eq!(value["CurrentVersion"], "v1.2.0");
    assert_eq!(value["CurrentVersionCode"].as_i64(), Some(12));
}

#[test]
fn checkupdates_rejects_unsupported_tags_repo_type() {
    let dir = tempfile::tempdir().unwrap();
    let metadata_dir = dir.path().join("metadata");
    metadata(
        &metadata_dir,
        "io.example.svn",
        "Name: SVN\nSummary: SVN\nDescription: SVN app\nLicense: MIT\nCategories:\n  - Development\nRepoType: svn\nRepo: https://example.org/svn\nUpdateCheckMode: Tags\n",
    );
    let output = checkupdates(&metadata_dir, &[]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("only supports RepoType: git"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.org")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.org")
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

fn manifest_repo(root: &Path) -> PathBuf {
    let repo = root.join("upstream-manifest");
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    std::fs::write(
        repo.join("AndroidManifest.xml"),
        "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"io.example.auto\" android:versionCode=\"5\" android:versionName=\"1.0\" />\n",
    )
    .unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "manifest 5"]);
    repo
}

fn checkupdates_in(root: &Path, metadata: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["checkupdates", "--metadata", metadata.to_str().unwrap()])
        .args(extra)
        .current_dir(root)
        .output()
        .unwrap()
}

#[test]
fn checkupdates_repomanifest_reads_branch_manifest() {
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
    let repo = manifest_repo(dir.path());
    let metadata_dir = dir.path().join("metadata");
    let app = "io.example.auto";
    metadata(
        &metadata_dir,
        app,
        &format!(
            "Name: Auto App\nSummary: Auto\nDescription: Auto app\nLicense: MIT\nCategories:\n  - Development\nRepoType: git\nRepo: {}\nUpdateCheckMode: RepoManifest\nCurrentVersion: 0.9\nCurrentVersionCode: 4\n",
            repo.display()
        ),
    );
    let output = checkupdates(&metadata_dir, &[]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("io.example.auto: 1.0 (5) updated"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );

    let base_branch = String::from_utf8_lossy(
        &Command::new("git")
            .args(["branch", "--show-current"])
            .current_dir(&repo)
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_owned();
    git(&repo, &["checkout", "-qb", "release"]);
    std::fs::write(
        repo.join("AndroidManifest.xml"),
        "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"io.example.auto\" android:versionCode=\"7\" android:versionName=\"1.2\" />\n",
    )
    .unwrap();
    git(&repo, &["commit", "-qam", "manifest 7"]);
    git(&repo, &["checkout", "-q", &base_branch]);
    let value = read_metadata(&metadata_dir, app);
    assert_eq!(value["CurrentVersionCode"].as_i64(), Some(5));
    let metadata_dir_branch = dir.path().join("metadata-branch");
    std::fs::create_dir_all(&metadata_dir_branch).unwrap();
    std::fs::write(
        metadata_dir_branch.join(format!("{app}.yml")),
        serde_yaml::to_string(&value).unwrap(),
    )
    .unwrap();
    let branch_metadata = std::fs::read_to_string(metadata_dir_branch.join(format!("{app}.yml")))
        .unwrap()
        .replace(
            "UpdateCheckMode: RepoManifest",
            "UpdateCheckMode: RepoManifest/release",
        );
    std::fs::write(
        metadata_dir_branch.join(format!("{app}.yml")),
        branch_metadata,
    )
    .unwrap();
    let output = checkupdates(&metadata_dir_branch, &[]);
    assert!(output.status.success());
    assert_eq!(
        read_metadata(&metadata_dir_branch, app)["CurrentVersionCode"].as_i64(),
        Some(7)
    );
}

#[test]
fn checkupdates_auto_generates_builds_and_commits() {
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
    let repo = manifest_repo(dir.path());
    let work = dir.path().join("work");
    let metadata_dir = work.join("metadata");
    std::fs::create_dir_all(&metadata_dir).unwrap();
    git(&work, &["init", "-q"]);
    git(&work, &["config", "user.email", "test@example.org"]);
    git(&work, &["config", "user.name", "Test"]);
    let app = "io.example.auto";
    metadata(
        &metadata_dir,
        app,
        &format!(
            "Name: Auto App\nSummary: Auto\nDescription: Auto app\nLicense: MIT\nCategories:\n  - Development\nRepoType: git\nRepo: {}\nUpdateCheckMode: RepoManifest\nAutoUpdateMode: 'Version+nightly %v'\nCurrentVersion: 0.9\nCurrentVersionCode: 4\nBuilds:\n  - versionName: '0.9'\n    versionCode: 4\n    build: echo hi\n    output: app.apk\n    commit: old\n",
            repo.display()
        ),
    );
    git(&work, &["add", "."]);
    git(&work, &["commit", "-qm", "initial metadata"]);

    let output = checkupdates_in(&work, &metadata_dir, &["--auto", "--commit"]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let value = read_metadata(&metadata_dir, app);
    assert_eq!(value["CurrentVersionCode"].as_i64(), Some(5));
    assert_eq!(value["CurrentVersion"], "1.0");
    let builds = value["Builds"].as_sequence().unwrap();
    assert_eq!(builds.len(), 2, "{builds:?}");
    let latest = &builds[1];
    assert_eq!(latest["versionCode"].as_i64(), Some(5));
    assert_eq!(latest["versionName"], "1.0nightly");
    assert_eq!(latest["commit"], "1.0");
    assert!(latest.get("disable").is_none());

    let subject = Command::new("git")
        .args(["log", "-1", "--pretty=%s"])
        .current_dir(&work)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&subject.stdout).trim(),
        "Update Auto App to 5"
    );
    let status = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(&work)
        .output()
        .unwrap();
    assert!(
        status.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&status.stdout)
    );

    metadata(
        &metadata_dir,
        "io.example.static",
        &format!(
            "Name: Static\nSummary: Static\nDescription: Static app\nLicense: MIT\nCategories:\n  - Development\nRepoType: git\nRepo: {}\nUpdateCheckMode: RepoManifest\nAutoUpdateMode: None\nCurrentVersionCode: 1\n",
            repo.display()
        ),
    );
    let output = checkupdates(&metadata_dir, &["--autoonly"]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("io.example.static: skipped"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        read_metadata(&metadata_dir, "io.example.static")["CurrentVersionCode"].as_i64(),
        Some(1)
    );
}

#[test]
fn checkupdates_merge_request_requires_one_appid() {
    let dir = tempfile::tempdir().unwrap();
    let metadata_dir = dir.path().join("metadata");
    metadata(
        &metadata_dir,
        "io.example.one",
        "Name: One\nSummary: One\nDescription: One\nLicense: MIT\nCategories:\n  - Development\nUpdateCheckMode: None\n",
    );
    metadata(
        &metadata_dir,
        "io.example.two",
        "Name: Two\nSummary: Two\nDescription: Two\nLicense: MIT\nCategories:\n  - Development\nUpdateCheckMode: None\n",
    );
    let output = checkupdates(&metadata_dir, &["--merge-request"]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("exactly one APPID"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn checkupdates_merge_request_pushes_appid_branch() {
    if !Command::new("git")
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
    {
        eprintln!("skipping: git is not installed");
        return;
    }
    let port = text_server("versionCode=34\nversionName=0.14.0\n".to_owned());
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    let metadata_dir = work.join("metadata");
    let remote = dir.path().join("remote.git");
    std::fs::create_dir_all(&metadata_dir).unwrap();
    metadata(
        &metadata_dir,
        "io.example.mr",
        &format!(
            "Name: MR\nSummary: MR\nDescription: MR app\nLicense: MIT\nCategories:\n  - Development\nUpdateCheckMode: HTTP\nUpdateCheckData: 'http://127.0.0.1:{port}/version|versionCode=([0-9]+)|.|versionName=([0-9.]+)'\nCurrentVersion: 0.13.0\nCurrentVersionCode: 33\n"
        ),
    );
    let run = |args: &[&str]| {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&work)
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
    run(&["config", "user.email", "test@example.org"]);
    run(&["config", "user.name", "Test"]);
    run(&["add", "."]);
    run(&["commit", "-qm", "initial"]);
    assert!(
        Command::new("git")
            .args(["init", "--bare", "-q"])
            .arg(&remote)
            .status()
            .unwrap()
            .success()
    );
    run(&["remote", "add", "origin", remote.to_str().unwrap()]);
    run(&["push", "-q", "-u", "origin", "HEAD:main"]);

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "checkupdates",
            "io.example.mr",
            "--metadata",
            metadata_dir.to_str().unwrap(),
            "--merge-request",
        ])
        .current_dir(&work)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let show = Command::new("git")
        .args([
            "--git-dir",
            remote.to_str().unwrap(),
            "show",
            "io.example.mr:metadata/io.example.mr.yml",
        ])
        .output()
        .unwrap();
    assert!(show.status.success());
    let file = String::from_utf8_lossy(&show.stdout);
    assert!(file.contains("CurrentVersionCode: 34"), "{file}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("pushed merge-request branch"));
}
