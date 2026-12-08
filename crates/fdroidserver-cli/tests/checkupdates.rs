use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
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
