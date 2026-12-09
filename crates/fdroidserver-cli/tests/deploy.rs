use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn spawn_server(body: Option<String>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0u8; 1024];
            let read = stream.read(&mut request).unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]);
            let path = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            match (&body, path) {
                (Some(body), path) if path.ends_with("index-v2.json") => {
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                }
                _ => {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        }
    });
    port
}

fn spawn_file_server(path: PathBuf) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0u8; 1024];
            let read = stream.read(&mut request).unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]);
            let request_path = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            if request_path.ends_with("index-v2.json") {
                let body = std::fs::read(&path).unwrap_or_default();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&body);
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
    });
    port
}

fn sign_entry(repo: &std::path::Path) {
    let jar = repo.join("entry.jar");
    let _ = std::fs::remove_file(&jar);
    assert!(
        Command::new("zip")
            .args([
                "-q",
                "-0",
                "-j",
                jar.to_str().unwrap(),
                repo.join("entry.json").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
}

fn update(
    repo: &std::path::Path,
    metadata: &std::path::Path,
    address: &str,
    mirrors: &[u16],
    aapt2: &str,
    apksigner: &str,
) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command.args([
        "update",
        "--repo",
        repo.to_str().unwrap(),
        "--metadata",
        metadata.to_str().unwrap(),
        "--address",
        address,
        "--aapt2",
        aapt2,
        "--apksigner",
        apksigner,
    ]);
    for port in mirrors {
        command.args(["--mirror", &format!("http://127.0.0.1:{port}")]);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn deploy_copies_repository_and_requires_a_valid_snapshot() {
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
    let metadata = dir.path().join("metadata");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::copy(&apk, repo.join("io.alexis900.neolists_33.apk")).unwrap();
    std::fs::write(
        metadata.join("io.alexis900.neolists.yml"),
        "Name: NeoLists\nSummary: Lists\nDescription: Lists app\nLicense: MIT\nCategories:\n  - Productivity\n",
    )
    .unwrap();
    update(
        &repo,
        &metadata,
        "https://example.org/fdroid/repo",
        &[],
        &aapt2,
        &apksigner,
    );
    sign_entry(&repo);

    let destination = dir.path().join("www");
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "deploy",
            "--repo",
            repo.to_str().unwrap(),
            "--destination",
            destination.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(destination.join("index-v2.json").is_file());
    assert!(destination.join("index-v1.json").is_file());
    assert!(destination.join("entry.jar").is_file());
    assert!(destination.join("io.alexis900.neolists_33.apk").is_file());

    let dry = dir.path().join("dry");
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "deploy",
            "--repo",
            repo.to_str().unwrap(),
            "--destination",
            dry.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dry.join("index-v2.json").exists());

    std::fs::remove_file(repo.join("entry.jar")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "deploy",
            "--repo",
            repo.to_str().unwrap(),
            "--destination",
            destination.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("entry.jar"));
}

#[test]
fn deploy_pushes_to_multiple_destinations_and_checks_mirrors() {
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
    let metadata = dir.path().join("metadata");
    let first = dir.path().join("mirror-a");
    let second = dir.path().join("mirror-b");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::copy(&apk, repo.join("io.alexis900.neolists_33.apk")).unwrap();
    std::fs::write(
        metadata.join("io.alexis900.neolists.yml"),
        "Name: NeoLists\nSummary: Lists\nDescription: Lists app\nLicense: MIT\nCategories:\n  - Productivity\n",
    )
    .unwrap();
    let good = spawn_file_server(repo.join("index-v2.json"));
    let good_address = format!("http://127.0.0.1:{good}");
    let bad = spawn_server(None);
    update(&repo, &metadata, &good_address, &[bad], &aapt2, &apksigner);
    sign_entry(&repo);

    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "deploy",
            "--repo",
            repo.to_str().unwrap(),
            "--destination",
            first.to_str().unwrap(),
            "--destination",
            second.to_str().unwrap(),
            "--check-mirrors",
            "--mirror-timeout",
            "5",
        ])
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "degraded mirrors must fail deploy"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("mirror health"), "{stderr}");
    assert!(first.join("index-v2.json").is_file());
    assert!(second.join("index-v2.json").is_file());
    assert!(first.join("entry.jar").is_file());
    assert!(second.join("entry.jar").is_file());

    // Second pass: only the healthy primary address.
    update(&repo, &metadata, &good_address, &[], &aapt2, &apksigner);
    sign_entry(&repo);
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "deploy",
            "--repo",
            repo.to_str().unwrap(),
            "--destination",
            first.to_str().unwrap(),
            "--destination",
            second.to_str().unwrap(),
            "--check-mirrors",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("mirror ok http://127.0.0.1"), "{stdout}");
    assert!(stdout.contains("packages"), "{stdout}");
}

#[test]
fn deploy_pushes_servergitmirrors_and_index_only() {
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
    let metadata = dir.path().join("metadata");
    let www = dir.path().join("www");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::copy(&apk, repo.join("io.alexis900.neolists_33.apk")).unwrap();
    std::fs::write(
        metadata.join("io.alexis900.neolists.yml"),
        "Name: NeoLists\nSummary: Lists\nDescription: Lists app\nLicense: MIT\nCategories:\n  - Productivity\n",
    )
    .unwrap();
    update(
        &repo,
        &metadata,
        "https://example.org/fdroid/repo",
        &[],
        &aapt2,
        &apksigner,
    );
    sign_entry(&repo);

    let full = dir.path().join("full.git");
    let index_only = dir.path().join("index-only.git");
    for remote in [&full, &index_only] {
        assert!(
            Command::new("git")
                .args(["init", "--bare", "-q"])
                .arg(remote)
                .status()
                .unwrap()
                .success()
        );
    }
    std::fs::write(
        dir.path().join("config.yml"),
        format!(
            "servergitmirrors:\n  - url: {}\n  - url: {}\n    index_only: true\n",
            full.display(),
            index_only.display()
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "deploy",
            "--repo",
            repo.to_str().unwrap(),
            "--destination",
            www.to_str().unwrap(),
        ])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let tree = Command::new("git")
        .args([
            "--git-dir",
            full.to_str().unwrap(),
            "ls-tree",
            "-r",
            "--name-only",
            "master",
        ])
        .output()
        .unwrap();
    let tree = String::from_utf8_lossy(&tree.stdout);
    assert!(tree.contains("fdroid/repo/index-v2.json"), "{tree}");
    assert!(
        tree.contains("fdroid/repo/io.alexis900.neolists_33.apk"),
        "{tree}"
    );

    let tree = Command::new("git")
        .args([
            "--git-dir",
            index_only.to_str().unwrap(),
            "ls-tree",
            "-r",
            "--name-only",
            "index_only",
        ])
        .output()
        .unwrap();
    assert!(tree.status.success());
    let tree = String::from_utf8_lossy(&tree.stdout);
    assert!(tree.contains("fdroid/repo/index-v2.json"), "{tree}");
    assert!(!tree.contains(".apk"), "{tree}");
}
