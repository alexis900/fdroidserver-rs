use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn file_server(root: PathBuf) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0u8; 4096];
            let read = stream.read(&mut request).unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]);
            let path = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/")
                .split('?')
                .next()
                .unwrap_or("/");
            let candidate = root.join(path.trim_start_matches('/'));
            let resolved = candidate.canonicalize().ok();
            let allowed = resolved
                .as_ref()
                .is_some_and(|resolved| resolved.starts_with(&root));
            match resolved.filter(|_| allowed && candidate.is_file()) {
                Some(file) => {
                    let body = std::fs::read(file).unwrap_or_default();
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&body);
                }
                None => {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        }
    });
    port
}

fn build_repo(dir: &Path, apk: &str, aapt2: &str, apksigner: &str) -> PathBuf {
    let repo = dir.join("www").join("repo");
    let metadata = dir.join("metadata");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::copy(apk, repo.join("io.alexis900.neolists_33.apk")).unwrap();
    std::fs::write(
        metadata.join("io.alexis900.neolists.yml"),
        "Name: NeoLists\nSummary: Lists\nDescription: Lists app\nLicense: MIT\nCategories:\n  - Productivity\n",
    )
    .unwrap();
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
            aapt2,
            "--apksigner",
            apksigner,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        Command::new("zip")
            .args([
                "-q",
                "-0",
                "-j",
                repo.join("entry.jar").to_str().unwrap(),
                repo.join("entry.json").to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    repo
}

fn mirror(url: &str, output: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["mirror", url, "--output-dir", output.to_str().unwrap()])
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn mirror_downloads_indexes_apks_and_verifies_hashes() {
    let (Some(apk), Some(aapt2), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let source = build_repo(dir.path(), &apk, &aapt2, &apksigner);
    let port = file_server(source.parent().unwrap().to_path_buf());
    let base = format!("http://127.0.0.1:{port}");
    let output = dir.path().join("mirror");
    let result = mirror(&base, &output, &[]);
    assert!(
        result.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(stdout.contains("mirrored 1 file(s)"), "{stdout}");

    let repo = output.join("repo");
    for name in ["index-v2.json", "index-v1.json", "entry.json", "entry.jar"] {
        assert!(repo.join(name).is_file(), "{name} was not mirrored");
    }
    let mirrored_apk = repo.join("io.alexis900.neolists_33.apk");
    assert_eq!(
        std::fs::read(&mirrored_apk).unwrap(),
        std::fs::read(source.join("io.alexis900.neolists_33.apk")).unwrap()
    );
    assert_eq!(
        std::fs::read(repo.join("index-v2.json")).unwrap(),
        std::fs::read(source.join("index-v2.json")).unwrap()
    );

    let result = mirror(&base, &output, &[]);
    assert!(result.status.success());
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(stdout.contains("skipped 1 unchanged"), "{stdout}");
    assert!(stdout.contains("mirrored 0 file(s)"), "{stdout}");

    let result = mirror(&base, &output, &["--force"]);
    assert!(result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stdout).contains("mirrored 1 file(s)"),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
}

#[test]
fn mirror_rejects_corrupted_apks_and_missing_indexes() {
    let (Some(apk), Some(aapt2), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let source = build_repo(dir.path(), &apk, &aapt2, &apksigner);
    let corrupted = dir.path().join("corrupted");
    let corrupted_repo = corrupted.join("repo");
    std::fs::create_dir_all(&corrupted_repo).unwrap();
    for entry in std::fs::read_dir(&source).unwrap() {
        let path = entry.unwrap().path();
        std::fs::copy(&path, corrupted_repo.join(path.file_name().unwrap())).unwrap();
    }
    let apk_path = corrupted_repo.join("io.alexis900.neolists_33.apk");
    let mut bytes = std::fs::read(&apk_path).unwrap();
    bytes.push(0);
    std::fs::write(&apk_path, bytes).unwrap();
    let port = file_server(corrupted);
    let output = dir.path().join("bad-mirror");
    let result = mirror(&format!("http://127.0.0.1:{port}"), &output, &[]);
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("expected") || stderr.contains("larger than"),
        "{stderr}"
    );
    assert!(!output.join("repo/index-v2.json").exists());

    let empty = dir.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let port = file_server(empty);
    let result = mirror(
        &format!("http://127.0.0.1:{port}"),
        &dir.path().join("empty-mirror"),
        &[],
    );
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("HTTP 404"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn sha256_file(path: &Path) -> String {
    let output = Command::new("sha256sum").arg(path).output().unwrap();
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

#[test]
fn mirror_advanced_flags_download_archive_logs_signatures_and_sources() {
    let (Some(apk), Some(aapt2), Some(apksigner)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_AAPT2"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: APK or Android build-tools env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let repo = build_repo(dir.path(), &apk, &aapt2, &apksigner);
    let source_name = "io.alexis900.neolists_33_src.tar.gz";
    std::fs::write(repo.join(source_name), b"source tarball").unwrap();
    std::fs::write(repo.join("io.alexis900.neolists_33.log.gz"), b"log").unwrap();
    for name in [
        "index-v2.json.asc",
        "index-v1.json.asc",
        "entry.json.asc",
        "io.alexis900.neolists_33.apk.asc",
        source_name_with_asc(source_name).as_str(),
    ] {
        std::fs::write(repo.join(name), b"signature").unwrap();
    }

    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(repo.join("index-v2.json")).unwrap()).unwrap();
    let version = index["packages"]["io.alexis900.neolists"]["versions"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .next()
        .unwrap();
    version["src"] = serde_json::json!({
        "name": format!("/{source_name}"),
        "sha256": sha256_file(&repo.join(source_name)),
        "size": std::fs::metadata(repo.join(source_name)).unwrap().len(),
    });
    let mut index_bytes = serde_json::to_vec_pretty(&index).unwrap();
    index_bytes.push(b'\n');
    std::fs::write(repo.join("index-v2.json"), &index_bytes).unwrap();
    let mut entry: serde_json::Value =
        serde_json::from_slice(&std::fs::read(repo.join("entry.json")).unwrap()).unwrap();
    entry["index"]["sha256"] = serde_json::json!(sha256_file(&repo.join("index-v2.json")));
    entry["index"]["size"] = serde_json::json!(index_bytes.len());
    let entry_bytes = serde_json::to_vec_pretty(&entry).unwrap();
    std::fs::write(repo.join("entry.json"), &entry_bytes).unwrap();
    std::fs::remove_file(repo.join("entry.jar")).unwrap();
    assert!(
        Command::new("zip")
            .args(["-q", "-0", "-j"])
            .arg(repo.join("entry.jar"))
            .arg(repo.join("entry.json"))
            .status()
            .unwrap()
            .success()
    );

    let archive = repo.parent().unwrap().join("archive");
    std::fs::create_dir_all(&archive).unwrap();
    for entry in std::fs::read_dir(&repo).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            std::fs::copy(&path, archive.join(path.file_name().unwrap())).unwrap();
        }
    }

    let port = file_server(repo.parent().unwrap().to_path_buf());
    let base = format!("http://127.0.0.1:{port}");
    let output = dir.path().join("advanced");
    let result = mirror(
        &base,
        &output,
        &[
            "--src-tarballs",
            "--build-logs",
            "--pgp-signatures",
            "--archive",
        ],
    );
    assert!(
        result.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    for name in [
        "io.alexis900.neolists_33.apk",
        source_name,
        "io.alexis900.neolists_33.log.gz",
        "index-v2.json.asc",
        "index-v1.json.asc",
        "entry.json.asc",
    ] {
        assert!(
            output.join("repo").join(name).is_file(),
            "missing repo/{name}"
        );
    }
    for name in ["index-v2.json", "io.alexis900.neolists_33.apk"] {
        assert!(
            output.join("archive").join(name).is_file(),
            "missing archive/{name}"
        );
    }

    let plain = dir.path().join("plain");
    let result = mirror(&base, &plain, &[]);
    assert!(result.status.success());
    for name in [
        source_name,
        "io.alexis900.neolists_33.log.gz",
        "index-v2.json.asc",
    ] {
        assert!(
            !plain.join("repo").join(name).exists(),
            "{name} must be opt-in"
        );
    }
    assert!(!plain.join("archive").exists());

    let all = dir.path().join("all");
    let result = mirror(&base, &all, &["--all"]);
    assert!(result.status.success());
    assert!(all.join("repo").join(source_name).is_file());
    assert!(all.join("repo/index-v2.json.asc").is_file());
    assert!(all.join("archive/index-v2.json").is_file());
}

fn source_name_with_asc(name: &str) -> String {
    format!("{name}.asc")
}
