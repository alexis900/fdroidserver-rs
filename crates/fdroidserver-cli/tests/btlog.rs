use std::path::{Path, PathBuf};
use std::process::Command;

fn setup(dir: &Path) -> PathBuf {
    let repo = dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        repo.join("index-v2.json"),
        "{\"repo\":{\"address\":\"https://example.org/fdroid/repo\",\"timestamp\":1,\"name\":{\"en-US\":\"Test\"},\"description\":{\"en-US\":\"\"}},\"packages\":{}}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("index-v1.json"),
        "{\"repo\":{\"timestamp\":1,\"version\":17,\"name\":\"Test\",\"address\":\"https://example.org/fdroid/repo\",\"description\":\"\"},\"requests\":{},\"apps\":[],\"packages\":{}}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("entry.json"),
        "{\"timestamp\":1,\"version\":1,\"index\":{\"name\":\"/index-v2.json\",\"sha256\":\"00\",\"size\":1,\"numPackages\":0}}\n",
    )
    .unwrap();
    std::fs::write(repo.join("app.apk"), b"not really an apk").unwrap();
    std::fs::write(repo.join("index.xml"), b"<index></index>\n").unwrap();

    let stage = dir.join("stage");
    std::fs::create_dir_all(stage.join("META-INF")).unwrap();
    std::fs::write(stage.join("META-INF/TEST"), b"meta\n").unwrap();
    std::fs::write(stage.join("entry.json"), b"{}\n").unwrap();
    let status = Command::new("zip")
        .args(["-q", "-0", "-r"])
        .arg(repo.join("entry.jar"))
        .args(["entry.json", "META-INF"])
        .current_dir(&stage)
        .status()
        .unwrap();
    assert!(status.success());
    repo
}

fn btlog(repo: &Path, log: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["btlog", "--repo", repo.to_str().unwrap()])
        .args(["--git-repo", log.to_str().unwrap()])
        .args(extra)
        .output()
        .unwrap()
}

fn commit_count(log: &Path) -> u32 {
    let output = Command::new("git")
        .args(["-C", log.to_str().unwrap(), "rev-list", "--count", "HEAD"])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn btlog_records_normalized_indexes_and_filesystem_log() {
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
    let repo = setup(dir.path());
    let log = dir.path().join("binary_transparency");
    let output = btlog(&repo, &log, &[]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("btlog: committed"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    for name in [
        "index-v2.json",
        "index-v1.json",
        "entry.json",
        "entry.jar",
        "filesystemlog.json",
    ] {
        assert!(
            log.join("repo").join(name).is_file(),
            "{name} was not logged"
        );
    }
    assert_eq!(commit_count(&log), 2);

    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(log.join("repo/index-v2.json")).unwrap()).unwrap();
    assert_eq!(index["repo"]["timestamp"], 1);
    let fslog: serde_json::Value =
        serde_json::from_slice(&std::fs::read(log.join("repo/filesystemlog.json")).unwrap())
            .unwrap();
    assert!(fslog.get("app.apk").is_some());
    assert!(fslog.get("index-v2.json").is_some());

    let jar = std::fs::read(log.join("repo/entry.jar")).unwrap();
    assert!(
        jar.windows(b"META-INF/".len())
            .any(|window| window == b"META-INF/"),
        "META-INF entries must be kept"
    );
    assert!(
        !jar.windows(b"entry.json".len())
            .any(|window| window == b"entry.json"),
        "non-META-INF entries must be dropped"
    );

    let output = btlog(&repo, &log, &[]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("btlog: no changes"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(commit_count(&log), 2);

    std::fs::write(
        repo.join("index-v2.json"),
        "{\"repo\":{\"address\":\"https://example.org/fdroid/repo\",\"timestamp\":2,\"name\":{\"en-US\":\"Test\"},\"description\":{\"en-US\":\"\"}},\"packages\":{}}\n",
    )
    .unwrap();
    let output = btlog(&repo, &log, &["--dry-run"]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("would change"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(commit_count(&log), 2);

    let output = btlog(&repo, &log, &[]);
    assert!(output.status.success());
    let logged: serde_json::Value =
        serde_json::from_slice(&std::fs::read(log.join("repo/index-v2.json")).unwrap()).unwrap();
    assert_eq!(logged["repo"]["timestamp"], 2);
    assert_eq!(commit_count(&log), 3);
}

#[test]
fn btlog_requires_an_index() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("empty");
    std::fs::create_dir_all(&repo).unwrap();
    let output = btlog(&repo, &dir.path().join("log"), &[]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("missing index-v2.json"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn etag(bytes: &[u8]) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    format!("\"{:x}\"", hasher.finish())
}

fn http_server(root: PathBuf) -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0u8; 4096];
            let read = std::io::Read::read(&mut stream, &mut request).unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]);
            let mut parts = request.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
            let file = root.join(path.trim_start_matches('/'));
            let Ok(bytes) = std::fs::read(&file) else {
                let _ = std::io::Write::write_all(
                    &mut stream,
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            };
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {}\r\nConnection: close\r\n\r\n",
                bytes.len(),
                etag(&bytes)
            );
            let _ = std::io::Write::write_all(&mut stream, header.as_bytes());
            if method != "HEAD" {
                let _ = std::io::Write::write_all(&mut stream, &bytes);
            }
        }
    });
    port
}

fn btlog_url(url: &str, log: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["btlog", "--git-repo", log.to_str().unwrap()])
        .args(["--url", url])
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn btlog_polls_etags_and_logs_archive() {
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
    let www = dir.path().join("www");
    let repo = www.join("repo");
    let archive = www.join("archive");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&archive).unwrap();
    let index = |timestamp: i64| {
        format!(
            "{{\"repo\":{{\"address\":\"https://example.org/fdroid/repo\",\"timestamp\":{timestamp},\"name\":{{\"en-US\":\"Test\"}},\"description\":{{\"en-US\":\"\"}}}},\"packages\":{{}}}}\n"
        )
    };
    std::fs::write(repo.join("index-v2.json"), index(1)).unwrap();
    std::fs::write(
        repo.join("entry.json"),
        "{\"timestamp\":1,\"version\":1,\"index\":{\"name\":\"/index-v2.json\",\"sha256\":\"00\",\"size\":1,\"numPackages\":0}}\n",
    )
    .unwrap();
    std::fs::write(archive.join("index-v2.json"), index(1)).unwrap();
    let xml = b"<index><repo timestamp=\"1\"/></index>\n";
    std::fs::write(repo.join("index.xml"), xml).unwrap();
    std::fs::write(archive.join("index.xml"), xml).unwrap();

    let log = dir.path().join("binary_transparency");
    let port = http_server(www.clone());
    let url = format!("http://127.0.0.1:{port}");
    let output = btlog_url(&url, &log, &["--archive"]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(log.join("repo/index-v2.json").is_file());
    assert!(log.join("repo/index-v2.json.HTTP-headers.json").is_file());
    assert!(log.join("repo/index.xml").is_file());
    assert!(log.join("repo/index.xml.HTTP-headers.json").is_file());
    assert!(log.join("archive/index-v2.json").is_file());
    let count = commit_count(&log);
    assert!(count >= 2);

    let output = btlog_url(&url, &log, &["--archive"]);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("no changes"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(commit_count(&log), count);

    std::fs::write(repo.join("index-v2.json"), index(2)).unwrap();
    let output = btlog_url(&url, &log, &["--archive"]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(commit_count(&log), count + 1);
    let logged: serde_json::Value =
        serde_json::from_slice(&std::fs::read(log.join("repo/index-v2.json")).unwrap()).unwrap();
    assert_eq!(logged["repo"]["timestamp"], 2);
    let headers: serde_json::Value = serde_json::from_slice(
        &std::fs::read(log.join("repo/index-v2.json.HTTP-headers.json")).unwrap(),
    )
    .unwrap();
    assert!(headers.get("ETag").is_some());
}

#[test]
fn btlog_pushes_to_a_git_remote() {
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
    let repo = setup(dir.path());
    let log = dir.path().join("binary_transparency");
    let remote = dir.path().join("remote.git");
    assert!(
        Command::new("git")
            .args(["init", "--bare", "-q"])
            .arg(&remote)
            .status()
            .unwrap()
            .success()
    );
    let output = btlog(&repo, &log, &["--git-remote", remote.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = Command::new("git")
        .args([
            "--git-dir",
            remote.to_str().unwrap(),
            "ls-tree",
            "-r",
            "--name-only",
            "HEAD",
        ])
        .output()
        .unwrap();
    assert!(tree.status.success());
    let tree = String::from_utf8_lossy(&tree.stdout);
    assert!(tree.contains("repo/index-v2.json"), "{tree}");
    assert!(tree.contains("repo/index.xml"), "{tree}");

    let output = btlog(&repo, &log, &["--git-remote", remote.to_str().unwrap()]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("no changes"));
}
