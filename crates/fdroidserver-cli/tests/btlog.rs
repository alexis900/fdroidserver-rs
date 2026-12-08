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
        .args(["--url", "https://example.org/fdroid"])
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
