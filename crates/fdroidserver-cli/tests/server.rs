use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn http_get(port: u16, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let response = String::from_utf8_lossy(&response).into_owned();
    let status = response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    (status, response)
}

fn wait_for_server(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server did not start on port {port}");
}

fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn server_serves_repository_and_reports_health() {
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

    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let child = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "server",
            "--repo",
            repo.to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{port}"),
        ])
        .spawn()
        .unwrap();
    wait_for_server(port);

    let (status, body) = http_get(port, "/health");
    assert_eq!(status, 200);
    assert!(body.contains("\"status\":\"ok\""), "{body}");
    assert!(body.contains("\"packages\":1"), "{body}");

    let (status, body) = http_get(port, "/index-v2.json");
    assert_eq!(status, 200);
    assert!(body.contains("io.alexis900.neolists"));
    let lower = body.to_ascii_lowercase();
    assert!(lower.contains("cache-control: no-cache"));
    assert!(lower.contains("content-type: application/json"));

    let (status, body) = http_get(port, "/io.alexis900.neolists_33.apk");
    assert_eq!(status, 200);
    let lower = body.to_ascii_lowercase();
    assert!(lower.contains("cache-control: public, max-age=31536000, immutable"));
    assert!(lower.contains("content-type: application/vnd.android.package-archive"));

    let (status, _) = http_get(port, "/missing.json");
    assert_eq!(status, 404);

    std::fs::write(repo.join("index-v2.json"), b"corrupted").unwrap();
    let (status, body) = http_get(port, "/health");
    assert_eq!(status, 503);
    assert!(body.contains("\"status\":\"invalid\""), "{body}");

    stop(child);
}
