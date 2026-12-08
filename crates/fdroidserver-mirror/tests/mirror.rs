use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use fdroidserver_mirror::{check_mirrors, configured_mirrors, normalize, probe};

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn index_json() -> String {
    format!(
        r#"{{
  "repo": {{
    "name": {{"en-US": "Test"}},
    "description": {{"en-US": ""}},
    "address": "https://example.org/fdroid/repo",
    "timestamp": 1
  }},
  "packages": {{
    "io.example.app": {{
      "metadata": {{"name": {{"en-US": "Example"}}, "added": 1, "lastUpdated": 1}},
      "versions": {{
        "{HASH}": {{
          "added": 1,
          "file": {{"name": "/app.apk", "sha256": "{HASH}", "size": 1}},
          "manifest": {{"versionName": "1.0", "versionCode": 1}}
        }}
      }}
    }}
  }}
}}"#
    )
}

fn spawn_server(body: Option<String>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(8) {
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

fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

#[test]
fn normalizes_urls() {
    assert_eq!(
        normalize(" https://mirror.example/fdroid/repo/// "),
        "https://mirror.example/fdroid/repo"
    );
}

#[test]
fn reads_address_and_mirrors_from_index() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index-v2.json"), index_json()).unwrap();
    let mut index: serde_json::Value = serde_json::from_str(&index_json()).unwrap();
    index["repo"]["mirrors"] = serde_json::json!([
        {"url": "https://mirror.example/fdroid/repo/"},
        {"url": "https://example.org/fdroid/repo"}
    ]);
    std::fs::write(
        dir.path().join("index-v2.json"),
        serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();
    let mirrors = configured_mirrors(dir.path()).unwrap();
    assert_eq!(
        mirrors,
        vec![
            "https://example.org/fdroid/repo".to_owned(),
            "https://mirror.example/fdroid/repo".to_owned()
        ]
    );
}

#[tokio::test]
async fn probes_healthy_and_broken_mirrors() {
    let good = spawn_server(Some(index_json()));
    let invalid = spawn_server(Some("{not json".to_owned()));
    let missing = spawn_server(None);
    let closed = closed_port();
    let urls = vec![
        format!("http://127.0.0.1:{good}/fdroid/repo/"),
        format!("http://127.0.0.1:{invalid}"),
        format!("http://127.0.0.1:{missing}"),
        format!("http://127.0.0.1:{closed}"),
        "ftp://mirror.example/repo".to_owned(),
    ];
    let statuses = check_mirrors(&urls, Duration::from_secs(5)).await;
    assert_eq!(statuses.len(), urls.len());
    assert!(statuses[0].healthy, "{:?}", statuses[0]);
    assert_eq!(statuses[0].http_status, Some(200));
    assert_eq!(statuses[0].packages, Some(1));
    assert_eq!(
        statuses[0].url,
        format!("http://127.0.0.1:{good}/fdroid/repo")
    );
    for status in &statuses[1..] {
        assert!(!status.healthy, "{status:?}");
        assert!(status.error.is_some(), "{status:?}");
    }
    assert_eq!(statuses[2].http_status, Some(404));

    let single = probe(
        &format!("http://127.0.0.1:{good}/fdroid/repo"),
        Duration::from_secs(5),
    )
    .await;
    assert!(single.healthy);
    assert!(single.elapsed_millis < 5_000);
}
