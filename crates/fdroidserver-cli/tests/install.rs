use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::mpsc;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn read_request(stream: &mut TcpStream) -> String {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).unwrap();
    let length = usize::from_str_radix(std::str::from_utf8(&length).unwrap(), 16).unwrap();
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).unwrap();
    String::from_utf8_lossy(&payload).into_owned()
}

fn read_exact(stream: &mut TcpStream, length: usize) -> Vec<u8> {
    let mut data = vec![0u8; length];
    stream.read_exact(&mut data).unwrap();
    data
}

fn spawn_mock(version_code: i64) -> (u16, mpsc::Receiver<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut log = Vec::new();
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let transport = read_request(&mut stream);
            stream.write_all(b"OKAY").unwrap();
            let service = read_request(&mut stream);
            stream.write_all(b"OKAY").unwrap();
            log.push(format!("{transport} -> {service}"));
            if service == "sync:" {
                let kind = read_exact(&mut stream, 4);
                assert_eq!(kind, b"SEND");
                let length = u32::from_le_bytes(read_exact(&mut stream, 4).try_into().unwrap());
                let path = String::from_utf8(read_exact(&mut stream, length as usize)).unwrap();
                log.push(format!("push {path}"));
                stream.write_all(b"OKAY").unwrap();
                loop {
                    let kind = read_exact(&mut stream, 4);
                    match kind.as_slice() {
                        b"DATA" => {
                            let length =
                                u32::from_le_bytes(read_exact(&mut stream, 4).try_into().unwrap());
                            let _ = read_exact(&mut stream, length as usize);
                        }
                        b"DONE" => {
                            let _ = read_exact(&mut stream, 4);
                            stream.write_all(b"OKAY").unwrap();
                            break;
                        }
                        other => panic!("unexpected sync command {other:?}"),
                    }
                }
            } else if service.starts_with("shell:pm install") {
                stream.write_all(b"Success\n").unwrap();
            } else if service.starts_with("shell:rm") {
                stream.write_all(b"").unwrap();
            } else if service.starts_with("shell:dumpsys") {
                stream
                    .write_all(format!("  versionCode={version_code} minSdk=26\n").as_bytes())
                    .unwrap();
            }
        }
        sender.send(log).unwrap();
    });
    (port, receiver)
}

#[test]
fn install_uses_native_adb_and_checks_version_code() {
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
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::copy(&apk, repo.join("io.alexis900.neolists_33.apk")).unwrap();
    let (port, log) = spawn_mock(33);
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "install",
            "io.alexis900.neolists",
            "--repo",
            repo.to_str().unwrap(),
            "--adb-server",
            &format!("127.0.0.1:{port}"),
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
        String::from_utf8_lossy(&output.stdout)
            .contains("installed io.alexis900.neolists 0.13.0 (33)"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let log = log.recv().unwrap();
    assert!(
        log.iter()
            .any(|line| line.contains("host:transport-any -> sync:"))
    );
    assert!(
        log.iter()
            .any(|line| line.contains("push /data/local/tmp/"))
    );
    assert!(log.iter().any(|line| line.contains("shell:pm install -r")));

    let (port, _log) = spawn_mock(1);
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([
            "install",
            "io.alexis900.neolists",
            "--repo",
            repo.to_str().unwrap(),
            "--adb-server",
            &format!("127.0.0.1:{port}"),
            "--aapt2",
            &aapt2,
            "--apksigner",
            &apksigner,
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("versionCode"));
}

#[test]
fn install_no_skips_without_touching_adb() {
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args(["install", "--no"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("install skipped"));
}
