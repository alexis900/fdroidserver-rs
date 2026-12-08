use std::io::Write;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use fdroidserver_repo::JarSigner;
use fdroidserver_repo::signer::SocketJarSigner;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn signer_uses_pkcs11_hsm() {
    let (Some(module), Some(token), Some(pin), Some(key), Some(cert), Some(jarsigner)) = (
        env("FDROIDSERVER_HSM_MODULE"),
        env("FDROIDSERVER_HSM_TOKEN"),
        env("FDROIDSERVER_HSM_PIN"),
        env("FDROIDSERVER_HSM_KEY"),
        env("FDROIDSERVER_HSM_CERT"),
        env("FDROIDSERVER_TEST_JARSIGNER"),
    ) else {
        eprintln!("skipping: HSM or jarsigner env is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("signer.sock");
    let child = Command::new(env!("CARGO_BIN_EXE_fdroidserver-signer"))
        .env("FDROIDSERVER_SIGNER_SOCKET", &socket)
        .env("FDROIDSERVER_HSM_MODULE", &module)
        .env("FDROIDSERVER_HSM_TOKEN", &token)
        .env("FDROIDSERVER_HSM_PIN", &pin)
        .env("FDROIDSERVER_HSM_KEY", &key)
        .env("FDROIDSERVER_HSM_CERT", &cert)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && !socket.exists() {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(socket.exists(), "signer socket was not created");

    let jar = dir.path().join("entry.jar");
    let file = std::fs::File::create(&jar).unwrap();
    let mut zip = zip::ZipWriter::new(file);
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("entry.json", options).unwrap();
    zip.write_all(br#"{"timestamp":1}"#).unwrap();
    zip.finish().unwrap();

    SocketJarSigner::new(&socket).sign(&jar).unwrap();
    let output = Command::new(jarsigner)
        .args(["-verify"])
        .arg(&jar)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    stop(child);
}
