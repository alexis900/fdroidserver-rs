//! Minimal native ADB client for `install` and `dumpsys`.
//!
//! Speaks the ADB server protocol directly over TCP. No `adb` binary is used.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AdbError {
    #[error("ADB I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ADB server error: {0}")]
    Server(String),
    #[error("ADB protocol error: {0}")]
    Protocol(String),
    #[error("package installation failed: {0}")]
    Install(String),
}

#[derive(Debug, Clone)]
pub struct AdbClient {
    address: String,
    serial: Option<String>,
}

impl AdbClient {
    pub fn new(address: impl Into<String>, serial: Option<String>) -> Self {
        Self {
            address: address.into(),
            serial,
        }
    }

    pub fn install(&self, apk: &Path) -> Result<(), AdbError> {
        let name = format!(
            "neostore-{}.apk",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        );
        let remote = format!("/data/local/tmp/{name}");
        self.push(apk, &remote)?;
        let output = self.shell(&format!("pm install -r {remote}"))?;
        let _ = self.shell(&format!("rm -f {remote}"));
        if !output.contains("Success") {
            return Err(AdbError::Install(output.trim().to_owned()));
        }
        Ok(())
    }

    pub fn dumpsys(&self, package: &str) -> Result<String, AdbError> {
        self.shell(&format!("dumpsys package {package}"))
    }

    fn push(&self, apk: &Path, remote: &str) -> Result<(), AdbError> {
        let mut stream = self.service("sync:")?;
        stream.write_all(b"SEND")?;
        stream.write_all(&(remote.len() as u32).to_le_bytes())?;
        stream.write_all(remote.as_bytes())?;
        read_okay(&mut stream)?;
        let mut file = std::fs::File::open(apk)?;
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            stream.write_all(b"DATA")?;
            stream.write_all(&(read as u32).to_le_bytes())?;
            stream.write_all(&buffer[..read])?;
        }
        stream.write_all(b"DONE")?;
        stream.write_all(&0u32.to_le_bytes())?;
        read_okay(&mut stream)?;
        Ok(())
    }

    fn shell(&self, command: &str) -> Result<String, AdbError> {
        let mut stream = self.service(&format!("shell:{command}"))?;
        let mut output = Vec::new();
        stream.read_to_end(&mut output)?;
        Ok(String::from_utf8_lossy(&output).into_owned())
    }

    fn service(&self, service: &str) -> Result<TcpStream, AdbError> {
        let mut stream = TcpStream::connect(&self.address)?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
        let transport = match &self.serial {
            Some(serial) => format!("host:transport:{serial}"),
            None => "host:transport-any".to_owned(),
        };
        request(&mut stream, &transport)?;
        read_okay(&mut stream)?;
        request(&mut stream, service)?;
        read_okay(&mut stream)?;
        Ok(stream)
    }
}

fn request(stream: &mut TcpStream, payload: &str) -> Result<(), AdbError> {
    stream.write_all(format!("{:04x}", payload.len()).as_bytes())?;
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;
    Ok(())
}

fn read_okay(stream: &mut TcpStream) -> Result<(), AdbError> {
    let mut status = [0u8; 4];
    stream.read_exact(&mut status)?;
    match &status {
        b"OKAY" => Ok(()),
        b"FAIL" => {
            let mut length = [0u8; 4];
            stream.read_exact(&mut length)?;
            let length =
                usize::from_str_radix(std::str::from_utf8(&length).unwrap_or("0"), 16).unwrap_or(0);
            let mut message = vec![0u8; length];
            stream.read_exact(&mut message)?;
            Err(AdbError::Server(
                String::from_utf8_lossy(&message).into_owned(),
            ))
        }
        other => Err(AdbError::Protocol(format!(
            "unexpected ADB status {:?}",
            String::from_utf8_lossy(other)
        ))),
    }
}
