//! Isolated `entry.jar` signer boundary over a Unix domain socket.
//!
//! The publication process never holds the signing key when this transport is
//! configured. The signer process exposes only a Unix socket, has no database
//! credentials and does not open network listeners.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::{JarSigner, RepoError};

#[derive(Debug, Serialize, Deserialize)]
struct SignRequest {
    jar: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SignResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Signs `entry.jar` through a Unix socket instead of touching the keystore.
#[derive(Debug, Clone)]
pub struct SocketJarSigner {
    socket: std::path::PathBuf,
}

impl SocketJarSigner {
    pub fn new(socket: impl Into<std::path::PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    fn sign_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, RepoError> {
        let mut stream = UnixStream::connect(&self.socket).map_err(|error| {
            RepoError::Signing(format!(
                "connecting to signer {}: {error}",
                self.socket.display()
            ))
        })?;
        let timeout = Some(std::time::Duration::from_secs(120));
        let _ = stream.set_read_timeout(timeout);
        let _ = stream.set_write_timeout(timeout);
        let request = SignRequest {
            jar: STANDARD.encode(bytes),
        };
        let mut payload = serde_json::to_vec(&request)?;
        payload.push(b'\n');
        stream
            .write_all(&payload)
            .map_err(|error| RepoError::Signing(error.to_string()))?;
        stream
            .flush()
            .map_err(|error| RepoError::Signing(error.to_string()))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|error| RepoError::Signing(error.to_string()))?;
        if line.trim().is_empty() {
            return Err(RepoError::Signing(
                "signer closed the connection without a response".to_owned(),
            ));
        }
        let response: SignResponse =
            serde_json::from_str(&line).map_err(|error| RepoError::Signing(error.to_string()))?;
        if let Some(error) = response.error {
            return Err(RepoError::Signing(error));
        }
        let encoded = response
            .jar
            .ok_or_else(|| RepoError::Signing("signer returned no JAR".to_owned()))?;
        STANDARD
            .decode(encoded)
            .map_err(|error| RepoError::Signing(error.to_string()))
    }
}

impl JarSigner for SocketJarSigner {
    fn sign(&self, jar: &Path) -> Result<(), RepoError> {
        let bytes = std::fs::read(jar)?;
        let signed = self.sign_bytes(&bytes)?;
        std::fs::write(jar, signed)?;
        Ok(())
    }
}

/// Serves signing requests for a single jar at a time. Intended for the
/// `fdroidserver-signer` binary and for integration tests.
pub fn serve_signer(
    listener: std::os::unix::net::UnixListener,
    signer: std::sync::Arc<dyn JarSigner>,
) -> Result<(), RepoError> {
    for connection in listener.incoming() {
        let stream = connection.map_err(|error| RepoError::Signing(error.to_string()))?;
        if let Err(error) = handle(stream, signer.as_ref()) {
            eprintln!("fdroidserver-signer: {error}");
        }
    }
    Ok(())
}

fn handle(stream: UnixStream, signer: &dyn JarSigner) -> Result<(), RepoError> {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(120)));
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let response = match serde_json::from_str::<SignRequest>(line.trim()) {
        Ok(request) => match STANDARD.decode(request.jar) {
            Ok(bytes) => match sign_temp(signer, &bytes) {
                Ok(signed) => SignResponse {
                    jar: Some(STANDARD.encode(signed)),
                    error: None,
                },
                Err(error) => SignResponse {
                    jar: None,
                    error: Some(error.to_string()),
                },
            },
            Err(error) => SignResponse {
                jar: None,
                error: Some(error.to_string()),
            },
        },
        Err(error) => SignResponse {
            jar: None,
            error: Some(error.to_string()),
        },
    };
    let mut payload = serde_json::to_vec(&response)?;
    payload.push(b'\n');
    let mut stream = reader.into_inner();
    stream.write_all(&payload)?;
    stream.flush()?;
    Ok(())
}

fn sign_temp(signer: &dyn JarSigner, bytes: &[u8]) -> Result<Vec<u8>, RepoError> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let path = std::env::temp_dir().join(format!(
        "fdroidserver-signer-{}-{nanos}.jar",
        std::process::id()
    ));
    std::fs::write(&path, bytes)?;
    let result = signer
        .sign(&path)
        .and_then(|()| std::fs::read(&path).map_err(RepoError::Io));
    let _ = std::fs::remove_file(&path);
    result
}
