//! Isolated repository signer.
//!
//! This process only holds the `entry.jar` signing key and exposes a Unix
//! domain socket. It refuses to start with database credentials in its
//! environment and never opens a TCP listener.

use std::io::Read;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use fdroidserver_repo::JarSigner;
use fdroidserver_repo::signer::serve_signer;

fn main() -> Result<()> {
    if std::env::var_os("FDROIDSERVER_DATABASE_URL").is_some() {
        bail!("fdroidserver-signer must not receive FDROIDSERVER_DATABASE_URL");
    }
    let socket =
        path("FDROIDSERVER_SIGNER_SOCKET").context("FDROIDSERVER_SIGNER_SOCKET is required")?;
    let pem_key = path("FDROIDSERVER_REPO_KEY");
    let pem_cert = path("FDROIDSERVER_REPO_CERT");
    let key_alias = std::env::var("FDROIDSERVER_REPO_KEY_ALIAS")
        .unwrap_or_else(|_| "fdroidserver-rs".to_owned());

    if let Ok(metadata) = std::fs::symlink_metadata(&socket) {
        if metadata.file_type().is_socket() {
            std::fs::remove_file(&socket).context("removing stale signer socket")?;
        } else {
            bail!("{} exists and is not a socket", socket.display());
        }
    }
    if let Some(parent) = socket.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(&socket)
        .with_context(|| format!("binding signer socket {}", socket.display()))?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .context("restricting signer socket permissions")?;

    let prefer_pem = pem_key.is_some()
        || pem_cert.is_some()
        || std::env::var_os("FDROIDSERVER_REPO_KEYSTORE").is_some();
    let signer: Arc<dyn JarSigner> = if !prefer_pem
        && let (Some(module), Some(token), Some(pin), Some(key_label), Some(cert)) = (
            path("FDROIDSERVER_HSM_MODULE"),
            std::env::var("FDROIDSERVER_HSM_TOKEN").ok(),
            std::env::var("FDROIDSERVER_HSM_PIN").ok(),
            std::env::var("FDROIDSERVER_HSM_KEY").ok(),
            path("FDROIDSERVER_HSM_CERT"),
        ) {
        let cert_pem = std::fs::read_to_string(cert)?;
        Arc::new(HsmJarSigner {
            inner: std::sync::Mutex::new(
                apksigner_rs::hsm::HsmSigner::open(
                    module.to_str().unwrap_or_default(),
                    &token,
                    &pin,
                    &key_label,
                    &cert_pem,
                )
                .map_err(|error| anyhow::anyhow!(error.to_string()))?,
            ),
            alias: key_alias,
        })
    } else {
        match (pem_key, pem_cert) {
            (Some(key), Some(cert)) => Arc::new(PemJarSigner {
                key: std::fs::read_to_string(key)?,
                cert: std::fs::read_to_string(cert)?,
                alias: key_alias,
            }),
            _ => {
                let keystore = path("FDROIDSERVER_REPO_KEYSTORE").context(
                    "FDROIDSERVER_REPO_KEYSTORE or FDROIDSERVER_REPO_KEY/CERT is required",
                )?;
                let storepass = std::env::var("FDROIDSERVER_REPO_STOREPASS")
                    .context("FDROIDSERVER_REPO_STOREPASS is required")?;
                let identity = apksigner_rs::pkcs12::load_pkcs12_entry(
                    &std::fs::read(keystore)?,
                    &storepass,
                    &key_alias,
                )
                .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                Arc::new(PemJarSigner {
                    key: identity.key_pem(),
                    cert: identity.cert_pem(),
                    alias: key_alias,
                })
            }
        }
    };
    eprintln!("fdroidserver-signer listening on {}", socket.display());
    serve_signer(listener, signer).context("serving signing requests")
}

struct HsmJarSigner {
    inner: std::sync::Mutex<apksigner_rs::hsm::HsmSigner>,
    alias: String,
}

impl JarSigner for HsmJarSigner {
    fn sign(&self, jar: &std::path::Path) -> Result<(), fdroidserver_repo::RepoError> {
        let file = std::fs::File::open(jar)?;
        let mut archive = zip::ZipArchive::new(file)?;
        let mut entry = Vec::new();
        archive
            .by_name("entry.json")
            .map_err(|error| fdroidserver_repo::RepoError::Verification(error.to_string()))?
            .read_to_end(&mut entry)?;
        drop(archive);
        let inner = self
            .inner
            .lock()
            .map_err(|_| fdroidserver_repo::RepoError::Signing("HSM lock poisoned".to_owned()))?;
        apksigner_rs::jar::sign_jar_v1_with_key("entry.json", &entry, &*inner, &self.alias, jar)
            .map_err(|error| fdroidserver_repo::RepoError::Signing(error.to_string()))
    }
}

struct PemJarSigner {
    key: String,
    cert: String,
    alias: String,
}

impl JarSigner for PemJarSigner {
    fn sign(&self, jar: &std::path::Path) -> Result<(), fdroidserver_repo::RepoError> {
        let file = std::fs::File::open(jar)?;
        let mut archive = zip::ZipArchive::new(file)?;
        let mut entry = Vec::new();
        archive
            .by_name("entry.json")
            .map_err(|error| fdroidserver_repo::RepoError::Verification(error.to_string()))?
            .read_to_end(&mut entry)?;
        apksigner_rs::jar::sign_jar_v1(
            "entry.json",
            &entry,
            &self.key,
            &self.cert,
            &self.alias,
            jar,
        )
        .map_err(|error| fdroidserver_repo::RepoError::Signing(error.to_string()))
    }
}

fn path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}
