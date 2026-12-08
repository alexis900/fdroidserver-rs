//! Isolated repository signer.
//!
//! This process only holds the `entry.jar` signing key and exposes a Unix
//! domain socket. It refuses to start with database credentials in its
//! environment and never opens a TCP listener.

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use fdroidserver_repo::signer::serve_signer;
use fdroidserver_repo::{CommandJarSigner, JarSigner};

fn main() -> Result<()> {
    if std::env::var_os("FDROIDSERVER_DATABASE_URL").is_some() {
        bail!("fdroidserver-signer must not receive FDROIDSERVER_DATABASE_URL");
    }
    let socket =
        path("FDROIDSERVER_SIGNER_SOCKET").context("FDROIDSERVER_SIGNER_SOCKET is required")?;
    let apksigner = path("FDROIDSERVER_APKSIGNER").unwrap_or_else(|| PathBuf::from("apksigner"));
    let keystore =
        path("FDROIDSERVER_REPO_KEYSTORE").context("FDROIDSERVER_REPO_KEYSTORE is required")?;
    let storepass = std::env::var("FDROIDSERVER_REPO_STOREPASS")
        .context("FDROIDSERVER_REPO_STOREPASS is required")?;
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

    let signer: Arc<dyn JarSigner> = Arc::new(CommandJarSigner {
        apksigner,
        keystore,
        storepass,
        key_alias,
    });
    eprintln!("fdroidserver-signer listening on {}", socket.display());
    serve_signer(listener, signer).context("serving signing requests")
}

fn path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}
