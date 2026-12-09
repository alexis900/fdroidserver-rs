//! Shared hashing, time and atomic file helpers.

use std::path::Path;

use regex::Regex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

pub(crate) fn file_has_bytes(path: &Path, bytes: &[u8]) -> bool {
    std::fs::read(path).ok().as_deref() == Some(bytes)
}

pub(crate) fn write_if_changed(path: &Path, bytes: &[u8]) -> Result<bool> {
    if file_has_bytes(path, bytes) {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    Ok(true)
}

pub(crate) fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

pub(crate) fn millis(time: SystemTime) -> i64 {
    i64::try_from(
        time.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

pub(crate) fn modified_millis(path: &Path) -> Result<i64> {
    // fdroidserver converts file mtimes through a second-resolution datetime.
    let modified = std::fs::metadata(path)?.modified()?;
    Ok(millis(modified) / 1000 * 1000)
}

pub(crate) fn now_millis() -> i64 {
    // fdroidserver derives the repo timestamp from a second-resolution datetime.
    millis(SystemTime::now()) / 1000 * 1000
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn file_sha256(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

pub(crate) fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    std::io::Write::write_all(&mut file, contents)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

pub(crate) fn capture_xml_attribute(tag: &str, pattern: &str) -> Option<String> {
    Regex::new(pattern)
        .ok()?
        .captures(tag)
        .and_then(|captures| captures.get(1))
        .map(|value| value.as_str().to_owned())
}
