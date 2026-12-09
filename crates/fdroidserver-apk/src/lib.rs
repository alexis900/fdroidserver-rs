//! APK inspection and signature verification.
//!
//! Manifests and resources are parsed by `aapt2-rs`; APK signatures are
//! verified natively through `apksigner-rs`. No external process, database or
//! network access is used.

use std::path::{Path, PathBuf};
use std::time::Duration;

use apksigner_rs::{SignatureError, verify_apk_signature_bytes};

pub use aapt2_rs as manifest;
pub use aapt2_rs::resources;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApkReport {
    pub package_name: String,
    pub version_code: i64,
    pub version_name: String,
    pub min_sdk: i32,
    pub target_sdk: i32,
    pub max_sdk: Option<i32>,
    pub signer_sha256: String,
    pub has_multiple_signers: bool,
    pub permissions: Vec<Permission>,
    pub permissions_sdk_23: Vec<Permission>,
    pub features: Vec<String>,
    pub native_code: Vec<String>,
    pub signature_schemes: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub verified_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Permission {
    pub name: String,
    pub max_sdk_version: Option<i32>,
}

#[derive(Debug, Error)]
pub enum ApkError {
    #[error("APK tool failed: {0}")]
    Tool(String),
    #[error("APK verification timed out")]
    Timeout,
    #[error("invalid APK metadata: {0}")]
    Invalid(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[async_trait]
pub trait ApkVerifier: Send + Sync {
    async fn verify(&self, path: &Path) -> Result<ApkReport, ApkError>;
}

#[derive(Debug, Clone)]
pub struct CommandApkVerifier {
    _timeout: Duration,
}

impl CommandApkVerifier {
    /// The tool arguments are kept for API compatibility; manifests and
    /// signatures are parsed natively and no external tool is executed.
    pub fn new(_aapt2: PathBuf, _apksigner: PathBuf, timeout: Duration) -> Self {
        Self { _timeout: timeout }
    }

    /// Kept for API compatibility; verification is always native.
    pub fn with_sandbox(self, _bwrap: Option<PathBuf>) -> Self {
        self
    }

    pub async fn verify_path(&self, path: &Path) -> Result<ApkReport, ApkError> {
        let info =
            manifest::parse_apk(path).map_err(|error| ApkError::Invalid(error.to_string()))?;
        let bytes = std::fs::read(path)?;
        match verify_apk_signature_bytes(&bytes) {
            Ok(native) => Ok(report_from_manifest(
                info,
                native.signer_sha256,
                native.schemes,
                native.has_multiple_signers,
            )),
            Err(SignatureError::Unsupported(algorithm)) => Err(ApkError::Invalid(format!(
                "unsupported APK signature algorithm {algorithm:#x}"
            ))),
            Err(error) => Err(ApkError::Invalid(error.to_string())),
        }
    }
}

#[async_trait]
impl ApkVerifier for CommandApkVerifier {
    async fn verify(&self, path: &Path) -> Result<ApkReport, ApkError> {
        self.verify_path(path).await
    }
}

fn report_from_manifest(
    info: manifest::ManifestInfo,
    signer_sha256: String,
    signature_schemes: Vec<String>,
    has_multiple_signers: bool,
) -> ApkReport {
    ApkReport {
        package_name: info.package_name,
        version_code: info.version_code,
        version_name: info.version_name,
        min_sdk: info.min_sdk,
        target_sdk: info.target_sdk,
        max_sdk: info.max_sdk,
        signer_sha256,
        has_multiple_signers,
        permissions: info
            .permissions
            .into_iter()
            .map(|permission| Permission {
                name: permission.name,
                max_sdk_version: permission.max_sdk_version,
            })
            .collect(),
        permissions_sdk_23: info
            .permissions_sdk_23
            .into_iter()
            .map(|permission| Permission {
                name: permission.name,
                max_sdk_version: permission.max_sdk_version,
            })
            .collect(),
        features: info.features,
        native_code: info.native_code,
        signature_schemes,
        verified_at: OffsetDateTime::now_utc(),
    }
}
