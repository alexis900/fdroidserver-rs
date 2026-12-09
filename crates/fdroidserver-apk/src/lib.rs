//! APK inspection and signature verification.
//!
//! Manifests and resources are parsed by `aapt2-rs`; APK signatures are
//! verified natively through `apksigner-rs`, with an `apksigner` fallback for
//! unsupported schemes. No database or network access is used.

use std::path::{Path, PathBuf};
use std::process::Stdio;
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
enum Sandbox {
    /// Runs tools inside a bubblewrap namespace with no network, a read-only
    /// root and a private writable `/tmp`.
    Bwrap(PathBuf),
    /// Only for controlled environments without user namespaces.
    None,
}

impl Sandbox {
    fn from_env() -> Self {
        let mode = std::env::var("FDROIDSERVER_APK_SANDBOX").unwrap_or_default();
        if matches!(mode.as_str(), "off" | "none" | "0") {
            return Self::None;
        }
        let bwrap = std::env::var_os("FDROIDSERVER_BWRAP")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("bwrap"));
        Self::Bwrap(resolve_tool(bwrap))
    }
}

#[derive(Debug, Clone)]
pub struct CommandApkVerifier {
    apksigner: PathBuf,
    timeout: Duration,
    sandbox: Sandbox,
}

impl CommandApkVerifier {
    /// The first argument is kept for API compatibility; manifests are parsed
    /// natively and `aapt2` is no longer executed.
    pub fn new(_aapt2: PathBuf, apksigner: PathBuf, timeout: Duration) -> Self {
        Self {
            apksigner: resolve_tool(apksigner),
            timeout,
            sandbox: Sandbox::from_env(),
        }
    }

    /// Overrides the sandbox. `None` disables it and must only be used in
    /// controlled environments.
    pub fn with_sandbox(mut self, bwrap: Option<PathBuf>) -> Self {
        self.sandbox = match bwrap {
            Some(path) => Sandbox::Bwrap(resolve_tool(path)),
            None => Sandbox::None,
        };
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
            Err(SignatureError::Unsupported(_)) => {
                let signature = self
                    .run(
                        &self.apksigner,
                        &["verify", "--print-certs", "--verbose"],
                        path,
                    )
                    .await?;
                let (signer, schemes) = parse_signature_text(&signature)?;
                Ok(report_from_manifest(info, signer, schemes, false))
            }
            Err(error) => Err(ApkError::Invalid(error.to_string())),
        }
    }

    async fn run(&self, program: &Path, prefix: &[&str], path: &Path) -> Result<String, ApkError> {
        let mut tool_args: Vec<String> = prefix.iter().map(|item| (*item).to_owned()).collect();
        let (program, args) = match &self.sandbox {
            Sandbox::None => {
                tool_args.push(path.to_string_lossy().into_owned());
                (program.to_path_buf(), tool_args)
            }
            Sandbox::Bwrap(bwrap) => {
                let parent = path
                    .parent()
                    .ok_or_else(|| ApkError::Invalid("APK path has no parent".to_owned()))?;
                let file = path
                    .file_name()
                    .ok_or_else(|| ApkError::Invalid("APK path has no file name".to_owned()))?;
                let mut args = vec![
                    "--unshare-all".to_owned(),
                    "--die-with-parent".to_owned(),
                    "--new-session".to_owned(),
                    "--cap-drop".to_owned(),
                    "ALL".to_owned(),
                    "--clearenv".to_owned(),
                    "--ro-bind".to_owned(),
                    "/".to_owned(),
                    "/".to_owned(),
                    "--dev".to_owned(),
                    "/dev".to_owned(),
                    "--proc".to_owned(),
                    "/proc".to_owned(),
                    "--tmpfs".to_owned(),
                    "/run".to_owned(),
                    "--tmpfs".to_owned(),
                    "/tmp".to_owned(),
                    "--dir".to_owned(),
                    "/tmp/verify".to_owned(),
                    "--ro-bind".to_owned(),
                    parent.to_string_lossy().into_owned(),
                    "/tmp/verify".to_owned(),
                    "--setenv".to_owned(),
                    "PATH".to_owned(),
                    "/usr/bin:/bin".to_owned(),
                    "--setenv".to_owned(),
                    "TMPDIR".to_owned(),
                    "/tmp".to_owned(),
                    "--chdir".to_owned(),
                    "/tmp".to_owned(),
                ];
                if let Ok(java_home) = std::env::var("JAVA_HOME")
                    && !java_home.is_empty()
                {
                    args.extend(["--setenv".to_owned(), "JAVA_HOME".to_owned(), java_home]);
                }
                args.push("--".to_owned());
                args.push(program.to_string_lossy().into_owned());
                args.extend(tool_args);
                args.push(format!("/tmp/verify/{}", file.to_string_lossy()));
                (bwrap.clone(), args)
            }
        };
        let future = tokio::process::Command::new(&program)
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        let output = tokio::time::timeout(self.timeout, future)
            .await
            .map_err(|_| ApkError::Timeout)??;
        if !output.status.success() {
            return Err(ApkError::Tool(format!(
                "{} failed: {}{}",
                program.display(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

#[async_trait]
impl ApkVerifier for CommandApkVerifier {
    async fn verify(&self, path: &Path) -> Result<ApkReport, ApkError> {
        self.verify_path(path).await
    }
}

struct BadgingInfo {
    package_name: String,
    version_code: i64,
    version_name: String,
    min_sdk: i32,
    target_sdk: i32,
    max_sdk: Option<i32>,
    permissions: Vec<Permission>,
    permissions_sdk_23: Vec<Permission>,
    features: Vec<String>,
    native_code: Vec<String>,
}

fn parse_badging(badging: &str) -> Result<BadgingInfo, ApkError> {
    let package_line = badging
        .lines()
        .find(|line| line.starts_with("package:"))
        .ok_or_else(|| ApkError::Invalid("aapt2 did not report a package".to_owned()))?;
    let package_name = quoted(package_line, "name")
        .ok_or_else(|| ApkError::Invalid("missing package name".to_owned()))?
        .to_owned();
    let version_code = quoted(package_line, "versionCode")
        .ok_or_else(|| ApkError::Invalid("missing versionCode".to_owned()))?
        .parse::<i64>()
        .map_err(|_| ApkError::Invalid("versionCode is not an integer".to_owned()))?;
    let version_name = quoted(package_line, "versionName")
        .ok_or_else(|| ApkError::Invalid("missing versionName".to_owned()))?
        .to_owned();
    let min_sdk = badging
        .lines()
        .find_map(|line| line.strip_prefix("sdkVersion:'"))
        .and_then(|value| value.split('\'').next())
        .ok_or_else(|| ApkError::Invalid("missing minSdkVersion".to_owned()))?
        .parse::<i32>()
        .map_err(|_| ApkError::Invalid("minSdkVersion is not an integer".to_owned()))?;
    let target_sdk = badging
        .lines()
        .find_map(|line| line.strip_prefix("targetSdkVersion:'"))
        .and_then(|value| value.split('\'').next())
        .ok_or_else(|| ApkError::Invalid("missing targetSdkVersion".to_owned()))?
        .parse::<i32>()
        .map_err(|_| ApkError::Invalid("targetSdkVersion is not an integer".to_owned()))?;
    let max_sdk = badging
        .lines()
        .find_map(|line| line.strip_prefix("maxSdkVersion:'"))
        .and_then(|value| value.split('\'').next())
        .and_then(|value| value.parse::<i32>().ok());
    let mut permissions = Vec::new();
    let mut permissions_sdk_23 = Vec::new();
    for line in badging.lines() {
        if let Some(value) = line.strip_prefix("uses-permission:") {
            permissions.push(permission(value));
        } else if let Some(value) = line.strip_prefix("uses-permission-sdk-23:") {
            permissions_sdk_23.push(permission(value));
        }
    }
    let features = badging
        .lines()
        .filter_map(|line| line.strip_prefix("uses-feature:"))
        .filter_map(|value| quoted(value, "name").map(str::to_owned))
        .collect();
    let native_code = badging
        .lines()
        .find_map(|line| line.strip_prefix("native-code:"))
        .map(|value| {
            value
                .split_whitespace()
                .map(|item| item.trim_matches('\'').to_owned())
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default();
    Ok(BadgingInfo {
        package_name,
        version_code,
        version_name,
        min_sdk,
        target_sdk,
        max_sdk,
        permissions,
        permissions_sdk_23,
        features,
        native_code,
    })
}

fn report(
    info: BadgingInfo,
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
        permissions: info.permissions,
        permissions_sdk_23: info.permissions_sdk_23,
        features: info.features,
        native_code: info.native_code,
        signature_schemes,
        verified_at: OffsetDateTime::now_utc(),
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

fn parse_signature_text(signature: &str) -> Result<(String, Vec<String>), ApkError> {
    let signer = signature
        .lines()
        .find_map(|line| line.strip_prefix("Signer #1 certificate SHA-256 digest: "))
        .map(str::trim)
        .map(str::to_owned)
        .ok_or_else(|| ApkError::Invalid("no signer certificate".to_owned()))?;
    if signature.lines().any(|line| line.starts_with("Signer #2")) {
        return Err(ApkError::Invalid("APK has multiple signers".to_owned()));
    }
    let mut schemes = Vec::new();
    if signature.contains("Verified using v2 scheme (APK Signature Scheme v2): true") {
        schemes.push("v2".to_owned());
    }
    if signature.contains("Verified using v3 scheme (APK Signature Scheme v3): true") {
        schemes.push("v3".to_owned());
    }
    if schemes.is_empty() {
        return Err(ApkError::Invalid(
            "APK must be signed with signature scheme v2 or v3".to_owned(),
        ));
    }
    Ok((signer, schemes))
}

pub fn parse_report(badging: &str, signature: &str) -> Result<ApkReport, ApkError> {
    let info = parse_badging(badging)?;
    let signer_sha256 = signature
        .lines()
        .find_map(|line| line.strip_prefix("Signer #1 certificate SHA-256 digest: "))
        .map(str::trim)
        .map(str::to_owned)
        .ok_or_else(|| ApkError::Invalid("no signer certificate".to_owned()))?;
    let has_multiple_signers = signature.lines().any(|line| line.starts_with("Signer #2"));
    if has_multiple_signers {
        return Err(ApkError::Invalid("APK has multiple signers".to_owned()));
    }
    let v2 = signature.contains("Verified using v2 scheme (APK Signature Scheme v2): true");
    let v3 = signature.contains("Verified using v3 scheme (APK Signature Scheme v3): true");
    if !v2 && !v3 {
        return Err(ApkError::Invalid(
            "APK must be signed with signature scheme v2 or v3".to_owned(),
        ));
    }
    let mut signature_schemes = Vec::new();
    if v2 {
        signature_schemes.push("v2".to_owned());
    }
    if v3 {
        signature_schemes.push("v3".to_owned());
    }
    Ok(report(info, signer_sha256, signature_schemes, false))
}

fn resolve_tool(tool: PathBuf) -> PathBuf {
    if tool.components().count() > 1 {
        return tool;
    }
    let Some(path) = std::env::var_os("PATH") else {
        return tool;
    };
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(&tool);
        if candidate.is_file() {
            return candidate;
        }
    }
    tool
}

fn permission(value: &str) -> Permission {
    Permission {
        name: quoted(value, "name").unwrap_or_default().to_owned(),
        max_sdk_version: quoted(value, "maxSdkVersion").and_then(|v| v.parse().ok()),
    }
}

fn quoted<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("{key}='");
    let start = line.find(&marker)? + marker.len();
    let rest = &line[start..];
    let end = rest.find('\'')?;
    Some(&rest[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_badging_and_signature() {
        let badging = "package: name='io.example.app' versionCode='7' versionName='1.2.3'\n\
            sdkVersion:'26'\ntargetSdkVersion:'36'\n\
            uses-permission: name='android.permission.INTERNET'\n\
            native-code: 'arm64-v8a'\n";
        let signature = "Signer #1 certificate SHA-256 digest: \
            aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\
            Verified using v2 scheme (APK Signature Scheme v2): true\n";
        let report = parse_report(badging, signature).unwrap();
        assert_eq!(report.package_name, "io.example.app");
        assert_eq!(report.version_code, 7);
        assert_eq!(report.version_name, "1.2.3");
        assert_eq!(report.min_sdk, 26);
        assert_eq!(report.target_sdk, 36);
        assert_eq!(report.native_code, ["arm64-v8a"]);
        assert_eq!(report.signature_schemes, ["v2"]);
    }

    #[test]
    fn rejects_v1_only() {
        let badging = "package: name='io.example.app' versionCode='7' versionName='1'\n\
            sdkVersion:'26'\ntargetSdkVersion:'36'\n";
        let signature = "Signer #1 certificate SHA-256 digest: \
            aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        assert!(parse_report(badging, signature).is_err());
    }
}
