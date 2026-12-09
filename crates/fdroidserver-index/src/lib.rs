//! F-Droid `index-v2` model, deterministic serialisation, diff and validation.
//!
//! This crate is pure: it does not read files, access a database or open a
//! socket. Callers provide already-hashed file entries and the exact bytes they
//! intend to serve. That makes the wire format testable with golden files.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const INDEX_FILE_NAME: &str = "/index-v2.json";
pub const ENTRY_FILE_NAME: &str = "entry.json";
/// Value used by fdroidserver's `METADATA_VERSION` at the time of this design.
pub const METADATA_VERSION: i64 = 20_002;
pub const STABLE_CHANNEL: &str = "stable";

pub type LocalizedText = BTreeMap<String, String>;
pub type LocalizedFile = BTreeMap<String, FileEntry>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IndexV2 {
    pub repo: RepoV2,
    pub packages: BTreeMap<String, PackageV2>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RepoV2 {
    pub name: LocalizedText,
    pub description: LocalizedText,
    #[serde(default, skip_serializing_if = "LocalizedFile::is_empty")]
    pub icon: LocalizedFile,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<MirrorV2>,
    pub timestamp: i64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub categories: BTreeMap<String, CategoryV2>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub release_channels: BTreeMap<String, ReleaseChannelV2>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MirrorV2 {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_primary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageV2 {
    pub metadata: MetadataV2,
    pub versions: BTreeMap<String, PackageVersionV2>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct MetadataV2 {
    pub added: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changelog: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_tracker: Option<String>,
    pub last_updated: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feature_graphic: Option<LocalizedFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promo_graphic: Option<LocalizedFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tv_banner: Option<LocalizedFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshots: Option<Screenshots>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_phone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_website: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub donate: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<LocalizedText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<LocalizedText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<LocalizedText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video: Option<LocalizedText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<LocalizedFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_signer: Option<String>,
    /// Metadata `CurrentVersionCode`, used by the legacy index-v1 output.
    #[serde(skip)]
    pub suggested_version_code: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Screenshots {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<BTreeMap<String, Vec<FileEntry>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seven_inch: Option<BTreeMap<String, Vec<FileEntry>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ten_inch: Option<BTreeMap<String, Vec<FileEntry>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wear: Option<BTreeMap<String, Vec<FileEntry>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tv: Option<BTreeMap<String, Vec<FileEntry>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PackageVersionV2 {
    pub added: i64,
    pub file: FileEntry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<FileEntry>,
    pub manifest: ManifestV2,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub release_channels: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub anti_features: BTreeMap<String, LocalizedText>,
    #[serde(default, skip_serializing_if = "LocalizedText::is_empty")]
    pub whats_new: LocalizedText,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ManifestV2 {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nativecode: Vec<String>,
    pub version_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sdk_version: Option<i32>,
    pub version_code: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<FeatureV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses_sdk: Option<UsesSdkV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<SignerV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uses_permission: Vec<PermissionV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uses_permission_sdk_23: Vec<PermissionV2>,
    /// Legacy `sig` value from fdroidserver: md5(hex(certificate DER)).
    #[serde(skip)]
    pub legacy_sig: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UsesSdkV2 {
    pub min_sdk_version: i32,
    pub target_sdk_version: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignerV2 {
    pub sha256: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_multiple_signers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PermissionV2 {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sdk_version: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeatureV2 {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub sha256: String,
    pub size: i64,
}

impl FileEntry {
    pub fn new(name: impl Into<String>, sha256: impl Into<String>, size: i64) -> Self {
        Self {
            name: name.into(),
            sha256: sha256.into(),
            size,
        }
    }

    pub fn from_bytes(name: impl Into<String>, bytes: &[u8]) -> Self {
        Self {
            name: name.into(),
            sha256: sha256_hex(bytes),
            size: i64::try_from(bytes.len()).unwrap_or(i64::MAX),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CategoryV2 {
    #[serde(default, skip_serializing_if = "LocalizedFile::is_empty")]
    pub icon: LocalizedFile,
    pub name: LocalizedText,
    #[serde(default, skip_serializing_if = "LocalizedText::is_empty")]
    pub description: LocalizedText,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseChannelV2 {
    pub name: LocalizedText,
    #[serde(default, skip_serializing_if = "LocalizedText::is_empty")]
    pub description: LocalizedText,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub timestamp: i64,
    pub version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<i32>,
    pub index: EntryFile,
    #[serde(default)]
    pub diffs: BTreeMap<String, EntryFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EntryFile {
    pub name: String,
    pub sha256: String,
    pub size: i64,
    pub num_packages: i64,
}

#[derive(Debug, Clone)]
pub struct RepositorySpec {
    pub name: LocalizedText,
    pub description: LocalizedText,
    pub icon: LocalizedFile,
    pub address: String,
    pub web_base_url: Option<String>,
    pub timestamp: i64,
    pub mirrors: Vec<MirrorV2>,
    pub categories: BTreeMap<String, CategoryV2>,
    pub release_channels: BTreeMap<String, ReleaseChannelV2>,
    pub packages: Vec<PackageSpec>,
}

#[derive(Debug, Clone)]
pub struct PackageSpec {
    pub package_name: String,
    pub metadata: MetadataV2,
    pub versions: Vec<VersionSpec>,
}

#[derive(Debug, Clone)]
pub struct VersionSpec {
    pub added: i64,
    pub file: FileEntry,
    pub manifest: ManifestV2,
    pub release_channels: Vec<String>,
    pub anti_features: BTreeMap<String, LocalizedText>,
    pub whats_new: LocalizedText,
}

#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    #[error("invalid repository: {0}")]
    InvalidRepository(String),
    #[error("duplicate package: {0}")]
    DuplicatePackage(String),
    #[error("duplicate versionCode {version_code} for {package_name}")]
    DuplicateVersion {
        package_name: String,
        version_code: i64,
    },
    #[error("serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub path: String,
    pub message: String,
}

/// Build a deterministic index from an explicit specification.
///
/// Packages are keyed by package name and versions by APK SHA-256, mirroring
/// F-Droid. Duplicate `versionCode` values within one package are rejected.
pub fn build_index(spec: RepositorySpec) -> Result<IndexV2, IndexError> {
    if spec.address.trim().is_empty() {
        return Err(IndexError::InvalidRepository(
            "repository address is empty".to_owned(),
        ));
    }
    if spec.timestamp <= 0 {
        return Err(IndexError::InvalidRepository(
            "repository timestamp must be positive".to_owned(),
        ));
    }

    let mut packages = BTreeMap::new();
    for package in spec.packages {
        if packages.contains_key(&package.package_name) {
            return Err(IndexError::DuplicatePackage(package.package_name));
        }
        let mut codes = BTreeSet::new();
        let mut versions = BTreeMap::new();
        for version in package.versions {
            if !codes.insert(version.manifest.version_code) {
                return Err(IndexError::DuplicateVersion {
                    package_name: package.package_name.clone(),
                    version_code: version.manifest.version_code,
                });
            }
            let key = version.file.sha256.clone();
            versions.insert(
                key,
                PackageVersionV2 {
                    added: version.added,
                    file: version.file,
                    src: None,
                    manifest: version.manifest,
                    release_channels: version.release_channels,
                    anti_features: version.anti_features,
                    whats_new: version.whats_new,
                },
            );
        }
        if versions.is_empty() {
            return Err(IndexError::InvalidRepository(format!(
                "package {} has no versions",
                package.package_name
            )));
        }
        packages.insert(
            package.package_name,
            PackageV2 {
                metadata: package.metadata,
                versions,
            },
        );
    }
    Ok(IndexV2 {
        repo: RepoV2 {
            name: spec.name,
            description: spec.description,
            icon: spec.icon,
            address: spec.address,
            web_base_url: spec.web_base_url,
            mirrors: spec.mirrors,
            timestamp: spec.timestamp,
            categories: spec.categories,
            release_channels: spec.release_channels,
        },
        packages,
    })
}

pub fn serialize_index(index: &IndexV2) -> Result<Vec<u8>, IndexError> {
    Ok(serde_json::to_vec_pretty(index)?)
}

/// fdroidserver's legacy `sig`: `md5(hexlify(certificate_der))`.
pub fn legacy_sig(cert_der: &[u8]) -> String {
    use md5::{Digest, Md5};
    let hex: String = cert_der.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{:x}", Md5::digest(hex.as_bytes()))
}

pub fn entry_for(index_bytes: &[u8], timestamp: i64, num_packages: usize) -> Entry {
    Entry {
        timestamp,
        version: METADATA_VERSION,
        max_age: None,
        index: EntryFile {
            name: INDEX_FILE_NAME.to_owned(),
            sha256: sha256_hex(index_bytes),
            size: i64::try_from(index_bytes.len()).unwrap_or(i64::MAX),
            num_packages: i64::try_from(num_packages).unwrap_or(i64::MAX),
        },
        diffs: BTreeMap::new(),
    }
}

pub fn entry_with_diff(
    mut entry: Entry,
    previous_timestamp: i64,
    diff_bytes: &[u8],
    num_packages: usize,
) -> Entry {
    entry.diffs.insert(
        previous_timestamp.to_string(),
        EntryFile {
            name: format!("/diff/{previous_timestamp}.json"),
            sha256: sha256_hex(diff_bytes),
            size: i64::try_from(diff_bytes.len()).unwrap_or(i64::MAX),
            num_packages: i64::try_from(num_packages).unwrap_or(i64::MAX),
        },
    );
    entry
}

pub fn serialize_entry(entry: &Entry) -> Result<Vec<u8>, IndexError> {
    Ok(serde_json::to_vec_pretty(entry)?)
}

/// JSON Merge Patch (RFC 7386) style diff, equivalent to fdroidserver's
/// `dict_diff`: `null` removes a key, objects merge recursively and arrays or
/// scalars replace the previous value.
pub fn diff(old: &serde_json::Value, new: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;

    match (old, new) {
        (Value::Object(old_map), Value::Object(new_map)) => {
            let mut out = serde_json::Map::new();
            for key in old_map.keys() {
                if !new_map.contains_key(key) {
                    out.insert(key.clone(), Value::Null);
                }
            }
            for (key, new_value) in new_map {
                match old_map.get(key) {
                    None => {
                        out.insert(key.clone(), new_value.clone());
                    }
                    Some(old_value) if old_value != new_value => {
                        let nested = diff(old_value, new_value);
                        out.insert(key.clone(), nested);
                    }
                    Some(_) => {}
                }
            }
            Value::Object(out)
        }
        _ => new.clone(),
    }
}

/// Apply a JSON Merge Patch (RFC 7386) produced by [`diff`].
pub fn apply_diff(base: &serde_json::Value, patch: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match patch {
        Value::Object(patch_map) => {
            let mut out = base.as_object().cloned().unwrap_or_default();
            for (key, value) in patch_map {
                if value.is_null() {
                    out.remove(key);
                } else {
                    let current = out.get(key).cloned().unwrap_or(Value::Null);
                    out.insert(key.clone(), apply_diff(&current, value));
                }
            }
            Value::Object(out)
        }
        _ => patch.clone(),
    }
}

pub fn validate(index: &IndexV2) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    if index.repo.address.trim().is_empty() {
        issues.push(issue("repo.address", "must not be empty"));
    }
    if index.repo.timestamp <= 0 {
        issues.push(issue("repo.timestamp", "must be positive"));
    }

    for (package_name, package) in &index.packages {
        let base = format!("packages.{package_name}");
        if package
            .metadata
            .name
            .as_ref()
            .is_none_or(BTreeMap::is_empty)
        {
            issues.push(issue(&format!("{base}.metadata.name"), "is required"));
        }
        if package.metadata.added <= 0 {
            issues.push(issue(&format!("{base}.metadata.added"), "must be positive"));
        }
        if package.versions.is_empty() {
            issues.push(issue(&format!("{base}.versions"), "must not be empty"));
        }
        let mut codes = BTreeSet::new();
        for (hash, version) in &package.versions {
            let vbase = format!("{base}.versions.{hash}");
            if !is_sha256(hash) {
                issues.push(issue(&vbase, "version key must be a lowercase SHA-256"));
            }
            if !is_repo_path(&version.file.name) {
                issues.push(issue(
                    &format!("{vbase}.file.name"),
                    "must be a safe repo path",
                ));
            }
            if !is_sha256(&version.file.sha256) {
                issues.push(issue(
                    &format!("{vbase}.file.sha256"),
                    "must be lowercase SHA-256",
                ));
            }
            if version.file.size <= 0 {
                issues.push(issue(&format!("{vbase}.file.size"), "must be positive"));
            }
            if !(1..=i32::MAX as i64).contains(&version.manifest.version_code) {
                issues.push(issue(
                    &format!("{vbase}.manifest.versionCode"),
                    "must fit in a positive signed 32-bit integer",
                ));
            }
            if version.manifest.version_name.trim().is_empty() {
                issues.push(issue(
                    &format!("{vbase}.manifest.versionName"),
                    "must not be empty",
                ));
            }
            if !codes.insert(version.manifest.version_code) {
                issues.push(issue(
                    &format!("{vbase}.manifest.versionCode"),
                    "duplicate versionCode in package",
                ));
            }
            if version
                .release_channels
                .iter()
                .any(|channel| channel == STABLE_CHANNEL)
            {
                issues.push(issue(
                    &format!("{vbase}.releaseChannels"),
                    "stable is represented by an absent releaseChannels field",
                ));
            }
            if let Some(signer) = &version.manifest.signer {
                if signer.sha256.is_empty() {
                    issues.push(issue(
                        &format!("{vbase}.manifest.signer.sha256"),
                        "is empty",
                    ));
                }
                for value in &signer.sha256 {
                    if !is_sha256(value) {
                        issues.push(issue(
                            &format!("{vbase}.manifest.signer.sha256"),
                            "must be lowercase SHA-256",
                        ));
                    }
                }
            }
        }
    }
    issues
}

fn issue(path: &str, message: &str) -> ValidationIssue {
    ValidationIssue {
        path: path.to_owned(),
        message: message.to_owned(),
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_lower(&digest)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn is_repo_path(value: &str) -> bool {
    value.starts_with('/')
        && value.len() > 1
        && !value.contains("..")
        && !value.contains("//")
        && !value.contains('\\')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn file(name: &str, bytes: &[u8]) -> FileEntry {
        FileEntry::from_bytes(name, bytes)
    }

    fn manifest(version_code: i64, signer: &str) -> ManifestV2 {
        ManifestV2 {
            version_name: format!("1.{version_code}"),
            version_code,
            uses_sdk: Some(UsesSdkV2 {
                min_sdk_version: 26,
                target_sdk_version: 36,
            }),
            signer: Some(SignerV2 {
                sha256: vec![signer.to_owned()],
                has_multiple_signers: false,
            }),
            ..ManifestV2::default()
        }
    }

    fn spec() -> RepositorySpec {
        let signer = "a".repeat(64);
        RepositorySpec {
            name: BTreeMap::from([("en-US".to_owned(), "NeoStore".to_owned())]),
            description: BTreeMap::from([("en-US".to_owned(), "Test".to_owned())]),
            icon: BTreeMap::new(),
            address: "https://example.org/fdroid/repo".to_owned(),
            web_base_url: Some("https://example.org".to_owned()),
            timestamp: 1_790_000_000_000,
            mirrors: vec![],
            categories: BTreeMap::from([(
                "Productivity".to_owned(),
                CategoryV2 {
                    icon: BTreeMap::new(),
                    name: BTreeMap::from([("en-US".to_owned(), "Productivity".to_owned())]),
                    description: BTreeMap::new(),
                },
            )]),
            release_channels: BTreeMap::from([(
                "Beta".to_owned(),
                ReleaseChannelV2 {
                    name: BTreeMap::from([("en-US".to_owned(), "Beta".to_owned())]),
                    description: BTreeMap::new(),
                },
            )]),
            packages: vec![PackageSpec {
                package_name: "io.example.app".to_owned(),
                metadata: MetadataV2 {
                    name: Some(BTreeMap::from([("en-US".to_owned(), "Example".to_owned())])),
                    summary: Some(BTreeMap::from([(
                        "en-US".to_owned(),
                        "Example app".to_owned(),
                    )])),
                    added: 1_780_000_000_000,
                    last_updated: 1_790_000_000_000,
                    preferred_signer: Some(signer.clone()),
                    categories: vec!["Productivity".to_owned()],
                    ..MetadataV2::default()
                },
                versions: vec![VersionSpec {
                    added: 1_790_000_000_000,
                    file: file("/io.example.app_1.apk", b"apk"),
                    manifest: manifest(1, &signer),
                    release_channels: Vec::new(),
                    anti_features: BTreeMap::new(),
                    whats_new: BTreeMap::new(),
                }],
            }],
        }
    }

    #[test]
    fn mirrors_are_in_v2_and_plain_urls_in_v1() {
        let mut spec = spec();
        spec.mirrors = vec![
            MirrorV2 {
                url: "https://example.org/fdroid/repo".to_owned(),
                country_code: None,
                is_primary: true,
            },
            MirrorV2 {
                url: "https://mirror.example/fdroid/repo".to_owned(),
                country_code: Some("DE".to_owned()),
                is_primary: false,
            },
        ];
        let index = build_index(spec).unwrap();
        let v2 = serde_json::to_value(&index).unwrap();
        assert_eq!(v2["repo"]["mirrors"][0]["isPrimary"], true);
        assert_eq!(v2["repo"]["mirrors"][1]["countryCode"], "DE");
        let v1 = serde_json::to_value(index.to_v1()).unwrap();
        assert_eq!(
            v1["repo"]["mirrors"],
            json!(["https://mirror.example/fdroid/repo"])
        );
    }

    #[test]
    fn converts_to_index_v1() {
        let index = build_index(spec()).unwrap();
        let v1 = index.to_v1();
        let value = serde_json::to_value(&v1).unwrap();
        assert_eq!(value["repo"]["version"], 20_002);
        assert_eq!(value["repo"]["address"], "https://example.org/fdroid/repo");
        assert_eq!(value["apps"][0]["packageName"], "io.example.app");
        assert_eq!(value["apps"][0]["suggestedVersionCode"], "1");
        let package = &value["packages"]["io.example.app"][0];
        assert_eq!(package["apkName"], "io.example.app_1.apk");
        assert_eq!(package["hash"], sha256_hex(b"apk"));
        assert_eq!(package["hashType"], "sha256");
        assert_eq!(package["versionCode"], 1);
        assert_eq!(package["minSdkVersion"], 26);
        assert_eq!(package["targetSdkVersion"], 36);
        assert_eq!(package["signer"], "a".repeat(64));
        serialize_index_v1(&v1).unwrap();
    }

    #[test]
    fn stable_version_omits_release_channels() {
        let index = build_index(spec()).unwrap();
        let value = serde_json::to_value(&index).unwrap();
        let version = &value["packages"]["io.example.app"]["versions"][&sha256_hex(b"apk")];
        assert!(version.get("releaseChannels").is_none());
        assert_eq!(version["file"]["name"], "/io.example.app_1.apk");
        assert_eq!(version["manifest"]["usesSdk"]["minSdkVersion"], 26);
    }

    #[test]
    fn beta_version_keeps_channel() {
        let mut spec = spec();
        spec.packages[0].versions[0].release_channels = vec!["Beta".to_owned()];
        let index = build_index(spec).unwrap();
        let value = serde_json::to_value(&index).unwrap();
        let version = &value["packages"]["io.example.app"]["versions"][&sha256_hex(b"apk")];
        assert_eq!(version["releaseChannels"], json!(["Beta"]));
    }

    #[test]
    fn duplicate_version_code_is_rejected() {
        let mut spec = spec();
        spec.packages[0].versions.push(VersionSpec {
            added: 1_790_000_000_000,
            file: file("/io.example.app_2.apk", b"apk2"),
            manifest: manifest(1, &"b".repeat(64)),
            release_channels: Vec::new(),
            anti_features: BTreeMap::new(),
            whats_new: BTreeMap::new(),
        });
        assert!(matches!(
            build_index(spec),
            Err(IndexError::DuplicateVersion { .. })
        ));
    }

    #[test]
    fn entry_hashes_exact_index_bytes() {
        let index = build_index(spec()).unwrap();
        let bytes = serialize_index(&index).unwrap();
        let entry = entry_for(&bytes, 1_790_000_000_000, index.packages.len());
        assert_eq!(entry.index.sha256, sha256_hex(&bytes));
        assert_eq!(entry.index.size, bytes.len() as i64);
        assert_eq!(entry.version, METADATA_VERSION);
    }

    #[test]
    fn diff_removes_merges_and_replaces_arrays() {
        let old = json!({
            "repo": {"name": {"en-US": "Old"}, "timestamp": 1},
            "packages": {"a": {"versions": ["1"]}},
            "remove": true
        });
        let new = json!({
            "repo": {"name": {"en-US": "New"}, "timestamp": 2},
            "packages": {"a": {"versions": ["1", "2"]}},
            "added": 1
        });
        let patch = diff(&old, &new);
        assert_eq!(patch["repo"]["name"]["en-US"], "New");
        assert_eq!(patch["repo"]["timestamp"], 2);
        assert_eq!(patch["packages"]["a"]["versions"], json!(["1", "2"]));
        assert_eq!(patch["remove"], serde_json::Value::Null);
        assert_eq!(patch["added"], 1);
        assert!(patch.get("packages").is_some());
        assert_eq!(apply_diff(&old, &patch), new);
    }

    #[test]
    fn validation_rejects_bad_paths_and_hashes() {
        let index = build_index(spec()).unwrap();
        assert!(validate(&index).is_empty());
        let mut bad = index;
        let package = bad.packages.get_mut("io.example.app").unwrap();
        let version = package.versions.values_mut().next().unwrap();
        version.file.name = "../escape.apk".to_owned();
        version.file.sha256 = "ABC".to_owned();
        let issues = validate(&bad);
        assert!(issues.iter().any(|issue| issue.path.ends_with("file.name")));
        assert!(
            issues
                .iter()
                .any(|issue| issue.path.ends_with("file.sha256"))
        );
    }

    #[test]
    fn repo_paths_are_restricted() {
        assert!(is_repo_path("/io.example.app_1.apk"));
        assert!(!is_repo_path("io.example.app_1.apk"));
        assert!(!is_repo_path("/../escape.apk"));
        assert!(!is_repo_path("//double.apk"));
    }
}

/// Legacy `index-v1` document used by F-Droid clients older than 1.16.
///
/// It is generated from [`IndexV2`] so the canonical data has one source of
/// truth while both wire formats stay available.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IndexV1 {
    pub repo: RepoV1,
    pub requests: RequestsV1,
    pub apps: Vec<AppV1>,
    pub packages: BTreeMap<String, Vec<PackageV1>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepoV1 {
    pub timestamp: i64,
    pub version: i64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    pub address: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RequestsV1 {
    pub install: Vec<String>,
    pub uninstall: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppV1 {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    pub suggested_version_code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_tracker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    pub added: i64,
    pub package_name: String,
    pub last_updated: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PackageV1 {
    pub added: i64,
    pub apk_name: String,
    pub hash: String,
    pub hash_type: String,
    pub min_sdk_version: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sdk_version: Option<i32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nativecode: Vec<String>,
    pub package_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    pub size: i64,
    pub target_sdk_version: i32,
    #[serde(
        rename = "uses-permission",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub uses_permission: Vec<(String, Option<i32>)>,
    pub version_code: i64,
    pub version_name: String,
}

pub const INDEX_V1_FILE_NAME: &str = "/index-v1.json";
pub const METADATA_VERSION_V1: i64 = 20_002;

impl IndexV2 {
    /// Converts the canonical v2 document into the legacy v1 wire format.
    pub fn to_v1(&self) -> IndexV1 {
        let name = self
            .repo
            .name
            .get("en-US")
            .cloned()
            .or_else(|| self.repo.name.values().next().cloned())
            .unwrap_or_default();
        let description = self
            .repo
            .description
            .get("en-US")
            .cloned()
            .or_else(|| self.repo.description.values().next().cloned())
            .unwrap_or_default();
        let mut apps = Vec::with_capacity(self.packages.len());
        let mut packages = BTreeMap::new();
        for (package_name, package) in &self.packages {
            let localized = |map: &Option<LocalizedText>| {
                map.as_ref()
                    .and_then(|map| {
                        map.get("en-US")
                            .cloned()
                            .or_else(|| map.values().next().cloned())
                    })
                    .unwrap_or_default()
            };
            let suggested = package.metadata.suggested_version_code.unwrap_or_else(|| {
                package
                    .versions
                    .values()
                    .map(|version| version.manifest.version_code)
                    .max()
                    .unwrap_or_default()
            });
            apps.push(AppV1 {
                categories: package.metadata.categories.clone(),
                suggested_version_code: suggested.to_string(),
                description: localized(&package.metadata.description),
                license: package
                    .metadata
                    .license
                    .clone()
                    .or_else(|| Some("Unknown".to_owned())),
                name: localized(&package.metadata.name),
                source_code: package.metadata.source_code.clone(),
                issue_tracker: package.metadata.issue_tracker.clone(),
                website: package.metadata.website.clone(),
                summary: localized(&package.metadata.summary),
                added: package.metadata.added,
                package_name: package_name.clone(),
                last_updated: package.metadata.last_updated,
            });
            let mut versions: Vec<PackageV1> = package
                .versions
                .values()
                .map(|version| PackageV1 {
                    added: version.added,
                    apk_name: version
                        .file
                        .name
                        .strip_prefix('/')
                        .unwrap_or(&version.file.name)
                        .to_owned(),
                    hash: version.file.sha256.clone(),
                    hash_type: "sha256".to_owned(),
                    min_sdk_version: version
                        .manifest
                        .uses_sdk
                        .as_ref()
                        .map(|sdk| sdk.min_sdk_version)
                        .unwrap_or_default(),
                    max_sdk_version: version.manifest.max_sdk_version,
                    nativecode: version.manifest.nativecode.clone(),
                    package_name: package_name.clone(),
                    sig: version.manifest.legacy_sig.clone(),
                    signer: version
                        .manifest
                        .signer
                        .as_ref()
                        .and_then(|signer| signer.sha256.first().cloned()),
                    size: version.file.size,
                    target_sdk_version: version
                        .manifest
                        .uses_sdk
                        .as_ref()
                        .map(|sdk| sdk.target_sdk_version)
                        .unwrap_or_default(),
                    uses_permission: version
                        .manifest
                        .uses_permission
                        .iter()
                        .map(|permission| (permission.name.clone(), permission.max_sdk_version))
                        .collect(),
                    version_code: version.manifest.version_code,
                    version_name: version.manifest.version_name.clone(),
                })
                .collect();
            versions.sort_by_key(|version| std::cmp::Reverse(version.version_code));
            packages.insert(package_name.clone(), versions);
        }
        IndexV1 {
            repo: RepoV1 {
                timestamp: self.repo.timestamp,
                version: METADATA_VERSION_V1,
                name,
                icon: self
                    .repo
                    .icon
                    .values()
                    .next()
                    .and_then(|file| file.name.rsplit('/').next())
                    .map(str::to_owned),
                address: self.repo.address.clone(),
                description,
                mirrors: self
                    .repo
                    .mirrors
                    .iter()
                    .filter(|mirror| mirror.url != self.repo.address)
                    .map(|mirror| mirror.url.clone())
                    .collect(),
            },
            requests: RequestsV1::default(),
            apps,
            packages,
        }
    }
}

pub fn serialize_index_v1(index: &IndexV1) -> Result<Vec<u8>, IndexError> {
    Ok(serde_json::to_vec_pretty(index)?)
}
