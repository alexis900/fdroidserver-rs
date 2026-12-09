//! Canonical F-Droid `index-v2` repository engine.
//!
//! The crate is filesystem + signing only: callers provide the source data and
//! the blob bytes. Publication builds in a staging directory, signs
//! `entry.jar`, verifies the result and swaps it into place atomically.

pub mod signer;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fdroidserver_index::{
    CategoryV2, FileEntry, LocalizedText, ManifestV2, MetadataV2, MirrorV2, PermissionV2,
    ReleaseChannelV2, RepositorySpec, STABLE_CHANNEL, Screenshots, SignerV2, UsesSdkV2,
    VersionSpec, build_index, diff, entry_for, entry_with_diff, serialize_entry, serialize_index,
    serialize_index_v1, validate,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RepoError {
    #[error("invalid repository data: {0}")]
    Invalid(String),
    #[error("missing blob {0}")]
    MissingBlob(String),
    #[error("blob {0} does not match its SHA-256")]
    HashMismatch(String),
    #[error("unsafe repository path: {0}")]
    UnsafePath(String),
    #[error("index error: {0}")]
    Index(#[from] fdroidserver_index::IndexError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("signing failed: {0}")]
    Signing(String),
    #[error("snapshot verification failed: {0}")]
    Verification(String),
}

#[derive(Debug, Clone)]
pub struct SourceRepository {
    pub name: String,
    pub description: String,
    pub address: String,
    pub web_base_url: Option<String>,
    pub mirrors: Vec<MirrorV2>,
    pub timestamp: i64,
    pub categories: Vec<SourceCategory>,
    pub channels: Vec<SourceChannel>,
    pub applications: Vec<SourceApplication>,
}

#[derive(Debug, Clone)]
pub struct SourceCategory {
    pub key: String,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct SourceChannel {
    pub key: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct SourceApplication {
    pub package_name: String,
    pub added_millis: i64,
    pub last_updated_millis: i64,
    pub license: Option<String>,
    pub source_code: Option<String>,
    pub issue_tracker: Option<String>,
    pub website: Option<String>,
    pub changelog: Option<String>,
    pub author_name: Option<String>,
    pub author_email: Option<String>,
    pub author_website: Option<String>,
    pub donate_urls: Vec<String>,
    pub preferred_signer_sha256: Option<String>,
    pub localizations: Vec<SourceLocalization>,
    pub categories: Vec<String>,
    pub assets: Vec<SourceAsset>,
    pub releases: Vec<SourceRelease>,
}

#[derive(Debug, Clone)]
pub struct SourceLocalization {
    pub locale: String,
    pub name: String,
    pub summary: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct SourceAsset {
    pub role: String,
    pub locale: String,
    pub device_type: String,
    pub position: i16,
    pub sha256: String,
    pub mime_type: String,
    pub size_bytes: i64,
}

#[derive(Debug, Clone)]
pub struct SourceRelease {
    pub version_code: i64,
    pub version_name: String,
    pub min_sdk: i32,
    pub target_sdk: i32,
    pub max_sdk: Option<i32>,
    pub signer_sha256: String,
    pub channels: Vec<String>,
    pub created_millis: i64,
    pub apk_sha256: String,
    pub apk_size_bytes: i64,
    pub permissions: Vec<SourcePermission>,
    pub permissions_sdk_23: Vec<SourcePermission>,
    pub features: Vec<String>,
    pub native_code: Vec<String>,
    pub legacy_sig: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SourcePermission {
    pub name: String,
    pub max_sdk_version: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotOutput {
    pub index_sha256: String,
    pub index_size: i64,
    pub entry_sha256: String,
    pub entry_size: i64,
    pub entry_jar_sha256: String,
    pub entry_jar_size: i64,
    pub package_count: i64,
    pub release_count: i64,
}

pub trait JarSigner: Send + Sync {
    fn sign(&self, jar: &Path) -> Result<(), RepoError>;
}

/// Signs `entry.jar` natively with `apksigner-rs`.
#[derive(Debug, Clone)]
pub struct NativeJarSigner {
    key_pem: String,
    cert_pem: String,
    alias: String,
}

impl NativeJarSigner {
    pub fn from_pkcs12(
        keystore: &Path,
        storepass: &str,
        alias: impl Into<String>,
    ) -> Result<Self, RepoError> {
        let bytes = fs::read(keystore)?;
        let alias = alias.into();
        let identity = apksigner_rs::pkcs12::load_pkcs12_entry(&bytes, storepass, &alias)
            .map_err(|error| RepoError::Signing(error.to_string()))?;
        Ok(Self {
            key_pem: identity.key_pem(),
            cert_pem: identity.cert_pem(),
            alias,
        })
    }

    pub fn from_pem(key: &Path, cert: &Path, alias: impl Into<String>) -> Result<Self, RepoError> {
        Ok(Self {
            key_pem: fs::read_to_string(key)?,
            cert_pem: fs::read_to_string(cert)?,
            alias: alias.into(),
        })
    }

    /// PEM certificate used to sign, for publishing `repo.crt`.
    pub fn certificate_pem(&self) -> &str {
        &self.cert_pem
    }
}

impl JarSigner for NativeJarSigner {
    fn sign(&self, jar: &Path) -> Result<(), RepoError> {
        let file = fs::File::open(jar)?;
        let mut archive = zip::ZipArchive::new(file)?;
        let mut entry = Vec::new();
        std::io::Read::read_to_end(
            &mut archive
                .by_name("entry.json")
                .map_err(|error| RepoError::Verification(error.to_string()))?,
            &mut entry,
        )?;
        drop(archive);
        apksigner_rs::jar::sign_jar_v1(
            "entry.json",
            &entry,
            &self.key_pem,
            &self.cert_pem,
            &self.alias,
            jar,
        )
        .map_err(|error| RepoError::Signing(error.to_string()))
    }
}

/// Reads the SHA-256 fingerprint of the single signing certificate in a JAR.
///
/// The certificate is extracted natively from the CMS/PKCS#7 signature block
/// (`META-INF/*.RSA`, `.DSA` or `.EC`). No `keytool` process is involved.
pub fn jar_fingerprint(jar: &Path) -> Result<String, RepoError> {
    use cms::cert::CertificateChoices;
    use cms::content_info::ContentInfo;
    use cms::signed_data::SignedData;
    use der::{Decode, Encode};

    let file = std::fs::File::open(jar)?;
    let mut archive = zip::ZipArchive::new(file)?;
    let mut certificates: Vec<Vec<u8>> = Vec::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name()?.into_owned();
        let upper = name.to_ascii_uppercase();
        if !upper.starts_with("META-INF/")
            || !(upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC"))
        {
            continue;
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut bytes)?;
        let info = ContentInfo::from_der(&bytes)
            .map_err(|error| RepoError::Signing(format!("invalid PKCS#7: {error}")))?;
        let signed_data = info
            .content
            .decode_as::<SignedData>()
            .map_err(|error| RepoError::Signing(format!("invalid SignedData: {error}")))?;
        if let Some(set) = signed_data.certificates {
            for choice in set.0.as_slice() {
                if let CertificateChoices::Certificate(certificate) = choice {
                    certificates.push(
                        certificate
                            .to_der()
                            .map_err(|error| RepoError::Signing(error.to_string()))?,
                    );
                }
            }
        }
    }
    if certificates.len() != 1 {
        return Err(RepoError::Signing(
            "entry.jar must have exactly one certificate".to_owned(),
        ));
    }
    let digest = sha2::Sha256::digest(&certificates[0]);
    Ok(digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>())
}

pub fn build_repository_spec(source: &SourceRepository) -> Result<RepositorySpec, RepoError> {
    let mut categories = BTreeMap::new();
    for category in &source.categories {
        categories.insert(
            category.key.clone(),
            CategoryV2 {
                icon: BTreeMap::new(),
                name: localized(&category.name),
                description: if category.description.trim().is_empty() {
                    LocalizedText::default()
                } else {
                    localized(&category.description)
                },
            },
        );
    }
    let mut channels = BTreeMap::new();
    for channel in &source.channels {
        channels.insert(
            channel.key.clone(),
            ReleaseChannelV2 {
                name: localized(&channel.name),
                description: BTreeMap::new(),
            },
        );
    }

    let mut packages = Vec::new();
    for app in &source.applications {
        if app.releases.is_empty() {
            continue;
        }
        let name = localization_map(app, |item| &item.name);
        let summary = localization_map_optional(app, |item| &item.summary);
        let description = localization_map_optional(app, |item| &item.description);
        let mut metadata = MetadataV2 {
            name: Some(name),
            summary: (!summary.is_empty()).then_some(summary),
            description: (!description.is_empty()).then_some(description),
            added: app.added_millis,
            last_updated: app.last_updated_millis,
            website: app.website.clone(),
            changelog: app.changelog.clone(),
            license: app.license.clone().filter(|license| license != "Unknown"),
            source_code: app.source_code.clone(),
            issue_tracker: app.issue_tracker.clone(),
            translation: None,
            preferred_signer: app.preferred_signer_sha256.clone(),
            categories: app.categories.clone(),
            author_name: app.author_name.clone(),
            author_email: app.author_email.clone(),
            author_website: app.author_website.clone(),
            author_phone: None,
            donate: app.donate_urls.clone(),
            icon: None,
            feature_graphic: None,
            promo_graphic: None,
            tv_banner: None,
            video: None,
            screenshots: None,
            suggested_version_code: None,
        };
        apply_assets(app, &mut metadata);

        let mut versions = Vec::new();
        for release in &app.releases {
            versions.push(VersionSpec {
                added: release.created_millis,
                file: FileEntry::new(
                    format!("/{}_{}.apk", app.package_name, release.version_code),
                    release.apk_sha256.clone(),
                    release.apk_size_bytes,
                ),
                manifest: ManifestV2 {
                    version_name: release.version_name.clone(),
                    version_code: release.version_code,
                    uses_sdk: Some(UsesSdkV2 {
                        min_sdk_version: release.min_sdk,
                        target_sdk_version: release.target_sdk,
                    }),
                    max_sdk_version: release.max_sdk,
                    signer: Some(SignerV2 {
                        sha256: vec![release.signer_sha256.clone()],
                        has_multiple_signers: false,
                    }),
                    uses_permission: release
                        .permissions
                        .iter()
                        .map(|permission| PermissionV2 {
                            name: permission.name.clone(),
                            max_sdk_version: permission.max_sdk_version,
                        })
                        .collect(),
                    uses_permission_sdk_23: release
                        .permissions_sdk_23
                        .iter()
                        .map(|permission| PermissionV2 {
                            name: permission.name.clone(),
                            max_sdk_version: permission.max_sdk_version,
                        })
                        .collect(),
                    nativecode: release.native_code.clone(),
                    features: release
                        .features
                        .iter()
                        .map(|name| fdroidserver_index::FeatureV2 { name: name.clone() })
                        .collect(),
                    legacy_sig: release.legacy_sig.clone(),
                },
                release_channels: release
                    .channels
                    .iter()
                    .filter(|channel| channel.as_str() != STABLE_CHANNEL)
                    .cloned()
                    .collect(),
                anti_features: BTreeMap::new(),
                whats_new: BTreeMap::new(),
            });
        }
        packages.push(fdroidserver_index::PackageSpec {
            package_name: app.package_name.clone(),
            metadata,
            versions,
        });
    }

    Ok(RepositorySpec {
        name: localized(&source.name),
        description: localized(&source.description),
        icon: BTreeMap::new(),
        address: source.address.clone(),
        web_base_url: source.web_base_url.clone(),
        timestamp: source.timestamp,
        mirrors: source.mirrors.clone(),
        categories,
        release_channels: channels,
        packages,
    })
}

fn localized(value: &str) -> LocalizedText {
    let mut map = BTreeMap::new();
    map.insert("en-US".to_owned(), value.to_owned());
    map
}

fn localization_map(
    app: &SourceApplication,
    field: impl Fn(&SourceLocalization) -> &String,
) -> LocalizedText {
    let mut map = localization_map_optional(app, field);
    if map.is_empty() {
        map.insert("en-US".to_owned(), app.package_name.clone());
    }
    map
}

fn localization_map_optional(
    app: &SourceApplication,
    field: impl Fn(&SourceLocalization) -> &String,
) -> LocalizedText {
    let mut map = BTreeMap::new();
    for item in &app.localizations {
        let value = field(item);
        if !value.is_empty() {
            map.insert(item.locale.clone(), value.clone());
        }
    }
    map
}

fn apply_assets(app: &SourceApplication, metadata: &mut MetadataV2) {
    let mut screenshots = Screenshots::default();
    let mut assets: Vec<&SourceAsset> = app.assets.iter().collect();
    assets.sort_by_key(|asset| (asset.role.clone(), asset.locale.clone(), asset.position));
    for asset in assets {
        let name = format!(
            "/{}/{}/{}{}",
            app.package_name,
            asset.locale,
            asset.role,
            extension_for_mime(&asset.mime_type)
        );
        let entry = FileEntry::new(name, asset.sha256.clone(), asset.size_bytes);
        match asset.role.as_str() {
            "icon" if metadata.icon.is_none() => {
                let mut map = BTreeMap::new();
                map.insert(asset.locale.clone(), entry);
                metadata.icon = Some(map);
            }
            "feature_graphic" if metadata.feature_graphic.is_none() => {
                let mut map = BTreeMap::new();
                map.insert(asset.locale.clone(), entry);
                metadata.feature_graphic = Some(map);
            }
            "promo_graphic" if metadata.promo_graphic.is_none() => {
                let mut map = BTreeMap::new();
                map.insert(asset.locale.clone(), entry);
                metadata.promo_graphic = Some(map);
            }
            "tv_banner" if metadata.tv_banner.is_none() => {
                let mut map = BTreeMap::new();
                map.insert(asset.locale.clone(), entry);
                metadata.tv_banner = Some(map);
            }
            "screenshot" => {
                let target = match asset.device_type.as_str() {
                    "phone" => &mut screenshots.phone,
                    "sevenInch" => &mut screenshots.seven_inch,
                    "tenInch" => &mut screenshots.ten_inch,
                    "wear" => &mut screenshots.wear,
                    "tv" => &mut screenshots.tv,
                    _ => continue,
                };
                target
                    .get_or_insert_with(BTreeMap::new)
                    .entry(asset.locale.clone())
                    .or_default()
                    .push(entry);
            }
            _ => {}
        }
    }
    if screenshots.phone.is_some()
        || screenshots.seven_inch.is_some()
        || screenshots.ten_inch.is_some()
        || screenshots.wear.is_some()
        || screenshots.tv.is_some()
    {
        metadata.screenshots = Some(screenshots);
    }
}

fn extension_for_mime(mime: &str) -> &'static str {
    match mime {
        "image/jpeg" => ".jpg",
        "image/webp" => ".webp",
        _ => ".png",
    }
}

/// Writes, signs and atomically swaps a repository snapshot.
pub fn materialize(
    spec: RepositorySpec,
    blobs: &BTreeMap<String, Vec<u8>>,
    destination: &Path,
    signer: &dyn JarSigner,
) -> Result<SnapshotOutput, RepoError> {
    let index = build_index(spec)?;
    let issues = validate(&index);
    if !issues.is_empty() {
        return Err(RepoError::Invalid(format!("{issues:?}")));
    }
    let index_bytes = serialize_index(&index)?;
    let index_v1_bytes = serialize_index_v1(&index.to_v1())?;
    let timestamp = index.repo.timestamp;
    let package_count = i64::try_from(index.packages.len()).unwrap_or(i64::MAX);
    let release_count = i64::try_from(
        index
            .packages
            .values()
            .map(|package| package.versions.len())
            .sum::<usize>(),
    )
    .unwrap_or(i64::MAX);
    let entry = entry_for(&index_bytes, timestamp, index.packages.len());
    let previous = previous_index(destination)?;
    let (entry, diff_file) = match previous {
        Some((previous_timestamp, previous_value)) => {
            let new_value = serde_json::to_value(&index)?;
            let patch = diff(&previous_value, &new_value);
            if patch.as_object().is_none_or(|object| object.is_empty()) {
                (entry, None)
            } else {
                let bytes = serde_json::to_vec(&patch)?;
                let entry =
                    entry_with_diff(entry, previous_timestamp, &bytes, index.packages.len());
                (entry, Some((previous_timestamp, bytes)))
            }
        }
        None => (entry, None),
    };
    let entry_bytes = serialize_entry(&entry)?;

    let files = collect_files(&index)?;
    let staging = staging_path(destination);
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir_all(&staging)?;

    let result = (|| -> Result<SnapshotOutput, RepoError> {
        for file in &files {
            let relative = safe_relative(&file.name)?;
            let bytes = blobs
                .get(&file.sha256)
                .ok_or_else(|| RepoError::MissingBlob(file.sha256.clone()))?;
            if i64::try_from(bytes.len()).unwrap_or(i64::MAX) != file.size
                || sha256_hex(bytes) != file.sha256
            {
                return Err(RepoError::HashMismatch(file.sha256.clone()));
            }
            let path = staging.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, bytes)?;
        }
        fs::write(staging.join("index-v2.json"), &index_bytes)?;
        fs::write(staging.join("index-v1.json"), &index_v1_bytes)?;
        fs::write(staging.join("entry.json"), &entry_bytes)?;
        if let Some((previous_timestamp, bytes)) = &diff_file {
            let diff_path = staging
                .join("diff")
                .join(format!("{previous_timestamp}.json"));
            if let Some(parent) = diff_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(diff_path, bytes)?;
        }

        let jar = staging.join("entry.jar");
        make_entry_jar(&jar, &entry_bytes)?;
        signer.sign(&jar)?;
        verify_jar_contents(&jar, &entry_bytes)?;
        let jar_bytes = fs::read(&jar)?;

        Ok(SnapshotOutput {
            index_sha256: sha256_hex(&index_bytes),
            index_size: i64::try_from(index_bytes.len()).unwrap_or(i64::MAX),
            entry_sha256: sha256_hex(&entry_bytes),
            entry_size: i64::try_from(entry_bytes.len()).unwrap_or(i64::MAX),
            entry_jar_sha256: sha256_hex(&jar_bytes),
            entry_jar_size: i64::try_from(jar_bytes.len()).unwrap_or(i64::MAX),
            package_count,
            release_count,
        })
    })();

    let output = match result {
        Ok(output) => output,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
    };

    swap_into_place(&staging, destination)?;
    Ok(output)
}

/// Files that must be present in the blob map before materialization.
pub fn required_files(spec: &RepositorySpec) -> Result<Vec<FileEntry>, RepoError> {
    let index = build_index(spec.clone())?;
    collect_files(&index)
}

fn previous_index(destination: &Path) -> Result<Option<(i64, serde_json::Value)>, RepoError> {
    let path = destination.join("index-v2.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(RepoError::Io(error)),
    };
    match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(value) => {
            let timestamp = value
                .get("repo")
                .and_then(|repo| repo.get("timestamp"))
                .and_then(serde_json::Value::as_i64);
            Ok(timestamp.map(|timestamp| (timestamp, value)))
        }
        // A corrupted snapshot must not block a repairing publication.
        Err(_) => Ok(None),
    }
}

fn collect_files(index: &fdroidserver_index::IndexV2) -> Result<Vec<FileEntry>, RepoError> {
    let value = serde_json::to_value(index)?;
    let mut files = BTreeMap::<String, FileEntry>::new();
    collect_value(&value, &mut files)?;
    Ok(files.into_values().collect())
}

fn collect_value(
    value: &serde_json::Value,
    files: &mut BTreeMap<String, FileEntry>,
) -> Result<(), RepoError> {
    match value {
        serde_json::Value::Object(map) => {
            let name = map.get("name").and_then(serde_json::Value::as_str);
            let sha256 = map.get("sha256").and_then(serde_json::Value::as_str);
            let size = map.get("size").and_then(serde_json::Value::as_i64);
            if let (Some(name), Some(sha256), Some(size)) = (name, sha256, size)
                && name.starts_with('/')
                && sha256.len() == 64
            {
                if let Some(existing) = files.get(name)
                    && (existing.sha256 != sha256 || existing.size != size)
                {
                    return Err(RepoError::Invalid(format!(
                        "conflicting entries for {name}"
                    )));
                }
                files.insert(
                    name.to_owned(),
                    FileEntry::new(name.to_owned(), sha256.to_owned(), size),
                );
            }
            for nested in map.values() {
                collect_value(nested, files)?;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_value(item, files)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn make_entry_jar(path: &Path, entry_bytes: &[u8]) -> Result<(), RepoError> {
    let file = fs::File::create(path)?;
    let mut zip = zip::ZipWriter::new(file);
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("entry.json", options)?;
    zip.write_all(entry_bytes)?;
    zip.finish()?;
    Ok(())
}

/// Creates `entry.jar` containing exactly `entry.json` and signs it.
pub fn sign_entry_jar(
    jar: &Path,
    entry_bytes: &[u8],
    signer: &dyn JarSigner,
) -> Result<(), RepoError> {
    make_entry_jar(jar, entry_bytes)?;
    signer.sign(jar)?;
    verify_jar_contents(jar, entry_bytes)
}

pub fn verify_jar_contents(jar: &Path, expected: &[u8]) -> Result<(), RepoError> {
    let file = fs::File::open(jar)?;
    let mut archive = zip::ZipArchive::new(file)?;
    let entries: BTreeSet<String> = archive
        .file_names()
        .filter_map(Result::ok)
        .map(|name| name.into_owned())
        .filter(|name| !name.starts_with("META-INF/"))
        .collect();
    let entry_bytes = {
        let mut item = archive.by_name("entry.json")?;
        let mut bytes = Vec::new();
        item.read_to_end(&mut bytes)?;
        bytes
    };
    if entries.len() != 1 || !entries.contains("entry.json") {
        return Err(RepoError::Verification(format!(
            "entry.jar must contain exactly entry.json, found {entries:?}"
        )));
    }
    if entry_bytes != expected {
        return Err(RepoError::Verification(
            "entry.json inside entry.jar does not match the served entry.json".to_owned(),
        ));
    }
    Ok(())
}

fn safe_relative(name: &str) -> Result<PathBuf, RepoError> {
    let stripped = name
        .strip_prefix('/')
        .ok_or_else(|| RepoError::UnsafePath(name.to_owned()))?;
    let path = Path::new(stripped);
    if stripped.is_empty()
        || path.is_absolute()
        || path.components().any(|component| {
            !matches!(
                component,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        })
    {
        return Err(RepoError::UnsafePath(name.to_owned()));
    }
    Ok(path.to_path_buf())
}

fn staging_path(destination: &Path) -> PathBuf {
    let name = destination
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "repo".to_owned());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    destination.with_file_name(format!(".{name}.staging-{}-{nanos}", std::process::id()))
}

fn swap_into_place(staging: &Path, destination: &Path) -> Result<(), RepoError> {
    let backup = destination.with_file_name(format!(
        ".{}.previous-{}",
        destination
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| "repo".to_owned()),
        std::process::id()
    ));
    if backup.exists() {
        fs::remove_dir_all(&backup)?;
    }
    let had_previous = destination.exists();
    if had_previous {
        fs::rename(destination, &backup)?;
    }
    match fs::rename(staging, destination) {
        Ok(()) => {
            if had_previous {
                fs::remove_dir_all(&backup)?;
            }
            Ok(())
        }
        Err(error) => {
            if had_previous {
                let _ = fs::rename(&backup, destination);
            }
            Err(RepoError::Io(error))
        }
    }
}

/// Verifies a materialized snapshot against the hashes recorded at publication.
pub fn verify_snapshot(destination: &Path, expected: &SnapshotOutput) -> Result<(), RepoError> {
    let index = fs::read(destination.join("index-v2.json"))?;
    serde_json::from_slice::<fdroidserver_index::IndexV1>(&fs::read(
        destination.join("index-v1.json"),
    )?)?;
    let entry = fs::read(destination.join("entry.json"))?;
    let jar = fs::read(destination.join("entry.jar"))?;
    if sha256_hex(&index) != expected.index_sha256 {
        return Err(RepoError::Verification(
            "index-v2.json hash mismatch".to_owned(),
        ));
    }
    if sha256_hex(&entry) != expected.entry_sha256 {
        return Err(RepoError::Verification(
            "entry.json hash mismatch".to_owned(),
        ));
    }
    if sha256_hex(&jar) != expected.entry_jar_sha256 {
        return Err(RepoError::Verification(
            "entry.jar hash mismatch".to_owned(),
        ));
    }
    verify_jar_contents(&destination.join("entry.jar"), &entry)?;
    let parsed: fdroidserver_index::IndexV2 = serde_json::from_slice(&index)?;
    let issues = validate(&parsed);
    if !issues.is_empty() {
        return Err(RepoError::Verification(format!("{issues:?}")));
    }
    let entry_meta: fdroidserver_index::Entry = serde_json::from_slice(&entry)?;
    for diff in entry_meta.diffs.values() {
        let relative = safe_relative(&diff.name)?;
        let bytes = fs::read(destination.join(relative))?;
        if sha256_hex(&bytes) != diff.sha256
            || i64::try_from(bytes.len()).unwrap_or(i64::MAX) != diff.size
        {
            return Err(RepoError::Verification(format!(
                "diff {} does not match its hash",
                diff.name
            )));
        }
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeSigner;

    impl JarSigner for FakeSigner {
        fn sign(&self, jar: &Path) -> Result<(), RepoError> {
            let mut file = fs::OpenOptions::new().append(true).open(jar)?;
            file.write_all(b"FAKE-SIGNATURE")?;
            Ok(())
        }
    }

    fn source() -> SourceRepository {
        SourceRepository {
            name: "NeoStore".to_owned(),
            description: "Test repo".to_owned(),
            address: "https://store.example/fdroid/repo".to_owned(),
            web_base_url: None,
            mirrors: Vec::new(),
            timestamp: 1_790_000_000_000,
            categories: vec![SourceCategory {
                key: "Productivity".to_owned(),
                name: "Productivity".to_owned(),
                description: String::new(),
            }],
            channels: vec![SourceChannel {
                key: "stable".to_owned(),
                name: "Stable".to_owned(),
            }],
            applications: vec![SourceApplication {
                package_name: "io.example.app".to_owned(),
                added_millis: 1_780_000_000_000,
                last_updated_millis: 1_790_000_000_000,
                license: Some("MIT".to_owned()),
                source_code: None,
                issue_tracker: None,
                website: None,
                changelog: None,
                author_name: None,
                author_email: None,
                author_website: None,
                donate_urls: vec![],
                preferred_signer_sha256: Some("a".repeat(64)),
                localizations: vec![SourceLocalization {
                    locale: "en-US".to_owned(),
                    name: "Example".to_owned(),
                    summary: "Example app".to_owned(),
                    description: "Long".to_owned(),
                }],
                categories: vec!["Productivity".to_owned()],
                assets: vec![],
                releases: vec![SourceRelease {
                    version_code: 7,
                    version_name: "1.0.7".to_owned(),
                    min_sdk: 26,
                    target_sdk: 36,
                    max_sdk: None,
                    signer_sha256: "a".repeat(64),
                    channels: vec!["stable".to_owned()],
                    created_millis: 1_790_000_000_000,
                    apk_sha256: sha256_hex(b"apk-bytes"),
                    apk_size_bytes: 9,
                    permissions: vec![],
                    permissions_sdk_23: vec![],
                    features: vec![],
                    native_code: vec![],
                    legacy_sig: None,
                }],
            }],
        }
    }

    #[test]
    fn materializes_and_swaps_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("repo");
        let mut blobs = BTreeMap::new();
        blobs.insert(sha256_hex(b"apk-bytes"), b"apk-bytes".to_vec());
        let spec = build_repository_spec(&source()).unwrap();
        let output = materialize(spec, &blobs, &destination, &FakeSigner).unwrap();
        assert!(destination.join("index-v2.json").exists());
        assert!(destination.join("entry.jar").exists());
        verify_snapshot(&destination, &output).unwrap();
        assert_eq!(output.release_count, 1);
        assert!(!staging_path(&destination).exists());
    }

    #[test]
    fn second_snapshot_publishes_applicable_diff() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("repo");
        let mut blobs = BTreeMap::new();
        blobs.insert(sha256_hex(b"apk-bytes"), b"apk-bytes".to_vec());
        let first = source();
        let first_spec = build_repository_spec(&first).unwrap();
        materialize(first_spec, &blobs, &destination, &FakeSigner).unwrap();
        let old_index: serde_json::Value =
            serde_json::from_slice(&fs::read(destination.join("index-v2.json")).unwrap()).unwrap();
        let old_timestamp = old_index["repo"]["timestamp"].as_i64().unwrap();

        let second_apk = b"apk-bytes-v8";
        blobs.insert(sha256_hex(second_apk), second_apk.to_vec());
        let mut second = first;
        second.timestamp = old_timestamp + 1000;
        let release = &mut second.applications[0].releases[0];
        release.version_code = 8;
        release.version_name = "1.0.8".to_owned();
        release.apk_sha256 = sha256_hex(second_apk);
        release.apk_size_bytes = i64::try_from(second_apk.len()).unwrap();
        let second_spec = build_repository_spec(&second).unwrap();
        let output = materialize(second_spec, &blobs, &destination, &FakeSigner).unwrap();
        verify_snapshot(&destination, &output).unwrap();

        let entry: serde_json::Value =
            serde_json::from_slice(&fs::read(destination.join("entry.json")).unwrap()).unwrap();
        let diff_entry = &entry["diffs"][old_timestamp.to_string()];
        assert_eq!(diff_entry["name"], format!("/diff/{old_timestamp}.json"));
        let diff_bytes = fs::read(destination.join(format!("diff/{old_timestamp}.json"))).unwrap();
        assert_eq!(
            sha256_hex(&diff_bytes),
            diff_entry["sha256"].as_str().unwrap()
        );
        let patch: serde_json::Value = serde_json::from_slice(&diff_bytes).unwrap();
        let new_index: serde_json::Value =
            serde_json::from_slice(&fs::read(destination.join("index-v2.json")).unwrap()).unwrap();
        assert_eq!(
            fdroidserver_index::apply_diff(&old_index, &patch),
            new_index
        );
    }

    #[test]
    fn failed_signing_keeps_previous_snapshot() {
        struct Failing;
        impl JarSigner for Failing {
            fn sign(&self, _jar: &Path) -> Result<(), RepoError> {
                Err(RepoError::Signing("boom".to_owned()))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("repo");
        fs::create_dir_all(&destination).unwrap();
        fs::write(destination.join("marker"), b"previous").unwrap();
        let mut blobs = BTreeMap::new();
        blobs.insert(sha256_hex(b"apk-bytes"), b"apk-bytes".to_vec());
        let spec = build_repository_spec(&source()).unwrap();
        assert!(materialize(spec, &blobs, &destination, &Failing).is_err());
        assert_eq!(fs::read(destination.join("marker")).unwrap(), b"previous");
    }

    #[test]
    fn rejects_unsafe_paths() {
        assert!(safe_relative("../escape").is_err());
        assert!(safe_relative("/a/../../escape").is_err());
        assert!(safe_relative("/io.example/app/icon.png").is_ok());
    }
}
