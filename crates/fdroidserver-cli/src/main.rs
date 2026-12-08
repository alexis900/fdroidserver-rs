//! Minimal `fdroid update`-compatible CLI.
//!
//! Reads APKs from `repo/` and metadata YAML from `metadata/`, then writes
//! `index-v2.json`, `index-v1.json` and `entry.json` without a database.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use fdroidserver_apk::{ApkReport, ApkVerifier, CommandApkVerifier};
use fdroidserver_index::{entry_for, serialize_entry, serialize_index, serialize_index_v1};
use fdroidserver_repo::{
    SourceApplication, SourceCategory, SourceChannel, SourceLocalization, SourcePermission,
    SourceRelease, SourceRepository, build_repository_spec,
};
use serde::Deserialize;

#[derive(Debug, Parser)]
#[command(name = "fdroidserver", about = "F-Droid repository tools in Rust")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate index-v2.json, index-v1.json and entry.json from repo/.
    Update(UpdateArgs),
}

#[derive(Debug, Parser)]
struct UpdateArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    /// Repository URL written into the index. Overrides config.yml.
    #[arg(long)]
    address: Option<String>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    description: Option<String>,
    #[arg(long)]
    timestamp: Option<i64>,
    #[arg(long, env = "NEOSTORE_AAPT2", default_value = "aapt2")]
    aapt2: PathBuf,
    #[arg(long, env = "NEOSTORE_APKSIGNER", default_value = "apksigner")]
    apksigner: PathBuf,
}

#[derive(Debug, Default, Deserialize)]
struct Config {
    repo_url: Option<String>,
    repo_name: Option<String>,
    repo_description: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct Metadata {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Summary")]
    summary: Option<String>,
    #[serde(rename = "Description")]
    description: Option<String>,
    #[serde(rename = "License")]
    license: Option<String>,
    #[serde(rename = "SourceCode")]
    source_code: Option<String>,
    #[serde(rename = "IssueTracker")]
    issue_tracker: Option<String>,
    #[serde(rename = "Website")]
    website: Option<String>,
    #[serde(rename = "Changelog")]
    changelog: Option<String>,
    #[serde(rename = "AuthorName")]
    author_name: Option<String>,
    #[serde(rename = "AuthorEmail")]
    author_email: Option<String>,
    #[serde(rename = "AuthorWebSite")]
    author_website: Option<String>,
    #[serde(rename = "Categories", default)]
    categories: Vec<String>,
    #[serde(rename = "Donate", default)]
    donate: StringOrList,
}

#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum StringOrList {
    #[default]
    Empty,
    One(String),
    Many(Vec<String>),
}

impl StringOrList {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::Empty => Vec::new(),
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Update(args) => update(args).await,
    }
}

async fn update(args: UpdateArgs) -> Result<()> {
    let config: Config = match std::fs::read_to_string("config.yml") {
        Ok(contents) => serde_yaml::from_str(&contents).context("parsing config.yml")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(error) => return Err(error).context("reading config.yml"),
    };
    let address = args
        .address
        .or(config.repo_url)
        .context("--address or config.yml repo_url is required")?;
    let name = args
        .name
        .or(config.repo_name)
        .unwrap_or_else(|| "F-Droid repository".to_owned());
    let description = args
        .description
        .or(config.repo_description)
        .unwrap_or_default();
    let timestamp = args.timestamp.unwrap_or_else(now_millis);

    let verifier = CommandApkVerifier::new(args.aapt2, args.apksigner, Duration::from_secs(60));
    let mut apks = Vec::new();
    for entry in
        std::fs::read_dir(&args.repo).with_context(|| format!("reading {}", args.repo.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "apk") {
            apks.push(path);
        }
    }
    apks.sort();
    if apks.is_empty() {
        bail!("no APKs found in {}", args.repo.display());
    }

    let mut reports: Vec<(PathBuf, ApkReport, i64)> = Vec::new();
    for path in apks {
        let report = verifier
            .verify(&path)
            .await
            .with_context(|| format!("verifying {}", path.display()))?;
        let modified = modified_millis(&path)?;
        reports.push((path, report, modified));
    }

    let mut apps: BTreeMap<String, SourceApplication> = BTreeMap::new();
    let mut categories = BTreeSet::new();
    for (path, report, modified) in reports {
        let metadata_path = find_metadata(&args.metadata, &report.package_name)?;
        let metadata: Metadata = match &metadata_path {
            Some(path) => serde_yaml::from_str(
                &std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?,
            )
            .with_context(|| format!("parsing {}", path.display()))?,
            None => Metadata::default(),
        };
        for category in &metadata.categories {
            categories.insert(category.clone());
        }
        let sha256 = file_sha256(&path)?;
        let release = SourceRelease {
            version_code: report.version_code,
            version_name: report.version_name.clone(),
            min_sdk: report.min_sdk,
            target_sdk: report.target_sdk,
            max_sdk: report.max_sdk,
            signer_sha256: report.signer_sha256.clone(),
            channels: vec!["stable".to_owned()],
            created_millis: modified,
            apk_sha256: sha256,
            apk_size_bytes: i64::try_from(std::fs::metadata(&path)?.len()).unwrap_or(i64::MAX),
            permissions: report
                .permissions
                .iter()
                .map(|permission| SourcePermission {
                    name: permission.name.clone(),
                    max_sdk_version: permission.max_sdk_version,
                })
                .collect(),
            permissions_sdk_23: report
                .permissions_sdk_23
                .iter()
                .map(|permission| SourcePermission {
                    name: permission.name.clone(),
                    max_sdk_version: permission.max_sdk_version,
                })
                .collect(),
            features: report.features.clone(),
            native_code: report.native_code.clone(),
        };
        let app = apps
            .entry(report.package_name.clone())
            .or_insert_with(|| SourceApplication {
                package_name: report.package_name.clone(),
                added_millis: modified,
                last_updated_millis: modified,
                license: metadata.license.clone(),
                source_code: metadata.source_code.clone(),
                issue_tracker: metadata.issue_tracker.clone(),
                website: metadata.website.clone(),
                changelog: metadata.changelog.clone(),
                author_name: metadata.author_name.clone(),
                author_email: metadata.author_email.clone(),
                author_website: metadata.author_website.clone(),
                donate_urls: metadata.donate.into_vec(),
                preferred_signer_sha256: Some(report.signer_sha256.clone()),
                localizations: vec![SourceLocalization {
                    locale: "en-US".to_owned(),
                    name: metadata
                        .name
                        .clone()
                        .unwrap_or_else(|| report.package_name.clone()),
                    summary: metadata.summary.clone().unwrap_or_default(),
                    description: metadata.description.clone().unwrap_or_default(),
                }],
                categories: metadata.categories.clone(),
                assets: Vec::new(),
                releases: Vec::new(),
            });
        app.added_millis = app.added_millis.min(modified);
        app.last_updated_millis = app.last_updated_millis.max(modified);
        app.releases.push(release);
    }

    let source = SourceRepository {
        name,
        description,
        address,
        web_base_url: None,
        timestamp,
        categories: categories
            .into_iter()
            .map(|key| SourceCategory {
                name: key.clone(),
                key,
                description: String::new(),
            })
            .collect(),
        channels: vec![SourceChannel {
            key: "stable".to_owned(),
            name: "Stable".to_owned(),
        }],
        applications: apps.into_values().collect(),
    };
    let spec = build_repository_spec(&source)?;
    let index = fdroidserver_index::build_index(spec)?;
    let issues = fdroidserver_index::validate(&index);
    if !issues.is_empty() {
        bail!("index validation failed: {issues:?}");
    }
    let index_bytes = serialize_index(&index)?;
    let v1 = index.to_v1();
    let v1_bytes = serialize_index_v1(&v1)?;
    let entry = entry_for(&index_bytes, timestamp, index.packages.len());
    let entry_bytes = serialize_entry(&entry)?;
    std::fs::write(args.repo.join("index-v2.json"), &index_bytes)?;
    std::fs::write(args.repo.join("index-v1.json"), &v1_bytes)?;
    std::fs::write(args.repo.join("entry.json"), &entry_bytes)?;

    println!(
        "index-v2.json: {} packages, {} versions",
        index.packages.len(),
        index
            .packages
            .values()
            .map(|package| package.versions.len())
            .sum::<usize>()
    );
    Ok(())
}

fn find_metadata(directory: &Path, package: &str) -> Result<Option<PathBuf>> {
    for extension in ["yml", "yaml"] {
        let path = directory.join(format!("{package}.{extension}"));
        if path.is_file() {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

fn modified_millis(path: &Path) -> Result<i64> {
    let modified = std::fs::metadata(path)?.modified()?;
    Ok(millis(modified))
}

fn millis(time: SystemTime) -> i64 {
    i64::try_from(
        time.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

fn now_millis() -> i64 {
    millis(SystemTime::now())
}

fn file_sha256(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}
