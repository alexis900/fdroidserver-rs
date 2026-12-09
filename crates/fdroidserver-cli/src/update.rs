//! APK scanning, index generation and incremental diffs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use fdroidserver_apk::{ApkReport, ApkVerifier, NativeApkVerifier};
use fdroidserver_index::{
    MirrorV2, entry_for, serialize_entry, serialize_index, serialize_index_v1,
};
use fdroidserver_repo::{
    SourceApplication, SourceCategory, SourceLocalization, SourcePermission, SourceRelease,
    SourceRepository, build_repository_spec,
};
use regex::Regex;
use rsa::pkcs8::EncodePrivateKey;

use super::{Config, Metadata, UpdateArgs};
use crate::metadata::{read_categories_config, write_metadata_atomically};
use crate::util::{
    file_sha256, modified_millis, non_empty, now_millis, sha256_hex, write_private_file,
};

pub(crate) async fn update(args: UpdateArgs) -> Result<()> {
    let config: Config = match std::fs::read_to_string("config.yml") {
        Ok(contents) => serde_yaml::from_str(&contents).context("parsing config.yml")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(error) => return Err(error).context("reading config.yml"),
    };
    if args.icons {
        resize_all_icons(&args.repo)?;
        return Ok(());
    }
    if args.create_key {
        create_repo_key()?;
        if args.address.is_none() && config.repo_url.is_none() {
            return Ok(());
        }
    }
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

    let verifier = NativeApkVerifier::new(Duration::from_secs(60));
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

    let previous_added = previous_added_dates(&args.repo);
    let mut reports: Vec<(PathBuf, ApkReport)> = Vec::new();
    for path in apks {
        let report = verifier
            .verify(&path)
            .await
            .with_context(|| format!("verifying {}", path.display()))?;
        reports.push((path, report));
    }

    let mut apps: BTreeMap<String, SourceApplication> = BTreeMap::new();
    let mut categories = BTreeSet::new();
    let mut suggested_codes: BTreeMap<String, i64> = BTreeMap::new();
    for (mut path, report) in reports {
        if args.rename_apks {
            let desired = format!("{}_{}.apk", report.package_name, report.version_code);
            if path.file_name().and_then(|name| name.to_str()) != Some(desired.as_str()) {
                let destination = args.repo.join(&desired);
                if !destination.exists() {
                    std::fs::rename(&path, &destination)
                        .with_context(|| format!("renaming {}", path.display()))?;
                    path = destination;
                }
            }
        }
        let mut metadata_path = find_metadata(&args.metadata, &report.package_name)?;
        if metadata_path.is_none() && args.delete_unknown {
            std::fs::remove_file(&path).with_context(|| format!("deleting {}", path.display()))?;
            eprintln!("deleted unknown APK {}", path.display());
            continue;
        }
        if metadata_path.is_none() && args.create_metadata {
            let skeleton = skeleton_metadata(&report)?;
            let path = args.metadata.join(format!("{}.yml", report.package_name));
            std::fs::create_dir_all(&args.metadata)?;
            write_metadata_atomically(&path, &skeleton)?;
            metadata_path = Some(path);
        }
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
        let added = match previous_added.get(&sha256) {
            Some(added) => *added,
            None if args.use_date_from_apk => modified_millis(&path)?,
            None => now_millis(),
        };
        let release = SourceRelease {
            version_code: report.version_code,
            version_name: report.version_name.clone(),
            min_sdk: report.min_sdk,
            target_sdk: report.target_sdk,
            max_sdk: report.max_sdk,
            signer_sha256: report.signer_sha256.clone(),
            channels: if metadata
                .current_version_code
                .is_some_and(|current| report.version_code > current)
            {
                vec!["Beta".to_owned()]
            } else {
                vec!["stable".to_owned()]
            },
            created_millis: added,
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
            legacy_sig: Some(fdroidserver_index::legacy_sig(&report.signer_certificate)),
        };
        let app = apps
            .entry(report.package_name.clone())
            .or_insert_with(|| SourceApplication {
                package_name: report.package_name.clone(),
                added_millis: added,
                last_updated_millis: added,
                license: Some(
                    metadata
                        .license
                        .clone()
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or_else(|| "Unknown".to_owned()),
                ),
                source_code: non_empty(metadata.source_code.clone()),
                issue_tracker: non_empty(metadata.issue_tracker.clone()),
                website: non_empty(metadata.website.clone()),
                changelog: non_empty(metadata.changelog.clone()),
                author_name: non_empty(metadata.author_name.clone()),
                author_email: non_empty(metadata.author_email.clone()),
                author_website: non_empty(metadata.author_website.clone()),
                donate_urls: metadata.donate.into_vec(),
                preferred_signer_sha256: Some(report.signer_sha256.clone()),
                localizations: vec![SourceLocalization {
                    locale: "en-US".to_owned(),
                    name: metadata
                        .name
                        .clone()
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or_else(|| report.package_name.clone()),
                    summary: metadata
                        .summary
                        .clone()
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or_default(),
                    description: metadata
                        .description
                        .clone()
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or_default(),
                }],
                categories: metadata.categories.clone(),
                assets: Vec::new(),
                releases: Vec::new(),
            });
        if let Some(code) = metadata.current_version_code {
            suggested_codes.insert(report.package_name.clone(), code);
        }
        app.added_millis = app.added_millis.min(added);
        app.last_updated_millis = app.last_updated_millis.max(added);
        app.releases.push(release);
    }

    let repo_icon = config
        .repo_icon
        .clone()
        .unwrap_or_else(|| "icon.png".to_owned());
    let icon_name = Path::new(&repo_icon)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("icon.png")
        .to_owned();
    let icon_dir = args.repo.join("icons");
    std::fs::create_dir_all(&icon_dir)?;
    let icon_path = icon_dir.join(&icon_name);
    if Path::new(&repo_icon).exists() {
        if Path::new(&repo_icon) != icon_path {
            std::fs::copy(&repo_icon, &icon_path)
                .with_context(|| format!("copying {repo_icon}"))?;
        }
    } else {
        eprintln!("repo_icon \"{repo_icon}\" does not exist, generating placeholder.");
        let code = qrcode::QrCode::new(address.as_bytes())
            .map_err(|error| anyhow::anyhow!("generating repo icon: {error}"))?;
        let image = code.render::<image::Luma<u8>>().build();
        image
            .save(&icon_path)
            .with_context(|| format!("writing {}", icon_path.display()))?;
    }
    let icon_file = fdroidserver_index::FileEntry::new(
        format!("/icons/{icon_name}"),
        sha256_hex(&std::fs::read(&icon_path)?),
        i64::try_from(std::fs::metadata(&icon_path)?.len()).unwrap_or(i64::MAX),
    );

    let category_config = read_categories_config()?;
    let primary_address = address.trim().trim_end_matches('/').to_owned();
    let source = SourceRepository {
        name,
        description,
        address,
        web_base_url: None,
        mirrors: config
            .mirrors
            .into_iter()
            .chain(args.mirrors)
            .map(|url| url.trim().trim_end_matches('/').to_owned())
            .filter(|url| !url.is_empty() && url != &primary_address)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|url| MirrorV2 {
                url,
                country_code: None,
                is_primary: false,
            })
            .collect(),
        timestamp,
        categories: categories
            .into_iter()
            .map(|key| {
                let (name, description) = category_config
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| (key.clone(), String::new()));
                SourceCategory {
                    name,
                    key,
                    description,
                }
            })
            .collect(),
        channels: Vec::new(),
        applications: apps.into_values().collect(),
    };
    let mut spec = build_repository_spec(&source)?;
    spec.icon.insert("en-US".to_owned(), icon_file);
    for package in &mut spec.packages {
        if let Some(code) = suggested_codes.get(&package.package_name) {
            package.metadata.suggested_version_code = Some(*code);
        }
    }
    let index = fdroidserver_index::build_index(spec)?;
    let issues = fdroidserver_index::validate(&index);
    if !issues.is_empty() {
        bail!("index validation failed: {issues:?}");
    }
    let index_bytes = serialize_index(&index)?;
    let v1 = index.to_v1();
    let v1_bytes = serialize_index_v1(&v1)?;
    std::fs::write(args.repo.join("index-v2.json"), &index_bytes)?;
    write_index_snapshot(&args.repo, timestamp, &index_bytes)?;
    let mut entry = entry_for(&index_bytes, timestamp, index.packages.len());
    entry.diffs = incremental_diffs(&args.repo, timestamp, &index_bytes, args.pretty)?;
    let entry_bytes = serialize_entry(&entry)?;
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

fn resize_all_icons(repo: &Path) -> Result<()> {
    for density in [65534u32, 640, 480, 320, 240, 160, 120] {
        let directory = if density == 65534 {
            repo.join("icons")
        } else {
            repo.join(format!("icons-{density}"))
        };
        if !directory.is_dir() {
            continue;
        }
        let max = (density * 48 / 160).max(1);
        for entry in std::fs::read_dir(&directory)? {
            let path = entry?.path();
            if path.extension().and_then(|value| value.to_str()) != Some("png") {
                continue;
            }
            let Ok(image) = image::open(&path) else {
                eprintln!("warning: could not read icon {}", path.display());
                continue;
            };
            if image.width() <= max && image.height() <= max {
                continue;
            }
            let resized = image.resize(max, max, image::imageops::FilterType::Lanczos3);
            resized
                .save(&path)
                .with_context(|| format!("writing {}", path.display()))?;
            println!(
                "resized {} to {}x{}",
                path.display(),
                resized.width(),
                resized.height()
            );
        }
    }
    Ok(())
}

fn create_repo_key() -> Result<()> {
    let key_path = Path::new("keystore.pem");
    let cert_path = Path::new("keystore.cert.pem");
    if key_path.exists() || cert_path.exists() {
        bail!("refusing to overwrite an existing signing key");
    }
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "fdroidserver");
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationalUnitName, "F-Droid");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(3650);
    let private_key =
        rsa::PrivateKey::new(&mut rand::rngs::SysRng, 2048).context("generating RSA key")?;
    let key_pem = private_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .context("encoding private key")?;
    let key_pair = rcgen::KeyPair::from_pem(&key_pem).context("loading generated key")?;
    let certificate = params
        .self_signed(&key_pair)
        .context("creating self-signed certificate")?;
    write_private_file(key_path, key_pem.as_bytes())?;
    std::fs::write(cert_path, certificate.pem())?;
    let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&certificate.pem())
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let mut config: serde_yaml::Value = std::fs::read_to_string("config.yml")
        .ok()
        .and_then(|text| serde_yaml::from_str(&text).ok())
        .unwrap_or_else(|| serde_yaml::Value::Mapping(serde_yaml::Mapping::new()));
    if let Some(mapping) = config.as_mapping_mut() {
        for (key, value) in [
            ("repo_key", key_path.display().to_string()),
            ("repo_cert", cert_path.display().to_string()),
            ("repo_key_alias", "fdroidserver".to_owned()),
        ] {
            let key = serde_yaml::Value::String(key.to_owned());
            mapping
                .entry(key)
                .or_insert_with(|| serde_yaml::Value::String(value));
        }
    }
    write_metadata_atomically(Path::new("config.yml"), &serde_yaml::to_string(&config)?)?;
    println!(
        "created {} and {} fingerprint={fingerprint}",
        key_path.display(),
        cert_path.display()
    );
    Ok(())
}

fn skeleton_metadata(report: &ApkReport) -> Result<String> {
    let name = report
        .app_name
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or(&report.package_name);
    if let Ok(template) = std::fs::read_to_string("template.yml") {
        let named = Regex::new(r#"(?im)^((?:Auto)?Name|Summary):[ '"]*$"#)?;
        let mut text = named
            .replace_all(&template, format!("${{1}} {name}"))
            .into_owned();
        let string_fields = [
            "AuthorEmail",
            "AuthorName",
            "AuthorPhone",
            "AuthorWebSite",
            "AutoName",
            "Bitcoin",
            "Changelog",
            "Donate",
            "IssueTracker",
            "Liberapay",
            "License",
            "Litecoin",
            "Name",
            "OpenCollective",
            "Repo",
            "RepoType",
            "SourceCode",
            "Summary",
            "UpdateCheckMode",
            "Video",
            "WebSite",
        ];
        let empty = Regex::new(&format!(r"(?m)^({}):\s*$", string_fields.join("|")))?;
        text = empty.replace_all(&text, "${1}: ''").into_owned();
        return Ok(text);
    }
    let category = std::env::current_dir()?
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(format!(
        "AuthorName: ''\nCategories:\n- {category}\nCurrentVersionCode: 2147483647\nIssueTracker: ''\nName: {name}\nSourceCode: ''\nSummary: ''\nWebSite: ''\n"
    ))
}

fn write_index_snapshot(repo: &Path, timestamp: i64, index_bytes: &[u8]) -> Result<()> {
    std::fs::create_dir_all("tmp")?;
    let prefix = format!("{}_", repo.to_string_lossy());
    let path = Path::new("tmp").join(format!("{prefix}{timestamp}.json"));
    std::fs::write(&path, index_bytes)?;
    let mut snapshots: Vec<PathBuf> = std::fs::read_dir("tmp")?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".json"))
        })
        .collect();
    snapshots.sort();
    while snapshots.len() > 11 {
        std::fs::remove_file(snapshots.remove(0))?;
    }
    Ok(())
}

fn incremental_diffs(
    repo: &Path,
    timestamp: i64,
    index_bytes: &[u8],
    pretty: bool,
) -> Result<BTreeMap<String, fdroidserver_index::EntryFile>> {
    let prefix = format!("{}_", repo.to_string_lossy());
    let current = Path::new("tmp").join(format!("{prefix}{timestamp}.json"));
    let mut snapshots: Vec<PathBuf> = std::fs::read_dir("tmp")?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".json"))
        })
        .collect();
    snapshots.sort();
    snapshots.retain(|path| path != &current);
    while snapshots.len() > 10 {
        snapshots.remove(0);
    }
    let diff_dir = repo.join("diff");
    if diff_dir.is_dir() {
        for entry in std::fs::read_dir(&diff_dir)? {
            let path = entry?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                std::fs::remove_file(path)?;
            }
        }
    }
    let new: serde_json::Value = serde_json::from_slice(index_bytes)?;
    let mut diffs = BTreeMap::new();
    for snapshot in snapshots {
        let old: serde_json::Value = match std::fs::read(&snapshot)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        {
            Some(value) => value,
            None => continue,
        };
        let old_timestamp = old["repo"]["timestamp"].as_i64().unwrap_or_default();
        let patch = fdroidserver_index::diff(&old, &new);
        let bytes = if pretty {
            serde_json::to_vec_pretty(&patch)?
        } else {
            serde_json::to_vec(&patch)?
        };
        std::fs::create_dir_all(&diff_dir)?;
        std::fs::write(diff_dir.join(format!("{old_timestamp}.json")), &bytes)?;
        let num_packages = patch
            .get("packages")
            .and_then(|packages| {
                packages
                    .as_object()
                    .map(serde_json::Map::len)
                    .or_else(|| packages.as_array().map(Vec::len))
            })
            .unwrap_or_default();
        diffs.insert(
            old_timestamp.to_string(),
            fdroidserver_index::EntryFile {
                name: format!("/diff/{old_timestamp}.json"),
                sha256: sha256_hex(&bytes),
                size: i64::try_from(bytes.len()).unwrap_or(i64::MAX),
                num_packages: i64::try_from(num_packages).unwrap_or(i64::MAX),
            },
        );
    }
    Ok(diffs)
}

fn previous_added_dates(repo: &Path) -> BTreeMap<String, i64> {
    let Ok(bytes) = std::fs::read(repo.join("index-v2.json")) else {
        return BTreeMap::new();
    };
    let Ok(index) = serde_json::from_slice::<fdroidserver_index::IndexV2>(&bytes) else {
        return BTreeMap::new();
    };
    index
        .packages
        .values()
        .flat_map(|package| &package.versions)
        .map(|(hash, version)| (hash.clone(), version.added))
        .collect()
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
