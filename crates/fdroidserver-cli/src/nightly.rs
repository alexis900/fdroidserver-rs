//! Nightly builds: publish, archive old APKs and deploy.

use std::path::Path;

use anyhow::{Context, Result, bail};
use base64::Engine as _;

use super::{IdentityOptions, NightlyArgs, load_apk_identity, read_config};
use crate::metadata::{canonical_metadata, write_metadata_atomically};

pub(crate) fn nightly(args: NightlyArgs) -> Result<()> {
    let apk = args.file.clone().or_else(|| args.apk.clone());
    if args.show_secret_var {
        if let Some(keystore) = &args.keystore {
            let bytes = std::fs::read(keystore)?;
            println!(
                "{}",
                base64::engine::general_purpose::STANDARD.encode(bytes)
            );
            return Ok(());
        }
        bail!("--show-secret-var requires --keystore");
    }
    let apk = apk.context("--apk or --file is required")?;
    let info = fdroidserver_apk::manifest::parse_apk(&apk)
        .with_context(|| format!("reading {}", apk.display()))?;
    let version_code = match args.version_code {
        Some(code) => code,
        None => {
            let now = time::OffsetDateTime::now_utc();
            i64::from(now.year()) * 1_000_000
                + i64::from(u8::from(now.month())) * 10_000
                + i64::from(now.day()) * 100
                + i64::from(now.hour())
        }
    };
    if version_code <= 0 {
        bail!("nightly versionCode must be positive");
    }
    let version_name = args
        .version_name
        .clone()
        .or_else(|| (!info.version_name.is_empty()).then(|| info.version_name.clone()))
        .unwrap_or_else(|| version_code.to_string());
    let destination = args
        .repo
        .join(format!("{}_{}.apk", info.package_name, version_code));
    let metadata_path = args.metadata.join(format!("{}.yml", info.package_name));

    let has_signing = args.key.is_some()
        || args.cert.is_some()
        || args.keystore.is_some()
        || args.storepass.is_some()
        || args.hsm_module.is_some()
        || args.hsm_token.is_some()
        || args.hsm_pin.is_some()
        || args.hsm_key.is_some()
        || args.hsm_cert.is_some();
    let identity = if has_signing {
        Some(load_apk_identity(IdentityOptions {
            alias: &args.key_alias,
            key: args.key.as_deref(),
            cert: args.cert.as_deref(),
            keystore: args.keystore.as_deref(),
            storepass: args.storepass.as_deref(),
            hsm_module: args.hsm_module.as_deref(),
            hsm_token: args.hsm_token.as_deref(),
            hsm_pin: args.hsm_pin.as_deref(),
            hsm_key: args.hsm_key.as_deref(),
            hsm_cert: args.hsm_cert.as_deref(),
        })?)
    } else {
        None
    };

    let existing = std::fs::read_to_string(&metadata_path).ok();
    let mut value = match &existing {
        Some(text) => serde_yaml::from_str::<serde_yaml::Value>(text)
            .with_context(|| format!("parsing {}", metadata_path.display()))?,
        None => serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
    };
    let mapping = value
        .as_mapping_mut()
        .context("metadata must be a YAML mapping")?;
    let current_code = mapping
        .get(serde_yaml::Value::String("CurrentVersionCode".to_owned()))
        .and_then(serde_yaml::Value::as_i64)
        .unwrap_or(0);
    if version_code <= current_code {
        bail!(
            "nightly versionCode {version_code} must be greater than CurrentVersionCode {current_code}"
        );
    }
    let ci_repository = args.ci.then(ci_repository).flatten();
    let name = args
        .name
        .clone()
        .or_else(|| {
            mapping
                .get(serde_yaml::Value::String("Name".to_owned()))
                .and_then(serde_yaml::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| info.package_name.clone());
    let summary = args
        .summary
        .clone()
        .or_else(|| {
            mapping
                .get(serde_yaml::Value::String("Summary".to_owned()))
                .and_then(serde_yaml::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| {
            format!(
                "Nightly build of {}",
                ci_repository.as_deref().unwrap_or(&info.package_name)
            )
        });
    let description = args.description.clone().or_else(|| {
        mapping
            .get(serde_yaml::Value::String("Description".to_owned()))
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned)
    });
    let license = mapping
        .get(serde_yaml::Value::String("License".to_owned()))
        .and_then(serde_yaml::Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| args.license.clone());
    let mut categories: Vec<String> = mapping
        .get(serde_yaml::Value::String("Categories".to_owned()))
        .and_then(serde_yaml::Value::as_sequence)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_yaml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if !categories.iter().any(|category| category == "nightly") {
        categories.push("nightly".to_owned());
    }
    let source_code = args
        .source_code
        .clone()
        .or_else(|| ci_repository.clone())
        .or_else(|| {
            mapping
                .get(serde_yaml::Value::String("SourceCode".to_owned()))
                .and_then(serde_yaml::Value::as_str)
                .map(str::to_owned)
        });
    let issue_tracker = args
        .issue_tracker
        .clone()
        .or_else(|| ci_repository.as_ref().map(|base| format!("{base}/issues")))
        .or_else(|| {
            mapping
                .get(serde_yaml::Value::String("IssueTracker".to_owned()))
                .and_then(serde_yaml::Value::as_str)
                .map(str::to_owned)
        });

    mapping.insert(
        serde_yaml::Value::String("Categories".to_owned()),
        serde_yaml::Value::Sequence(
            categories
                .into_iter()
                .map(serde_yaml::Value::String)
                .collect(),
        ),
    );
    mapping.insert(
        serde_yaml::Value::String("License".to_owned()),
        serde_yaml::Value::String(license),
    );
    mapping.insert(
        serde_yaml::Value::String("Name".to_owned()),
        serde_yaml::Value::String(name),
    );
    mapping.insert(
        serde_yaml::Value::String("Summary".to_owned()),
        serde_yaml::Value::String(summary.clone()),
    );
    mapping.insert(
        serde_yaml::Value::String("Description".to_owned()),
        serde_yaml::Value::String(description.unwrap_or_else(|| format!("{summary}\n"))),
    );
    mapping.insert(
        serde_yaml::Value::String("CurrentVersion".to_owned()),
        serde_yaml::Value::String(version_name.clone()),
    );
    mapping.insert(
        serde_yaml::Value::String("CurrentVersionCode".to_owned()),
        serde_yaml::Value::Number(version_code.into()),
    );
    mapping.insert(
        serde_yaml::Value::String("AutoUpdateMode".to_owned()),
        serde_yaml::Value::String("None".to_owned()),
    );
    mapping.insert(
        serde_yaml::Value::String("UpdateCheckMode".to_owned()),
        serde_yaml::Value::String("None".to_owned()),
    );
    if let Some(source_code) = source_code {
        mapping.insert(
            serde_yaml::Value::String("SourceCode".to_owned()),
            serde_yaml::Value::String(source_code),
        );
    }
    if let Some(issue_tracker) = issue_tracker {
        mapping.insert(
            serde_yaml::Value::String("IssueTracker".to_owned()),
            serde_yaml::Value::String(issue_tracker),
        );
    }
    let canonical = canonical_metadata(&serde_yaml::to_string(&value)?)?;

    if args.dry_run {
        println!(
            "nightly dry-run: {} {} ({}) -> {}",
            info.package_name,
            version_name,
            version_code,
            destination.display()
        );
        print!("{canonical}");
        return Ok(());
    }

    std::fs::create_dir_all(&args.repo)?;
    std::fs::create_dir_all(&args.metadata)?;
    let stored = match &identity {
        Some(identity) => {
            let temporary = args.repo.join(format!(".{}.tmp", version_code));
            identity
                .sign(&apk, &temporary, &args.key_alias, args.min_sdk)
                .with_context(|| format!("signing {}", apk.display()))?;
            let signature = match apksigner_rs::verify_apk_signature(&temporary) {
                Ok(signature) => signature,
                Err(error) => {
                    let _ = std::fs::remove_file(&temporary);
                    bail!("signed nightly APK failed verification: {error}");
                }
            };
            if signature.signer_sha256 != identity.fingerprint() {
                let _ = std::fs::remove_file(&temporary);
                bail!(
                    "nightly signer {} does not match certificate {}",
                    signature.signer_sha256,
                    identity.fingerprint()
                );
            }
            std::fs::rename(&temporary, &destination)
                .with_context(|| format!("moving {}", destination.display()))?;
            destination.clone()
        }
        None => {
            eprintln!("warning: no signing identity supplied; copying the APK as-is");
            std::fs::copy(&apk, &destination)
                .with_context(|| format!("copying to {}", destination.display()))?;
            destination.clone()
        }
    };
    write_metadata_atomically(&metadata_path, &canonical)?;
    if let Some(keep) = args.archive_older {
        archive_old_apks(&args.repo, &info.package_name, keep)?;
    }
    if !args.no_deploy {
        deploy_nightly(&args.repo)?;
    }
    println!(
        "nightly {} {} ({}) -> {}",
        info.package_name,
        version_name,
        version_code,
        stored.display()
    );
    println!("metadata: {}", metadata_path.display());
    println!(
        "next: fdroidserver update --repo {} --metadata {}",
        args.repo.display(),
        args.metadata.display()
    );
    Ok(())
}

fn archive_old_apks(repo: &Path, package: &str, keep: u32) -> Result<()> {
    let archive = repo.parent().unwrap_or(repo).join("archive");
    let mut versions = Vec::new();
    for entry in std::fs::read_dir(repo)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        if !name.starts_with(&format!("{package}_")) || !name.ends_with(".apk") {
            continue;
        }
        let code = name
            .trim_end_matches(".apk")
            .rsplit_once('_')
            .and_then(|(_, code)| code.parse::<i64>().ok());
        if let Some(code) = code {
            versions.push((code, path));
        }
    }
    versions.sort_by_key(|(code, _)| *code);
    let remove = versions.len().saturating_sub(keep as usize);
    if remove == 0 {
        return Ok(());
    }
    std::fs::create_dir_all(&archive)?;
    for (_, path) in versions.into_iter().take(remove) {
        let destination = archive.join(path.file_name().unwrap_or_default());
        std::fs::rename(&path, &destination)
            .with_context(|| format!("archiving {}", path.display()))?;
        println!("archived {}", destination.display());
    }
    Ok(())
}

fn deploy_nightly(repo: &Path) -> Result<()> {
    let config = read_config();
    if config.deploy_destinations.is_empty() {
        return Ok(());
    }
    for destination in config.deploy_destinations {
        let status = std::process::Command::new("rsync")
            .args(["-a", "--checksum", "--delete"])
            .arg(format!("{}/", repo.display()))
            .arg(&destination)
            .status()
            .with_context(|| format!("running rsync to {destination}"))?;
        if !status.success() {
            bail!("nightly deploy to {destination} failed");
        }
        println!("deployed nightly repo -> {destination}");
    }
    Ok(())
}

fn ci_repository() -> Option<String> {
    if let Ok(repository) = std::env::var("GITHUB_REPOSITORY")
        && !repository.trim().is_empty()
    {
        let server =
            std::env::var("GITHUB_SERVER_URL").unwrap_or_else(|_| "https://github.com".to_owned());
        return Some(format!(
            "{}/{}",
            server.trim_end_matches('/'),
            repository.trim()
        ));
    }
    std::env::var("CI_PROJECT_URL")
        .ok()
        .map(|url| url.trim_end_matches('/').to_owned())
        .filter(|url| !url.is_empty())
}
