//! Binary transparency log: fetch, normalize and commit repository indexes.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use super::{BtlogArgs, read_config};
use crate::git::{git_output_in, run_git};
use crate::util::{file_has_bytes, sha256_hex, write_if_changed};

pub(crate) async fn btlog(args: BtlogArgs) -> Result<()> {
    let log = &args.git_repo;
    let initial = !log.join(".git").exists();
    if !args.dry_run {
        std::fs::create_dir_all(log).with_context(|| format!("creating {}", log.display()))?;
        if initial {
            run_git(&args.git, log, &["init", "-q"])?;
            let url = args.url.clone().unwrap_or_else(|| {
                read_config()
                    .repo_url
                    .unwrap_or_else(|| "(local repository)".to_owned())
            });
            let base = url
                .strip_suffix("/repo")
                .unwrap_or(&url)
                .trim_end_matches('/');
            let readme = format!(
                "# Binary Transparency Log for {base}\n\n\
                 This repository records the published F-Droid indexes and a\n\
                 filesystem log. Each commit is an append-only snapshot of the\n\
                 signed repository metadata.\n"
            );
            std::fs::write(log.join("README.md"), readme)?;
            run_git(&args.git, log, &["add", "README.md"])?;
            run_git(&args.git, log, &["commit", "-qm", "add README"])?;
        }
    }

    let mut changed = 0usize;
    let mut missing_required = false;
    if let Some(url) = &args.url {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .context("building HTTP client")?;
        let sections: Vec<&str> = vec!["repo", "archive"];
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        let temporary =
            std::env::temp_dir().join(format!("fdroid-btlog-{}-{nanos}", std::process::id()));
        let cache = std::env::temp_dir().join(format!(
            "fdroid-btlog-cache-{}",
            sha256_hex(log.display().to_string().as_bytes())
        ));
        for section in sections {
            let section_temporary = temporary.join(section);
            let section_log = log.join(section);
            let downloaded = fetch_btlog_section(
                &client,
                url,
                section,
                &section_temporary,
                &section_log,
                &cache.join(section),
            )
            .await?;
            changed += log_btlog_section(&section_temporary, log, section, args.dry_run)?;
            if !downloaded && section == "repo" && !section_log.join("index-v2.json").is_file() {
                missing_required = true;
            }
        }
        let _ = std::fs::remove_dir_all(&temporary);
    } else {
        if !args.repo.is_dir() {
            bail!(
                "repository directory {} does not exist",
                args.repo.display()
            );
        }
        if !args.repo.join("index-v2.json").is_file() {
            bail!(
                "{} is missing index-v2.json; run update first",
                args.repo.display()
            );
        }
        changed += log_btlog_section(&args.repo, log, "repo", args.dry_run)?;
        if args.archive
            && let Some(parent) = args.repo.parent()
        {
            let archive = parent.join("archive");
            if archive.is_dir() {
                changed += log_btlog_section(&archive, log, "archive", args.dry_run)?;
            }
        }
    }

    if args.dry_run {
        println!(
            "btlog dry-run: {changed} file(s) would change in {}",
            log.display()
        );
        return Ok(());
    }
    eprintln!(
        "DEBUG btlog changed={changed} initial={initial} log={}",
        log.display()
    );
    if changed == 0 && !initial {
        if missing_required {
            bail!("remote repository has no index-v2.json");
        }
        if let Some(remote) = &args.git_remote {
            push_btlog(&args.git, log, remote)?;
        }
        println!("btlog: no changes in {}", log.display());
        return Ok(());
    }
    run_git(&args.git, log, &["add", "-A"])?;
    run_git(&args.git, log, &["commit", "-qm", "fdroid btlog"])?;
    if let Some(remote) = &args.git_remote {
        push_btlog(&args.git, log, remote)?;
    }
    let commit = git_output_in(log, &args.git, &["rev-parse", "--short", "HEAD"])
        .unwrap_or_else(|| "?".to_owned());
    println!(
        "btlog: committed {changed} file(s) to {} ({commit})",
        log.display()
    );
    Ok(())
}

async fn fetch_btlog_section(
    client: &reqwest::Client,
    base: &str,
    section: &str,
    temporary: &Path,
    section_log: &Path,
    cache: &Path,
) -> Result<bool> {
    std::fs::create_dir_all(temporary)?;
    std::fs::create_dir_all(section_log)?;
    std::fs::create_dir_all(cache)?;
    let mut downloaded = false;
    for name in [
        "index-v2.json",
        "index-v1.json",
        "entry.json",
        "entry.jar",
        "index.xml",
        "index-v1.jar",
        "index.jar",
    ] {
        let url = format!("{}/{section}/{name}", base.trim_end_matches('/'));
        let head = client
            .head(&url)
            .send()
            .await
            .with_context(|| format!("HEAD {url}"))?;
        if head.status() == reqwest::StatusCode::NOT_FOUND {
            continue;
        }
        if !head.status().is_success() {
            bail!("HTTP {} for {url}", head.status());
        }
        let etag = head
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let headers_path = section_log.join(format!("{name}.HTTP-headers.json"));
        let cached_etag = std::fs::read(&headers_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|value| {
                value
                    .get("ETag")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            });
        let cached = cache.join(name);
        if etag.is_some() && etag == cached_etag && cached.is_file() {
            std::fs::copy(&cached, temporary.join(name))?;
            continue;
        }
        let response = client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        if !response.status().is_success() {
            bail!("HTTP {} for {url}", response.status());
        }
        let mut headers = serde_json::Map::new();
        for (key, value) in response.headers() {
            if let Ok(value) = value.to_str() {
                let key = if key == reqwest::header::ETAG {
                    "ETag".to_owned()
                } else {
                    key.to_string()
                };
                headers.insert(key, serde_json::Value::String(value.to_owned()));
            }
        }
        let bytes = response
            .bytes()
            .await
            .with_context(|| format!("reading {url}"))?;
        std::fs::write(temporary.join(name), &bytes)?;
        std::fs::write(&cached, &bytes)?;
        let mut header_bytes = serde_json::to_vec_pretty(&serde_json::Value::Object(headers))?;
        header_bytes.push(b'\n');
        write_if_changed(&headers_path, &header_bytes)?;
        downloaded = true;
    }
    Ok(downloaded)
}

fn log_btlog_section(
    source: &Path,
    log: &Path,
    section_name: &str,
    dry_run: bool,
) -> Result<usize> {
    let section = log.join(section_name);
    let mut changed = Vec::new();
    for name in ["index-v2.json", "index-v1.json", "entry.json"] {
        let file = source.join(name);
        if !file.is_file() {
            continue;
        }
        let bytes = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).with_context(|| format!("parsing {name}"))?;
        let mut normalized = serde_json::to_vec_pretty(&value)?;
        normalized.push(b'\n');
        let destination = section.join(name);
        if dry_run {
            if !file_has_bytes(&destination, &normalized) {
                changed.push(name.to_owned());
            }
        } else if write_if_changed(&destination, &normalized)? {
            changed.push(name.to_owned());
        }
    }
    for name in ["index.xml"] {
        let file = source.join(name);
        if !file.is_file() {
            continue;
        }
        let bytes = std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
        let destination = section.join(name);
        if dry_run {
            if !file_has_bytes(&destination, &bytes) {
                changed.push(name.to_owned());
            }
        } else if write_if_changed(&destination, &bytes)? {
            changed.push(name.to_owned());
        }
    }
    for name in ["index-v1.jar", "index.jar", "entry.jar"] {
        let file = source.join(name);
        if !file.is_file() {
            continue;
        }
        let normalized = normalize_jar(&file)?;
        let destination = section.join(name);
        if dry_run {
            if !file_has_bytes(&destination, &normalized) {
                changed.push(name.to_owned());
            }
        } else if write_if_changed(&destination, &normalized)? {
            changed.push(name.to_owned());
        }
    }
    let filesystem_log = filesystem_log(source)?;
    let mut bytes = serde_json::to_vec_pretty(&filesystem_log)?;
    bytes.push(b'\n');
    let destination = section.join("filesystemlog.json");
    if dry_run {
        if !file_has_bytes(&destination, &bytes) {
            changed.push("filesystemlog.json".to_owned());
        }
    } else if write_if_changed(&destination, &bytes)? {
        changed.push("filesystemlog.json".to_owned());
    }
    Ok(changed.len())
}

fn push_btlog(git: &Path, log: &Path, remote: &str) -> Result<()> {
    let branch = git_output_in(log, git, &["symbolic-ref", "--short", "HEAD"])
        .unwrap_or_else(|| "main".to_owned());
    run_git(git, log, &["push", remote, &format!("HEAD:{branch}")])?;
    println!("btlog: pushed to {remote} ({branch})");
    Ok(())
}

fn normalize_jar(source: &Path) -> Result<Vec<u8>> {
    use std::io::{Cursor, Read, Write};
    let file =
        std::fs::File::open(source).with_context(|| format!("reading {}", source.display()))?;
    let mut archive =
        zip::ZipArchive::new(file).with_context(|| format!("opening {}", source.display()))?;
    let mut output = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut output);
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index)?;
            let name = entry
                .name()
                .map_err(|error| anyhow::anyhow!(error.to_string()))?
                .to_string();
            if !name.starts_with("META-INF/") {
                continue;
            }
            let mut contents = Vec::new();
            entry.read_to_end(&mut contents)?;
            writer
                .start_file(name.clone(), zip::write::SimpleFileOptions::default())
                .with_context(|| format!("writing {name}"))?;
            writer.write_all(&contents)?;
        }
        writer.finish()?;
    }
    Ok(output.into_inner())
}

fn filesystem_log(repo: &Path) -> Result<serde_json::Value> {
    let mut files = Vec::new();
    collect_repo_files(repo, repo, &mut files, 0)?;
    files.sort();
    let mut output = serde_json::Map::new();
    for relative in files {
        let path = repo.join(&relative);
        let metadata =
            std::fs::symlink_metadata(&path).with_context(|| format!("stat {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            output.insert(
                relative,
                serde_json::json!([
                    metadata.len(),
                    metadata
                        .ctime()
                        .saturating_mul(1_000_000_000)
                        .saturating_add(metadata.ctime_nsec()),
                    metadata
                        .mtime()
                        .saturating_mul(1_000_000_000)
                        .saturating_add(metadata.mtime_nsec()),
                    metadata.mode(),
                    metadata.uid(),
                    metadata.gid(),
                ]),
            );
        }
        #[cfg(not(unix))]
        {
            output.insert(relative, serde_json::json!([metadata.len(), 0, 0, 0, 0, 0]));
        }
    }
    Ok(serde_json::Value::Object(output))
}

fn collect_repo_files(
    root: &Path,
    directory: &Path,
    files: &mut Vec<String>,
    depth: usize,
) -> Result<()> {
    if depth > 20 {
        return Ok(());
    }
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name == ".git") {
                continue;
            }
            collect_repo_files(root, &path, files, depth + 1)?;
        } else if path.is_file() {
            files.push(
                path.strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
    Ok(())
}
