//! Mirror a remote repository with index and APK hash verification.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use super::MirrorArgs;

impl MirrorStats {
    fn add(&mut self, other: Self) {
        self.verified += other.verified;
        self.skipped += other.skipped;
        self.optional += other.optional;
    }
}

use crate::util::sha256_hex;

pub(crate) async fn mirror(args: MirrorArgs) -> Result<()> {
    let url = reqwest::Url::parse(&args.url).with_context(|| format!("parsing {}", args.url))?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!("only http:// and https:// mirror URLs are supported");
    }
    let base = url.as_str().trim_end_matches('/').to_owned();
    let base_dir = match &args.output_dir {
        Some(directory) => directory.clone(),
        None => {
            let host = url.host_str().context("mirror URL has no host")?;
            let mut directory = PathBuf::from(host);
            let path = url.path().trim_matches('/');
            if !path.is_empty() {
                directory.push(path);
            }
            directory
        }
    };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(args.timeout))
        .build()
        .context("building HTTP client")?;
    let options = MirrorOptions {
        force: args.force,
        build_logs: args.build_logs || args.all,
        pgp_signatures: args.pgp_signatures || args.all,
        src_tarballs: args.src_tarballs || args.all,
        archive: args.archive || args.all,
    };

    let sections: Vec<&str> = if options.archive {
        vec!["repo", "archive"]
    } else {
        vec!["repo"]
    };
    let mut totals = MirrorStats::default();
    for section in sections {
        let section_base = format!("{base}/{section}");
        let section_dir = base_dir.join(section);
        match mirror_section(
            &client,
            &section_base,
            &section_dir,
            section == "repo",
            &options,
        )
        .await
        {
            Ok(stats) => totals.add(stats),
            Err(error) if section == "archive" => {
                println!("archive not mirrored: {error:#}");
            }
            Err(error) => return Err(error),
        }
    }
    println!(
        "mirrored {} file(s), skipped {} unchanged, {} optional file(s), from {base} -> {}",
        totals.verified,
        totals.skipped,
        totals.optional,
        base_dir.display()
    );
    Ok(())
}

struct MirrorOptions {
    force: bool,
    archive: bool,
    build_logs: bool,
    pgp_signatures: bool,
    src_tarballs: bool,
}

#[derive(Default)]

struct MirrorStats {
    verified: usize,
    skipped: usize,
    optional: usize,
}

async fn mirror_section(
    client: &reqwest::Client,
    base: &str,
    repo: &Path,
    required: bool,
    options: &MirrorOptions,
) -> Result<MirrorStats> {
    std::fs::create_dir_all(repo).with_context(|| format!("creating {}", repo.display()))?;
    let index_bytes = if required {
        Some(fetch_required(client, &format!("{base}/index-v2.json")).await?)
    } else {
        fetch_optional(client, &format!("{base}/index-v2.json")).await?
    };
    let Some(index_bytes) = index_bytes else {
        bail!("{base}/index-v2.json was not found");
    };
    let index: fdroidserver_index::IndexV2 =
        serde_json::from_slice(&index_bytes).context("parsing index-v2.json")?;
    let issues = fdroidserver_index::validate(&index);
    if !issues.is_empty() {
        bail!("remote index-v2.json is invalid: {issues:?}");
    }
    let index_sha256 = sha256_hex(&index_bytes);

    let index_v1 = fetch_optional(client, &format!("{base}/index-v1.json")).await?;
    if let Some(bytes) = &index_v1 {
        let _: fdroidserver_index::IndexV1 =
            serde_json::from_slice(bytes).context("parsing index-v1.json")?;
    }

    let entry_bytes = fetch_optional(client, &format!("{base}/entry.json")).await?;
    let entry_jar = fetch_optional(client, &format!("{base}/entry.jar")).await?;
    if entry_bytes.is_some() != entry_jar.is_some() {
        bail!("remote repository must serve entry.json and entry.jar together");
    }
    let mut entry_jar_temporary = None;
    if let Some(bytes) = &entry_bytes {
        let entry: fdroidserver_index::Entry =
            serde_json::from_slice(bytes).context("parsing entry.json")?;
        if entry.index.sha256 != index_sha256 {
            bail!("entry.json does not match index-v2.json");
        }
        if entry.index.size != i64::try_from(index_bytes.len()).unwrap_or(i64::MAX) {
            bail!("entry.json index size does not match index-v2.json");
        }
        if let Some(jar) = &entry_jar {
            let temporary = repo.join(".entry.jar.part");
            tokio::fs::write(&temporary, jar)
                .await
                .with_context(|| format!("writing {}", temporary.display()))?;
            if let Err(error) = fdroidserver_repo::verify_jar_contents(&temporary, bytes) {
                let _ = std::fs::remove_file(&temporary);
                bail!("remote entry.jar failed verification: {error}");
            }
            entry_jar_temporary = Some(temporary);
        }
    }

    let mut stats = MirrorStats::default();
    let mut failures = Vec::new();
    let mut extra_files: Vec<String> = Vec::new();
    if let Some(bytes) = &index_v1
        && let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes)
        && let Some(apps) = value.get("apps").and_then(serde_json::Value::as_array)
    {
        for icon in apps
            .iter()
            .filter_map(|app| app.get("icon").and_then(serde_json::Value::as_str))
        {
            if !icon.is_empty() && !icon.contains('/') && icon != "." && icon != ".." {
                extra_files.push(format!("icons/{icon}"));
                let relative = format!("icons/{icon}");
                let destination = repo.join(&relative);
                if let Some(parent) = destination.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let bytes = fetch_optional(client, &format!("{base}/{relative}")).await?;
                if let Some(bytes) = bytes {
                    tokio::fs::write(&destination, bytes)
                        .await
                        .with_context(|| format!("writing {}", destination.display()))?;
                    stats.verified += 1;
                }
                for density in [120, 160, 240, 320, 480, 640] {
                    let relative = format!("icons-{density}/{icon}");
                    let destination = repo.join(&relative);
                    if let Some(parent) = destination.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    if let Some(bytes) =
                        fetch_optional(client, &format!("{base}/{relative}")).await?
                    {
                        tokio::fs::write(&destination, bytes)
                            .await
                            .with_context(|| format!("writing {}", destination.display()))?;
                        stats.verified += 1;
                    }
                }
            }
        }
    }
    for (package, metadata) in &index.packages {
        for version in metadata.versions.values() {
            let files = std::iter::once(&version.file).chain(
                options
                    .src_tarballs
                    .then_some(version.src.as_ref())
                    .flatten(),
            );
            for file in files {
                if !fdroidserver_index::is_repo_path(&file.name) {
                    failures.push(format!("{package}: unsafe file path {:?}", file.name));
                    continue;
                }
                extra_files.push(file.name.trim_start_matches('/').to_owned());
                let relative = file.name.trim_start_matches('/');
                let destination = repo.join(relative);
                if !options.force && file_matches(&destination, &file.sha256, file.size).await {
                    stats.skipped += 1;
                } else {
                    if let Some(parent) = destination.parent() {
                        std::fs::create_dir_all(parent)
                            .with_context(|| format!("creating {}", parent.display()))?;
                    }
                    let remote = format!("{base}/{}", file.name.trim_start_matches('/'));
                    match download_verified(client, &remote, &destination, &file.sha256, file.size)
                        .await
                    {
                        Ok(()) => stats.verified += 1,
                        Err(error) => {
                            failures.push(format!("{}: {error:#}", file.name));
                            continue;
                        }
                    }
                }
                if options.build_logs
                    && let Some(log) = build_log_name(&file.name)
                    && let Some(count) =
                        download_optional_file(client, base, repo, &log, options.force).await?
                {
                    stats.optional += count;
                }
            }
        }
    }
    for failure in &failures {
        eprintln!("{failure}");
    }
    if !failures.is_empty() {
        bail!("{} file(s) failed to download or verify", failures.len());
    }

    tokio::fs::write(repo.join("index-v2.json"), &index_bytes).await?;
    if let Some(bytes) = &index_v1 {
        tokio::fs::write(repo.join("index-v1.json"), bytes).await?;
    }
    if let Some(bytes) = &entry_bytes {
        tokio::fs::write(repo.join("entry.json"), bytes).await?;
    }
    if let Some(temporary) = entry_jar_temporary {
        tokio::fs::rename(&temporary, repo.join("entry.jar")).await?;
    }

    if options.pgp_signatures {
        let mut names = vec!["index-v2.json".to_owned()];
        if index_v1.is_some() {
            names.push("index-v1.json".to_owned());
        }
        if entry_bytes.is_some() {
            names.push("entry.json".to_owned());
        }
        if entry_jar.is_some() {
            names.push("entry.jar".to_owned());
        }
        names.extend(extra_files);
        for name in names {
            if let Some(count) =
                download_optional_file(client, base, repo, &format!("{name}.asc"), options.force)
                    .await?
            {
                stats.optional += count;
            }
        }
    }
    Ok(stats)
}

async fn download_verified(
    client: &reqwest::Client,
    url: &str,
    destination: &Path,
    sha256: &str,
    size: i64,
) -> Result<()> {
    use sha2::Digest;
    use tokio::io::AsyncWriteExt;
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("downloading {url}"))?;
    if !response.status().is_success() {
        bail!("HTTP {} for {url}", response.status());
    }
    let file_name = destination
        .file_name()
        .context("mirror destination has no file name")?
        .to_string_lossy();
    let temporary = destination.with_file_name(format!(".{file_name}.part"));
    let mut file = tokio::fs::File::create(&temporary)
        .await
        .with_context(|| format!("writing {}", temporary.display()))?;
    let mut hasher = sha2::Sha256::new();
    let mut received = 0i64;
    let mut response = response;
    loop {
        let chunk = response
            .chunk()
            .await
            .with_context(|| format!("reading {url}"))?;
        let Some(chunk) = chunk else { break };
        received += i64::try_from(chunk.len()).unwrap_or(i64::MAX);
        if received > size {
            drop(file);
            let _ = std::fs::remove_file(&temporary);
            bail!(
                "{url} is larger than the {} bytes declared in the index",
                size
            );
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .await
            .with_context(|| format!("writing {}", temporary.display()))?;
    }
    file.flush().await?;
    drop(file);
    if received != size {
        let _ = std::fs::remove_file(&temporary);
        bail!("{url} has {received} bytes, expected {size}");
    }
    let digest = hex_digest(hasher.finalize().as_slice());
    if digest != sha256 {
        let _ = std::fs::remove_file(&temporary);
        bail!("{url} sha256 is {digest}, expected {sha256}");
    }
    tokio::fs::rename(&temporary, destination)
        .await
        .with_context(|| format!("moving {} into place", destination.display()))?;
    Ok(())
}

fn build_log_name(path: &str) -> Option<String> {
    path.strip_suffix(".apk")
        .map(|stem| format!("{stem}.log.gz"))
}

async fn download_optional_file(
    client: &reqwest::Client,
    base: &str,
    repo: &Path,
    name: &str,
    force: bool,
) -> Result<Option<usize>> {
    let relative = name.trim_start_matches('/');
    let destination = repo.join(relative);
    if !force && destination.is_file() {
        return Ok(Some(0));
    }
    let Some(bytes) = fetch_optional(client, &format!("{base}/{relative}")).await? else {
        return Ok(None);
    };
    if destination.is_file() && std::fs::read(&destination).ok().as_deref() == Some(&bytes) {
        return Ok(Some(0));
    }
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&destination, bytes)
        .with_context(|| format!("writing {}", destination.display()))?;
    Ok(Some(1))
}

async fn fetch_optional(client: &reqwest::Client, url: &str) -> Result<Option<Vec<u8>>> {
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("downloading {url}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        bail!("HTTP {} for {url}", response.status());
    }
    let bytes = response
        .bytes()
        .await
        .with_context(|| format!("reading {url}"))?;
    if bytes.len() > 64 * 1024 * 1024 {
        bail!("{url} is larger than 64 MiB");
    }
    Ok(Some(bytes.to_vec()))
}

async fn fetch_required(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("downloading {url}"))?;
    if !response.status().is_success() {
        bail!("HTTP {} for {url}", response.status());
    }
    let bytes = response
        .bytes()
        .await
        .with_context(|| format!("reading {url}"))?;
    if bytes.len() > 64 * 1024 * 1024 {
        bail!("{url} is larger than 64 MiB");
    }
    Ok(bytes.to_vec())
}

async fn file_matches(path: &Path, sha256: &str, size: i64) -> bool {
    let Ok(metadata) = tokio::fs::metadata(path).await else {
        return false;
    };
    if metadata.len() != u64::try_from(size).unwrap_or(u64::MAX) {
        return false;
    }
    let Ok(mut file) = tokio::fs::File::open(path).await else {
        return false;
    };
    use tokio::io::AsyncReadExt;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buffer).await {
            Ok(0) => break,
            Ok(read) => hasher.update(&buffer[..read]),
            Err(_) => return false,
        }
    }
    use sha2::Digest;
    hex_digest(hasher.finalize().as_slice()) == sha256
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}
