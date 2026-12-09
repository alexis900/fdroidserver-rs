//! Update checks for HTTP, git tags and RepoManifest.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};

use super::CheckupdatesArgs;
use crate::metadata::{canonical_metadata, write_metadata_atomically};
use crate::util::capture_xml_attribute;

#[derive(Debug, Deserialize)]
struct CheckMetadata {
    #[serde(rename = "RepoType", default)]
    repo_type: Option<String>,
    #[serde(rename = "Repo", default)]
    repo: Option<String>,
    #[serde(rename = "UpdateCheckMode", default)]
    mode: Option<String>,
    #[serde(rename = "UpdateCheckData", default)]
    data: Option<String>,
    #[serde(rename = "UpdateCheckIgnore", default)]
    ignore: Option<String>,
    #[serde(rename = "CurrentVersion", default)]
    version: Option<String>,
    #[serde(rename = "CurrentVersionCode", default)]
    version_code: Option<i64>,
    #[serde(rename = "AutoUpdateMode", default)]
    auto_update_mode: Option<String>,
}

#[derive(Debug, Serialize)]
struct CheckResult {
    appid: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(rename = "versionCode", skip_serializing_if = "Option::is_none")]
    version_code: Option<i64>,
    #[serde(rename = "previousVersion", skip_serializing_if = "Option::is_none")]
    previous_version: Option<String>,
    #[serde(
        rename = "previousVersionCode",
        skip_serializing_if = "Option::is_none"
    )]
    previous_version_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub(crate) async fn checkupdates(args: CheckupdatesArgs) -> Result<()> {
    if !args.metadata.is_dir() {
        bail!(
            "metadata directory {} does not exist",
            args.metadata.display()
        );
    }
    if args.merge_request && args.appids.len() != 1 {
        bail!("--merge-request requires exactly one APPID");
    }
    let commit = args.commit || args.merge_request;
    if commit && !args.allow_dirty {
        ensure_clean_worktree(&args.git)?;
    }
    if args.merge_request {
        prepare_merge_branch(&args.git, &args.appids[0])?;
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&args.metadata)? {
        let path = entry?.path();
        if path.extension().and_then(|extension| extension.to_str()) == Some("yml") {
            files.push(path);
        }
    }
    files.sort();
    let wanted: BTreeSet<&str> = args.appids.iter().map(String::as_str).collect();
    let mut found = BTreeSet::new();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .context("building HTTP client")?;
    let mut results = Vec::new();
    let mut errors = 0usize;
    for path in files {
        let appid = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default()
            .to_owned();
        if !wanted.is_empty() && !wanted.contains(appid.as_str()) {
            continue;
        }
        found.insert(appid.clone());
        let result = check_one(&args, &client, &appid, &path).await;
        match result {
            Ok(result) => {
                print_check_result(&result);
                results.push(result);
            }
            Err(error) => {
                eprintln!("{appid}: {error:#}");
                errors += 1;
                results.push(CheckResult {
                    appid: appid.clone(),
                    status: "error".to_owned(),
                    version: None,
                    version_code: None,
                    previous_version: None,
                    previous_version_code: None,
                    error: Some(format!("{error:#}")),
                });
            }
        }
    }
    for appid in &wanted {
        if !found.contains(*appid) {
            eprintln!("{appid}: metadata file not found");
            errors += 1;
        }
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&results)?);
    }
    if args.merge_request {
        push_merge_request(&args.git, &args.appids[0])?;
    }
    if errors > 0 {
        bail!("checkupdates failed for {errors} app(s)");
    }
    Ok(())
}

fn print_check_result(result: &CheckResult) {
    let version = result.version.as_deref().unwrap_or("?");
    let code = result
        .version_code
        .map(|code| code.to_string())
        .unwrap_or_else(|| "?".to_owned());
    match result.status.as_str() {
        "updated" => println!(
            "{}: {version} ({code}) updated (was {}/{})",
            result.appid,
            result.previous_version.as_deref().unwrap_or("?"),
            result
                .previous_version_code
                .map(|code| code.to_string())
                .unwrap_or_else(|| "?".to_owned())
        ),
        "would-update" => println!("{}: {version} ({code}) would update", result.appid),
        "ignored" => println!("{}: {version} ({code}) ignored", result.appid),
        "skipped" => println!("{}: skipped", result.appid),
        "unsupported" => println!(
            "{}: skipped ({})",
            result.appid,
            result
                .error
                .as_deref()
                .unwrap_or("unsupported UpdateCheckMode")
        ),
        "unchanged" => println!("{}: {version} ({code}) unchanged", result.appid),
        _ => println!("{}: {}", result.appid, result.status),
    }
}

async fn check_one(
    args: &CheckupdatesArgs,
    client: &reqwest::Client,
    appid: &str,
    path: &Path,
) -> Result<CheckResult> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let metadata: CheckMetadata =
        serde_yaml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let value: serde_yaml::Value =
        serde_yaml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let auto_mode = metadata
        .auto_update_mode
        .as_deref()
        .unwrap_or("None")
        .trim()
        .to_owned();
    if args.autoonly && matches!(auto_mode.as_str(), "" | "None" | "Static") {
        return Ok(CheckResult {
            appid: appid.to_owned(),
            status: "skipped".to_owned(),
            version: metadata.version,
            version_code: metadata.version_code,
            previous_version: None,
            previous_version_code: None,
            error: None,
        });
    }
    let mode = metadata.mode.as_deref().unwrap_or("None").trim().to_owned();
    if matches!(mode.as_str(), "" | "None" | "Static") {
        return Ok(CheckResult {
            appid: appid.to_owned(),
            status: "skipped".to_owned(),
            version: metadata.version,
            version_code: metadata.version_code,
            previous_version: None,
            previous_version_code: None,
            error: None,
        });
    }
    let (version, version_code) = if mode == "HTTP" {
        check_http(client, metadata.data.as_deref()).await?
    } else if mode == "Tags" || mode.starts_with("Tags:") {
        if let Some(repo_type) = metadata.repo_type.as_deref()
            && repo_type != "git"
        {
            bail!("UpdateCheckMode: Tags only supports RepoType: git");
        }
        check_tags(
            &args.git,
            &mode,
            metadata.repo.as_deref(),
            metadata.data.as_deref(),
        )?
    } else if mode == "RepoManifest" || mode.starts_with("RepoManifest/") {
        if let Some(repo_type) = metadata.repo_type.as_deref()
            && repo_type != "git"
        {
            bail!("UpdateCheckMode: RepoManifest only supports RepoType: git");
        }
        check_repomanifest(&args.git, metadata.repo.as_deref(), appid, &mode)?
    } else {
        return Ok(CheckResult {
            appid: appid.to_owned(),
            status: "unsupported".to_owned(),
            version: metadata.version,
            version_code: metadata.version_code,
            previous_version: None,
            previous_version_code: None,
            error: Some(format!("unsupported UpdateCheckMode: {mode}")),
        });
    };
    if let Some(pattern) = &metadata.ignore
        && Regex::new(pattern)
            .with_context(|| format!("invalid UpdateCheckIgnore for {appid}"))?
            .is_match(&version)
    {
        return Ok(CheckResult {
            appid: appid.to_owned(),
            status: "ignored".to_owned(),
            version: Some(version),
            version_code: Some(version_code),
            previous_version: metadata.version,
            previous_version_code: metadata.version_code,
            error: None,
        });
    }
    let previous_code = metadata.version_code.unwrap_or(0);
    let status = if version_code <= previous_code {
        "unchanged"
    } else if args.dry_run {
        "would-update"
    } else {
        if args.auto && previous_code == 0 {
            bail!("--auto requires an existing CurrentVersionCode");
        }
        let mut value = value;
        let mapping = value
            .as_mapping_mut()
            .context("metadata must be a YAML mapping")?;
        let name = mapping
            .get(serde_yaml::Value::String("Name".to_owned()))
            .and_then(serde_yaml::Value::as_str)
            .unwrap_or(appid)
            .to_owned();
        let build_added = if args.auto {
            apply_auto_update(mapping, &auto_mode, &version, version_code)?
        } else {
            false
        };
        mapping.insert(
            serde_yaml::Value::String("CurrentVersion".to_owned()),
            serde_yaml::Value::String(version.clone()),
        );
        mapping.insert(
            serde_yaml::Value::String("CurrentVersionCode".to_owned()),
            serde_yaml::Value::Number(version_code.into()),
        );
        let canonical = canonical_metadata(&serde_yaml::to_string(&value)?)?;
        write_metadata_atomically(path, &canonical)?;
        if args.commit || args.merge_request {
            let message = if build_added {
                format!("Update {name} to {version_code}")
            } else {
                format!("Update CurrentVersionCode of {name} to {version_code}")
            };
            commit_metadata(&args.git, path, &message)?;
        }
        "updated"
    };
    Ok(CheckResult {
        appid: appid.to_owned(),
        status: status.to_owned(),
        version: Some(version),
        version_code: Some(version_code),
        previous_version: metadata.version,
        previous_version_code: metadata.version_code,
        error: None,
    })
}

fn check_repomanifest(
    git: &Path,
    repo: Option<&str>,
    appid: &str,
    mode: &str,
) -> Result<(String, i64)> {
    let repo = repo.context("UpdateCheckMode RepoManifest requires Repo")?;
    if !Path::new(repo).is_dir() {
        bail!("RepoManifest requires a local git Repo in this implementation");
    }
    let branch = mode
        .strip_prefix("RepoManifest/")
        .map(str::trim)
        .filter(|branch| !branch.is_empty());
    let rev = resolve_manifest_rev(git, Path::new(repo), branch)?;
    let output = std::process::Command::new(git)
        .args(["-C", repo, "ls-tree", "-r", "--name-only", &rev])
        .output()
        .with_context(|| format!("running {}", git.display()))?;
    if !output.status.success() {
        bail!(
            "git ls-tree failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let manifest_regex = Regex::new(r"<manifest\b[^>]*>").context("manifest regex")?;
    let mut best: Option<(String, i64)> = None;
    for path in String::from_utf8_lossy(&output.stdout).lines() {
        if !path.ends_with("AndroidManifest.xml") {
            continue;
        }
        let output = std::process::Command::new(git)
            .args(["-C", repo, "show", &format!("{rev}:{path}")])
            .output()
            .with_context(|| format!("running {}", git.display()))?;
        if !output.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let Some(tag) = manifest_regex
            .find(&text)
            .map(|value| value.as_str().to_owned())
        else {
            continue;
        };
        let Some(package) = capture_xml_attribute(&tag, r#"\bpackage\s*=\s*"([^"]+)""#) else {
            continue;
        };
        if package != appid {
            continue;
        }
        let Some(code) = capture_xml_attribute(&tag, r#"\bandroid:versionCode\s*=\s*"([0-9]+)""#)
            .and_then(|value| value.parse::<i64>().ok())
        else {
            continue;
        };
        let version = capture_xml_attribute(&tag, r#"\bandroid:versionName\s*=\s*"([^"]+)""#)
            .unwrap_or_else(|| code.to_string());
        if best.as_ref().is_none_or(|(_, current)| code > *current) {
            best = Some((version, code));
        }
    }
    best.context("no AndroidManifest.xml with versionCode and package found")
}

fn resolve_manifest_rev(git: &Path, repo: &Path, branch: Option<&str>) -> Result<String> {
    let candidates: Vec<String> = match branch {
        Some(branch) => vec![branch.to_owned(), format!("origin/{branch}")],
        None => vec!["HEAD".to_owned()],
    };
    for candidate in candidates {
        let status = std::process::Command::new(git)
            .current_dir(repo)
            .args([
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{candidate}^{{commit}}"),
            ])
            .status()
            .with_context(|| format!("running {}", git.display()))?;
        if status.success() {
            return Ok(candidate);
        }
    }
    bail!("git revision not found: {}", branch.unwrap_or("HEAD"));
}

fn apply_auto_update(
    mapping: &mut serde_yaml::Mapping,
    mode: &str,
    version: &str,
    version_code: i64,
) -> Result<bool> {
    let mode = mode.trim();
    if matches!(mode, "" | "None" | "Static") {
        return Ok(false);
    }
    let Some(rest) = mode.strip_prefix("Version") else {
        bail!("invalid AutoUpdateMode: {mode}");
    };
    let rest = rest.trim();
    let (suffix, pattern) = if let Some(rest) = rest.strip_prefix('+') {
        match rest.split_once(char::is_whitespace) {
            Some((suffix, pattern)) => (suffix.trim().to_owned(), pattern.trim().to_owned()),
            None => (rest.trim().to_owned(), String::new()),
        }
    } else {
        (String::new(), rest.to_owned())
    };
    let Some(builds) = mapping
        .get_mut(serde_yaml::Value::String("Builds".to_owned()))
        .and_then(serde_yaml::Value::as_sequence_mut)
    else {
        return Ok(false);
    };
    let Some(last) = builds.last().and_then(serde_yaml::Value::as_mapping) else {
        return Ok(false);
    };
    let last_code = last
        .get(serde_yaml::Value::String("versionCode".to_owned()))
        .and_then(serde_yaml::Value::as_i64)
        .unwrap_or(0);
    if last_code > version_code {
        bail!("latest build recipe versionCode {last_code} is newer than {version_code}");
    }
    if last_code == version_code {
        return Ok(false);
    }
    let mut build = last.clone();
    build.insert(
        serde_yaml::Value::String("versionCode".to_owned()),
        serde_yaml::Value::Number(version_code.into()),
    );
    build.remove(serde_yaml::Value::String("disable".to_owned()));
    if build.contains_key(serde_yaml::Value::String("versionName".to_owned())) {
        build.insert(
            serde_yaml::Value::String("versionName".to_owned()),
            serde_yaml::Value::String(format!("{version}{suffix}")),
        );
    }
    if !pattern.is_empty() {
        build.insert(
            serde_yaml::Value::String("commit".to_owned()),
            serde_yaml::Value::String(
                pattern
                    .replace("%v", version)
                    .replace("%c", &version_code.to_string()),
            ),
        );
    }
    builds.push(serde_yaml::Value::Mapping(build));
    Ok(true)
}

fn prepare_merge_branch(git: &Path, appid: &str) -> Result<()> {
    let status = std::process::Command::new(git)
        .args(["checkout", "-q", "-B", appid])
        .status()
        .context("creating merge-request branch")?;
    if !status.success() {
        bail!("could not create branch {appid}");
    }
    Ok(())
}

fn push_merge_request(git: &Path, appid: &str) -> Result<()> {
    let has_origin = std::process::Command::new(git)
        .args(["remote", "get-url", "origin"])
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if !has_origin {
        bail!("--merge-request requires a git origin remote");
    }
    let base = ["origin/main", "origin/master", "main", "master"]
        .into_iter()
        .find(|reference| {
            std::process::Command::new(git)
                .args(["rev-parse", "--verify", reference])
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        });
    if let Some(base) = base {
        let output = std::process::Command::new(git)
            .args(["rev-list", "--count", &format!("{base}..HEAD")])
            .output()
            .context("counting merge-request commits")?;
        if output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "0" {
            println!("checkupdates: no changes to push for {appid}");
            return Ok(());
        }
    }
    let mut command = std::process::Command::new(git);
    command.args([
        "push",
        "--force",
        "--set-upstream",
        "origin",
        &format!("HEAD:refs/heads/{appid}"),
    ]);
    if std::env::var_os("GITLAB_CI").is_some() || std::env::var_os("CI_PROJECT_URL").is_some() {
        command.args([
            "--push-option=merge_request.create",
            "--push-option=merge_request.remove_source_branch",
            "--push-option=merge_request.squash",
        ]);
    }
    let output = command.output().context("pushing merge-request branch")?;
    if !output.status.success() {
        bail!(
            "git push failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    println!("checkupdates: pushed merge-request branch {appid}");
    Ok(())
}

fn ensure_clean_worktree(git: &Path) -> Result<()> {
    let output = std::process::Command::new(git)
        .args(["status", "--porcelain"])
        .output();
    if let Ok(output) = output
        && output.status.success()
        && !output.stdout.is_empty()
    {
        bail!("git worktree has uncommitted changes (use --allow-dirty)");
    }
    Ok(())
}

fn commit_metadata(git: &Path, path: &Path, message: &str) -> Result<()> {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    for args in [
        vec!["add", "--", absolute.to_str().unwrap_or_default()],
        vec![
            "commit",
            "-qm",
            message,
            "--",
            absolute.to_str().unwrap_or_default(),
        ],
    ] {
        let output = std::process::Command::new(git)
            .args(&args)
            .output()
            .with_context(|| format!("running {}", git.display()))?;
        if !output.status.success() {
            bail!(
                "git {} failed: {}{}",
                args.join(" "),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    Ok(())
}

async fn check_http(client: &reqwest::Client, data: Option<&str>) -> Result<(String, i64)> {
    let data = data.context("UpdateCheckMode HTTP requires UpdateCheckData")?;
    let parts: Vec<&str> = data.split('|').collect();
    if parts.len() != 4 {
        bail!("UpdateCheckData must have four |-separated fields");
    }
    let code_page = fetch_check_page(client, parts[0]).await?;
    let code = apply_check_regex(parts[1], &code_page, "versionCode")?
        .context("no match for versionCode")?;
    let version_page = if parts[2] == "." {
        code_page
    } else {
        fetch_check_page(client, parts[2]).await?
    };
    let version = apply_check_regex(parts[3], &version_page, "versionName")?
        .context("no match for versionName")?;
    Ok((version, parse_version_code(&code)?))
}

fn check_tags(
    git: &Path,
    mode: &str,
    repo: Option<&str>,
    data: Option<&str>,
) -> Result<(String, i64)> {
    let repo = repo.context("UpdateCheckMode Tags requires Repo")?;
    let pattern = mode
        .strip_prefix("Tags:")
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty());
    let output = std::process::Command::new(git)
        .args(["ls-remote", "--tags", "--refs", repo])
        .output()
        .with_context(|| format!("running {}", git.display()))?;
    if !output.status.success() {
        bail!(
            "git ls-remote failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let filter = pattern
        .map(Regex::new)
        .transpose()
        .context("invalid Tags pattern")?;
    let mut tags = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some(tag) = line
            .split('\t')
            .nth(1)
            .and_then(|reference| reference.strip_prefix("refs/tags/").map(str::to_owned))
        else {
            continue;
        };
        if filter.as_ref().is_none_or(|filter| filter.is_match(&tag)) {
            tags.push(tag);
        }
    }
    if tags.is_empty() {
        bail!("no matching tags found");
    }
    let (file_code, code_regex, file_version, version_regex) = match data {
        Some(data) => {
            let parts: Vec<&str> = data.split('|').collect();
            if parts.len() != 4 {
                bail!("UpdateCheckData must have four |-separated fields");
            }
            (parts[0], parts[1], parts[2], parts[3])
        }
        None => ("", "", "", ""),
    };
    if !file_code.is_empty() || (!file_version.is_empty() && file_version != ".") {
        bail!("file-based UpdateCheckData is not supported for UpdateCheckMode: Tags");
    }
    let mut best: Option<(String, i64)> = None;
    for tag in tags {
        let code =
            apply_check_regex(code_regex, &tag, "versionCode")?.unwrap_or_else(|| tag.clone());
        let version =
            apply_check_regex(version_regex, &tag, "versionName")?.unwrap_or_else(|| tag.clone());
        let code = parse_version_code(&code)?;
        if best.as_ref().is_none_or(|(_, current)| code > *current) {
            best = Some((version, code));
        }
    }
    best.context("no tag produced version information")
}

async fn fetch_check_page(client: &reqwest::Client, url: &str) -> Result<String> {
    let parsed = reqwest::Url::parse(url).with_context(|| format!("invalid URL {url}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("only http:// and https:// version-check URLs are supported");
    }
    let response = client
        .get(parsed)
        .send()
        .await
        .with_context(|| format!("downloading {url}"))?;
    if !response.status().is_success() {
        bail!("HTTP {} for {url}", response.status());
    }
    let text = response
        .text()
        .await
        .with_context(|| format!("reading {url}"))?;
    if text.len() > 2 * 1024 * 1024 {
        bail!("{url} is larger than 2 MiB");
    }
    Ok(text)
}

fn apply_check_regex(pattern: &str, text: &str, field: &str) -> Result<Option<String>> {
    if pattern.is_empty() {
        return Ok(None);
    }
    let regex = Regex::new(pattern).with_context(|| format!("invalid {field} regex"))?;
    let captures = regex
        .captures(text)
        .with_context(|| format!("no match for {field}"))?;
    let value = captures
        .get(1)
        .with_context(|| format!("{field} regex needs a capture group"))?
        .as_str()
        .trim()
        .to_owned();
    Ok(Some(value))
}

fn parse_version_code(value: &str) -> Result<i64> {
    let cleaned = value.trim().replace('_', "");
    if let Ok(code) = cleaned.parse::<i64>()
        && code > 0
    {
        return Ok(code);
    }
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
        && let Ok(code) = i64::from_str_radix(hex, 16)
        && code > 0
    {
        return Ok(code);
    }
    bail!("invalid versionCode {value:?}")
}
