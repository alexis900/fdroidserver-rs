//! Extract metadata from a local source tree or a remote repository.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use regex::Regex;

use super::ImportArgs;
use crate::git::git_output;
use crate::metadata::{canonical_metadata, write_metadata_atomically};
use crate::util::capture_xml_attribute;

pub(crate) fn import_source(args: ImportArgs) -> Result<()> {
    let mut cloned = None;
    let mut local_metadata = false;
    let source = match (&args.source, &args.url) {
        (Some(_), Some(_)) => bail!("pass a source path or --url, not both"),
        (None, None) => {
            if !Path::new(".git").is_dir() {
                bail!("a source path, --url or a git worktree is required");
            }
            local_metadata = true;
            std::env::current_dir()?
        }
        (Some(path), None) => path
            .canonicalize()
            .with_context(|| format!("resolving {}", path.display()))?,
        (None, Some(url)) => {
            std::fs::create_dir_all(&args.build_dir)?;
            let temporary = args
                .build_dir
                .join(format!(".import-{}", std::process::id()));
            if temporary.exists() {
                std::fs::remove_dir_all(&temporary)?;
            }
            let mut command = std::process::Command::new("git");
            command.arg("clone");
            if args.rev.is_none() {
                command.args(["--depth", "1"]);
            }
            command.arg(url).arg(&temporary);
            let output = command.output().context("running git clone")?;
            if !output.status.success() {
                bail!(
                    "git clone failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            if let Some(rev) = &args.rev {
                let output = std::process::Command::new("git")
                    .args(["checkout", rev])
                    .current_dir(&temporary)
                    .output()
                    .context("running git checkout")?;
                if !output.status.success() {
                    bail!(
                        "git checkout {rev} failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
            cloned = Some(temporary.clone());
            temporary
                .canonicalize()
                .with_context(|| format!("resolving {}", temporary.display()))?
        }
    };
    if !source.is_dir() {
        bail!("{} is not a directory", source.display());
    }
    let source_label = args
        .url
        .clone()
        .unwrap_or_else(|| source.display().to_string());
    let manifest = find_source_manifest(&source, args.subdir.as_deref())?;
    let text = std::fs::read_to_string(&manifest)
        .with_context(|| format!("reading {}", manifest.display()))?;
    let manifest_tag = Regex::new(r"<manifest\b[^>]*>")
        .expect("manifest regex")
        .find(&text)
        .map(|value| value.as_str().to_owned())
        .context("no <manifest> element in AndroidManifest.xml")?;
    let package = capture_xml_attribute(&manifest_tag, r#"\bpackage\s*=\s*"([^"]+)""#)
        .context("AndroidManifest.xml has no package attribute")?;
    let version_name =
        capture_xml_attribute(&manifest_tag, r#"\bandroid:versionName\s*=\s*"([^"]+)""#);
    let manifest_version_code =
        capture_xml_attribute(&manifest_tag, r#"\bandroid:versionCode\s*=\s*"([0-9]+)""#)
            .map(|value| value.parse::<i64>().context("parsing android:versionCode"))
            .transpose()?;
    let (gradle_version_name, gradle_version_code) = gradle_version(&source);
    let version_code = manifest_version_code.or(gradle_version_code).unwrap_or(0);
    if version_code == 0 {
        eprintln!(
            "warning: no android:versionCode in {manifest:?}",
            manifest = manifest.display()
        );
    }
    let relative = manifest
        .parent()
        .and_then(|parent| parent.strip_prefix(&source).ok())
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.to_string_lossy().replace('\\', "/"));
    let template = detect_import_template(&source)?;
    let generic = template.kind == ImportTemplateKind::None;
    let minimal = generic && (local_metadata || args.url.is_some());
    let subdir = if minimal {
        args.subdir.clone()
    } else {
        args.subdir.clone().or(relative)
    };
    let project = subdir
        .as_deref()
        .map(|subdir| source.join(subdir))
        .unwrap_or_else(|| source.clone());
    let template = detect_import_template(&source)?;
    let name = template
        .name
        .clone()
        .or_else(|| gradle_project_name(&project))
        .unwrap_or_else(|| {
            source
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("Imported app")
                .to_owned()
        });
    let license = args
        .license
        .clone()
        .or_else(|| template.license.clone())
        .unwrap_or_else(|| "Unknown".to_owned());
    let description = template
        .description
        .clone()
        .unwrap_or_else(|| "TODO: describe this application.\n".to_owned());
    let version_name = version_name
        .or(gradle_version_name)
        .or_else(|| template.version_name.clone());
    let version_code = if version_code == 0 {
        template.version_code.unwrap_or(0)
    } else {
        version_code
    };
    let version_name = version_name.or_else(|| minimal.then(|| "Unknown".to_owned()));
    let (mut source_code, issue_tracker) = template_source_links(args.url.as_deref());
    if source_code.is_none() {
        source_code = template.repository.clone();
    }
    let repo = args
        .repo
        .clone()
        .or_else(|| git_output(&source, &["config", "--get", "remote.origin.url"]))
        .unwrap_or_else(|| source_label.clone());
    let commit = git_output(&source, &["rev-parse", "HEAD"]);
    let categories: Vec<String> = args
        .categories
        .as_deref()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .filter(|categories: &Vec<String>| !categories.is_empty())
        .unwrap_or_default();
    let destination = if local_metadata {
        PathBuf::from(".fdroid.yml")
    } else {
        args.metadata.join(format!("{package}.yml"))
    };
    if destination.exists() && !args.force {
        bail!(
            "{} already exists (use --force to overwrite)",
            destination.display()
        );
    }

    let mut build = serde_yaml::Mapping::new();
    if let Some(version) = &version_name {
        build.insert(
            serde_yaml::Value::String("versionName".to_owned()),
            serde_yaml::Value::String(version.clone()),
        );
    }
    build.insert(
        serde_yaml::Value::String("versionCode".to_owned()),
        serde_yaml::Value::Number(version_code.into()),
    );
    if !(args.no_disable || (minimal && local_metadata)) {
        build.insert(
            serde_yaml::Value::String("disable".to_owned()),
            serde_yaml::Value::String(
                "Generated by `fdroidserver import` - check version fields and commit".to_owned(),
            ),
        );
    }
    if let Some(commit) = &commit {
        build.insert(
            serde_yaml::Value::String("commit".to_owned()),
            serde_yaml::Value::String(commit.clone()),
        );
    }
    if let Some(subdir) = &subdir {
        build.insert(
            serde_yaml::Value::String("subdir".to_owned()),
            serde_yaml::Value::String(subdir.clone()),
        );
    }
    if !minimal {
        build.insert(
            serde_yaml::Value::String("build".to_owned()),
            serde_yaml::Value::String("echo \"TODO: set the build command\"\n".to_owned()),
        );
        build.insert(
            serde_yaml::Value::String("output".to_owned()),
            serde_yaml::Value::String("app-release.apk".to_owned()),
        );
    }
    if source.join(".gitmodules").is_file() {
        build.insert(
            serde_yaml::Value::String("submodules".to_owned()),
            serde_yaml::Value::Bool(true),
        );
    }
    if project.join("jni").is_dir() {
        build.insert(
            serde_yaml::Value::String("buildjni".to_owned()),
            yaml_sequence(&["yes"]),
        );
    }
    if project.join("build.gradle").is_file() || project.join("build.gradle.kts").is_file() {
        build.insert(
            serde_yaml::Value::String("gradle".to_owned()),
            yaml_sequence(&["yes"]),
        );
    }
    match template.kind {
        ImportTemplateKind::Flutter => apply_flutter_build(&mut build),
        ImportTemplateKind::ReactNative => apply_react_native_build(&mut build),
        ImportTemplateKind::None => {}
    }

    let mut app = serde_yaml::Mapping::new();
    if !categories.is_empty() {
        app.insert(
            serde_yaml::Value::String("Categories".to_owned()),
            serde_yaml::Value::Sequence(
                categories
                    .into_iter()
                    .map(serde_yaml::Value::String)
                    .collect(),
            ),
        );
    }
    app.insert(
        serde_yaml::Value::String("License".to_owned()),
        serde_yaml::Value::String(license),
    );
    if !minimal {
        app.insert(
            serde_yaml::Value::String("Name".to_owned()),
            serde_yaml::Value::String(name),
        );
        app.insert(
            serde_yaml::Value::String("Summary".to_owned()),
            serde_yaml::Value::String(format!("Imported from {source_label}")),
        );
        app.insert(
            serde_yaml::Value::String("Description".to_owned()),
            serde_yaml::Value::String(description),
        );
    }
    app.insert(
        serde_yaml::Value::String("RepoType".to_owned()),
        serde_yaml::Value::String(args.repo_type),
    );
    app.insert(
        serde_yaml::Value::String("Repo".to_owned()),
        serde_yaml::Value::String(repo),
    );
    if let Some(source_code) = source_code {
        app.insert(
            serde_yaml::Value::String("SourceCode".to_owned()),
            serde_yaml::Value::String(source_code),
        );
    }
    if let Some(issue_tracker) = issue_tracker {
        app.insert(
            serde_yaml::Value::String("IssueTracker".to_owned()),
            serde_yaml::Value::String(issue_tracker),
        );
    }
    if let Some(website) = &template.website {
        app.insert(
            serde_yaml::Value::String("Website".to_owned()),
            serde_yaml::Value::String(website.clone()),
        );
    }
    if let Some(update_check_data) = &template.update_check_data {
        app.insert(
            serde_yaml::Value::String("UpdateCheckData".to_owned()),
            serde_yaml::Value::String(update_check_data.clone()),
        );
    }
    app.insert(
        serde_yaml::Value::String("Builds".to_owned()),
        serde_yaml::Value::Sequence(vec![serde_yaml::Value::Mapping(build)]),
    );
    app.insert(
        serde_yaml::Value::String("AutoUpdateMode".to_owned()),
        serde_yaml::Value::String("Version".to_owned()),
    );
    app.insert(
        serde_yaml::Value::String("UpdateCheckMode".to_owned()),
        serde_yaml::Value::String("Tags".to_owned()),
    );
    if let Some(version) = &version_name {
        app.insert(
            serde_yaml::Value::String("CurrentVersion".to_owned()),
            serde_yaml::Value::String(version.clone()),
        );
    }
    app.insert(
        serde_yaml::Value::String("CurrentVersionCode".to_owned()),
        serde_yaml::Value::Number(version_code.into()),
    );

    let canonical = canonical_metadata(&serde_yaml::to_string(&serde_yaml::Value::Mapping(app))?)?;
    if !local_metadata {
        std::fs::create_dir_all(&args.metadata)
            .with_context(|| format!("creating {}", args.metadata.display()))?;
    }
    write_metadata_atomically(&destination, &canonical)?;
    if let Some(temporary) = cloned {
        let target = args.build_dir.join(&package);
        if target.exists() {
            bail!(
                "{} already exists; refusing to overwrite the clone",
                target.display()
            );
        }
        std::fs::rename(&temporary, &target)
            .with_context(|| format!("moving clone to {}", target.display()))?;
        println!("source clone: {}", target.display());
    }
    println!(
        "imported {package} {} ({version_code}) -> {}",
        version_name.as_deref().unwrap_or("?"),
        destination.display()
    );
    println!("Review the generated build entry before publishing.");
    Ok(())
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]

enum ImportTemplateKind {
    #[default]
    None,
    Flutter,
    ReactNative,
}

fn gradle_version(source: &Path) -> (Option<String>, Option<i64>) {
    fn walk(
        directory: &Path,
        name: &mut Option<String>,
        code: &mut Option<i64>,
        depth: usize,
        code_regex: &Regex,
        name_regex: &Regex,
    ) {
        if depth > 6 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(directory) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, name, code, depth + 1, code_regex, name_regex);
                continue;
            }
            let Some(file) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if file != "build.gradle" && file != "build.gradle.kts" {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(value) = code_regex
                .captures(&text)
                .and_then(|captures| captures.get(1))
                .and_then(|value| value.as_str().parse::<i64>().ok())
            {
                *code = Some(value);
            }
            if let Some(value) = name_regex
                .captures(&text)
                .and_then(|captures| captures.get(1))
            {
                *name = Some(value.as_str().to_owned());
            }
        }
    }
    let mut name = None;
    let mut code = None;
    let code_regex = Regex::new(r#"versionCode\s+(\d+)"#).expect("versionCode regex");
    let name_regex = Regex::new(r#"versionName\s+["']([^"']+)["']"#).expect("versionName regex");
    walk(source, &mut name, &mut code, 0, &code_regex, &name_regex);
    (name, code)
}

#[derive(Default)]

struct ImportTemplate {
    kind: ImportTemplateKind,
    name: Option<String>,
    license: Option<String>,
    description: Option<String>,
    website: Option<String>,
    repository: Option<String>,
    version_name: Option<String>,
    version_code: Option<i64>,
    update_check_data: Option<String>,
}

fn detect_import_template(source: &Path) -> Result<ImportTemplate> {
    let mut template = ImportTemplate::default();
    if let Ok(text) = std::fs::read_to_string(source.join("pubspec.yaml"))
        && let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(&text)
    {
        template.kind = ImportTemplateKind::Flutter;
        template.name = value
            .get("name")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned);
        template.license = value
            .get("license")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned);
        template.description = value
            .get("description")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned);
        template.website = value
            .get("homepage")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned);
        template.repository = value
            .get("repository")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned);
        if let Some(version) = value.get("version").and_then(serde_yaml::Value::as_str) {
            let (name, code) = version.split_once('+').unwrap_or((version, ""));
            template.version_name = Some(name.to_owned());
            template.version_code = code.parse::<i64>().ok();
        }
        template.update_check_data =
            Some(r"pubspec.yaml|version:\s.+\+(\d+)|.|version:\s(.+)\+".to_owned());
        return Ok(template);
    }
    if let Ok(text) = std::fs::read_to_string(source.join("package.json"))
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
    {
        template.kind = ImportTemplateKind::ReactNative;
        template.name = value
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        template.license = value
            .get("license")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        template.description = value
            .get("description")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        template.website = value
            .get("homepage")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        template.repository = value
            .get("repository")
            .and_then(|repository| {
                repository
                    .as_str()
                    .or_else(|| repository.get("url").and_then(serde_json::Value::as_str))
            })
            .map(str::to_owned);
    }
    Ok(template)
}

fn template_source_links(url: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(url) = url else {
        return (None, None);
    };
    let base = url
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_owned();
    if ["github.com", "gitlab.com", "codeberg.org"]
        .iter()
        .any(|host| base.contains(host))
    {
        (Some(base.clone()), Some(format!("{base}/issues")))
    } else {
        (None, None)
    }
}

fn yaml_sequence(values: &[&str]) -> serde_yaml::Value {
    serde_yaml::Value::Sequence(
        values
            .iter()
            .map(|value| serde_yaml::Value::String((*value).to_owned()))
            .collect(),
    )
}

fn apply_flutter_build(build: &mut serde_yaml::Mapping) {
    build.remove(serde_yaml::Value::String("subdir".to_owned()));
    build.remove(serde_yaml::Value::String("gradle".to_owned()));
    build.insert(
        serde_yaml::Value::String("srclibs".to_owned()),
        yaml_sequence(&["flutter@stable"]),
    );
    build.insert(
        serde_yaml::Value::String("output".to_owned()),
        serde_yaml::Value::String("build/app/outputs/flutter-apk/app-release.apk".to_owned()),
    );
    build.insert(
        serde_yaml::Value::String("prebuild".to_owned()),
        yaml_sequence(&[
            "export PUB_CACHE=$(pwd)/.pub-cache",
            "$$flutter$$/bin/flutter config --no-analytics",
            "$$flutter$$/bin/flutter packages pub get",
        ]),
    );
    build.insert(
        serde_yaml::Value::String("build".to_owned()),
        yaml_sequence(&[
            "export PUB_CACHE=$(pwd)/.pub-cache",
            "$$flutter$$/bin/flutter build apk",
        ]),
    );
    build.insert(
        serde_yaml::Value::String("scandelete".to_owned()),
        yaml_sequence(&[".pub-cache"]),
    );
}

fn apply_react_native_build(build: &mut serde_yaml::Mapping) {
    build.insert(
        serde_yaml::Value::String("sudo".to_owned()),
        yaml_sequence(&[
            "sysctl fs.inotify.max_user_watches=524288 || true",
            "apt-get update",
            "apt-get install -y npm",
        ]),
    );
    build.insert(
        serde_yaml::Value::String("init".to_owned()),
        yaml_sequence(&["npm install --build-from-source"]),
    );
    build.insert(
        serde_yaml::Value::String("scanignore".to_owned()),
        yaml_sequence(&["android/build.gradle"]),
    );
    build.insert(
        serde_yaml::Value::String("scandelete".to_owned()),
        yaml_sequence(&["node_modules"]),
    );
}

fn find_source_manifest(root: &Path, subdir: Option<&str>) -> Result<PathBuf> {
    let start = subdir
        .map(|subdir| root.join(subdir))
        .unwrap_or_else(|| root.to_path_buf());
    let mut found = Vec::new();
    collect_manifests(&start, &mut found, 0)?;
    found.sort_by_key(|path| (path.components().count(), path.clone()));
    found
        .into_iter()
        .next()
        .with_context(|| format!("no AndroidManifest.xml found under {}", start.display()))
}

fn collect_manifests(directory: &Path, found: &mut Vec<PathBuf>, depth: usize) -> Result<()> {
    if depth > 6 {
        return Ok(());
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Ok(());
    };
    for entry in entries {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if matches!(
                name,
                ".git" | ".gradle" | "build" | "node_modules" | "target" | "tmp"
            ) || name.starts_with('.')
            {
                continue;
            }
            collect_manifests(&path, found, depth + 1)?;
        } else if name == "AndroidManifest.xml" {
            found.push(path);
        }
    }
    Ok(())
}

fn gradle_project_name(project: &Path) -> Option<String> {
    let pattern = Regex::new(r#"(?m)^\s*rootProject\.name\s*=\s*['"]([^'"]+)['"]"#).ok()?;
    for name in ["settings.gradle", "settings.gradle.kts"] {
        let path = project.join(name);
        if let Ok(text) = std::fs::read_to_string(path)
            && let Some(captures) = pattern.captures(&text)
            && let Some(value) = captures.get(1)
        {
            return Some(value.as_str().to_owned());
        }
    }
    None
}
