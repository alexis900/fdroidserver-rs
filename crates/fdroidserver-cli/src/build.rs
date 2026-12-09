//! Local recipe builds inside the bubblewrap sandbox.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use fdroidserver_apk::{ApkVerifier, NativeApkVerifier};

use super::{BuildArgs, BuildMetadata, read_config};
use crate::scanner::{scan_apk, scan_directory};

pub(crate) async fn build(mut args: BuildArgs) -> Result<()> {
    if args.test {
        args.repo = PathBuf::from("tmp/repo");
    }
    if let Some(package) = args.package.clone() {
        return build_one(&args, &package).await;
    }
    if !args.all {
        bail!("pass a package or --all");
    }
    let mut packages = Vec::new();
    for entry in std::fs::read_dir(&args.metadata)
        .with_context(|| format!("reading {}", args.metadata.display()))?
    {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) == Some("yml")
            && let Some(stem) = path.file_stem().and_then(|value| value.to_str())
        {
            packages.push(stem.to_owned());
        }
    }
    packages.sort();
    let mut failures = Vec::new();
    for package in packages {
        if let Err(error) = build_one(&args, &package).await {
            eprintln!("{package}: {error:#}");
            failures.push(package.clone());
            if args.stop {
                break;
            }
        }
    }
    if !failures.is_empty() {
        bail!("{} package(s) failed to build", failures.len());
    }
    Ok(())
}

async fn build_one(args: &BuildArgs, package: &str) -> Result<()> {
    let metadata_path = args.metadata.join(format!("{package}.yml"));
    let metadata: BuildMetadata = serde_yaml::from_str(
        &std::fs::read_to_string(&metadata_path)
            .with_context(|| format!("reading {}", metadata_path.display()))?,
    )
    .with_context(|| format!("parsing {}", metadata_path.display()))?;
    let recipe = match args.version_code {
        Some(code) => metadata
            .builds
            .iter()
            .find(|build| build.version_code == code)
            .with_context(|| format!("no build with versionCode {code}"))?,
        None => metadata
            .builds
            .last()
            .context("metadata has no Builds entries")?,
    };

    let source = match &args.source {
        Some(path) => path.canonicalize().context("resolving --source")?,
        None => {
            let repo_url = metadata
                .repo
                .as_deref()
                .context("metadata Repo is required without --source")?;
            let target = args.build_dir.join(package);
            if !target.exists() {
                std::fs::create_dir_all(&args.build_dir)?;
                run_command(
                    &["clone", repo_url, target.to_str().context("build path")?],
                    &args.build_dir,
                    &BTreeMap::new(),
                )?;
            }
            if !args.no_refresh && !args.on_server && target.join(".git").is_dir() {
                let _ = std::process::Command::new("git")
                    .args(["fetch", "--all", "--prune"])
                    .current_dir(&target)
                    .status();
            }
            if let Some(commit) = &recipe.commit {
                run_command(&["checkout", commit], &target, &BTreeMap::new())?;
            }
            target
        }
    };
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    let config = read_config();
    let sdk = config
        .sdk_path
        .clone()
        .map(|path| path.display().to_string())
        .or_else(|| std::env::var("ANDROID_HOME").ok())
        .or_else(|| std::env::var("ANDROID_SDK_ROOT").ok())
        .unwrap_or_else(|| {
            std::env::var("HOME")
                .map(|home| format!("{home}/Android/Sdk"))
                .unwrap_or_default()
        });
    env.insert("ANDROID_HOME".to_owned(), sdk.clone());
    env.insert("ANDROID_SDK_ROOT".to_owned(), sdk.clone());
    env.insert("BUILD_DIR".to_owned(), source.display().to_string());
    for srclib in &recipe.srclibs {
        let (name, revision) = srclib
            .split_once('@')
            .map(|(name, revision)| (name, Some(revision)))
            .unwrap_or((srclib.as_str(), None));
        let lib_metadata = args.metadata.join(format!("{name}.yml"));
        let lib: BuildMetadata = serde_yaml::from_str(
            &std::fs::read_to_string(&lib_metadata)
                .with_context(|| format!("reading {}", lib_metadata.display()))?,
        )?;
        let repo_url = lib
            .repo
            .as_deref()
            .with_context(|| format!("{name} has no Repo"))?;
        let dir = args.build_dir.join("srclibs").join(name);
        if !dir.exists() {
            std::fs::create_dir_all(args.build_dir.join("srclibs"))?;
            run_command(
                &["clone", repo_url, dir.to_str().context("srclib path")?],
                &args.build_dir,
                &BTreeMap::new(),
            )?;
        }
        if let Some(revision) = revision {
            run_command(&["checkout", revision], &dir, &BTreeMap::new())?;
        }
        env.insert(
            format!("SRCLIB_{}", name.to_ascii_uppercase().replace('-', "_")),
            dir.display().to_string(),
        );
        env.insert(format!("SRCLIB_{name}"), dir.display().to_string());
    }

    let mut sandbox = fdroidserver_build::BuildSandbox::from_env();
    if let Some(bwrap) = &args.bwrap {
        sandbox = sandbox.with_bwrap(bwrap);
    }
    if args.no_sandbox {
        sandbox = sandbox.disabled();
    }
    sandbox.allow_rw(&source);
    sandbox.allow_rw(&args.build_dir);
    sandbox.allow_ro(&sdk);
    sandbox
        .ensure_available()
        .context("the build sandbox is required but unavailable")?;

    let workdir = match &recipe.subdir {
        Some(subdir) => source.join(subdir),
        None => source.clone(),
    };
    if args.server {
        println!(
            "warning: --server (remote buildserver protocol) is not supported; \
             building in the local bubblewrap sandbox (see issue #9)"
        );
    }
    if args.refresh_scanner {
        println!("scanner signatures are built in; refresh ignored");
    }
    if !args.skip_scan {
        let mut findings = Vec::new();
        scan_directory(&workdir, &workdir, &[], true, &mut findings, 0)?;
        if !findings.is_empty() && !args.force {
            for finding in &findings {
                eprintln!(
                    "scanner: {}: {} ({})",
                    finding.path, finding.anti_feature, finding.signature
                );
            }
            bail!(
                "scanner found {} issue(s); use --skip-scan to build anyway",
                findings.len()
            );
        }
    }
    let ndk = recipe_ndk(recipe.ndk.as_ref(), &config.ndk_paths);
    let substitute = |script: &str| -> String {
        script
            .replace("$$SDK$$", &sdk)
            .replace("$$NDK$$", &ndk)
            .replace("$$COMMIT$$", recipe.commit.as_deref().unwrap_or_default())
            .replace("$$VERSION$$", &recipe.version_name)
            .replace("$$VERCODE$$", &recipe.version_code.to_string())
    };
    for step in [
        recipe.init.as_deref(),
        recipe.prebuild.as_deref(),
        Some(recipe.build.as_str()),
    ] {
        let Some(script) = step else { continue };
        let script = substitute(script);
        run_script(&script, &workdir, &env, &sandbox)?;
    }

    let output = match &recipe.output {
        Some(output) => workdir.join(output),
        None => first_apk(&workdir)?,
    };
    let output = output.canonicalize().with_context(|| {
        format!(
            "build output {} does not exist (set Builds.output)",
            output.display()
        )
    })?;
    std::fs::create_dir_all(&args.repo)?;
    let destination = args
        .repo
        .join(format!("{}_{}.apk", package, recipe.version_code));
    std::fs::copy(&output, &destination)?;
    if args.scan_binary {
        let mut findings = Vec::new();
        scan_apk(&destination, &mut findings)?;
        if !findings.is_empty() && !args.force {
            for finding in &findings {
                eprintln!(
                    "scanner: {}: {} ({})",
                    finding.path, finding.anti_feature, finding.signature
                );
            }
            bail!(
                "built APK contains {} known non-free signature(s)",
                findings.len()
            );
        }
    }

    let verifier = NativeApkVerifier::new(Duration::from_secs(60));
    let report = verifier
        .verify(&destination)
        .await
        .context("verifying built APK")?;
    if report.package_name != package {
        bail!(
            "built APK package {} does not match {}",
            report.package_name,
            package
        );
    }
    if report.version_code != recipe.version_code {
        bail!(
            "built APK versionCode {} does not match {}",
            report.version_code,
            recipe.version_code
        );
    }
    if report.version_name != recipe.version_name {
        bail!(
            "built APK versionName {} does not match {}",
            report.version_name,
            recipe.version_name
        );
    }
    println!(
        "built {} {} ({}) -> {}",
        report.package_name,
        report.version_name,
        report.version_code,
        destination.display()
    );
    Ok(())
}

fn recipe_ndk(ndk: Option<&serde_yaml::Value>, ndk_paths: &BTreeMap<String, PathBuf>) -> String {
    let identifiers: Vec<&str> = match ndk {
        Some(serde_yaml::Value::String(value)) => vec![value.as_str()],
        Some(serde_yaml::Value::Sequence(values)) => values
            .iter()
            .filter_map(serde_yaml::Value::as_str)
            .collect(),
        _ => Vec::new(),
    };
    for identifier in &identifiers {
        if let Some(path) = ndk_paths.get(*identifier) {
            return path.display().to_string();
        }
    }
    for identifier in &identifiers {
        for (key, path) in ndk_paths {
            if !key.ends_with("_orig") && path.file_name().is_some_and(|name| name == *identifier) {
                return path.display().to_string();
            }
        }
    }
    match ndk {
        None => std::env::var("ANDROID_NDK_HOME")
            .or_else(|_| std::env::var("ANDROID_NDK"))
            .unwrap_or_default(),
        Some(_) => String::new(),
    }
}

fn run_script(
    script: &str,
    workdir: &Path,
    env: &BTreeMap<String, String>,
    sandbox: &fdroidserver_build::BuildSandbox,
) -> Result<()> {
    let output = sandbox
        .run_script(script, workdir, env)
        .with_context(|| format!("running build step in {}", workdir.display()))?;
    print!("{}", String::from_utf8_lossy(&output.stdout));
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        bail!("build step failed with {}", output.status);
    }
    Ok(())
}

fn run_command(args: &[&str], workdir: &Path, env: &BTreeMap<String, String>) -> Result<()> {
    let status = std::process::Command::new("git")
        .args(args)
        .current_dir(workdir)
        .envs(env)
        .status()
        .with_context(|| "running git")?;
    if !status.success() {
        bail!("git failed with {status}");
    }
    Ok(())
}

fn first_apk(directory: &Path) -> Result<PathBuf> {
    let mut candidates = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "apk") {
            candidates.push(path);
        }
    }
    candidates.sort();
    candidates
        .into_iter()
        .next()
        .context("no APK output found; set Builds.output")
}
