//! Repository deployment: local copy, rsync destinations and git mirrors.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use super::{Config, DeployArgs, GitMirrorConfig, verify_repository};
use crate::git::run_git;

pub(crate) async fn deploy(args: DeployArgs) -> Result<()> {
    let config: Config = match std::fs::read_to_string("config.yml") {
        Ok(contents) => serde_yaml::from_str(&contents).context("parsing config.yml")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(error) => return Err(error).context("reading config.yml"),
    };
    let mut destinations = args.destinations.clone();
    if destinations.is_empty() {
        destinations = config.deploy_destinations.clone();
    }
    if destinations.is_empty() {
        destinations.extend(config.deploy_destination.clone());
    }
    if destinations.is_empty() && args.local_copy_dir.is_none() {
        bail!("--destination, --local-copy-dir or config.yml deploy_destinations is required");
    }
    verify_repository(&args.repo)?;
    if let Some(local_copy_dir) = &args.local_copy_dir {
        deploy_local_copy(&args, local_copy_dir)?;
        println!(
            "deployed {} -> {}{}",
            args.repo.display(),
            local_copy_dir.display(),
            if args.dry_run { " (dry-run)" } else { "" }
        );
    }

    let mut failures = Vec::new();
    for destination in &destinations {
        match deploy_one(&args, destination) {
            Ok(()) => println!(
                "deployed {} -> {}{}",
                args.repo.display(),
                destination,
                if args.dry_run { " (dry-run)" } else { "" }
            ),
            Err(error) => {
                eprintln!("deploy to {destination} failed: {error:#}");
                failures.push(destination.clone());
            }
        }
    }

    if !args.dry_run
        && let Err(error) = deploy_git_mirrors(&config, &args)
    {
        eprintln!("git mirror deployment failed: {error:#}");
        failures.push("git mirrors".to_owned());
    }

    if args.check_mirrors {
        let mirrors = fdroidserver_mirror::configured_mirrors(&args.repo)?;
        if mirrors.is_empty() {
            bail!("index-v2.json has no mirrors to check");
        }
        let statuses = run_mirror_checks(&mirrors, Duration::from_secs(args.mirror_timeout)).await;
        let unhealthy: Vec<&fdroidserver_mirror::MirrorStatus> =
            statuses.iter().filter(|status| !status.healthy).collect();
        if !unhealthy.is_empty() {
            failures.push("mirror health".to_owned());
        }
    }

    if !failures.is_empty() {
        bail!("deploy finished with failures: {}", failures.join(", "));
    }
    Ok(())
}

fn deploy_local_copy(args: &DeployArgs, destination: &Path) -> Result<()> {
    if args.dry_run {
        return Ok(());
    }
    if !destination.is_absolute() {
        bail!("local_copy_dir must be an absolute path");
    }
    std::fs::create_dir_all(destination)
        .with_context(|| format!("creating {}", destination.display()))?;
    let mut command = std::process::Command::new(&args.rsync);
    command.args([
        "--recursive",
        "--safe-links",
        "--times",
        "--perms",
        "--one-file-system",
        "--delete",
        "--chmod=Da+rx,Fa-x,a+r,u+w",
    ]);
    if !args.no_checksum {
        command.arg("--checksum");
    }
    command
        .arg(args.repo.display().to_string())
        .arg(format!("{}/", destination.display()));
    let status = command
        .status()
        .with_context(|| format!("running {}", args.rsync.display()))?;
    if !status.success() {
        bail!("rsync to {} failed", destination.display());
    }
    Ok(())
}

fn deploy_git_mirrors(config: &Config, args: &DeployArgs) -> Result<()> {
    let mut mirrors: Vec<GitMirrorConfig> = args
        .git_mirrors
        .iter()
        .cloned()
        .map(GitMirrorConfig::Url)
        .collect();
    mirrors.extend(config.servergitmirrors.iter().cloned());
    if mirrors.is_empty() {
        return Ok(());
    }
    let directory = args
        .git_mirror_dir
        .clone()
        .or_else(|| config.git_mirror_dir.clone())
        .unwrap_or_else(|| PathBuf::from("git-mirror"));
    std::fs::create_dir_all(&directory)?;
    if !directory.join(".git").is_dir() {
        run_git(&args.git, &directory, &["init", "-q"])?;
    }
    for mirror in mirrors {
        let branch = if mirror.index_only() {
            "index_only"
        } else {
            "master"
        };
        let exists = std::process::Command::new(&args.git)
            .current_dir(&directory)
            .args(["rev-parse", "--verify", branch])
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if exists {
            run_git(&args.git, &directory, &["checkout", "-q", branch])?;
        } else {
            run_git(&args.git, &directory, &["checkout", "-q", "-b", branch])?;
        }
        let target = directory.join("fdroid/repo");
        let _ = std::fs::remove_dir_all(&target);
        std::fs::create_dir_all(&target)?;
        if mirror.index_only() {
            for name in [
                "index-v2.json",
                "index-v1.json",
                "entry.json",
                "entry.jar",
                "index.xml",
            ] {
                let source = args.repo.join(name);
                if source.is_file() {
                    std::fs::copy(&source, target.join(name))?;
                }
            }
        } else {
            copy_tree(&args.repo, &target)?;
        }
        run_git(&args.git, &directory, &["add", "-A"])?;
        let dirty = std::process::Command::new(&args.git)
            .current_dir(&directory)
            .args(["diff", "--cached", "--quiet"])
            .status()
            .map(|status| !status.success())
            .unwrap_or(true);
        if dirty {
            run_git(&args.git, &directory, &["commit", "-qm", "fdroid deploy"])?;
        }
        run_git(
            &args.git,
            &directory,
            &[
                "push",
                "--force",
                mirror.url(),
                &format!("HEAD:refs/heads/{branch}"),
            ],
        )?;
        println!(
            "git mirror {} ({branch}) -> {}",
            mirror.url(),
            target.display()
        );
    }
    Ok(())
}

fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    std::fs::create_dir_all(destination)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let path = entry.path();
        let target = destination.join(entry.file_name());
        if path.is_dir() {
            copy_tree(&path, &target)?;
        } else if path.is_file() {
            std::fs::copy(&path, &target)?;
        }
    }
    Ok(())
}

fn deploy_one(args: &DeployArgs, destination: &str) -> Result<()> {
    let source = format!("{}/", args.repo.display());
    let mut command = std::process::Command::new(&args.rsync);
    command.args(["-a", "--delete", "--itemize-changes"]);
    if let Some(identity) = &args.identity_file {
        command
            .arg("-e")
            .arg(format!("ssh -oBatchMode=yes -i {}", identity.display()));
    }
    if !args.no_checksum {
        command.arg("--checksum");
    }
    if args.dry_run {
        command.arg("--dry-run");
    }
    command.arg(&source).arg(destination);
    let status = command
        .status()
        .with_context(|| format!("running {}", args.rsync.display()))?;
    if !status.success() {
        bail!("rsync failed with {status}");
    }
    if !args.dry_run && is_local_destination(destination) {
        verify_repository(Path::new(destination))
            .with_context(|| format!("verifying deployed copy at {destination}"))?;
    }
    Ok(())
}

fn is_local_destination(destination: &str) -> bool {
    (!destination.starts_with("rsync://") && !destination.contains(':'))
        || destination.starts_with('/')
}

async fn run_mirror_checks(
    mirrors: &[String],
    timeout: Duration,
) -> Vec<fdroidserver_mirror::MirrorStatus> {
    let statuses = fdroidserver_mirror::check_mirrors(mirrors, timeout).await;
    for status in &statuses {
        match &status.error {
            Some(error) => println!(
                "mirror {} {} ({} ms): {error}",
                status.label(),
                status.url,
                status.elapsed_millis
            ),
            None => println!(
                "mirror {} {} ({} packages, {} ms)",
                status.label(),
                status.url,
                status.packages.unwrap_or(0),
                status.elapsed_millis
            ),
        }
    }
    statuses
}
