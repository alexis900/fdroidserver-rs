//! Git process helpers shared by `deploy`, `btlog` and `nightly`.

use std::path::Path;

use anyhow::{Context, Result, bail};

pub(crate) fn run_git(git: &Path, directory: &Path, args: &[&str]) -> Result<()> {
    let output = std::process::Command::new(git)
        .args(args)
        .current_dir(directory)
        .env("GIT_AUTHOR_NAME", "fdroidserver")
        .env("GIT_AUTHOR_EMAIL", "btlog@localhost")
        .env("GIT_COMMITTER_NAME", "fdroidserver")
        .env("GIT_COMMITTER_EMAIL", "btlog@localhost")
        .output()
        .with_context(|| format!("running {}", git.display()))?;
    if !output.status.success() {
        bail!(
            "{} {} failed: {}{}",
            git.display(),
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

pub(crate) fn git_output_in(directory: &Path, git: &Path, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(git)
        .args(args)
        .current_dir(directory)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if value.is_empty() { None } else { Some(value) }
}

pub(crate) fn git_output(directory: &Path, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(directory)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if value.is_empty() { None } else { Some(value) }
}
