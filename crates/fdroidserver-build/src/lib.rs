//! Isolated build-server boundary for `fdroidserver build`.
//!
//! Build steps run in a bubblewrap namespace that has no network, a read-only
//! root, a private `/tmp` and a masked home directory. Only the source tree and
//! the build directory are writable; toolchains are mounted read-only.
//!
//! The supervisor process (`fdroidserver`) stays outside the namespace: cloning
//! repositories and publishing artifacts are host-side operations, while all
//! recipe scripts (`init`, `prebuild`, `build`) execute inside the sandbox.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum BuildError {
    #[error("bubblewrap is not available: {0}")]
    MissingSandbox(String),
    #[error("build step failed: {0}")]
    Failed(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Describes how build recipes are executed.
///
/// `bwrap` is `None` when the sandbox is explicitly disabled and may also be
/// `None` when bubblewrap was requested but cannot be found. In the latter
/// case [`BuildSandbox::ensure_available`] and [`BuildSandbox::run_script`]
/// fail closed instead of running the recipe unsandboxed.
#[derive(Debug, Clone)]
pub struct BuildSandbox {
    bwrap: Option<PathBuf>,
    requested: bool,
    home: Option<PathBuf>,
    allow_ro: Vec<PathBuf>,
    allow_rw: Vec<PathBuf>,
    pass_env: BTreeSet<String>,
}

impl BuildSandbox {
    /// Reads `FDROIDSERVER_BUILD_SANDBOX` (`off`/`none`/`0` disables it),
    /// `FDROIDSERVER_BWRAP`, `FDROIDSERVER_BUILD_ALLOW` and
    /// `FDROIDSERVER_BUILD_ALLOW_RW` (colon-separated paths).
    pub fn from_env() -> Self {
        let mode = std::env::var("FDROIDSERVER_BUILD_SANDBOX").unwrap_or_default();
        let requested = !matches!(mode.as_str(), "off" | "none" | "0");
        let bwrap = if requested {
            std::env::var_os("FDROIDSERVER_BWRAP")
                .map(PathBuf::from)
                .or_else(|| find_in_path("bwrap"))
        } else {
            None
        };
        let mut sandbox = Self {
            bwrap,
            requested,
            home: std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|home| !home.as_os_str().is_empty()),
            allow_ro: Vec::new(),
            allow_rw: Vec::new(),
            pass_env: BTreeSet::new(),
        };
        if let Some(paths) = std::env::var_os("FDROIDSERVER_BUILD_ALLOW") {
            sandbox.allow_ro.extend(std::env::split_paths(&paths));
        }
        if let Some(paths) = std::env::var_os("FDROIDSERVER_BUILD_ALLOW_RW") {
            sandbox.allow_rw.extend(std::env::split_paths(&paths));
        }
        for key in [
            "JAVA_HOME",
            "LD_LIBRARY_PATH",
            "ANDROID_HOME",
            "ANDROID_SDK_ROOT",
        ] {
            sandbox.pass_env.insert(key.to_owned());
        }
        sandbox
    }

    pub fn with_bwrap(mut self, bwrap: impl Into<PathBuf>) -> Self {
        self.bwrap = Some(bwrap.into());
        self.requested = true;
        self
    }

    /// Disables isolation. Only for environments without user namespaces.
    pub fn disabled(mut self) -> Self {
        self.bwrap = None;
        self.requested = false;
        self
    }

    pub fn allow_ro(&mut self, path: impl Into<PathBuf>) {
        self.allow_ro.push(path.into());
    }

    pub fn allow_rw(&mut self, path: impl Into<PathBuf>) {
        self.allow_rw.push(path.into());
    }

    pub fn is_enabled(&self) -> bool {
        self.requested && self.bwrap.is_some()
    }

    /// Fails when isolation was requested but no bubblewrap binary was found.
    ///
    /// `--no-sandbox` / `FDROIDSERVER_BUILD_SANDBOX=off` disable the request
    /// explicitly; a missing binary is never treated as an implicit opt-out.
    pub fn ensure_available(&self) -> Result<(), BuildError> {
        if !self.requested {
            return Ok(());
        }
        let Some(bwrap) = &self.bwrap else {
            return Err(BuildError::MissingSandbox(
                "bwrap not found in PATH (set --no-sandbox or \
                 FDROIDSERVER_BUILD_SANDBOX=off to run unsandboxed)"
                    .to_owned(),
            ));
        };
        if !bwrap.is_file() && find_in_path(bwrap.to_string_lossy().as_ref()).is_none() {
            return Err(BuildError::MissingSandbox(bwrap.display().to_string()));
        }
        Ok(())
    }

    /// Runs `script` with `sh -eu` inside the sandbox.
    pub fn run_script(
        &self,
        script: &str,
        workdir: &Path,
        env: &BTreeMap<String, String>,
    ) -> Result<Output, BuildError> {
        let script = format!("set -eu\n{script}");
        self.ensure_available()?;
        let Some(bwrap) = &self.bwrap else {
            return Command::new("sh")
                .arg("-c")
                .arg(script)
                .current_dir(workdir)
                .envs(env)
                .output()
                .map_err(BuildError::Io);
        };
        let args = self.arguments(workdir, env, &script);
        Command::new(bwrap)
            .args(args)
            .env_clear()
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(BuildError::Io)
    }

    fn arguments(
        &self,
        workdir: &Path,
        env: &BTreeMap<String, String>,
        script: &str,
    ) -> Vec<String> {
        let mut args = vec![
            "--unshare-all".to_owned(),
            "--die-with-parent".to_owned(),
            "--new-session".to_owned(),
            "--cap-drop".to_owned(),
            "ALL".to_owned(),
            "--clearenv".to_owned(),
            "--ro-bind".to_owned(),
            "/".to_owned(),
            "/".to_owned(),
            "--dev".to_owned(),
            "/dev".to_owned(),
            "--proc".to_owned(),
            "/proc".to_owned(),
            "--tmpfs".to_owned(),
            "/run".to_owned(),
            "--tmpfs".to_owned(),
            "/tmp".to_owned(),
        ];
        if let Some(home) = &self.home {
            args.push("--tmpfs".to_owned());
            args.push(home.to_string_lossy().into_owned());
        }

        let mut ro: BTreeSet<PathBuf> = self.allow_ro.iter().cloned().collect();
        let path = env
            .get("PATH")
            .cloned()
            .or_else(|| std::env::var("PATH").ok())
            .unwrap_or_else(|| "/usr/bin:/bin".to_owned());
        for entry in std::env::split_paths(&path) {
            if entry.is_absolute() {
                ro.insert(entry);
            }
        }
        if let Some(java_home) = std::env::var_os("JAVA_HOME")
            && !java_home.is_empty()
        {
            ro.insert(PathBuf::from(java_home));
        }
        if let Some(sdk) = env
            .get("ANDROID_HOME")
            .or_else(|| env.get("ANDROID_SDK_ROOT"))
        {
            ro.insert(PathBuf::from(sdk));
        }
        for path in &ro {
            self.bind(&mut args, path, true);
        }
        let mut rw: BTreeSet<PathBuf> = self.allow_rw.iter().cloned().collect();
        rw.insert(workdir.to_path_buf());
        for path in &rw {
            self.bind(&mut args, path, false);
        }

        args.extend([
            "--setenv".to_owned(),
            "PATH".to_owned(),
            path.clone(),
            "--setenv".to_owned(),
            "TMPDIR".to_owned(),
            "/tmp".to_owned(),
        ]);
        if let Some(home) = &self.home {
            args.extend([
                "--setenv".to_owned(),
                "HOME".to_owned(),
                home.to_string_lossy().into_owned(),
            ]);
        }
        for (key, value) in env {
            if key == "PATH" {
                continue;
            }
            args.extend(["--setenv".to_owned(), key.clone(), value.clone()]);
        }
        for key in &self.pass_env {
            if env.contains_key(key) {
                continue;
            }
            if let Ok(value) = std::env::var(key)
                && !value.is_empty()
            {
                args.extend(["--setenv".to_owned(), key.clone(), value]);
            }
        }
        args.extend([
            "--chdir".to_owned(),
            workdir.to_string_lossy().into_owned(),
            "--".to_owned(),
            "sh".to_owned(),
            "-c".to_owned(),
            script.to_owned(),
        ]);
        args
    }

    fn bind(&self, args: &mut Vec<String>, path: &Path, read_only: bool) {
        if !path.exists() {
            return;
        }
        if let Some(home) = &self.home
            && path.starts_with(home)
        {
            let mut current = home.clone();
            for component in path.strip_prefix(home).unwrap().components() {
                current.push(component);
                if current == path {
                    break;
                }
                args.push("--dir".to_owned());
                args.push(current.to_string_lossy().into_owned());
            }
        }
        let option = if read_only { "--ro-bind" } else { "--bind" };
        args.push(option.to_owned());
        args.push(path.to_string_lossy().into_owned());
        args.push(path.to_string_lossy().into_owned());
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for entry in std::env::split_paths(&path) {
        let candidate = entry.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
