//! Minimal `fdroid update`-compatible CLI.
//!
//! Reads APKs from `repo/` and metadata YAML from `metadata/`, then writes
//! `index-v2.json`, `index-v1.json` and `entry.json` without a database.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use axum::response::IntoResponse;
use base64::Engine as _;
use clap::{Parser, Subcommand};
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
use serde::{Deserialize, Serialize};

#[derive(Debug, Parser)]
#[command(name = "fdroidserver", about = "F-Droid repository tools in Rust")]
struct Cli {
    /// Verbose output (accepted for fdroidserver parity).
    #[arg(short = 'v', long, global = true)]
    verbose: bool,
    /// Quiet output (accepted for fdroidserver parity).
    #[arg(short = 'q', long, global = true)]
    quiet: bool,
    /// Metadata warnings policy (accepted for fdroidserver parity).
    #[arg(short = 'W', global = true)]
    warnings: Option<String>,
    /// Force colored output (accepted for fdroidserver parity).
    #[arg(long, global = true)]
    color: bool,
    /// Disable colored output (accepted for fdroidserver parity).
    #[arg(long = "no-color", global = true)]
    no_color: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate index-v2.json, index-v1.json and entry.json from repo/.
    Update(UpdateArgs),
    /// Build a local recipe from metadata YAML and copy the APK to repo/.
    Build(BuildArgs),
    /// Sign APKs from unsigned/ with the repository key and place them in repo/.
    Publish(PublishArgs),
    /// Read every metadata file, validate it and print a summary.
    #[command(name = "readmeta")]
    ReadMeta(ReadMetaArgs),
    /// Extract signer fingerprints and schemes from APKs.
    Signatures(SignaturesArgs),
    /// Rewrite metadata YAML files into a deterministic canonical form.
    Rewritemeta(RewritemetaArgs),
    /// Create config.yml, repo/, metadata/ and a signing key pair.
    Init(InitArgs),
    /// Download a remote repository, verifying index and APK hashes.
    Mirror(MirrorArgs),
    /// Add detached PGP signatures (.asc) to the published indexes with GnuPG.
    Gpgsign(GpgsignArgs),
    /// Check upstream metadata for new versions and update CurrentVersion fields.
    Checkupdates(CheckupdatesArgs),
    /// Extract package metadata from a local source tree into metadata/.
    Import(ImportArgs),
    /// Scan a source tree for non-free, tracking and prebuilt binary red flags.
    Scanner(ScannerArgs),
    /// Record published indexes in a binary transparency log (git repository).
    Btlog(BtlogArgs),
    /// Publish a signed APK and metadata as a nightly build.
    Nightly(NightlyArgs),
    /// Install a package from repo/ on a connected device with adb.
    Install(InstallArgs),
    /// Deploy the repository to a local or remote destination with rsync.
    Deploy(DeployArgs),
    /// Serve the repository over HTTP with a health endpoint.
    Server(ServerArgs),
    /// Verify index hashes, files, diffs and entry.jar contents.
    Verify(VerifyArgs),
    /// Search packages in index-v2.json.
    Search(SearchArgs),
    /// Lint metadata YAML files and their relation to the index.
    Lint(LintArgs),
    /// Sign an existing entry.json into entry.jar.
    #[command(name = "signindex")]
    SignIndex(SignIndexArgs),
    /// Sign an APK with v2/v3 using a PEM key and certificate.
    #[command(name = "signapk")]
    SignApk(SignApkArgs),
}

#[derive(Debug, Parser)]
struct UpdateArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    /// Repository URL written into the index. Overrides config.yml.
    #[arg(long)]
    address: Option<String>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    description: Option<String>,
    #[arg(long)]
    timestamp: Option<i64>,
    /// Additional mirror URL (repeatable).
    #[arg(long = "mirror")]
    mirrors: Vec<String>,
    /// Create skeleton metadata for APKs without it.
    #[arg(long)]
    create_metadata: bool,
    /// Delete APKs that have no metadata.
    #[arg(long)]
    delete_unknown: bool,
    /// Rename APKs to package_versionCode.apk.
    #[arg(long)]
    rename_apks: bool,
    /// Accepted for compatibility; pretty JSON is always emitted.
    #[arg(long)]
    pretty: bool,
    /// Accepted for compatibility; APKs are always reprocessed.
    #[arg(long)]
    clean: bool,
    /// Accepted for compatibility; update never signs indexes.
    #[arg(long)]
    nosign: bool,
    /// Accepted for compatibility; legacy signature algorithms are rejected.
    #[arg(long)]
    allow_disabled_algorithms: bool,
    #[arg(long = "create-key")]
    create_key: bool,
    #[arg(short = 'I', long)]
    icons: bool,
    #[arg(long = "use-date-from-apk")]
    use_date_from_apk: bool,
    #[arg(short = 'w', long)]
    wiki: bool,
}

#[derive(Debug, Parser)]
struct BuildArgs {
    /// Package name; metadata/<package>.yml must exist.
    package: Option<String>,
    /// Build only the latest version of each package.
    #[arg(short = 'l', long)]
    latest: bool,
    /// Stop on the first failure.
    #[arg(short = 's', long)]
    stop: bool,
    /// Put output under tmp/ and always build.
    #[arg(short = 't', long)]
    test: bool,
    #[arg(long)]
    server: bool,
    #[arg(long = "on-server")]
    on_server: bool,
    #[arg(long = "skip-scan")]
    skip_scan: bool,
    #[arg(long = "scan-binary")]
    scan_binary: bool,
    #[arg(long = "no-tarball")]
    no_tarball: bool,
    #[arg(short = 'r', long = "refresh-scanner")]
    refresh_scanner: bool,
    #[arg(short = 'f', long)]
    force: bool,
    #[arg(short = 'a', long)]
    all: bool,
    #[arg(long = "keep-when-not-allowed")]
    keep_when_not_allowed: bool,
    #[arg(short = 'w', long)]
    wiki: bool,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    #[arg(long, default_value = "build")]
    build_dir: PathBuf,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    /// Use an existing source tree instead of cloning Repo.
    #[arg(long)]
    source: Option<PathBuf>,
    /// Build entry by versionCode; defaults to the last one.
    #[arg(long)]
    version_code: Option<i64>,
    /// Disable the isolated build sandbox (requires user namespaces for the default).
    #[arg(long)]
    no_sandbox: bool,
    /// Do not fetch the source repository before building.
    #[arg(long)]
    no_refresh: bool,
    /// bubblewrap binary used by the build sandbox.
    #[arg(long, env = "FDROIDSERVER_BWRAP")]
    bwrap: Option<PathBuf>,
}

#[derive(Debug, Parser)]
struct PublishArgs {
    /// Application ID, optionally APPID:VERCODE.
    appid: Option<String>,
    #[arg(long, default_value = "unsigned")]
    unsigned: PathBuf,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    #[arg(long, env = "FDROIDSERVER_REPO_KEY")]
    key: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_CERT")]
    cert: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_KEYSTORE")]
    keystore: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_STOREPASS")]
    storepass: Option<String>,
    #[arg(
        long,
        env = "FDROIDSERVER_REPO_KEY_ALIAS",
        default_value = "fdroidserver-rs"
    )]
    key_alias: String,
    #[arg(long, default_value_t = 26)]
    min_sdk: u32,
    #[arg(long, env = "FDROIDSERVER_HSM_MODULE")]
    hsm_module: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_TOKEN")]
    hsm_token: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_PIN")]
    hsm_pin: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_KEY")]
    hsm_key: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_CERT")]
    hsm_cert: Option<PathBuf>,
    /// Exit non-zero when any APK fails to sign or verify.
    #[arg(short = 'e', long)]
    error_on_failed: bool,
}

#[derive(Debug, Parser)]
struct ReadMetaArgs {
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
struct SignaturesArgs {
    /// APK files; defaults to every APK in --repo.
    apks: Vec<PathBuf>,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long)]
    json: bool,
    /// Write one JSON signature file per APK to this directory.
    #[arg(long)]
    write: Option<PathBuf>,
    /// Write <package>_<versionCode>/signer-certificate.der under this directory.
    #[arg(long)]
    certificates: Option<PathBuf>,
    #[arg(long = "no-check-https")]
    no_check_https: bool,
}

#[derive(Debug, Parser)]
struct NightlyArgs {
    /// Signed APK to publish as a nightly build.
    #[arg(long)]
    apk: Option<PathBuf>,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    /// Nightly versionCode; defaults to YYYYMMDDHH in UTC.
    #[arg(long)]
    version_code: Option<i64>,
    /// versionName written to metadata; defaults to the APK value.
    #[arg(long)]
    version_name: Option<String>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    summary: Option<String>,
    #[arg(long)]
    description: Option<String>,
    #[arg(long, default_value = "Unknown")]
    license: String,
    #[arg(long)]
    source_code: Option<String>,
    #[arg(long)]
    issue_tracker: Option<String>,
    #[arg(long, env = "FDROIDSERVER_REPO_KEY")]
    key: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_CERT")]
    cert: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_KEYSTORE")]
    keystore: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_STOREPASS")]
    storepass: Option<String>,
    #[arg(
        long,
        env = "FDROIDSERVER_REPO_KEY_ALIAS",
        default_value = "fdroidserver-rs"
    )]
    key_alias: String,
    #[arg(long, default_value_t = 26)]
    min_sdk: u32,
    #[arg(long, env = "FDROIDSERVER_HSM_MODULE")]
    hsm_module: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_TOKEN")]
    hsm_token: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_PIN")]
    hsm_pin: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_KEY")]
    hsm_key: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_CERT")]
    hsm_cert: Option<PathBuf>,
    /// Build metadata without signing or writing files.
    #[arg(long)]
    dry_run: bool,
    /// Derive SourceCode/IssueTracker from GitHub/GitLab CI environment.
    #[arg(long)]
    ci: bool,
    #[arg(long = "show-secret-var")]
    show_secret_var: bool,
    #[arg(long = "keep-private-keys")]
    keep_private_keys: bool,
    #[arg(long = "no-deploy")]
    no_deploy: bool,
    #[arg(long = "no-checksum")]
    no_checksum: bool,
    #[arg(long = "archive-older")]
    archive_older: Option<u32>,
    #[arg(long)]
    file: Option<PathBuf>,
}

#[derive(Debug, Parser)]
struct BtlogArgs {
    /// Repository directory whose indexes are logged.
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    /// Git repository used as the transparency log.
    #[arg(long, default_value = "binary_transparency")]
    git_repo: PathBuf,
    /// Base URL of the repository, used in the log README.
    #[arg(short = 'u', long)]
    url: Option<String>,
    #[arg(long, env = "FDROIDSERVER_GIT", default_value = "git")]
    git: PathBuf,
    /// Also log the archive section.
    #[arg(long)]
    archive: bool,
    /// Push the log to this git remote after committing.
    #[arg(long)]
    git_remote: Option<String>,
    /// Show what would change without committing or writing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Parser)]
struct ScannerArgs {
    /// Source tree or APK to scan.
    source: Option<PathBuf>,
    /// Additional APK files to scan (repeatable).
    #[arg(long = "apk")]
    apks: Vec<PathBuf>,
    #[arg(long)]
    json: bool,
    #[arg(long = "allow-debuggable")]
    allow_debuggable: bool,
    #[arg(short = 'f', long)]
    force: bool,
    #[arg(short = 'r', long = "refresh")]
    refresh: bool,
    /// Exit with code 1 when findings are present.
    #[arg(short = 'e', long)]
    exit_code: bool,
    /// Do not report prebuilt binary files.
    #[arg(long)]
    no_binaries: bool,
    /// Skip paths with this prefix (repeatable, relative to the source).
    #[arg(long = "exclude")]
    excludes: Vec<String>,
}

#[derive(Debug, Parser)]
struct ImportArgs {
    /// Source tree to import (or use --url).
    source: Option<PathBuf>,
    /// Git URL to clone and import.
    #[arg(short = 'u', long)]
    url: Option<String>,
    /// Revision or branch to check out after cloning.
    #[arg(long)]
    rev: Option<String>,
    #[arg(long, default_value = "build")]
    build_dir: PathBuf,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    /// Main Android project subdirectory inside the source tree.
    #[arg(short = 's', long)]
    subdir: Option<String>,
    /// Comma-separated categories.
    #[arg(short = 'c', long)]
    categories: Option<String>,
    /// Overall license of the project.
    #[arg(short = 'l', long)]
    license: Option<String>,
    /// Repository URL written to metadata (defaults to the git origin or path).
    #[arg(long)]
    repo: Option<String>,
    #[arg(long, default_value = "git")]
    repo_type: String,
    /// Overwrite an existing metadata/<package>.yml.
    #[arg(long)]
    force: bool,
    /// Do not add a disable: marker to the generated build entry.
    #[arg(long, visible_alias = "omit-disable")]
    no_disable: bool,
    #[arg(short = 'w', long)]
    wiki: bool,
}

#[derive(Debug, Parser)]
struct CheckupdatesArgs {
    /// Only check these application IDs.
    appids: Vec<String>,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    /// Report changes without writing metadata files.
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    json: bool,
    /// Generate/update Builds entries according to AutoUpdateMode.
    #[arg(long)]
    auto: bool,
    /// Only process apps whose AutoUpdateMode is not None/Static.
    #[arg(long)]
    autoonly: bool,
    /// Commit metadata changes to the surrounding git repository.
    #[arg(long)]
    commit: bool,
    /// Commit (and require a single APPID) like fdroidserver.
    #[arg(long = "merge-request")]
    merge_request: bool,
    /// Skip the clean-worktree check before committing.
    #[arg(long)]
    allow_dirty: bool,
    /// Upstream git command used for Tags and RepoManifest.
    #[arg(long, env = "FDROIDSERVER_GIT", default_value = "git")]
    git: PathBuf,
}

#[derive(Debug, Parser)]
struct GpgsignArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long, env = "FDROIDSERVER_GPG", default_value = "gpg")]
    gpg: PathBuf,
    /// GnuPG home directory.
    #[arg(long, env = "FDROIDSERVER_GPGHOME")]
    gpghome: Option<PathBuf>,
    /// Signing key selector (email, key id or fingerprint).
    #[arg(long, env = "FDROIDSERVER_GPGKEY")]
    gpgkey: Option<String>,
    /// Re-sign files whose .asc already exists.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Parser)]
struct MirrorArgs {
    /// Base URL of the remote repository.
    url: String,
    /// Base directory; the repository is written to <DIR>/repo.
    #[arg(long)]
    output_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 30)]
    timeout: u64,
    /// Re-download files even when the local hash already matches.
    #[arg(long)]
    force: bool,
    /// Also mirror the archive section.
    #[arg(long)]
    archive: bool,
    /// Mirror build logs next to APKs.
    #[arg(long)]
    build_logs: bool,
    /// Mirror detached PGP signatures (.asc).
    #[arg(long)]
    pgp_signatures: bool,
    /// Mirror source tarballs referenced by the index.
    #[arg(long)]
    src_tarballs: bool,
    /// Enable archive, build logs, PGP signatures and source tarballs.
    #[arg(long)]
    all: bool,
}

#[derive(Debug, Parser)]
struct InitArgs {
    /// Overwrite config.yml and signing files if they already exist.
    #[arg(long)]
    force: bool,
    /// Private key to create (PKCS#8 PEM).
    #[arg(long, default_value = "keystore.pem")]
    key: PathBuf,
    /// Self-signed certificate to create (PEM).
    #[arg(long, default_value = "keystore.cert.pem")]
    cert: PathBuf,
    /// X.509 distinguished name, for example "CN=repo, OU=F-Droid".
    #[arg(short = 'd', long)]
    distinguished_name: Option<String>,
    #[arg(long)]
    keystore: Option<PathBuf>,
    #[arg(long = "repo-keyalias")]
    repo_keyalias: Option<String>,
    #[arg(long = "android-home")]
    android_home: Option<PathBuf>,
    #[arg(long = "no-prompt")]
    no_prompt: bool,
    #[arg(long, default_value = "https://localhost/fdroid/repo")]
    repo_url: String,
    #[arg(long, default_value = "F-Droid repository")]
    repo_name: String,
    #[arg(long, default_value = "Local F-Droid repository")]
    repo_description: String,
}

#[derive(Debug, Parser)]
struct RewritemetaArgs {
    /// Only rewrite these application IDs.
    appids: Vec<String>,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    /// List files that would change without writing anything.
    #[arg(short = 'l', long)]
    list: bool,
    /// Format from stdin and print the result to stdout.
    #[arg(short = 's', long)]
    stdin: bool,
}

#[derive(Debug, Deserialize)]
struct BuildMetadata {
    #[serde(rename = "Repo")]
    repo: Option<String>,
    #[serde(rename = "Builds", default)]
    builds: Vec<BuildRecipe>,
}

#[derive(Debug, Deserialize)]
struct BuildRecipe {
    #[serde(rename = "versionName")]
    version_name: String,
    #[serde(rename = "versionCode")]
    version_code: i64,
    #[serde(default)]
    commit: Option<String>,
    #[serde(default)]
    subdir: Option<String>,
    #[serde(default)]
    init: Option<String>,
    #[serde(default)]
    prebuild: Option<String>,
    #[serde(rename = "build")]
    build: String,
    #[serde(default)]
    output: Option<String>,
    #[serde(default)]
    srclibs: Vec<String>,
    /// NDK identifier (e.g. `r21`) or path; resolved through `ndk_paths`.
    #[serde(default)]
    ndk: Option<serde_yaml::Value>,
}

#[derive(Debug, Parser)]
struct InstallArgs {
    /// Package to install. Omit with --all.
    package: Option<String>,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    /// Install every package in the repo.
    #[arg(short = 'a', long)]
    all: bool,
    /// Accepted for compatibility; no personal data is collected.
    #[arg(short = 'p', long = "privacy-mode", visible_alias = "no-privacy-mode")]
    privacy_mode: bool,
    /// Do not prompt (accepted for compatibility).
    #[arg(short = 'y', long)]
    yes: bool,
    /// Do not install anything.
    #[arg(short = 'n', long)]
    no: bool,
    /// Select a specific versionCode.
    #[arg(long)]
    version_code: Option<i64>,
    /// adb serial (`adb devices`).
    #[arg(long)]
    device: Option<String>,
    /// ADB server address.
    #[arg(
        long,
        env = "FDROIDSERVER_ADB_SERVER",
        default_value = "127.0.0.1:5037"
    )]
    adb_server: String,
}

#[derive(Debug, Parser)]
struct DeployArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    /// Local path or rsync destination (user@host:/path). Repeatable.
    #[arg(long = "destination")]
    destinations: Vec<String>,
    #[arg(long)]
    dry_run: bool,
    /// SSH identity file passed to rsync.
    #[arg(short = 'i', long = "identity-file")]
    identity_file: Option<PathBuf>,
    /// Accepted for compatibility with offline setups.
    #[arg(long = "local-copy-dir")]
    local_copy_dir: Option<PathBuf>,
    /// Skip rsync's content checksum (faster, but can miss same-size files).
    #[arg(long)]
    no_checksum: bool,
    #[arg(long = "no-keep-git-mirror-archive")]
    no_keep_git_mirror_archive: bool,
    /// Probe every mirror in index-v2.json after deploying.
    #[arg(long)]
    check_mirrors: bool,
    #[arg(long, env = "FDROIDSERVER_MIRROR_TIMEOUT", default_value_t = 10)]
    mirror_timeout: u64,
    /// Git mirror URL; repeatable. `servergitmirror` is accepted as an alias.
    #[arg(long = "git-mirror", alias = "servergitmirror")]
    git_mirrors: Vec<String>,
    /// Working directory for git mirrors.
    #[arg(long)]
    git_mirror_dir: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_GIT", default_value = "git")]
    git: PathBuf,
    #[arg(long, env = "RSYNC", default_value = "rsync")]
    rsync: PathBuf,
}

#[derive(Debug, Parser)]
struct ServerArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: String,
    #[arg(long, env = "FDROIDSERVER_MIRROR_TIMEOUT", default_value_t = 10)]
    mirror_timeout: u64,
}

#[derive(Clone)]
struct ServerState {
    repo: PathBuf,
    mirror_timeout: Duration,
}

#[derive(Debug, Parser)]
struct VerifyArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long = "clean-up-verified")]
    clean_up_verified: bool,
    #[arg(long = "reuse-remote-apk")]
    reuse_remote_apk: bool,
    /// Print a JSON result on success.
    #[arg(long = "output-json")]
    output_json: bool,
}

#[derive(Debug, Parser)]
struct SearchArgs {
    query: String,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long)]
    json: bool,
    #[arg(long, default_value_t = 20)]
    limit: usize,
}

#[derive(Debug, Parser)]
struct LintArgs {
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long)]
    strict: bool,
    /// Also warn about formatting differences from rewritemeta.
    #[arg(short = 'f', long)]
    format: bool,
    #[arg(long = "force-yamllint")]
    force_yamllint: bool,
    /// Only lint these application IDs.
    appids: Vec<String>,
}

#[derive(Debug, Parser)]
struct SignIndexArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long, env = "FDROIDSERVER_REPO_KEYSTORE")]
    keystore: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_STOREPASS")]
    storepass: Option<String>,
    #[arg(
        long,
        env = "FDROIDSERVER_REPO_KEY_ALIAS",
        default_value = "fdroidserver-rs"
    )]
    key_alias: String,
    /// PKCS#8 PEM private key. With --cert, signs in Rust without Java.
    #[arg(long, env = "FDROIDSERVER_REPO_KEY")]
    key: Option<PathBuf>,
    /// PEM certificate matching --key.
    #[arg(long, env = "FDROIDSERVER_REPO_CERT")]
    cert: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_MODULE")]
    hsm_module: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_TOKEN")]
    hsm_token: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_PIN")]
    hsm_pin: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_KEY")]
    hsm_key: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_CERT")]
    hsm_cert: Option<PathBuf>,
}

#[derive(Debug, Parser)]
struct SignApkArgs {
    #[arg(long)]
    input: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long, env = "FDROIDSERVER_REPO_KEY")]
    key: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_CERT")]
    cert: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_MODULE")]
    hsm_module: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_TOKEN")]
    hsm_token: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_PIN")]
    hsm_pin: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_KEY")]
    hsm_key: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_CERT")]
    hsm_cert: Option<PathBuf>,
    #[arg(long, default_value_t = 26)]
    min_sdk: u32,
    #[arg(long, default_value = "fdroidserver-rs")]
    key_alias: String,
}

#[derive(Debug, Default, Deserialize)]
struct Config {
    repo_url: Option<String>,
    repo_name: Option<String>,
    repo_description: Option<String>,
    deploy_destination: Option<String>,
    #[serde(default)]
    deploy_destinations: Vec<String>,
    #[serde(default)]
    mirrors: Vec<String>,
    #[serde(default)]
    servergitmirrors: Vec<GitMirrorConfig>,
    repo_key: Option<PathBuf>,
    repo_cert: Option<PathBuf>,
    #[serde(alias = "repo_keyalias")]
    repo_key_alias: Option<String>,
    git_mirror_dir: Option<PathBuf>,
    gpghome: Option<PathBuf>,
    gpgkey: Option<String>,
    sdk_path: Option<PathBuf>,
    #[serde(default)]
    ndk_paths: BTreeMap<String, PathBuf>,
    repo_icon: Option<String>,
    keydname: Option<String>,
    #[serde(default)]
    keyaliases: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum GitMirrorConfig {
    Url(String),
    Options {
        url: String,
        #[serde(default)]
        index_only: bool,
    },
}

impl GitMirrorConfig {
    fn url(&self) -> &str {
        match self {
            Self::Url(url) => url,
            Self::Options { url, .. } => url,
        }
    }

    fn index_only(&self) -> bool {
        matches!(
            self,
            Self::Options {
                index_only: true,
                ..
            }
        )
    }
}

#[derive(Debug, Default, Deserialize)]
struct Metadata {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Summary")]
    summary: Option<String>,
    #[serde(rename = "Description")]
    description: Option<String>,
    #[serde(rename = "License")]
    license: Option<String>,
    #[serde(rename = "SourceCode")]
    source_code: Option<String>,
    #[serde(rename = "IssueTracker")]
    issue_tracker: Option<String>,
    #[serde(rename = "Website")]
    website: Option<String>,
    #[serde(rename = "Changelog")]
    changelog: Option<String>,
    #[serde(rename = "AuthorName")]
    author_name: Option<String>,
    #[serde(rename = "AuthorEmail")]
    author_email: Option<String>,
    #[serde(rename = "AuthorWebSite")]
    author_website: Option<String>,
    #[serde(rename = "Categories", default)]
    categories: Vec<String>,
    #[serde(rename = "Donate", default)]
    donate: StringOrList,
    #[serde(rename = "CurrentVersionCode", default)]
    current_version_code: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum StringOrList {
    #[default]
    Empty,
    One(String),
    Many(Vec<String>),
}

impl StringOrList {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::Empty => Vec::new(),
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Update(args) => update(args).await,
        Command::Build(args) => build(args).await,
        Command::Publish(args) => publish(args),
        Command::ReadMeta(args) => readmeta(args),
        Command::Signatures(args) => signatures(args),
        Command::Rewritemeta(args) => rewritemeta(args),
        Command::Init(args) => init(args),
        Command::Mirror(args) => mirror(args).await,
        Command::Gpgsign(args) => gpgsign(args),
        Command::Checkupdates(args) => checkupdates(args).await,
        Command::Import(args) => import_source(args),
        Command::Scanner(args) => scanner(args),
        Command::Btlog(args) => btlog(args).await,
        Command::Nightly(args) => nightly(args),
        Command::Install(args) => install(args).await,
        Command::Deploy(args) => deploy(args).await,
        Command::Server(args) => serve(args).await,
        Command::Verify(args) => verify(args),
        Command::Search(args) => search(args),
        Command::Lint(args) => lint(args),
        Command::SignIndex(args) => signindex(args),
        Command::SignApk(args) => signapk(args),
    }
}

fn signapk(args: SignApkArgs) -> Result<()> {
    let use_hsm = args.key.is_none() && args.cert.is_none();
    if use_hsm
        && let (Some(module), Some(token), Some(pin), Some(key_label), Some(cert)) = (
            &args.hsm_module,
            &args.hsm_token,
            &args.hsm_pin,
            &args.hsm_key,
            &args.hsm_cert,
        )
    {
        let cert_pem =
            std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
        let signer = apksigner_rs::hsm::HsmSigner::open(
            module.to_str().unwrap_or_default(),
            token,
            pin,
            key_label,
            &cert_pem,
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        apksigner_rs::sign::sign_apk_v2_v3_with_signer(
            &args.input,
            &args.output,
            &signer,
            signer.certificate_der(),
            args.min_sdk,
        )
        .context("signing APK with the HSM")?;
        println!(
            "signed {} -> {} with HSM ({})",
            args.input.display(),
            args.output.display(),
            if signer.is_ecdsa() {
                "ECDSA P-256"
            } else {
                "RSA"
            }
        );
        return Ok(());
    }
    let key = args.key.context("--key/--cert or --hsm-* is required")?;
    let cert = args.cert.context("--key/--cert or --hsm-* is required")?;
    apksigner_rs::sign::sign_apk_v1_v2_v3(
        &args.input,
        &args.output,
        &std::fs::read_to_string(&key).with_context(|| format!("reading {}", key.display()))?,
        &std::fs::read_to_string(&cert).with_context(|| format!("reading {}", cert.display()))?,
        &args.key_alias,
        args.min_sdk,
    )
    .context("signing APK in Rust")?;
    println!(
        "signed {} -> {}",
        args.input.display(),
        args.output.display()
    );
    Ok(())
}

fn signindex(args: SignIndexArgs) -> Result<()> {
    let entry_bytes = match std::fs::read(args.repo.join("entry.json")) {
        Ok(bytes) => {
            let entry: fdroidserver_index::Entry =
                serde_json::from_slice(&bytes).context("parsing entry.json")?;
            let index =
                std::fs::read(args.repo.join("index-v2.json")).context("reading index-v2.json")?;
            if entry.index.sha256 != sha256_hex(&index) {
                bail!("entry.json does not match index-v2.json");
            }
            Some(bytes)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("reading entry.json"),
    };
    let jar = args.repo.join("entry.jar");
    let key_alias = read_config()
        .repo_key_alias
        .unwrap_or_else(|| args.key_alias.clone());
    let use_hsm = args.key.is_none() && args.cert.is_none() && args.keystore.is_none();
    if use_hsm
        && let (Some(module), Some(token), Some(pin), Some(key_label), Some(cert)) = (
            &args.hsm_module,
            &args.hsm_token,
            &args.hsm_pin,
            &args.hsm_key,
            &args.hsm_cert,
        )
    {
        let cert_pem =
            std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
        let signer = apksigner_rs::hsm::HsmSigner::open(
            module.to_str().unwrap_or_default(),
            token,
            pin,
            key_label,
            &cert_pem,
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        if let Some(entry_bytes) = &entry_bytes {
            apksigner_rs::jar::sign_jar_v1_with_key(
                "entry.json",
                entry_bytes,
                &signer,
                &key_alias,
                &jar,
            )
            .context("signing entry.jar with HSM")?;
        }
        let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        std::fs::write(
            args.repo.join("fingerprint.txt"),
            format!("{fingerprint}\n"),
        )?;
        println!("signed fingerprint={fingerprint}");
        return Ok(());
    }
    let (key_pem, cert_pem, fingerprint) = if let (Some(key), Some(cert)) = (&args.key, &args.cert)
    {
        let key_pem =
            std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?;
        let cert_pem =
            std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
        let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        (key_pem, cert_pem, fingerprint)
    } else if args.keystore.is_none()
        && let Some((key, cert)) = config_signing_identity()
    {
        let key_pem =
            std::fs::read_to_string(&key).with_context(|| format!("reading {}", key.display()))?;
        let cert_pem = std::fs::read_to_string(&cert)
            .with_context(|| format!("reading {}", cert.display()))?;
        let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        (key_pem, cert_pem, fingerprint)
    } else {
        let keystore = args
            .keystore
            .context("--keystore or --key/--cert is required")?;
        let storepass = args.storepass.context("--storepass is required")?;
        let identity = apksigner_rs::pkcs12::load_pkcs12_entry(
            &std::fs::read(&keystore).with_context(|| format!("reading {}", keystore.display()))?,
            &storepass,
            &key_alias,
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        (
            identity.key_pem(),
            identity.cert_pem(),
            apksigner_rs::pkcs12::sha256_hex(&identity.cert_der),
        )
    };
    if let Some(entry_bytes) = &entry_bytes {
        apksigner_rs::jar::sign_jar_v1(
            "entry.json",
            entry_bytes,
            &key_pem,
            &cert_pem,
            &key_alias,
            &jar,
        )
        .context("signing entry.jar in Rust")?;
    }

    let v1_path = args.repo.join("index-v1.json");
    if let Ok(v1_bytes) = std::fs::read(&v1_path) {
        apksigner_rs::jar::sign_jar_v1(
            "index-v1.json",
            &v1_bytes,
            &key_pem,
            &cert_pem,
            &key_alias,
            &args.repo.join("index-v1.jar"),
        )
        .context("signing index-v1.jar in Rust")?;
        println!("signed {}", args.repo.join("index-v1.jar").display());
    }

    let unsigned_jar = args.repo.join("index_unsigned.jar");
    if let Ok(bytes) = std::fs::read(&unsigned_jar) {
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
            .context("reading index_unsigned.jar")?;
        let mut entries = Vec::new();
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index)?;
            let name = entry.name()?.into_owned();
            if name.starts_with("META-INF/") {
                continue;
            }
            let mut content = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut content)?;
            entries.push((name, content));
        }
        apksigner_rs::jar::sign_entries_v1(
            &entries,
            &key_pem,
            &cert_pem,
            &key_alias,
            &args.repo.join("index.jar"),
        )
        .context("signing index.jar in Rust")?;
        std::fs::remove_file(&unsigned_jar)?;
        println!("signed {}", args.repo.join("index.jar").display());
    }

    std::fs::write(
        args.repo.join("fingerprint.txt"),
        format!("{fingerprint}\n"),
    )?;
    if entry_bytes.is_some() {
        println!("signed {} fingerprint={fingerprint}", jar.display());
    } else {
        println!("signed index jars fingerprint={fingerprint}");
    }
    Ok(())
}

fn search(args: SearchArgs) -> Result<()> {
    let index: fdroidserver_index::IndexV2 = serde_json::from_slice(
        &std::fs::read(args.repo.join("index-v2.json")).context("reading index-v2.json")?,
    )
    .context("parsing index-v2.json")?;
    let needle = args.query.to_lowercase();
    let mut results = Vec::new();
    for (package_name, package) in &index.packages {
        let mut haystack = package_name.clone();
        for map in [
            &package.metadata.name,
            &package.metadata.summary,
            &package.metadata.description,
        ]
        .into_iter()
        .flatten()
        {
            haystack.push(' ');
            haystack.push_str(&map.values().cloned().collect::<Vec<_>>().join(" "));
        }
        haystack.push(' ');
        haystack.push_str(&package.metadata.categories.join(" "));
        if !haystack.to_lowercase().contains(&needle) {
            continue;
        }
        let version = package
            .versions
            .values()
            .max_by_key(|version| version.manifest.version_code);
        let name = package
            .metadata
            .name
            .as_ref()
            .and_then(|map| map.get("en-US").or_else(|| map.values().next()))
            .cloned()
            .unwrap_or_else(|| package_name.clone());
        let summary = package
            .metadata
            .summary
            .as_ref()
            .and_then(|map| map.get("en-US").or_else(|| map.values().next()))
            .cloned()
            .unwrap_or_default();
        results.push(serde_json::json!({
            "package": package_name,
            "name": name,
            "summary": summary,
            "version_code": version.map(|value| value.manifest.version_code),
            "version_name": version.map(|value| value.manifest.version_name.clone()),
        }));
        if results.len() >= args.limit {
            break;
        }
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else if results.is_empty() {
        println!("no results for {:?}", args.query);
    } else {
        for item in &results {
            println!(
                "{} {} ({}) - {}: {}",
                item["package"].as_str().unwrap_or_default(),
                item["version_name"].as_str().unwrap_or_default(),
                item["version_code"].as_i64().unwrap_or_default(),
                item["name"].as_str().unwrap_or_default(),
                item["summary"].as_str().unwrap_or_default()
            );
        }
    }
    Ok(())
}

fn lint(args: LintArgs) -> Result<()> {
    let mut errors = 0usize;
    let mut warnings = 0usize;
    let mut metadata_packages = BTreeSet::new();
    let category_keys: BTreeSet<String> = read_categories_config()?.into_keys().collect();
    let approved_licenses: BTreeSet<&str> = [
        "0BSD",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "CC0-1.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "ISC",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "MIT",
        "MPL-2.0",
        "Unlicense",
    ]
    .into_iter()
    .collect();

    if !args.metadata.is_dir() {
        bail!(
            "metadata directory {} does not exist",
            args.metadata.display()
        );
    }
    let wanted: BTreeSet<&str> = args.appids.iter().map(String::as_str).collect();
    let mut found = BTreeSet::new();
    for entry in std::fs::read_dir(&args.metadata)? {
        let path = entry?.path();
        if !matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("yml" | "yaml")
        ) {
            continue;
        }
        let package = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default()
            .to_owned();
        if !wanted.is_empty() && !wanted.contains(package.as_str()) {
            continue;
        }
        found.insert(package.clone());
        metadata_packages.insert(package.clone());
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        if args.format
            && let Ok(canonical) = canonical_metadata(&text)
            && canonical != text
        {
            println!(
                "warning: {}: formatting differs from rewritemeta",
                path.display()
            );
            warnings += 1;
        }
        let value: serde_yaml::Value = match serde_yaml::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                println!("error: {}: invalid YAML: {error}", path.display());
                errors += 1;
                continue;
            }
        };
        for field in ["Name", "Summary", "Description"] {
            if value
                .get(field)
                .and_then(serde_yaml::Value::as_str)
                .is_none_or(|text| text.trim().is_empty())
            {
                println!("error: {}: missing {field}", path.display());
                errors += 1;
            }
        }
        if let Some(categories) = value
            .get("Categories")
            .and_then(serde_yaml::Value::as_sequence)
        {
            for category in categories.iter().filter_map(serde_yaml::Value::as_str) {
                if !category_keys.contains(category) {
                    println!("{package}: Categories '{category}' is not valid");
                    warnings += 1;
                }
            }
        }
        let license = value
            .get("License")
            .and_then(serde_yaml::Value::as_str)
            .filter(|license| !license.trim().is_empty())
            .unwrap_or("Unknown");
        if !approved_licenses.contains(license) {
            println!(
                "{package}: Unexpected license tag \"{license}\"! Only use FSF or OSI approved tags from https://spdx.org/license-list"
            );
            warnings += 1;
        }
        if let Some(builds) = value.get("Builds").and_then(serde_yaml::Value::as_sequence) {
            for (index, build) in builds.iter().enumerate() {
                let code = build.get("versionCode").and_then(serde_yaml::Value::as_i64);
                if code.is_none_or(|code| code <= 0) {
                    println!(
                        "error: {}: Builds[{index}].versionCode must be positive",
                        path.display()
                    );
                    errors += 1;
                }
                if build
                    .get("build")
                    .and_then(serde_yaml::Value::as_str)
                    .is_none_or(|script| script.trim().is_empty())
                {
                    println!("error: {}: Builds[{index}].build is empty", path.display());
                    errors += 1;
                }
            }
        }
    }
    for appid in &wanted {
        if !found.contains(*appid) {
            println!("error: metadata file for {appid} not found");
            errors += 1;
        }
    }
    let index_path = args.repo.join("index-v2.json");
    if let Ok(bytes) = std::fs::read(&index_path) {
        let index: fdroidserver_index::IndexV2 =
            serde_json::from_slice(&bytes).context("parsing index-v2.json")?;
        for package in index.packages.keys() {
            if !metadata_packages.contains(package) {
                println!("warning: index has {package} without metadata file");
                warnings += 1;
            }
        }
        for package in &metadata_packages {
            if !index.packages.contains_key(package) {
                println!("warning: metadata {package} has no package in the index");
                warnings += 1;
            }
        }
    }
    if errors > 0 || warnings > 0 {
        bail!("lint failed: {errors} errors, {warnings} warnings");
    }
    Ok(())
}

fn verify(args: VerifyArgs) -> Result<()> {
    if Path::new("unsigned").is_dir()
        && std::fs::read_dir("unsigned")
            .map(|entries| {
                entries.filter_map(Result::ok).any(|entry| {
                    entry
                        .path()
                        .extension()
                        .is_some_and(|extension| extension == "apk")
                })
            })
            .unwrap_or(false)
    {
        return verify_reproducible(&args);
    }
    let repo = &args.repo;
    let index_bytes = std::fs::read(repo.join("index-v2.json")).context("reading index-v2.json")?;
    let index: fdroidserver_index::IndexV2 =
        serde_json::from_slice(&index_bytes).context("parsing index-v2.json")?;
    let _v1: fdroidserver_index::IndexV1 = serde_json::from_slice(
        &std::fs::read(repo.join("index-v1.json")).context("reading index-v1.json")?,
    )
    .context("parsing index-v1.json")?;
    let entry_bytes = std::fs::read(repo.join("entry.json")).context("reading entry.json")?;
    let entry: fdroidserver_index::Entry =
        serde_json::from_slice(&entry_bytes).context("parsing entry.json")?;
    let issues = fdroidserver_index::validate(&index);
    if !issues.is_empty() {
        bail!("index validation failed: {issues:?}");
    }
    if entry.index.sha256 != sha256_hex(&index_bytes)
        || entry.index.size != i64::try_from(index_bytes.len()).unwrap_or(i64::MAX)
    {
        bail!("entry.json does not match index-v2.json");
    }
    let mut files: BTreeMap<String, (String, i64)> = BTreeMap::new();
    collect_files(&serde_json::to_value(&index)?, &mut files)?;
    for diff in entry.diffs.values() {
        files.insert(diff.name.clone(), (diff.sha256.clone(), diff.size));
    }
    let mut checked = 0usize;
    for (name, (sha256, size)) in &files {
        let path = repo.join(name.trim_start_matches('/'));
        let bytes =
            std::fs::read(&path).with_context(|| format!("missing referenced file {name}"))?;
        if sha256_hex(&bytes) != *sha256 {
            bail!("hash mismatch for {name}");
        }
        if i64::try_from(bytes.len()).unwrap_or(i64::MAX) != *size {
            bail!("size mismatch for {name}");
        }
        checked += 1;
    }
    fdroidserver_repo::verify_jar_contents(&repo.join("entry.jar"), &entry_bytes)
        .context("verifying entry.jar")?;
    if args.output_json {
        println!(
            "{}",
            serde_json::json!({
                "status": "ok",
                "repo": repo.display().to_string(),
                "packages": index.packages.len(),
                "versions": index.packages.values().map(|package| package.versions.len()).sum::<usize>(),
                "files": checked,
                "diffs": entry.diffs.len(),
            })
        );
    } else {
        println!(
            "verify OK: {} packages, {} versions, {} files, {} diffs",
            index.packages.len(),
            index
                .packages
                .values()
                .map(|package| package.versions.len())
                .sum::<usize>(),
            checked,
            entry.diffs.len()
        );
    }
    Ok(())
}

fn verify_reproducible(args: &VerifyArgs) -> Result<()> {
    let mut verified = 0usize;
    let mut not_verified = 0usize;
    let mut apks: Vec<PathBuf> = std::fs::read_dir("unsigned")?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "apk"))
        .collect();
    apks.sort();
    for unsigned in &apks {
        let name = unsigned
            .file_name()
            .context("unsigned APK has no name")?
            .to_string_lossy()
            .into_owned();
        let remote = Path::new("tmp").join(&name);
        if !args.reuse_remote_apk || !remote.is_file() {
            not_verified += 1;
            eprintln!("{name}: remote APK is not cached (use --reuse-remote-apk)");
            continue;
        }
        let result = (|| -> Result<()> {
            apksigner_rs::verify_apk_signature(&remote)
                .map_err(|error| anyhow::anyhow!("verification of signed APK failed: {error}"))?;
            if !same_apk_payload(&remote, unsigned)? {
                bail!("APK contents differ from unsigned APK");
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                verified += 1;
                let signature_copied = Path::new("tmp").join(format!("sigcp_{name}"));
                transplant_apk_signatures(&remote, unsigned, &signature_copied)?;
                apksigner_rs::verify_apk_signature(&signature_copied).map_err(|error| {
                    anyhow::anyhow!(
                        "verification of APK with transplanted signature failed: {error}"
                    )
                })?;
                if args.output_json {
                    write_verify_report(&name, &remote, unsigned)?;
                }
                if args.clean_up_verified {
                    let _ = std::fs::remove_file(&remote);
                    let _ = std::fs::remove_file(&signature_copied);
                    let _ = std::fs::remove_file(unsigned);
                }
                println!("{name}: successfully verified");
            }
            Err(error) => {
                not_verified += 1;
                eprintln!("{name}: NOT verified - {error:#}");
            }
        }
    }
    if not_verified > 0 {
        bail!("{not_verified} APK(s) NOT verified");
    }
    println!("{verified} successfully verified");
    Ok(())
}

fn transplant_apk_signatures(signed: &Path, unsigned: &Path, output: &Path) -> Result<()> {
    let signed_bytes = std::fs::read(signed)?;
    let mut unsigned_bytes = std::fs::read(unsigned)?;
    if !apk_has_v1_signature(&unsigned_bytes) {
        unsigned_bytes = add_v1_signatures(&signed_bytes, &unsigned_bytes)?;
    }
    if let Some(block) = apk_signing_block(&signed_bytes) {
        if apk_signing_block(&unsigned_bytes).is_some() {
            bail!("unsigned APK already contains an APK Signing Block");
        }
        unsigned_bytes = insert_signing_block(&unsigned_bytes, &block)?;
    }
    std::fs::write(output, unsigned_bytes)?;
    Ok(())
}

fn apk_has_v1_signature(bytes: &[u8]) -> bool {
    let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(bytes)) else {
        return false;
    };
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            return false;
        };
        let Ok(name) = entry.name() else {
            return false;
        };
        let upper = name.to_ascii_uppercase();
        if upper.starts_with("META-INF/")
            && (upper.ends_with(".SF")
                || upper.ends_with(".RSA")
                || upper.ends_with(".DSA")
                || upper.ends_with(".EC"))
        {
            return true;
        }
    }
    false
}

fn is_signature_entry(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper == "META-INF/MANIFEST.MF"
        || (upper.starts_with("META-INF/")
            && (upper.ends_with(".SF")
                || upper.ends_with(".RSA")
                || upper.ends_with(".DSA")
                || upper.ends_with(".EC")))
}

struct CentralEntry {
    raw: Vec<u8>,
    name: String,
    offset: usize,
    compressed_size: usize,
    flags: u16,
}

fn central_entries(bytes: &[u8]) -> Result<(Vec<CentralEntry>, usize, usize, usize)> {
    let eocd = find_eocd_bytes(bytes).context("APK has no EOCD")?;
    let cd_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let cd_size = u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().unwrap()) as usize;
    if cd_offset > bytes.len() || cd_offset + cd_size > bytes.len() {
        bail!("invalid central directory");
    }
    let mut entries = Vec::new();
    let mut position = cd_offset;
    while position < cd_offset + cd_size {
        let header = bytes
            .get(position..position + 46)
            .context("truncated central directory")?;
        if &header[..4] != b"PK\x01\x02" {
            bail!("invalid central directory entry");
        }
        let flags = u16::from_le_bytes(header[8..10].try_into().unwrap());
        let compressed_size = u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(header[28..30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(header[30..32].try_into().unwrap()) as usize;
        let comment_len = u16::from_le_bytes(header[32..34].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(header[42..46].try_into().unwrap()) as usize;
        let length = 46 + name_len + extra_len + comment_len;
        let raw = bytes
            .get(position..position + length)
            .context("truncated central directory entry")?
            .to_vec();
        let name = String::from_utf8_lossy(
            bytes
                .get(position + 46..position + 46 + name_len)
                .context("truncated entry name")?,
        )
        .into_owned();
        entries.push(CentralEntry {
            raw,
            name,
            offset,
            compressed_size,
            flags,
        });
        position += length;
    }
    Ok((entries, cd_offset, cd_size, eocd))
}

fn local_entry_len(bytes: &[u8], entry: &CentralEntry) -> Result<usize> {
    let header = bytes
        .get(entry.offset..entry.offset + 30)
        .context("truncated local file header")?;
    if &header[..4] != b"PK\x03\x04" {
        bail!("invalid local file header for {}", entry.name);
    }
    let name_len = u16::from_le_bytes(header[26..28].try_into().unwrap()) as usize;
    let extra_len = u16::from_le_bytes(header[28..30].try_into().unwrap()) as usize;
    Ok(30 + name_len + extra_len + entry.compressed_size)
}

/// Appends the v1 signature entries of `signed` to `unsigned` without
/// recompressing or rewriting any entry, like apksigcopier's ``do_copy``.
fn add_v1_signatures(signed: &[u8], unsigned: &[u8]) -> Result<Vec<u8>> {
    let (signed_entries, signed_cd, _, _) = central_entries(signed)?;
    let (unsigned_entries, unsigned_cd, _, unsigned_eocd) = central_entries(unsigned)?;
    if unsigned_entries
        .iter()
        .any(|entry| is_signature_entry(&entry.name))
    {
        bail!("unsigned APK already contains v1 signature entries");
    }
    let signatures: Vec<&CentralEntry> = signed_entries
        .iter()
        .filter(|entry| is_signature_entry(&entry.name))
        .collect();
    let Some(first) = signatures.first() else {
        return Ok(unsigned.to_vec());
    };
    let start = first.offset;
    let mut expected = start;
    for entry in &signatures {
        if entry.offset != expected {
            bail!("v1 signature entries are not contiguous");
        }
        if entry.flags & 0x08 != 0 {
            bail!("v1 signature entries use data descriptors");
        }
        expected = entry.offset + local_entry_len(signed, entry)?;
    }
    let signed_payload_end = apk_signing_block_start(signed).unwrap_or(signed_cd);
    if expected > signed_payload_end {
        bail!("v1 signature entries overlap the signing block");
    }
    if signed
        .get(expected..signed_payload_end)
        .is_none_or(|padding| padding.iter().any(|byte| *byte != 0))
    {
        bail!("v1 signature entries are not the last entries of the signed APK");
    }
    if signed_entries
        .iter()
        .any(|entry| !is_signature_entry(&entry.name) && entry.offset >= start)
    {
        bail!("signed APK has payload entries after its v1 signature");
    }
    if unsigned_entries.len() + signatures.len() > usize::from(u16::MAX) {
        bail!("too many ZIP entries");
    }
    let mut output = unsigned[..unsigned_cd].to_vec();
    output.extend_from_slice(&signed[start..signed_payload_end]);
    let mut directory = Vec::new();
    for entry in &unsigned_entries {
        directory.extend_from_slice(&entry.raw);
    }
    for entry in &signatures {
        let mut raw = entry.raw.clone();
        let offset = unsigned_cd + (entry.offset - start);
        raw[42..46].copy_from_slice(&u32::try_from(offset)?.to_le_bytes());
        directory.extend_from_slice(&raw);
    }
    let cd_offset = output.len();
    output.extend_from_slice(&directory);
    let mut eocd = unsigned[unsigned_eocd..].to_vec();
    let count = u16::try_from(unsigned_entries.len() + signatures.len())?;
    eocd[8..10].copy_from_slice(&count.to_le_bytes());
    eocd[10..12].copy_from_slice(&count.to_le_bytes());
    eocd[12..16].copy_from_slice(&u32::try_from(directory.len())?.to_le_bytes());
    eocd[16..20].copy_from_slice(&u32::try_from(cd_offset)?.to_le_bytes());
    output.extend_from_slice(&eocd);
    Ok(output)
}

fn apk_signing_block_start(bytes: &[u8]) -> Option<usize> {
    let eocd = find_eocd_bytes(bytes)?;
    let cd_offset = u32::from_le_bytes(bytes.get(eocd + 16..eocd + 20)?.try_into().ok()?) as usize;
    if cd_offset < 32 || bytes.get(cd_offset - 16..cd_offset)? != b"APK Sig Block 42" {
        return None;
    }
    let block_size =
        u64::from_le_bytes(bytes.get(cd_offset - 24..cd_offset - 16)?.try_into().ok()?) as usize;
    if block_size < 24 || block_size > cd_offset - 8 {
        return None;
    }
    Some(cd_offset - block_size - 8)
}

fn apk_signing_block(bytes: &[u8]) -> Option<Vec<u8>> {
    let start = apk_signing_block_start(bytes)?;
    let eocd = find_eocd_bytes(bytes)?;
    let cd_offset = u32::from_le_bytes(bytes.get(eocd + 16..eocd + 20)?.try_into().ok()?) as usize;
    bytes.get(start..cd_offset).map(<[u8]>::to_vec)
}

fn insert_signing_block(bytes: &[u8], block: &[u8]) -> Result<Vec<u8>> {
    let eocd = find_eocd_bytes(bytes).context("APK has no EOCD")?;
    let cd_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    if cd_offset > bytes.len() {
        bail!("invalid central directory offset");
    }
    let mut output = Vec::with_capacity(bytes.len() + block.len());
    output.extend_from_slice(&bytes[..cd_offset]);
    output.extend_from_slice(block);
    output.extend_from_slice(&bytes[cd_offset..]);
    let new_eocd = eocd + block.len();
    let new_cd = u32::try_from(cd_offset + block.len()).context("APK too large")?;
    output[new_eocd + 16..new_eocd + 20].copy_from_slice(&new_cd.to_le_bytes());
    Ok(output)
}

fn find_eocd_bytes(bytes: &[u8]) -> Option<usize> {
    let start = bytes.len().saturating_sub(65_557);
    (start..bytes.len().saturating_sub(3))
        .rev()
        .find(|offset| bytes.get(*offset..*offset + 4) == Some(b"PK\x05\x06"))
}

fn same_apk_payload(signed: &Path, unsigned: &Path) -> Result<bool> {
    fn entries(path: &Path) -> Result<BTreeMap<String, (u32, u64)>> {
        let file =
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let mut archive =
            zip::ZipArchive::new(file).with_context(|| format!("reading {}", path.display()))?;
        let mut map = BTreeMap::new();
        for index in 0..archive.len() {
            let entry = archive.by_index(index)?;
            let name = entry.name()?.into_owned();
            let upper = name.to_ascii_uppercase();
            let signature = upper == "META-INF/MANIFEST.MF"
                || (upper.starts_with("META-INF/")
                    && (upper.ends_with(".SF")
                        || upper.ends_with(".RSA")
                        || upper.ends_with(".DSA")
                        || upper.ends_with(".EC")));
            if signature {
                continue;
            }
            map.insert(name, (entry.crc32(), entry.size()));
        }
        Ok(map)
    }
    Ok(entries(signed)? == entries(unsigned)?)
}

fn write_verify_report(name: &str, remote: &Path, unsigned: &Path) -> Result<()> {
    let info = fdroidserver_apk::manifest::parse_apk(remote)?;
    let timestamp = std::fs::metadata(unsigned)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or_default();
    let entry = |path: &Path| {
        serde_json::json!({
            "file": path.display().to_string(),
            "sha256": sha256_hex(&std::fs::read(path).unwrap_or_default()),
            "timestamp": timestamp,
            "packageName": info.package_name,
            "versionCode": info.version_code,
            "versionName": info.version_name,
        })
    };
    let report = serde_json::json!({
        "url": format!("https://f-droid.org/repo/{name}"),
        "local": entry(unsigned),
        "remote": entry(remote),
        "verified": true,
    });
    let mut reports = serde_json::Map::new();
    reports.insert(timestamp.to_string(), report.clone());
    std::fs::write(
        unsigned.with_file_name(format!("{name}.json")),
        serde_json::to_vec(&serde_json::Value::Object(reports))?,
    )?;
    let appid = name
        .rsplit_once('_')
        .map(|(appid, _)| appid)
        .unwrap_or(name);
    std::fs::write(
        format!("unsigned/{appid}.json"),
        serde_json::to_vec(&serde_json::json!({
            "apkReports": [format!("unsigned/{name}.json")],
            "lastRunVerified": true,
        }))?,
    )?;
    std::fs::write(
        "unsigned/verified.json",
        serde_json::to_vec(&serde_json::json!({"packages": {info.package_name: [report]}}))?,
    )?;
    Ok(())
}

fn collect_files(
    value: &serde_json::Value,
    files: &mut BTreeMap<String, (String, i64)>,
) -> Result<()> {
    match value {
        serde_json::Value::Object(map) => {
            if let (Some(name), Some(sha256), Some(size)) = (
                map.get("name").and_then(serde_json::Value::as_str),
                map.get("sha256").and_then(serde_json::Value::as_str),
                map.get("size").and_then(serde_json::Value::as_i64),
            ) && name.starts_with('/')
                && sha256.len() == 64
            {
                files.insert(name.to_owned(), (sha256.to_owned(), size));
            }
            for child in map.values() {
                collect_files(child, files)?;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_files(item, files)?;
            }
        }
        _ => {}
    }
    Ok(())
}

async fn serve(args: ServerArgs) -> Result<()> {
    let repo = args
        .repo
        .canonicalize()
        .with_context(|| format!("resolving {}", args.repo.display()))?;
    let state = ServerState {
        repo,
        mirror_timeout: Duration::from_secs(args.mirror_timeout),
    };
    let app = axum::Router::new()
        .route("/health", axum::routing::get(health))
        .route("/health/mirrors", axum::routing::get(mirror_health))
        .route("/", axum::routing::get(static_root))
        .route("/{*path}", axum::routing::get(static_file))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(&args.bind)
        .await
        .with_context(|| format!("binding {}", args.bind))?;
    println!("serving {} on http://{}", args.repo.display(), args.bind);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("serving repository")
}

async fn health(
    axum::extract::State(state): axum::extract::State<ServerState>,
) -> axum::response::Response {
    match verify_repository(&state.repo) {
        Ok(()) => {
            let index = std::fs::read(state.repo.join("index-v2.json")).ok();
            let packages = index
                .as_deref()
                .and_then(|bytes| serde_json::from_slice::<fdroidserver_index::IndexV2>(bytes).ok())
                .map(|index| index.packages.len())
                .unwrap_or(0);
            (
                axum::http::StatusCode::OK,
                axum::Json(serde_json::json!({"status": "ok", "packages": packages})),
            )
                .into_response()
        }
        Err(error) => (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"status": "invalid", "error": error.to_string()})),
        )
            .into_response(),
    }
}

async fn mirror_health(
    axum::extract::State(state): axum::extract::State<ServerState>,
) -> axum::response::Response {
    let mirrors = match fdroidserver_mirror::configured_mirrors(&state.repo) {
        Ok(mirrors) => mirrors,
        Err(error) => {
            return (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(serde_json::json!({"status": "invalid", "error": error.to_string()})),
            )
                .into_response();
        }
    };
    if mirrors.is_empty() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"status": "invalid", "error": "no mirrors configured"})),
        )
            .into_response();
    }
    let statuses = fdroidserver_mirror::check_mirrors(&mirrors, state.mirror_timeout).await;
    let healthy = statuses.iter().all(|status| status.healthy);
    let mirrors: Vec<serde_json::Value> = statuses
        .iter()
        .map(|status| {
            serde_json::json!({
                "url": status.url,
                "healthy": status.healthy,
                "httpStatus": status.http_status,
                "packages": status.packages,
                "error": status.error,
                "elapsedMillis": status.elapsed_millis,
            })
        })
        .collect();
    let code = if healthy {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        axum::Json(serde_json::json!({
            "status": if healthy { "ok" } else { "degraded" },
            "mirrors": mirrors,
        })),
    )
        .into_response()
}

async fn static_root(
    axum::extract::State(state): axum::extract::State<ServerState>,
) -> axum::response::Response {
    serve_path(&state.repo, "index.html").await
}

async fn static_file(
    axum::extract::State(state): axum::extract::State<ServerState>,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> axum::response::Response {
    serve_path(&state.repo, &path).await
}

async fn serve_path(repo: &Path, path: &str) -> axum::response::Response {
    use axum::response::IntoResponse;
    let relative = path.trim_start_matches('/');
    let candidate = repo.join(relative);
    let Ok(canonical) = candidate.canonicalize() else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    if !canonical.starts_with(repo) || !canonical.is_file() {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    }
    let Ok(bytes) = tokio::fs::read(&canonical).await else {
        return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let cache = if relative.ends_with(".apk")
        || relative.starts_with("diff/")
        || relative.starts_with("icons/")
    {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    (
        [
            (axum::http::header::CONTENT_TYPE, content_type(&canonical)),
            (axum::http::header::CACHE_CONTROL, cache.to_owned()),
            (
                axum::http::header::X_CONTENT_TYPE_OPTIONS,
                "nosniff".to_owned(),
            ),
        ],
        bytes,
    )
        .into_response()
}

fn content_type(path: &Path) -> String {
    let value = match path.extension().and_then(|extension| extension.to_str()) {
        Some("json") => "application/json",
        Some("apk") => "application/vnd.android.package-archive",
        Some("jar") => "application/java-archive",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("pem") => "application/x-pem-file",
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        _ => "application/octet-stream",
    };
    value.to_owned()
}

async fn deploy(args: DeployArgs) -> Result<()> {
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

fn verify_repository(repo: &Path) -> Result<()> {
    let index = std::fs::read(repo.join("index-v2.json"))
        .context("index-v2.json is missing; run update first")?;
    let v1 = std::fs::read(repo.join("index-v1.json")).context("index-v1.json is missing")?;
    let entry_bytes = std::fs::read(repo.join("entry.json")).context("entry.json is missing")?;
    let jar = repo.join("entry.jar");
    if !jar.is_file() {
        bail!("entry.jar is missing; sign the repository before deploying");
    }
    let _: fdroidserver_index::IndexV1 = serde_json::from_slice(&v1)?;
    let _: fdroidserver_index::IndexV2 = serde_json::from_slice(&index)?;
    let entry: fdroidserver_index::Entry = serde_json::from_slice(&entry_bytes)?;
    let actual = sha256_hex(&std::fs::read(repo.join("index-v2.json"))?);
    if entry.index.sha256 != actual {
        bail!("entry.json does not match index-v2.json");
    }
    fdroidserver_repo::verify_jar_contents(&jar, &entry_bytes)?;
    Ok(())
}

async fn install(args: InstallArgs) -> Result<()> {
    if args.no {
        println!("install skipped (--no)");
        return Ok(());
    }
    if args.package.is_none() && !args.all {
        bail!("pass a package or --all");
    }
    let verifier = NativeApkVerifier::new(Duration::from_secs(60));
    let mut candidates = Vec::new();
    for path in apk_files(&args.repo)? {
        let report = verifier
            .verify(&path)
            .await
            .with_context(|| format!("verifying {}", path.display()))?;
        if let Some(package) = &args.package
            && &report.package_name != package
        {
            continue;
        }
        if let Some(code) = args.version_code
            && report.version_code != code
        {
            continue;
        }
        candidates.push((path, report));
    }
    if candidates.is_empty() {
        bail!("no matching APK found in {}", args.repo.display());
    }
    let selected: Vec<(PathBuf, ApkReport)> =
        if args.all || args.version_code.is_some() {
            candidates
        } else {
            let mut best: BTreeMap<String, (PathBuf, ApkReport)> = BTreeMap::new();
            for (path, report) in candidates {
                let replace = best.get(&report.package_name).is_none_or(
                    |(_, last): &(PathBuf, ApkReport)| report.version_code > last.version_code,
                );
                if replace {
                    best.insert(report.package_name.clone(), (path, report));
                }
            }
            best.into_values().collect()
        };

    let adb = fdroidserver_adb::AdbClient::new(args.adb_server.clone(), args.device.clone());
    for (path, report) in selected {
        adb.install(&path)
            .with_context(|| format!("installing {}", path.display()))?;
        let installed = adb.dumpsys(&report.package_name)?;
        let code = installed
            .split_whitespace()
            .find_map(|token| token.strip_prefix("versionCode="))
            .and_then(|value| value.parse::<i64>().ok());
        if code != Some(report.version_code) {
            bail!(
                "installed versionCode for {} is {:?}, expected {}",
                report.package_name,
                code,
                report.version_code
            );
        }
        println!(
            "installed {} {} ({}) from {}",
            report.package_name,
            report.version_name,
            report.version_code,
            path.display()
        );
    }
    Ok(())
}

fn apk_files(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in
        std::fs::read_dir(directory).with_context(|| format!("reading {}", directory.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "apk") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

async fn build(mut args: BuildArgs) -> Result<()> {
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

enum ApkSigningIdentity {
    Pem {
        key_pem: String,
        cert_pem: String,
        fingerprint: String,
    },
    Hsm {
        signer: apksigner_rs::hsm::HsmSigner,
        fingerprint: String,
    },
}

impl ApkSigningIdentity {
    fn fingerprint(&self) -> &str {
        match self {
            Self::Pem { fingerprint, .. } | Self::Hsm { fingerprint, .. } => fingerprint,
        }
    }

    fn sign(&self, input: &Path, output: &Path, alias: &str, min_sdk: u32) -> Result<()> {
        match self {
            Self::Pem {
                key_pem, cert_pem, ..
            } => apksigner_rs::sign::sign_apk_v1_v2_v3(
                input, output, key_pem, cert_pem, alias, min_sdk,
            )
            .context("signing APK in Rust"),
            Self::Hsm { signer, .. } => apksigner_rs::sign::sign_apk_v2_v3_with_signer(
                input,
                output,
                signer,
                signer.certificate_der(),
                min_sdk,
            )
            .context("signing APK with the HSM"),
        }
    }
}

struct IdentityOptions<'a> {
    alias: &'a str,
    key: Option<&'a Path>,
    cert: Option<&'a Path>,
    keystore: Option<&'a Path>,
    storepass: Option<&'a str>,
    hsm_module: Option<&'a Path>,
    hsm_token: Option<&'a str>,
    hsm_pin: Option<&'a str>,
    hsm_key: Option<&'a str>,
    hsm_cert: Option<&'a Path>,
}

fn load_apk_identity(options: IdentityOptions<'_>) -> Result<ApkSigningIdentity> {
    if options.key.is_some()
        || options.cert.is_some()
        || options.keystore.is_some()
        || options.storepass.is_some()
    {
        let (key_pem, cert_pem) = load_signing_identity(
            options.key,
            options.cert,
            options.keystore,
            options.storepass,
            options.alias,
        )?;
        let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        return Ok(ApkSigningIdentity::Pem {
            key_pem,
            cert_pem,
            fingerprint,
        });
    }
    if let (Some(module), Some(token), Some(pin), Some(key_label), Some(cert)) = (
        options.hsm_module,
        options.hsm_token,
        options.hsm_pin,
        options.hsm_key,
        options.hsm_cert,
    ) {
        let cert_pem =
            std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
        let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let signer = apksigner_rs::hsm::HsmSigner::open(
            module.to_str().unwrap_or_default(),
            token,
            pin,
            key_label,
            &cert_pem,
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        return Ok(ApkSigningIdentity::Hsm {
            signer,
            fingerprint,
        });
    }
    bail!("a PEM/PKCS#12 identity or a complete --hsm-* set is required")
}

fn publish(args: PublishArgs) -> Result<()> {
    let config = read_config();
    std::fs::create_dir_all(&args.repo)?;
    let hsm_configured = args.hsm_module.is_some()
        && args.hsm_token.is_some()
        && args.hsm_pin.is_some()
        && args.hsm_key.is_some()
        && args.hsm_cert.is_some();
    let fixed_identity =
        if args.key.is_some() || args.cert.is_some() || (hsm_configured && args.keystore.is_none())
        {
            Some(load_apk_identity(IdentityOptions {
                alias: &args.key_alias,
                key: args.key.as_deref(),
                cert: args.cert.as_deref(),
                keystore: None,
                storepass: None,
                hsm_module: args.hsm_module.as_deref(),
                hsm_token: args.hsm_token.as_deref(),
                hsm_pin: args.hsm_pin.as_deref(),
                hsm_key: args.hsm_key.as_deref(),
                hsm_cert: args.hsm_cert.as_deref(),
            })?)
        } else {
            None
        };
    let storepass = if fixed_identity.is_none() {
        Some(
            args.storepass
                .clone()
                .or_else(|| std::env::var("FDROIDSERVER_REPO_STOREPASS").ok())
                .context("--storepass or FDROIDSERVER_REPO_STOREPASS is required")?,
        )
    } else {
        None
    };
    let keystore_path = if fixed_identity.is_none() {
        Some(
            args.keystore
                .clone()
                .or_else(|| std::env::var_os("FDROIDSERVER_REPO_KEYSTORE").map(PathBuf::from))
                .context("--keystore or FDROIDSERVER_REPO_KEYSTORE is required")?,
        )
    } else {
        None
    };
    let mut keystore_bytes = if let Some(keystore) = &keystore_path {
        std::fs::read(keystore).with_context(|| format!("reading {}", keystore.display()))?
    } else {
        Vec::new()
    };

    let (filter_app, filter_code) = match &args.appid {
        Some(value) => match value.split_once(':') {
            Some((app, code)) => (
                Some(app.to_owned()),
                Some(code.parse::<i64>().context("parsing APPID:VERCODE")?),
            ),
            None => (Some(value.clone()), None),
        },
        None => (None, None),
    };

    let mut apks = Vec::new();
    if args.unsigned.is_dir() {
        for entry in std::fs::read_dir(&args.unsigned)
            .with_context(|| format!("reading {}", args.unsigned.display()))?
        {
            let path = entry?.path();
            if path.extension().is_some_and(|extension| extension == "apk") {
                apks.push(path);
            }
        }
    } else {
        bail!("{} does not exist", args.unsigned.display());
    }
    apks.sort();
    if apks.is_empty() {
        println!("no APKs in {}", args.unsigned.display());
        return Ok(());
    }

    let mut failures = Vec::new();
    let mut published: BTreeMap<String, String> = BTreeMap::new();
    for path in apks {
        let info = match fdroidserver_apk::manifest::parse_apk(&path) {
            Ok(info) => info,
            Err(error) => {
                eprintln!("{}: invalid APK: {error}", path.display());
                failures.push(path);
                continue;
            }
        };
        if let Some(app) = &filter_app
            && &info.package_name != app
        {
            continue;
        }
        if let Some(code) = filter_code
            && info.version_code != code
        {
            continue;
        }
        let metadata_path = args.metadata.join(format!("{}.yml", info.package_name));
        if !metadata_path.is_file() {
            eprintln!(
                "{}: unexpected package {}: {} is missing",
                path.display(),
                info.package_name,
                metadata_path.display()
            );
            failures.push(path);
            continue;
        }
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if args.repo.join(&file_name).exists() {
            eprintln!(
                "{}: {file_name} already exists in {}",
                path.display(),
                args.repo.display()
            );
            failures.push(path);
            continue;
        }
        let alias = publish_key_alias(&info.package_name, &config);
        let loaded_identity;
        let identity = if let Some(identity) = &fixed_identity {
            identity
        } else {
            let storepass = storepass.as_deref().unwrap_or_default();
            let mut loaded =
                apksigner_rs::pkcs12::load_pkcs12_entry(&keystore_bytes, storepass, &alias)
                    .or_else(|error| {
                        if alias != args.key_alias {
                            apksigner_rs::pkcs12::load_pkcs12_entry(
                                &keystore_bytes,
                                storepass,
                                &args.key_alias,
                            )
                        } else {
                            Err(error)
                        }
                    });
            if loaded.is_err() {
                let keydname = config
                    .keydname
                    .clone()
                    .unwrap_or_else(|| "CN=F-Droid".to_owned());
                let generated = apksigner_rs::pkcs12::generate_rsa_entry(&alias, &keydname, 2048)?;
                let mut entries =
                    apksigner_rs::pkcs12::load_pkcs12_entries(&keystore_bytes, storepass)?;
                entries.push(generated);
                keystore_bytes = apksigner_rs::pkcs12::create_pkcs12(&entries, storepass)?;
                if let Some(keystore) = &keystore_path {
                    std::fs::write(keystore, &keystore_bytes)
                        .with_context(|| format!("writing {}", keystore.display()))?;
                }
                loaded =
                    apksigner_rs::pkcs12::load_pkcs12_entry(&keystore_bytes, storepass, &alias);
            }
            match loaded {
                Ok(identity) => {
                    loaded_identity = ApkSigningIdentity::Pem {
                        key_pem: identity.key_pem(),
                        cert_pem: identity.cert_pem(),
                        fingerprint: apksigner_rs::pkcs12::sha256_hex(&identity.cert_der),
                    };
                    &loaded_identity
                }
                Err(error) => {
                    eprintln!(
                        "{}: key alias {alias} is not available ({error}); key generation is not implemented",
                        path.display()
                    );
                    failures.push(path);
                    continue;
                }
            }
        };
        match publish_one(&args, &path, &info, identity, &alias) {
            Ok(target) => {
                println!(
                    "published {} {} ({}) -> {}",
                    info.package_name,
                    info.version_name,
                    info.version_code,
                    target.display()
                );
                published.insert(info.package_name.clone(), identity.fingerprint().to_owned());
            }
            Err(error) => {
                eprintln!("{}: {error:#}", path.display());
                failures.push(path);
            }
        }
    }

    if !published.is_empty() {
        let repo_alias = config
            .repo_key_alias
            .clone()
            .unwrap_or_else(|| args.key_alias.clone());
        if let Some(identity) = &fixed_identity {
            if let ApkSigningIdentity::Pem {
                key_pem, cert_pem, ..
            } = identity
            {
                write_signer_index(&args.repo, &published, key_pem, cert_pem, &repo_alias)?;
            } else {
                write_signer_index_json(&args.repo, &published)?;
            }
        } else {
            let storepass = storepass.as_deref().unwrap_or_default();
            let repo_identity =
                apksigner_rs::pkcs12::load_pkcs12_entry(&keystore_bytes, storepass, &repo_alias)
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            write_signer_index(
                &args.repo,
                &published,
                &repo_identity.key_pem(),
                &repo_identity.cert_pem(),
                &repo_alias,
            )?;
        }
    }
    if !failures.is_empty() {
        eprintln!("{} APK(s) failed to publish", failures.len());
        if args.error_on_failed {
            bail!("{} APK(s) failed to publish", failures.len());
        }
    }
    Ok(())
}

fn publish_key_alias(appid: &str, config: &Config) -> String {
    fn digest(value: &str) -> String {
        use md5::{Digest, Md5};
        let hex = format!("{:x}", Md5::digest(value.as_bytes()));
        hex[..8].to_owned()
    }
    match config.keyaliases.get(appid) {
        Some(alias) if alias.starts_with('@') => digest(&alias[1..]),
        Some(alias) => alias.clone(),
        None => digest(appid),
    }
}

fn signer_index_json(published: &BTreeMap<String, String>) -> String {
    format!(
        "{{{}}}",
        published
            .iter()
            .map(|(appid, fingerprint)| format!(
                "{}: {{\"signer\": {}}}",
                serde_json::to_string(appid).unwrap_or_else(|_| format!("\"{appid}\"")),
                serde_json::to_string(fingerprint).unwrap_or_else(|_| format!("\"{fingerprint}\""))
            ))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn write_signer_index_json(repo: &Path, published: &BTreeMap<String, String>) -> Result<()> {
    std::fs::write(repo.join("signer-index.json"), signer_index_json(published))?;
    Ok(())
}

fn write_signer_index(
    repo: &Path,
    published: &BTreeMap<String, String>,
    key_pem: &str,
    cert_pem: &str,
    alias: &str,
) -> Result<()> {
    use std::io::Write as _;
    let json = signer_index_json(published);
    std::fs::write(repo.join("signer-index.json"), &json)?;
    let jar_path = repo.join("signer-index.jar");
    let file = std::fs::File::create(&jar_path)
        .with_context(|| format!("creating {}", jar_path.display()))?;
    let mut jar = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    jar.start_file("signer-index.json", options)?;
    jar.write_all(json.as_bytes())?;
    jar.finish()?;
    apksigner_rs::jar::sign_jar_v1_jarsigner(
        "signer-index.json",
        json.as_bytes(),
        key_pem,
        cert_pem,
        alias,
        &jar_path,
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    Ok(())
}

fn publish_one(
    args: &PublishArgs,
    path: &Path,
    info: &fdroidserver_apk::manifest::ManifestInfo,
    identity: &ApkSigningIdentity,
    alias: &str,
) -> Result<PathBuf> {
    let metadata_path = args.metadata.join(format!("{}.yml", info.package_name));
    if !metadata_path.is_file() {
        bail!(
            "unexpected package {}: {} is missing",
            info.package_name,
            metadata_path.display()
        );
    }
    let name = path
        .file_name()
        .context("unsigned APK has no file name")?
        .to_string_lossy()
        .into_owned();
    let expected = format!("{}_{}.apk", info.package_name, info.version_code);
    if name != expected {
        bail!("invalid name for published file: {name} (expected {expected})");
    }
    let target = args.repo.join(&name);
    if target.exists() {
        bail!("{} already exists in {}", name, args.repo.display());
    }
    let temporary = args.repo.join(format!(".{name}.tmp"));
    identity
        .sign(path, &temporary, alias, args.min_sdk)
        .with_context(|| format!("signing {}", path.display()))?;
    let verified = apksigner_rs::verify_apk_signature(&temporary);
    let verified = match verified {
        Ok(signature) => signature,
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            bail!("signed APK failed verification: {error}");
        }
    };
    if verified.signer_sha256 != identity.fingerprint() {
        let _ = std::fs::remove_file(&temporary);
        bail!(
            "signed APK signer {} does not match key {}",
            verified.signer_sha256,
            identity.fingerprint()
        );
    }
    std::fs::rename(&temporary, &target)
        .with_context(|| format!("moving signed APK to {}", target.display()))?;
    if let ApkSigningIdentity::Pem {
        key_pem, cert_pem, ..
    } = identity
    {
        let idsig = PathBuf::from(format!("{}.idsig", target.display()));
        apksigner_rs::v4::sign_apk_v4(&target, &idsig, key_pem, cert_pem)
            .with_context(|| format!("writing {}", idsig.display()))?;
    }
    let stem = name.trim_end_matches(".apk");
    let tarball = args.unsigned.join(format!("{stem}_src.tar.gz"));
    if tarball.is_file() {
        std::fs::copy(&tarball, args.repo.join(format!("{stem}_src.tar.gz")))?;
    }
    Ok(target)
}

fn load_signing_identity(
    key: Option<&Path>,
    cert: Option<&Path>,
    keystore: Option<&Path>,
    storepass: Option<&str>,
    alias: &str,
) -> Result<(String, String)> {
    if let (Some(key), Some(cert)) = (key, cert) {
        let key_pem =
            std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?;
        let cert_pem =
            std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
        return Ok((key_pem, cert_pem));
    }
    let keystore = keystore.context("--keystore or --key/--cert is required")?;
    let storepass = storepass.context("--storepass is required")?;
    let identity = apksigner_rs::pkcs12::load_pkcs12_entry(
        &std::fs::read(keystore).with_context(|| format!("reading {}", keystore.display()))?,
        storepass,
        alias,
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    Ok((identity.key_pem(), identity.cert_pem()))
}

#[derive(Debug, Serialize)]
struct MetadataSummary {
    name: String,
    summary: String,
    description: String,
    license: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    categories: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo: Option<String>,
    builds: Vec<i64>,
}

fn readmeta(args: ReadMetaArgs) -> Result<()> {
    if !args.metadata.is_dir() {
        bail!(
            "metadata directory {} does not exist",
            args.metadata.display()
        );
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&args.metadata)? {
        let path = entry?.path();
        if matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("yml" | "yaml")
        ) {
            files.push(path);
        }
    }
    files.sort();
    let mut summaries = BTreeMap::new();
    for path in files {
        let appid = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default()
            .to_owned();
        let summary = read_metadata_summary(&path)?;
        summaries.insert(appid, summary);
    }
    // fdroidserver's readmeta is silent unless it finds metadata problems.
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summaries)?);
    }
    Ok(())
}

fn read_metadata_summary(path: &Path) -> Result<MetadataSummary> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let value: serde_yaml::Value =
        serde_yaml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let string = |field: &str| -> String {
        value
            .get(field)
            .and_then(serde_yaml::Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .unwrap_or_default()
            .to_owned()
    };
    let categories = value
        .get("Categories")
        .and_then(serde_yaml::Value::as_sequence)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_yaml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let builds = value
        .get("Builds")
        .and_then(serde_yaml::Value::as_sequence)
        .map(|items| {
            items
                .iter()
                .filter_map(|build| build.get("versionCode").and_then(serde_yaml::Value::as_i64))
                .collect()
        })
        .unwrap_or_default();
    Ok(MetadataSummary {
        name: string("Name"),
        summary: string("Summary"),
        description: string("Description"),
        license: string("License"),
        categories,
        source_code: value
            .get("SourceCode")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned),
        repo: value
            .get("Repo")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned),
        builds,
    })
}

#[derive(Debug, Serialize)]
struct ApkSignature {
    package: String,
    #[serde(rename = "versionCode")]
    version_code: i64,
    #[serde(rename = "versionName")]
    version_name: String,
    #[serde(rename = "signerSha256")]
    signer_sha256: String,
    schemes: Vec<String>,
    #[serde(rename = "multipleSigners")]
    multiple_signers: bool,
    #[serde(skip)]
    signer_certificate: Vec<u8>,
}

fn signatures(args: SignaturesArgs) -> Result<()> {
    let mut apks = args.apks.clone();
    if apks.is_empty() {
        apks = apk_files(&args.repo)?;
    }
    if apks.is_empty() {
        bail!("no APK supplied and none found in {}", args.repo.display());
    }
    if let Some(directory) = &args.write {
        std::fs::create_dir_all(directory)?;
    }
    if let Some(directory) = &args.certificates {
        std::fs::create_dir_all(directory)?;
    }
    let mut signatures = Vec::new();
    let mut failures = Vec::new();
    for path in apks {
        let result = (|| -> Result<ApkSignature> {
            let info = fdroidserver_apk::manifest::parse_apk(&path)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            let signature = apksigner_rs::verify_apk_signature(&path)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            Ok(ApkSignature {
                package: info.package_name,
                version_code: info.version_code,
                version_name: info.version_name,
                signer_sha256: signature.signer_sha256,
                schemes: signature.schemes,
                multiple_signers: signature.has_multiple_signers,
                signer_certificate: signature.signer_certificate,
            })
        })();
        match result {
            Ok(signature) => {
                if let Some(directory) = &args.write {
                    std::fs::write(
                        directory.join(format!(
                            "{}_{}.json",
                            signature.package, signature.version_code
                        )),
                        serde_json::to_vec_pretty(&signature)?,
                    )?;
                }
                if let Some(directory) = &args.certificates {
                    let certificate_dir =
                        directory.join(format!("{}_{}", signature.package, signature.version_code));
                    std::fs::create_dir_all(&certificate_dir)?;
                    let certificate = certificate_dir.join("signer-certificate.der");
                    std::fs::write(&certificate, &signature.signer_certificate)?;
                    if !args.json {
                        println!("certificate: {}", certificate.display());
                    }
                }
                if !args.json {
                    println!(
                        "{} {} ({}) sha256={} schemes={}{}",
                        signature.package,
                        signature.version_name,
                        signature.version_code,
                        signature.signer_sha256,
                        if signature.schemes.is_empty() {
                            "none".to_owned()
                        } else {
                            signature.schemes.join(",")
                        },
                        if signature.multiple_signers {
                            " multiple-signers"
                        } else {
                            ""
                        }
                    );
                }
                signatures.push(signature);
            }
            Err(error) => {
                eprintln!("{}: {error:#}", path.display());
                failures.push(path);
            }
        }
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&signatures)?);
    }
    if !failures.is_empty() {
        bail!("{} APK(s) without a verifiable signature", failures.len());
    }
    Ok(())
}

const APP_FIELD_ORDER: &[&str] = &[
    "Disabled",
    "AntiFeatures",
    "Categories",
    "License",
    "AuthorName",
    "AuthorEmail",
    "AuthorWebSite",
    "WebSite",
    "SourceCode",
    "IssueTracker",
    "Translation",
    "Changelog",
    "Donate",
    "Liberapay",
    "OpenCollective",
    "Bitcoin",
    "Litecoin",
    "Name",
    "AutoName",
    "Summary",
    "Description",
    "RequiresRoot",
    "RepoType",
    "Repo",
    "Binaries",
    "Builds",
    "AllowedAPKSigningKeys",
    "MaintainerNotes",
    "ArchivePolicy",
    "AutoUpdateMode",
    "UpdateCheckMode",
    "UpdateCheckIgnore",
    "VercodeOperation",
    "UpdateCheckName",
    "UpdateCheckData",
    "CurrentVersion",
    "CurrentVersionCode",
    "NoSourceSince",
];

const BUILD_FIELD_ORDER: &[&str] = &[
    "versionName",
    "versionCode",
    "disable",
    "commit",
    "timeout",
    "subdir",
    "submodules",
    "sudo",
    "init",
    "patch",
    "gradle",
    "maven",
    "output",
    "binary",
    "srclibs",
    "oldsdkloc",
    "encoding",
    "forceversion",
    "forcevercode",
    "rm",
    "extlibs",
    "prebuild",
    "androidupdate",
    "target",
    "scanignore",
    "scandelete",
    "build",
    "buildjni",
    "ndk",
    "preassemble",
    "gradleprops",
    "antcommands",
    "postbuild",
    "novcheck",
    "antifeatures",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldContext {
    App,
    Build,
    Other,
}

fn rewritemeta(args: RewritemetaArgs) -> Result<()> {
    if args.stdin {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)?;
        let canonical = canonical_metadata(&text).context("refusing to rewrite stdin")?;
        print!("{canonical}");
        return Ok(());
    }
    if !args.metadata.is_dir() {
        bail!(
            "metadata directory {} does not exist",
            args.metadata.display()
        );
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
    let mut errors = Vec::new();
    let mut changed = 0usize;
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
        let original = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                continue;
            }
        };
        let canonical = match canonical_metadata(&original) {
            Ok(canonical) => canonical,
            Err(error) => {
                errors.push(format!("{}: {error:#}", path.display()));
                continue;
            }
        };
        if canonical == original {
            continue;
        }
        changed += 1;
        if args.list {
            println!("{}", path.display());
            continue;
        }
        if let Err(error) = write_metadata_atomically(&path, &canonical) {
            errors.push(format!("{}: {error:#}", path.display()));
        }
    }
    for appid in &wanted {
        if !found.contains(*appid) {
            errors.push(format!("{appid}: metadata file not found"));
        }
    }
    if !errors.is_empty() {
        for error in &errors {
            eprintln!("{error}");
        }
        bail!("rewritemeta failed: {} error(s)", errors.len());
    }
    if args.list {
        println!("{changed} file(s) would be rewritten");
    } else {
        println!("rewrote {changed} file(s)");
    }
    Ok(())
}

fn canonical_metadata(text: &str) -> Result<String> {
    let mut value: serde_yaml::Value = serde_yaml::from_str(text).context("invalid YAML")?;
    if let Some(mapping) = value.as_mapping_mut() {
        for (key, default) in [("AutoUpdateMode", "None"), ("UpdateCheckMode", "None")] {
            mapping
                .entry(serde_yaml::Value::String(key.to_owned()))
                .or_insert_with(|| serde_yaml::Value::String(default.to_owned()));
        }
    }
    if !matches!(value, serde_yaml::Value::Mapping(_)) {
        bail!("metadata must be a YAML mapping");
    }
    let canonical = reorder_value(&value, FieldContext::App)?;
    let mut output = serde_yaml::to_string(&canonical).context("serializing YAML")?;
    if !output.ends_with('\n') {
        output.push('\n');
    }
    let reparsed: serde_yaml::Value =
        serde_yaml::from_str(&output).context("re-parsing canonical YAML")?;
    if reparsed != value {
        bail!("canonical form would lose data; refusing to rewrite");
    }
    Ok(output)
}

fn reorder_value(value: &serde_yaml::Value, context: FieldContext) -> Result<serde_yaml::Value> {
    match value {
        serde_yaml::Value::Mapping(mapping) => reorder_mapping(mapping, context),
        serde_yaml::Value::Sequence(items) => Ok(serde_yaml::Value::Sequence(
            items
                .iter()
                .map(|item| reorder_value(item, FieldContext::Other))
                .collect::<Result<Vec<_>>>()?,
        )),
        serde_yaml::Value::Tagged(_) => {
            bail!("YAML tags are not supported; refusing to rewrite")
        }
        other => Ok(other.clone()),
    }
}

fn reorder_mapping(
    mapping: &serde_yaml::Mapping,
    context: FieldContext,
) -> Result<serde_yaml::Value> {
    let order: &[&str] = match context {
        FieldContext::App => APP_FIELD_ORDER,
        FieldContext::Build => BUILD_FIELD_ORDER,
        FieldContext::Other => &[],
    };
    let mut entries: BTreeMap<String, serde_yaml::Value> = BTreeMap::new();
    for (key, value) in mapping {
        let key = key
            .as_str()
            .with_context(|| format!("non-string key {key:?}; refusing to rewrite metadata"))?;
        let value = if key == "Builds" && context == FieldContext::App {
            reorder_builds(value)?
        } else {
            reorder_value(value, FieldContext::Other)?
        };
        entries.insert(key.to_owned(), value);
    }
    let mut output = serde_yaml::Mapping::new();
    for field in order {
        if let Some(value) = entries.remove(*field) {
            output.insert(serde_yaml::Value::String((*field).to_owned()), value);
        }
    }
    for (key, value) in entries {
        output.insert(serde_yaml::Value::String(key), value);
    }
    Ok(serde_yaml::Value::Mapping(output))
}

fn reorder_builds(value: &serde_yaml::Value) -> Result<serde_yaml::Value> {
    let items = value
        .as_sequence()
        .context("Builds must be a YAML sequence; refusing to rewrite")?;
    let mut builds = Vec::with_capacity(items.len());
    for item in items {
        let mapping = item
            .as_mapping()
            .context("every Builds entry must be a YAML mapping; refusing to rewrite")?;
        builds.push(reorder_mapping(mapping, FieldContext::Build)?);
    }
    Ok(serde_yaml::Value::Sequence(builds))
}

fn write_metadata_atomically(path: &Path, contents: &str) -> Result<()> {
    let file_name = path
        .file_name()
        .context("metadata path has no file name")?
        .to_string_lossy();
    let temporary = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
    std::fs::write(&temporary, contents)
        .with_context(|| format!("writing {}", temporary.display()))?;
    if let Ok(metadata) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&temporary, metadata.permissions());
    }
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error).with_context(|| format!("replacing {}", path.display()));
    }
    Ok(())
}

fn init(args: InitArgs) -> Result<()> {
    if let Some(keystore) = &args.keystore {
        eprintln!(
            "warning: --keystore {} is accepted for compatibility; init writes a PEM key pair",
            keystore.display()
        );
    }
    if Path::new("config.yml").exists() && !args.force {
        bail!("config.yml already exists; refusing to overwrite (use --force)");
    }
    if (args.key.exists() || args.cert.exists()) && !args.force {
        bail!(
            "{} or {} already exists; refusing to overwrite (use --force)",
            args.key.display(),
            args.cert.display()
        );
    }
    std::fs::create_dir_all("repo").context("creating repo/")?;
    std::fs::create_dir_all("metadata").context("creating metadata/")?;

    let distinguished_name = args
        .distinguished_name
        .clone()
        .unwrap_or_else(default_distinguished_name);
    let mut params = rcgen::CertificateParams::default();
    for (kind, value) in parse_distinguished_name(&distinguished_name)? {
        params.distinguished_name.push(kind, value);
    }
    params.is_ca = rcgen::IsCa::NoCa;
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
    let cert_pem = certificate.pem();

    write_private_file(&args.key, key_pem.as_bytes())?;
    std::fs::write(&args.cert, cert_pem.as_bytes())
        .with_context(|| format!("writing {}", args.cert.display()))?;

    let key_path = std::path::absolute(&args.key).unwrap_or_else(|_| args.key.clone());
    let cert_path = std::path::absolute(&args.cert).unwrap_or_else(|_| args.cert.clone());
    let config = format!(
        "# F-Droid repository configuration created by fdroidserver init\n\
         repo_url: {}\n\
         repo_name: {}\n\
         repo_description: {}\n\
         \n\
         # Signing identity generated by init. Export these before signing:\n\
         #   FDROIDSERVER_REPO_KEY={}\n\
         #   FDROIDSERVER_REPO_CERT={}\n",
        yaml_string(&args.repo_url),
        yaml_string(&args.repo_name),
        yaml_string(&args.repo_description),
        yaml_string(&key_path.display().to_string()),
        yaml_string(&cert_path.display().to_string()),
    );
    write_private_file(Path::new("config.yml"), config.as_bytes())?;
    if !Path::new(".gitignore").exists() {
        std::fs::write(
            ".gitignore",
            "/build/\n/repo/\n/tmp/\n/unsigned/\n*.pem\n*.p12\n*.key\n",
        )
        .context("writing .gitignore")?;
    }

    let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let cwd = std::env::current_dir()?;
    println!("initialized repository in {}", cwd.display());
    println!("  config.yml");
    println!("  repo/");
    println!("  metadata/");
    println!("  {} (private key, keep secret)", args.key.display());
    println!("  {} (certificate)", args.cert.display());
    println!("  distinguished name: {distinguished_name}");
    println!("  signer sha256: {fingerprint}");
    println!();
    println!("Next steps:");
    println!("  cp app.apk repo/");
    println!("  fdroidserver update --repo repo --metadata metadata");
    println!(
        "  FDROIDSERVER_REPO_KEY={} FDROIDSERVER_REPO_CERT={} fdroidserver signindex --repo repo",
        key_path.display(),
        cert_path.display()
    );
    Ok(())
}

fn default_distinguished_name() -> String {
    let hostname = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "fdroid".to_owned());
    format!("CN={hostname}, OU=F-Droid")
}

fn parse_distinguished_name(input: &str) -> Result<Vec<(rcgen::DnType, String)>> {
    let mut entries = Vec::new();
    for part in input.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (key, value) = part
            .split_once('=')
            .with_context(|| format!("invalid distinguished name component {part:?}"))?;
        let kind = match key.trim().to_ascii_uppercase().as_str() {
            "CN" => rcgen::DnType::CommonName,
            "OU" => rcgen::DnType::OrganizationalUnitName,
            "O" => rcgen::DnType::OrganizationName,
            "L" => rcgen::DnType::LocalityName,
            "ST" => rcgen::DnType::StateOrProvinceName,
            "C" => rcgen::DnType::CountryName,
            other => bail!("unsupported distinguished name field {other}"),
        };
        entries.push((kind, value.trim().to_owned()));
    }
    if entries.is_empty() {
        bail!("distinguished name is empty");
    }
    Ok(entries)
}

fn yaml_string(value: &str) -> String {
    serde_yaml::to_string(value)
        .unwrap_or_else(|_| format!("{value:?}"))
        .trim_end()
        .to_owned()
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    std::io::Write::write_all(&mut file, contents)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

async fn mirror(args: MirrorArgs) -> Result<()> {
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

impl MirrorStats {
    fn add(&mut self, other: Self) {
        self.verified += other.verified;
        self.skipped += other.skipped;
        self.optional += other.optional;
    }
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

fn hex_digest(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

const NO_GPG_SIGNED_FILES: &[&str] = &[
    "entry.jar",
    "index-v1.jar",
    "index.css",
    "index.html",
    "index.jar",
    "index.png",
    "index.xml",
    "signer-index.jar",
];

fn gpgsign(args: GpgsignArgs) -> Result<()> {
    if !args.repo.is_dir() {
        bail!(
            "repository directory {} does not exist",
            args.repo.display()
        );
    }
    let config = read_config();
    let gpghome = args.gpghome.or(config.gpghome);
    let gpgkey = args.gpgkey.or(config.gpgkey);
    let mut signed = 0usize;
    let mut skipped = 0usize;
    let mut failures = 0usize;
    let mut files: Vec<String> = std::fs::read_dir(&args.repo)?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !name.starts_with('.') && name.contains('.'))
        .filter(|name| {
            !(name.ends_with(".asc")
                || name.ends_with(".sig")
                || name.ends_with(".idsig")
                || name.ends_with(".log.gz"))
        })
        .filter(|name| !NO_GPG_SIGNED_FILES.contains(&name.as_str()))
        .filter(|name| name != "index_unsigned.jar")
        .collect();
    files.sort();
    for name in &files {
        let file = args.repo.join(name);
        let signature = args.repo.join(format!("{name}.asc"));
        if signature.exists() && !args.force {
            skipped += 1;
            continue;
        }
        let temporary = args.repo.join(format!(".{name}.asc.part"));
        let _ = std::fs::remove_file(&temporary);
        let mut command = std::process::Command::new(&args.gpg);
        command
            .args(["--batch", "--yes", "--armor", "--detach-sign", "--output"])
            .arg(&temporary);
        if let Some(home) = &gpghome {
            command.arg("--homedir").arg(home);
        }
        if let Some(key) = &gpgkey {
            command.arg("--local-user").arg(key);
        }
        command.arg(&file);
        let status = command
            .status()
            .with_context(|| format!("running {}", args.gpg.display()));
        match status {
            Ok(status) if status.success() && temporary.is_file() => {
                std::fs::rename(&temporary, &signature)
                    .with_context(|| format!("moving {} into place", signature.display()))?;
                println!("signed {name} -> {}", signature.display());
                signed += 1;
            }
            Ok(status) => {
                let _ = std::fs::remove_file(&temporary);
                eprintln!("{name}: gpg failed with {status}");
                failures += 1;
            }
            Err(error) => {
                let _ = std::fs::remove_file(&temporary);
                eprintln!("{name}: {error:#}");
                failures += 1;
            }
        }
    }
    if failures > 0 {
        bail!("gpgsign failed for {failures} file(s)");
    }
    println!("gpgsign: signed {signed}, skipped {skipped} existing signature(s)");
    Ok(())
}

fn read_config() -> Config {
    match std::fs::read_to_string("config.yml") {
        Ok(contents) => serde_yaml::from_str(&contents).unwrap_or_default(),
        Err(_) => Config::default(),
    }
}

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

async fn checkupdates(args: CheckupdatesArgs) -> Result<()> {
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

fn import_source(args: ImportArgs) -> Result<()> {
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

fn capture_xml_attribute(tag: &str, pattern: &str) -> Option<String> {
    Regex::new(pattern)
        .ok()?
        .captures(tag)
        .and_then(|captures| captures.get(1))
        .map(|value| value.as_str().to_owned())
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

fn git_output(directory: &Path, args: &[&str]) -> Option<String> {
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

#[derive(Debug, Serialize)]
struct ScanFinding {
    #[serde(rename = "antiFeature")]
    anti_feature: String,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    signature: String,
}

const SCAN_SIGNATURES: &[(&str, &str)] = &[
    ("com.google.android.gms.ads", "Ads"),
    ("com.google.android.gms.analytics", "Tracking"),
    ("com.google.android.gms.tagmanager", "Tracking"),
    ("com.google.firebase", "Tracking"),
    ("com.crashlytics", "Tracking"),
    ("com.facebook.ads", "Ads"),
    ("com.facebook.appevents", "Tracking"),
    ("com.mopub", "Ads"),
    ("com.unity3d.ads", "Ads"),
    ("com.applovin", "Ads"),
    ("com.chartboost", "Ads"),
    ("com.ironsource", "Ads"),
    ("com.vungle", "Ads"),
    ("com.adcolony", "Ads"),
    ("com.startapp", "Ads"),
    ("com.amazon.device.ads", "Ads"),
    ("com.smaato", "Ads"),
    ("com.google.ads", "Ads"),
    ("com.inmobi", "Ads"),
    ("com.revmob", "Ads"),
    ("com.tapjoy", "Ads"),
    ("com.supersonicads", "Ads"),
    ("com.yandex.mobile.ads", "Ads"),
    ("com.burstly", "Ads"),
    ("com.mixpanel.android", "Tracking"),
    ("com.amplitude.api", "Tracking"),
    ("com.segment.analytics", "Tracking"),
    ("com.flurry.android", "Tracking"),
    ("com.appsflyer", "Tracking"),
    ("com.adjust.sdk", "Tracking"),
    ("com.braze", "Tracking"),
    ("io.sentry", "Tracking"),
    ("com.bugsnag.android", "Tracking"),
    ("com.newrelic.agent", "Tracking"),
    ("com.google.android.gms.measurement", "Tracking"),
    ("com.google.firebase.crashlytics", "Tracking"),
    ("com.localytics", "Tracking"),
    ("com.countly", "Tracking"),
    ("com.uxcam", "Tracking"),
    ("com.datadog.android", "Tracking"),
    ("com.microsoft.appcenter", "Tracking"),
    ("com.onesignal", "Tracking"),
    ("com.clevertap", "Tracking"),
    ("com.kumulos", "Tracking"),
    ("com.amazon.device.iap", "NonFreeComp"),
    ("com.unity3d.player", "NonFreeComp"),
    ("com.google.android.vending.licensing", "NonFreeComp"),
    ("com.helpshift", "NonFreeComp"),
    ("com.urbanairship", "NonFreeComp"),
    ("com.google.android.play", "NonFreeNet"),
    ("com.google.android.gms.gcm", "NonFreeNet"),
    ("com.amazonaws", "NonFreeNet"),
];

const SCAN_TEXT_EXTENSIONS: &[&str] = &[
    "java",
    "kt",
    "kts",
    "gradle",
    "groovy",
    "xml",
    "properties",
    "smali",
    "json",
    "toml",
    "pro",
    "txt",
    "md",
];

fn scanner(args: ScannerArgs) -> Result<()> {
    if args.source.is_none() && args.apks.is_empty() {
        bail!("pass a source tree or at least one --apk");
    }
    let excludes: Vec<String> = args
        .excludes
        .iter()
        .map(|exclude| exclude.trim_matches('/').to_owned())
        .filter(|exclude| !exclude.is_empty())
        .collect();
    let mut findings = Vec::new();
    let mut labels = Vec::new();
    if let Some(source) = &args.source {
        let source = source
            .canonicalize()
            .with_context(|| format!("resolving {}", source.display()))?;
        labels.push(source.display().to_string());
        if source.is_dir() {
            scan_directory(
                &source,
                &source,
                &excludes,
                !args.no_binaries,
                &mut findings,
                0,
            )?;
        } else if source.extension().and_then(|value| value.to_str()) == Some("apk") {
            scan_apk(&source, &mut findings)?;
        } else {
            bail!("{} is neither a directory nor an APK", source.display());
        }
    }
    for apk in &args.apks {
        let apk = apk
            .canonicalize()
            .with_context(|| format!("resolving {}", apk.display()))?;
        labels.push(apk.display().to_string());
        scan_apk(&apk, &mut findings)?;
    }
    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.line.cmp(&right.line))
            .then(left.anti_feature.cmp(&right.anti_feature))
            .then(left.signature.cmp(&right.signature))
    });

    if args.json {
        println!("{}", serde_json::to_string_pretty(&findings)?);
    } else {
        for finding in &findings {
            match finding.line {
                Some(line) => println!(
                    "{}:{}: {}: {}",
                    finding.path, line, finding.anti_feature, finding.signature
                ),
                None => println!(
                    "{}: {}: {}",
                    finding.path, finding.anti_feature, finding.signature
                ),
            }
        }
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for finding in &findings {
            *counts.entry(finding.anti_feature.as_str()).or_default() += 1;
        }
        let summary = counts
            .iter()
            .map(|(feature, count)| format!("{count} {feature}"))
            .collect::<Vec<_>>()
            .join(", ");
        let label = labels.join(", ");
        if findings.is_empty() {
            println!("scanner: 0 finding(s) in {label}");
        } else {
            println!(
                "scanner: {} finding(s) in {label} ({summary})",
                findings.len()
            );
        }
    }
    if args.exit_code && !findings.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

const APK_SIGNING_BLOCK_IDS: &[(u32, &str)] = &[
    (0x2146_444E, "Google Play Signature aka \"Frosting\""),
    (0x7177_7777, "Meituan payload"),
    (0x504B_4453, "Dependency metadata"),
];

fn scan_signing_blocks(path: &Path, findings: &mut Vec<ScanFinding>) -> Result<()> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let search_start = bytes.len().saturating_sub(65_557);
    let Some(eocd) = (search_start..bytes.len().saturating_sub(3))
        .rev()
        .find(|offset| bytes.get(*offset..*offset + 4) == Some(b"PK\x05\x06"))
    else {
        return Ok(());
    };
    let read_u32 = |offset: usize| -> Option<usize> {
        bytes
            .get(offset..offset + 4)
            .map(|raw| u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize)
    };
    let Some(cd_offset) = read_u32(eocd + 16) else {
        return Ok(());
    };
    if cd_offset < 32 || bytes.get(cd_offset - 16..cd_offset) != Some(b"APK Sig Block 42") {
        return Ok(());
    }
    let Some(block_size) = bytes.get(cd_offset - 24..cd_offset - 16).map(|raw| {
        u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]) as usize
    }) else {
        return Ok(());
    };
    if block_size < 24 || block_size > cd_offset - 8 {
        return Ok(());
    }
    let block_start = cd_offset - block_size - 8;
    let Some(pairs_end) = cd_offset.checked_sub(24) else {
        return Ok(());
    };
    let mut cursor = block_start + 8;
    while cursor + 8 <= pairs_end {
        let Some(length) = bytes.get(cursor..cursor + 8).map(|raw| {
            u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]) as usize
        }) else {
            break;
        };
        if length < 4 || cursor + 8 + length > pairs_end {
            break;
        }
        let id = u32::from_le_bytes([
            bytes[cursor + 8],
            bytes[cursor + 9],
            bytes[cursor + 10],
            bytes[cursor + 11],
        ]);
        if let Some((_, label)) = APK_SIGNING_BLOCK_IDS.iter().find(|(known, _)| *known == id) {
            findings.push(ScanFinding {
                anti_feature: "NonFreeAssets".to_owned(),
                path: path.display().to_string(),
                line: None,
                signature: (*label).to_owned(),
            });
        }
        cursor += 8 + length;
    }
    Ok(())
}

fn scan_apk(path: &Path, findings: &mut Vec<ScanFinding>) -> Result<()> {
    scan_signing_blocks(path, findings)?;
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut archive =
        zip::ZipArchive::new(file).with_context(|| format!("reading {}", path.display()))?;
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name()?.into_owned();
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".apk") {
            findings.push(ScanFinding {
                anti_feature: "NonFreeAssets".to_owned(),
                path: format!("{}!{name}", path.display()),
                line: None,
                signature: "embedded APK".to_owned(),
            });
            continue;
        }
        if !(lower.ends_with(".dex") || lower.ends_with(".so")) {
            continue;
        }
        if entry.size() > 64 * 1024 * 1024 {
            continue;
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut bytes)?;
        for (pattern, feature) in SCAN_SIGNATURES {
            for variant in signature_variants(pattern) {
                let key = (name.clone(), variant.clone());
                if seen.contains(&key) {
                    continue;
                }
                if bytes
                    .windows(variant.len())
                    .any(|window| window == variant.as_bytes())
                {
                    seen.insert(key);
                    findings.push(ScanFinding {
                        anti_feature: (*feature).to_owned(),
                        path: format!("{}!{name}", path.display()),
                        line: None,
                        signature: (*pattern).to_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

fn signature_variants(pattern: &str) -> [String; 2] {
    [pattern.to_owned(), pattern.replace('.', "/")]
}

fn scan_directory(
    root: &Path,
    directory: &Path,
    excludes: &[String],
    binaries: bool,
    findings: &mut Vec<ScanFinding>,
    depth: usize,
) -> Result<()> {
    if depth > 20 {
        return Ok(());
    }
    let entries =
        std::fs::read_dir(directory).with_context(|| format!("reading {}", directory.display()))?;
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if excludes
            .iter()
            .any(|exclude| relative == *exclude || relative.starts_with(&format!("{exclude}/")))
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(
                name.as_str(),
                ".git" | ".gradle" | "build" | "node_modules" | "target" | "tmp" | ".idea"
            ) || name.starts_with('.')
            {
                continue;
            }
            scan_directory(root, &path, excludes, binaries, findings, depth + 1)?;
            continue;
        }
        let extension = path
            .extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if binaries && is_prebuilt_binary(&name, &extension) {
            findings.push(ScanFinding {
                anti_feature: "NonFreeAssets".to_owned(),
                path: relative.clone(),
                line: None,
                signature: "prebuilt binary".to_owned(),
            });
            if matches!(extension.as_str(), "so" | "dex")
                && let Ok(bytes) = std::fs::read(&path)
            {
                scan_binary_signatures(&relative, &bytes, findings);
            }
            continue;
        }
        if !SCAN_TEXT_EXTENSIONS.contains(&extension.as_str()) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.len() > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let mut reported: BTreeSet<&str> = BTreeSet::new();
        for (index, line) in text.lines().enumerate() {
            for (pattern, feature) in SCAN_SIGNATURES {
                if line.contains(pattern) && reported.insert(pattern) {
                    findings.push(ScanFinding {
                        anti_feature: (*feature).to_owned(),
                        path: relative.clone(),
                        line: Some(index + 1),
                        signature: (*pattern).to_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

fn scan_binary_signatures(path: &str, bytes: &[u8], findings: &mut Vec<ScanFinding>) {
    for (pattern, feature) in SCAN_SIGNATURES {
        for variant in signature_variants(pattern) {
            if bytes
                .windows(variant.len())
                .any(|window| window == variant.as_bytes())
            {
                findings.push(ScanFinding {
                    anti_feature: (*feature).to_owned(),
                    path: path.to_owned(),
                    line: None,
                    signature: (*pattern).to_owned(),
                });
                break;
            }
        }
    }
}

fn is_prebuilt_binary(name: &str, extension: &str) -> bool {
    if matches!(name, "gradle-wrapper.jar" | "gradlew" | "gradlew.bat") {
        return false;
    }
    matches!(
        extension,
        "a" | "aar" | "class" | "dex" | "jar" | "so" | "wasm" | "zip"
    ) || name.contains(".so.")
}

async fn btlog(args: BtlogArgs) -> Result<()> {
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

fn run_git(git: &Path, directory: &Path, args: &[&str]) -> Result<()> {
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

fn git_output_in(directory: &Path, git: &Path, args: &[&str]) -> Option<String> {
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

fn file_has_bytes(path: &Path, bytes: &[u8]) -> bool {
    std::fs::read(path).ok().as_deref() == Some(bytes)
}

fn write_if_changed(path: &Path, bytes: &[u8]) -> Result<bool> {
    if file_has_bytes(path, bytes) {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    Ok(true)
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

fn nightly(args: NightlyArgs) -> Result<()> {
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

fn config_signing_identity() -> Option<(PathBuf, PathBuf)> {
    let config = read_config();
    Some((config.repo_key?, config.repo_cert?))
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

async fn update(args: UpdateArgs) -> Result<()> {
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

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

fn read_categories_config() -> Result<BTreeMap<String, (String, String)>> {
    let path = Path::new("config/categories.yml");
    if !path.is_file() {
        return Ok(BTreeMap::new());
    }
    let value: serde_yaml::Value = serde_yaml::from_str(&std::fs::read_to_string(path)?)
        .context("parsing config/categories.yml")?;
    let mut categories = BTreeMap::new();
    if let Some(mapping) = value.as_mapping() {
        for (key, entry) in mapping {
            let Some(key) = key.as_str() else {
                continue;
            };
            let name = entry
                .get("name")
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or(key)
                .to_owned();
            let description = entry
                .get("description")
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            categories.insert(key.to_owned(), (name, description));
        }
    }
    Ok(categories)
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

fn modified_millis(path: &Path) -> Result<i64> {
    // fdroidserver converts file mtimes through a second-resolution datetime.
    let modified = std::fs::metadata(path)?.modified()?;
    Ok(millis(modified) / 1000 * 1000)
}

fn millis(time: SystemTime) -> i64 {
    i64::try_from(
        time.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

fn now_millis() -> i64 {
    // fdroidserver derives the repo timestamp from a second-resolution datetime.
    millis(SystemTime::now()) / 1000 * 1000
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

fn file_sha256(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}
